use std::net::IpAddr;
use std::path::Path;

use crate::model::Proto;
use crate::protocol::normalize_pem;

pub const ISRG_ROOT_X1: &str = include_str!("../assets/isrg-root-x1.pem");

pub struct ProfileInput {
    pub ip: IpAddr,
    pub port: u16,
    pub proto: Proto,
    pub cert_pem: String,
    pub key_pem: String,
    pub management_socket: std::path::PathBuf,
}

pub fn baked_ca_pem() -> Result<String, String> {
    normalize_pem(ISRG_ROOT_X1, "CERTIFICATE")
}

/// The config the helper writes. Directives from the downloaded profile are not copied.
pub fn render(input: &ProfileInput) -> Result<String, String> {
    if input.port == 0 {
        return Err("port is 0".into());
    }
    let socket = input.management_socket.to_string_lossy();
    if socket.is_empty()
        || socket.contains('\n')
        || socket.contains('\r')
        || socket.contains('"')
        || !Path::new(socket.as_ref()).is_absolute()
    {
        return Err("management socket path is not usable".into());
    }
    let cert = normalize_pem(&input.cert_pem, "CERTIFICATE")?;
    let key = normalize_pem(&input.key_pem, "PRIVATE KEY")?;
    let ca = baked_ca_pem()?;
    Ok(format!(
        "\
client
dev tun
proto {proto}
remote {ip} {port}
nobind
persist-tun
cipher AES-128-CBC
data-ciphers AES-128-CBC
auth SHA1
auth-nocache
connect-timeout 20
connect-retry-max 1
verb 3
verify-x509-name opengw.net name
remote-cert-tls server
management {socket} unix
<ca>
{ca}
</ca>
<cert>
{cert}
</cert>
<key>
{key}
</key>
",
        proto = input.proto.as_str(),
        ip = input.ip,
        port = input.port,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::directory::{parse_csv, parse_ovpn};
    use base64::Engine;
    use std::path::PathBuf;

    fn fixture_material() -> String {
        let cert = include_str!("../fixtures/test.crt");
        let key = include_str!("../fixtures/test.key");
        format!(
            "\
client
dev tun
proto tcp
remote 203.0.113.10 443
up /tmp/pwned
down /tmp/pwned
plugin /tmp/pwn.so
config /tmp/evil.ovpn
http-proxy 127.0.0.1 8080
redirect-gateway def1
block-ipv6
persist-key
script-security 2
<ca>
-----BEGIN CERTIFICATE-----
QVRDQUNLRVIgQ0EgTk9UIEEgUkVBTCBDRVJUSUZJQ0FURSBBVCBBTEw=
-----END CERTIFICATE-----
</ca>
<cert>
{cert}
</cert>
<key>
{key}
</key>
"
        )
    }

    #[test]
    fn hostile_directives_never_reach_the_rendered_file() {
        let ovpn = fixture_material();
        let parsed = parse_ovpn(&ovpn).unwrap();
        let rendered = render(&ProfileInput {
            ip: parsed.ip,
            port: parsed.port,
            proto: parsed.proto,
            cert_pem: parsed.cert_pem,
            key_pem: parsed.key_pem,
            management_socket: PathBuf::from("/var/run/app.vpngateconnect/mgmt.sock"),
        })
        .unwrap();
        for needle in [
            "up /tmp/pwned",
            "down /tmp/pwned",
            "plugin /tmp/pwn.so",
            "config /tmp/evil.ovpn",
            "http-proxy 127.0.0.1 8080",
            "redirect-gateway",
            "block-ipv6",
            "persist-key",
            "script-security",
            "ATTACKER",
        ] {
            assert!(
                !rendered.contains(needle),
                "{needle} leaked into the rendered config"
            );
        }
        assert!(rendered.contains("verify-x509-name opengw.net name"));
        assert!(rendered.contains("remote-cert-tls server"));
        assert!(rendered.contains("cipher AES-128-CBC"));
        assert!(rendered.contains("data-ciphers AES-128-CBC"));
        assert!(rendered.contains("auth SHA1"));
        assert!(rendered.contains("connect-retry-max 1"));
        assert!(rendered.contains("remote 203.0.113.10 443"));
        assert!(rendered.contains("BEGIN CERTIFICATE"));
        assert!(rendered.contains(&baked_ca_pem().unwrap()));
        assert!(!rendered.contains("QVRDQUNLRVIgQ0E"));
    }

    #[test]
    fn parser_accepts_the_real_isrg_root_and_rejects_a_swap_in_the_output() {
        let cert = include_str!("../fixtures/test.crt");
        let key = include_str!("../fixtures/test.key");
        let ca = baked_ca_pem().unwrap();
        let ovpn = format!(
            "client\ndev tun\nproto udp\nremote 198.51.100.8 1194\n<ca>\n{ca}\n</ca>\n<cert>\n{cert}\n</cert>\n<key>\n{key}\n</key>\n"
        );
        let encoded = base64::engine::general_purpose::STANDARD.encode(ovpn.as_bytes());
        let csv = format!(
            "*vpn_servers\r\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\r\nvpn-a,198.51.100.8,10,1,1,Japan,JP,0,1,1,1,2w,op,msg,{encoded}\r\n*\r\n"
        );
        let servers = parse_csv(&csv).unwrap();
        assert_eq!(servers.len(), 1);
        let parsed_ca = normalize_pem(&servers[0].ca_pem, "CERTIFICATE").unwrap();
        assert_eq!(parsed_ca, ca);
        let rendered = render(&ProfileInput {
            ip: servers[0].ip,
            port: servers[0].port,
            proto: servers[0].proto,
            cert_pem: servers[0].cert_pem.clone(),
            key_pem: servers[0].key_pem.clone(),
            management_socket: PathBuf::from("/var/run/app.vpngateconnect/mgmt.sock"),
        })
        .unwrap();
        assert!(rendered.contains("proto udp"));
        assert!(!rendered.contains("redirect-gateway"));
    }
}
