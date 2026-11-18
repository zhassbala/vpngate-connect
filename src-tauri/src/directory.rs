use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use base64::Engine;
use reqwest::redirect::Policy;
use reqwest::Url;

use crate::model::{Material, Proto, Server};
use crate::protocol::normalize_pem;

pub const HTTPS_URL: &str = "https://www.vpngate.net/api/iphone/";
pub(crate) const HTTP_URL: &str = "http://www.vpngate.net/api/iphone/";
pub(crate) const MAX_BODY: u64 = 8 * 1024 * 1024;

pub async fn fetch_directory() -> Result<String, String> {
    fetch_https(HTTPS_URL).await
}

async fn fetch_https(url: &str) -> Result<String, String> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .user_agent(concat!("VPNGateConnect/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(safe_request_error)?;

    get_text(&client, url, Duration::from_secs(12))
        .await
        .map_err(|err| format!("VPN Gate directory is unavailable over HTTPS: {err}"))
}

async fn get_text(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
) -> Result<String, String> {
    let response = client
        .get(url)
        .timeout(timeout)
        .send()
        .await
        .map_err(safe_request_error)?;
    response_text(response).await
}

pub(crate) async fn unverified_candidates() -> Result<(String, std::net::Ipv4Addr), String> {
    let url = Url::parse(HTTP_URL).expect("official HTTP URL");
    let client = recovery_client(&url).await?;
    let response = client
        .get(url)
        .timeout(Duration::from_secs(8))
        .send()
        .await
        .map_err(safe_request_error)?;
    let destination = match response.remote_addr().map(|address| address.ip()) {
        Some(IpAddr::V4(ip)) if crate::protocol::is_public_ipv4(ip) => ip,
        _ => return Err("The recovery directory did not use a public IPv4 endpoint.".into()),
    };
    Ok((response_text(response).await?, destination))
}

pub(crate) fn mirror_url(input: &str) -> Result<Url, String> {
    let url = Url::parse(input).map_err(|_| "Enter a full HTTPS CSV URL.")?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port_or_known_default() != Some(443)
    {
        return Err(
            "Use a public HTTPS CSV URL without credentials, a fragment, or a custom port.".into(),
        );
    }
    Ok(url)
}

pub(crate) async fn mirror_candidates(address: &str) -> Result<String, String> {
    let url = mirror_url(address)?;
    let client = recovery_client(&url).await?;
    get_text(&client, url.as_str(), Duration::from_secs(8)).await
}

async fn recovery_client(url: &Url) -> Result<reqwest::Client, String> {
    let host = url.host_str().ok_or("Missing recovery source host.")?;
    let port = url
        .port_or_known_default()
        .ok_or("Missing recovery source port.")?;
    // Pin the connection to the checked DNS answers and disable redirects and proxies.
    let addresses = public_addresses(host, port).await?;
    reqwest::Client::builder()
        .https_only(url.scheme() == "https")
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(4))
        .resolve_to_addrs(host, &addresses)
        .build()
        .map_err(|err| err.to_string())
}

async fn public_addresses(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let addresses = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| format!("DNS lookup timed out for {host}."))?
    .map_err(|_| format!("DNS lookup failed for {host}."))?;
    let addresses: Vec<_> = addresses
        .filter(
            |address| matches!(address.ip(), IpAddr::V4(ip) if crate::protocol::is_public_ipv4(ip)),
        )
        .take(8)
        .collect();
    if addresses.is_empty() {
        return Err(format!("{host} has no usable public IPv4 address."));
    }
    Ok(addresses)
}

async fn response_text(mut response: reqwest::Response) -> Result<String, String> {
    let status = response.status();
    if !status.is_success() {
        return Err(format!("HTTP {status}"));
    }
    if response.content_length().is_some_and(|len| len > MAX_BODY) {
        return Err("directory response is too large".into());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(safe_request_error)? {
        if bytes.len().saturating_add(chunk.len()) as u64 > MAX_BODY {
            return Err("directory response is too large".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).map_err(|_| "directory was not UTF-8".into())
}

fn safe_request_error(error: reqwest::Error) -> String {
    use std::error::Error;
    let error = error.without_url();
    match error.source() {
        Some(cause) => format!("{error}: {cause}"),
        None => error.to_string(),
    }
}

pub fn parse_csv(body: &str) -> Result<Vec<Server>, String> {
    if body.lines().next().map(str::trim) != Some("*vpn_servers") {
        return Err("The directory signature line is missing.".into());
    }
    let mut servers = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in body.split(['\n', '\r']) {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('*') || line.starts_with('#') {
            continue;
        }
        let fields = split_csv(line);
        if fields.len() != 15 {
            continue;
        }
        let hostname = fields[0].trim();
        let ip: IpAddr = match fields[1].trim().parse() {
            Ok(ip) => ip,
            Err(_) => continue,
        };
        let score: i64 = fields[2].trim().parse().unwrap_or(0);
        let ping_ms = fields[3]
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|ping| *ping > 0);
        let country_long = fields[5].trim().to_string();
        let country_short = fields[6].trim().to_string();
        if hostname.is_empty()
            || hostname.len() > 253
            || !hostname
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || [b'.', b'-', b'_'].contains(&byte))
            || country_long.is_empty()
            || country_long.len() > 72
            || country_long.chars().any(char::is_control)
            || !ip.is_ipv4()
            || !country_short.bytes().all(|byte| byte.is_ascii_alphabetic())
            || country_short.len() != 2
        {
            continue;
        }
        let decoded = match base64::engine::general_purpose::STANDARD.decode(fields[14].trim()) {
            Ok(bytes) => bytes,
            Err(_) => continue,
        };
        let text = match String::from_utf8(decoded) {
            Ok(text) => text,
            Err(_) => continue,
        };
        let material = match parse_ovpn(&text) {
            Ok(material) => material,
            Err(_) => continue,
        };
        if material.ip != ip {
            continue;
        }
        let mut id = hostname.to_string();
        if !seen.insert(id.clone()) {
            id = format!("{hostname}#{}", ip);
            if !seen.insert(id.clone()) {
                continue;
            }
        }
        servers.push(Server {
            id,
            hostname: hostname.to_string(),
            ip,
            port: material.port,
            proto: material.proto,
            score,
            ping_ms,
            country_long,
            country_short: country_short.to_ascii_uppercase(),
            cert_pem: material.cert_pem,
            key_pem: material.key_pem,
            ca_pem: material.ca_pem,
        });
    }
    if servers.is_empty() {
        return Err("The directory did not contain any relays.".into());
    }
    Ok(servers)
}

pub fn parse_ovpn(text: &str) -> Result<Material, String> {
    let mut proto = None;
    let mut remote = None;
    for line in text.lines() {
        let line = strip_inline_comment(line).trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with('<')
        {
            continue;
        }
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("proto") => {
                if let Some(value) = parts.next() {
                    if let Some(parsed) = Proto::parse(value) {
                        proto = Some(parsed);
                    }
                }
            }
            Some("remote") => {
                let host = parts.next().unwrap_or("");
                let port = parts.next().unwrap_or("");
                if let (Ok(ip), Ok(port)) = (host.parse::<IpAddr>(), port.parse::<u16>()) {
                    if port != 0 {
                        remote = Some((ip, port));
                    }
                }
            }
            _ => {}
        }
    }
    let (ip, port) = remote.ok_or("profile has no remote address")?;
    let proto = proto.ok_or("profile has no proto")?;
    let cert = extract_block(text, "cert").ok_or("profile has no client certificate")?;
    let key = extract_block(text, "key").ok_or("profile has no client key")?;
    let ca = extract_block(text, "ca").unwrap_or_default();
    let cert_pem = normalize_pem(&cert, "CERTIFICATE")?;
    let key_pem = normalize_pem(&key, "PRIVATE KEY")?;
    // The CA block is kept for the fixture check only. Server trust is the baked-in root.
    Ok(Material {
        ip,
        port,
        proto,
        cert_pem,
        key_pem,
        ca_pem: ca,
    })
}

fn extract_block(text: &str, tag: &str) -> Option<String> {
    let start = format!("<{tag}>");
    let end = format!("</{tag}>");
    let start_at = text.find(&start)? + start.len();
    let end_at = text[start_at..].find(&end)? + start_at;
    Some(text[start_at..end_at].trim().to_string())
}

fn strip_inline_comment(line: &str) -> &str {
    match line.find('#') {
        Some(index) if index > 0 => line[..index].trim_end(),
        _ => line,
    }
}

fn split_csv(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for ch in line.chars() {
        match ch {
            '"' => quoted = !quoted,
            ',' if !quoted => fields.push(std::mem::take(&mut current)),
            _ => current.push(ch),
        }
    }
    fields.push(current);
    fields
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_csv(ovpn: &str, ip: &str, hostname: &str) -> String {
        let encoded = base64::engine::general_purpose::STANDARD.encode(ovpn.as_bytes());
        format!(
            "*vpn_servers\r\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\r\n{hostname},{ip},42,9,1,Japan,JP,1,1,1,1,2w,operator_text,hello,{encoded}\r\n*\r\n"
        )
    }

    fn ovpn(ip: &str) -> String {
        let cert = include_str!("../fixtures/test.crt");
        let key = include_str!("../fixtures/test.key");
        let ca = crate::profile::baked_ca_pem().unwrap();
        format!(
            "client\r\ndev tun\r\nproto tcp\r\nremote {ip} 443\r\nup /tmp/pwned\r\n<ca>\r\n{ca}\r\n</ca>\r\n<cert>\r\n{cert}\r\n</cert>\r\n<key>\r\n{key}\r\n</key>\r\n"
        )
    }

    #[test]
    fn parses_a_row_and_drops_a_remote_mismatch() {
        let good = ovpn("203.0.113.9");
        let bad = ovpn("203.0.113.9");
        let bad_encoded = base64::engine::general_purpose::STANDARD.encode(bad.as_bytes());
        let csv = format!(
            "{}\nvpn-b,198.51.100.4,1,1,1,Korea,KR,0,1,1,1,2w,op,msg,{bad_encoded}\n",
            sample_csv(&good, "203.0.113.9", "vpn-a")
        );
        let servers = parse_csv(&csv).unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].hostname, "vpn-a");
        assert_eq!(servers[0].country_short, "JP");
        assert_eq!(servers[0].score, 42);
        assert_eq!(servers[0].ping_ms, Some(9));
        assert!(servers[0].ca_pem.contains("BEGIN CERTIFICATE"));
    }

    #[tokio::test]
    async fn refuses_cleartext_directory() {
        let error = fetch_https("http://127.0.0.1:1/").await.unwrap_err();
        assert!(error.contains("HTTPS"));
    }

    #[tokio::test]
    #[ignore = "talks to www.vpngate.net"]
    async fn live_fetch_parses_the_public_directory() {
        let fetched = fetch_directory().await.unwrap();
        let servers = parse_csv(&fetched).unwrap();
        assert!(servers.len() > 10, "{}", servers.len());
        assert!(servers.iter().all(|server| !server.cert_pem.is_empty()));
    }

    #[tokio::test]
    async fn unreachable_https_returns_an_error() {
        let err = fetch_https("https://127.0.0.1:1/").await.unwrap_err();
        assert!(err.contains("HTTPS"));
        assert!(parse_csv("").is_err());
    }
}
