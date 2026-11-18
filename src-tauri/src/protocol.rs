use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

use crate::model::Proto;

pub const HELPER_DIR: &str = "/var/run/app.vpngateconnect";
pub const HELPER_SOCK: &str = "/var/run/app.vpngateconnect/helper.sock";
pub const SESSION_DIR: &str = "/var/run/app.vpngateconnect/session";
pub const MGMT_SOCK: &str = "/var/run/app.vpngateconnect/session/mgmt.sock";
pub const CONFIG_PATH: &str = "/var/run/app.vpngateconnect/session/client.ovpn";

pub const STATE_CONNECTING: &str = "connecting";
pub const STATE_CONNECTED: &str = "connected";
pub const STATE_RECONNECTING: &str = "reconnecting";
pub const STATE_FAILED: &str = "failed";
pub const STATE_DISCONNECTED: &str = "disconnected";

pub const REASON_AUTH_FAILED: &str = "AUTH_FAILED";
pub const REASON_TIMEOUT: &str = "timeout";
pub const REASON_NOT_REDIRECTED: &str = "connected, traffic not redirected";
pub const REASON_CANCELLED: &str = "cancelled";
pub const REASON_ROUTES_REMAIN: &str = "split default routes are still installed";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum Request {
    Connect {
        ip: String,
        port: u16,
        proto: String,
        cert: String,
        key: String,
        #[serde(default)]
        relay: Option<SessionRelay>,
        #[serde(default)]
        operation_id: String,
    },
    Disconnect,
    Cancel {
        operation_id: String,
    },
    Status,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionRelay {
    pub id: String,
    pub hostname: String,
    pub country: String,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub version: u8,
    #[serde(default)]
    pub operation_id: String,
    pub relay: Option<SessionRelay>,
    pub connected_at: Option<u64>,
    #[serde(flatten)]
    pub status: StatusEvent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusEvent {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
}

impl StatusEvent {
    pub fn disconnected() -> Self {
        Self {
            state: STATE_DISCONNECTED.into(),
            reason: None,
            ip: None,
        }
    }

    pub fn failed(reason: impl Into<String>, ip: Option<String>) -> Self {
        Self {
            state: STATE_FAILED.into(),
            reason: Some(reason.into()),
            ip,
        }
    }

    pub fn is_terminal(&self) -> bool {
        self.state == STATE_FAILED || self.state == STATE_DISCONNECTED
    }

    pub fn is_retryable(&self) -> bool {
        self.state == STATE_FAILED
            && self
                .reason
                .as_deref()
                .is_some_and(|reason| reason == REASON_AUTH_FAILED || reason == REASON_TIMEOUT)
    }
}

#[derive(Debug, Clone)]
pub struct ValidatedConnect {
    pub ip: IpAddr,
    pub port: u16,
    pub proto: Proto,
    pub cert_pem: String,
    pub key_pem: String,
}

pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a != 0
        && a < 224
        && !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !(a == 100 && (64..=127).contains(&b))
        && !(a == 198 && (18..=19).contains(&b))
        && !(a == 192 && b == 0 && c == 0)
}

pub fn validate_connect(
    ip: &str,
    port: u16,
    proto: &str,
    cert: &str,
    key: &str,
) -> Result<ValidatedConnect, String> {
    if !(1..=65535).contains(&port) {
        return Err("port is outside 1..=65535".into());
    }
    let ip: IpAddr = ip
        .parse()
        .map_err(|_| format!("ip is not a literal address: {ip}"))?;
    if ip.is_unspecified() {
        return Err("ip is unspecified".into());
    }
    let proto =
        Proto::parse(proto).ok_or_else(|| format!("proto must be tcp or udp, got {proto}"))?;
    let cert_pem = normalize_pem(cert, "CERTIFICATE")?;
    let key_pem = normalize_pem(key, "PRIVATE KEY")?;
    Ok(ValidatedConnect {
        ip,
        port,
        proto,
        cert_pem,
        key_pem,
    })
}

pub fn normalize_pem(input: &str, tag_fragment: &str) -> Result<String, String> {
    let parsed = pem::parse(input.trim()).map_err(|err| format!("pem: {err}"))?;
    if !parsed.tag().contains(tag_fragment) {
        return Err(format!(
            "pem tag is {}, expected {tag_fragment}",
            parsed.tag()
        ));
    }
    if parsed.contents().first().copied() != Some(0x30) {
        return Err("pem body is not an ASN.1 sequence".into());
    }
    if tag_fragment == "CERTIFICATE" {
        x509_parser::parse_x509_certificate(parsed.contents())
            .map_err(|err| format!("certificate: {err}"))?;
    }
    Ok(pem::encode(&parsed))
}

pub fn line(event: &StatusEvent) -> String {
    let mut line = serde_json::to_string(event)
        .unwrap_or_else(|_| "{\"state\":\"failed\",\"reason\":\"could not encode status\"}".into());
    line.push('\n');
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_a_hostname_and_a_garbage_pem() {
        let err = validate_connect(
            "vpn.example",
            443,
            "tcp",
            include_str!("../fixtures/test.crt"),
            include_str!("../fixtures/test.key"),
        )
        .unwrap_err();
        assert!(err.contains("literal"));

        let err = validate_connect(
            "203.0.113.5",
            0,
            "tcp",
            include_str!("../fixtures/test.crt"),
            include_str!("../fixtures/test.key"),
        )
        .unwrap_err();
        assert!(err.contains("port"));

        let err = validate_connect(
            "203.0.113.5",
            443,
            "tcp",
            "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----",
            include_str!("../fixtures/test.key"),
        );
        assert!(err.is_err());
    }

    #[test]
    fn accepts_the_fixture_material() {
        let parsed = validate_connect(
            "203.0.113.5",
            443,
            "tcp",
            include_str!("../fixtures/test.crt"),
            include_str!("../fixtures/test.key"),
        )
        .unwrap();
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.proto, Proto::Tcp);
    }

    #[test]
    fn retryable_failures_are_only_auth_and_timeout() {
        assert!(StatusEvent::failed(REASON_AUTH_FAILED, None).is_retryable());
        assert!(StatusEvent::failed(REASON_TIMEOUT, None).is_retryable());
        assert!(!StatusEvent::failed(REASON_NOT_REDIRECTED, None).is_retryable());
        assert!(!StatusEvent::failed(REASON_CANCELLED, None).is_retryable());
    }
}
