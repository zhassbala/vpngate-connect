use std::net::IpAddr;

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "tcp" | "tcp-client" => Some(Self::Tcp),
            "udp" | "udp-client" => Some(Self::Udp),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// A relay the app can dial. Stays in the Rust process. Not serialized to the webview.
#[derive(Clone, Debug)]
pub struct Server {
    pub id: String,
    pub hostname: String,
    pub ip: IpAddr,
    pub port: u16,
    pub proto: Proto,
    pub score: i64,
    pub ping_ms: Option<u32>,
    pub country_long: String,
    pub country_short: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_pem: String,
}

impl Server {
    pub fn row(&self) -> ServerRow {
        ServerRow {
            id: self.id.clone(),
            country_code: self.country_short.clone(),
            country_name: self.country_long.clone(),
            hostname: self.hostname.clone(),
            ping_ms: self.ping_ms,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerRow {
    pub id: String,
    pub country_code: String,
    pub country_name: String,
    pub hostname: String,
    pub ping_ms: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct Material {
    pub ip: IpAddr,
    pub port: u16,
    pub proto: Proto,
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_pem: String,
}
