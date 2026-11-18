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

pub const MAX_SOURCES: usize = 10;
pub const SOURCE_TIMEOUT: Duration = Duration::from_secs(15);

pub fn default_sources() -> Vec<String> {
    [
        HTTP_URL,
        "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv",
        "https://raw.githubusercontent.com/funcra/vg-mirror/main/servers.csv",
        HTTPS_URL,
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

pub fn source_url(input: &str) -> Result<Url, String> {
    let url = Url::parse(input).map_err(|_| "Enter a full HTTP or HTTPS CSV URL.")?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port_or_known_default() != Some(if url.scheme() == "https" { 443 } else { 80 })
    {
        return Err(
            "Use a public HTTP or HTTPS CSV URL without credentials, a fragment, or a custom port."
                .into(),
        );
    }
    Ok(url)
}

pub fn validate_sources(sources: Vec<String>) -> Result<Vec<String>, String> {
    let mut result = Vec::new();
    for line in sources {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.len() > 1024 {
            return Err("Each source URL must be at most 1,024 bytes.".into());
        }
        let url = source_url(line)?.to_string();
        if !result.contains(&url) {
            result.push(url);
        }
    }
    if result.is_empty() || result.len() > MAX_SOURCES {
        return Err(format!(
            "Use between 1 and {MAX_SOURCES} directory sources."
        ));
    }
    Ok(result)
}

pub struct DownloadedDirectory {
    pub csv: String,
    pub servers: Vec<Server>,
    pub source: String,
}

pub async fn fetch_directory(sources: &[String]) -> Result<DownloadedDirectory, String> {
    fetch_in_order(sources, SOURCE_TIMEOUT, fetch_source).await
}

async fn fetch_in_order<F, Fut>(
    sources: &[String],
    timeout: Duration,
    mut fetch: F,
) -> Result<DownloadedDirectory, String>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<String, String>>,
{
    let mut errors = Vec::new();
    for (index, source) in sources.iter().enumerate() {
        let attempt = tokio::time::timeout(timeout, async {
            let csv = fetch(source.clone()).await?;
            let servers = parse_csv(&csv)?;
            Ok::<_, String>(DownloadedDirectory {
                csv,
                servers,
                source: source.clone(),
            })
        })
        .await;
        match attempt {
            Ok(Ok(directory)) => return Ok(directory),
            Ok(Err(error)) => errors.push(format!("Source {}: {error}", index + 1)),
            Err(_) => errors.push(format!("Source {}: timed out", index + 1)),
        }
    }
    Err(if errors.is_empty() {
        "No directory sources configured.".into()
    } else {
        format!("All directory sources failed. {}", errors.join("; "))
    })
}

async fn fetch_source(address: String) -> Result<String, String> {
    let url = source_url(&address)?;
    let host = url.host_str().ok_or("Missing source host.")?;
    let port = url.port_or_known_default().ok_or("Missing source port.")?;
    // Pin DNS answers to public addresses; keep TLS hostname/certificate validation.
    let addresses = public_addresses(host, port).await?;
    let client = reqwest::Client::builder()
        .https_only(url.scheme() == "https")
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(4))
        .timeout(SOURCE_TIMEOUT)
        .user_agent(concat!("VPNGateConnect/", env!("CARGO_PKG_VERSION")))
        .resolve_to_addrs(host, &addresses)
        .build()
        .map_err(safe_request_error)?;
    let response = client.get(url).send().await.map_err(safe_request_error)?;
    response_text(response).await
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

    #[test]
    fn validates_http_and_https_sources_preserving_order() {
        let sources = validate_sources(vec![
            format!(" {HTTP_URL} "),
            HTTPS_URL.into(),
            HTTP_URL.into(),
        ])
        .unwrap();
        assert_eq!(sources, [HTTP_URL, HTTPS_URL]);
        for url in [
            "ftp://example.com/list",
            "https://user:pass@example.com/",
            "https://example.com/#fragment",
            "http://example.com:8080/",
        ] {
            assert!(source_url(url).is_err(), "{url}");
        }
        assert!(validate_sources(vec![]).is_err());
        assert!(validate_sources(
            (0..=MAX_SOURCES)
                .map(|i| format!("https://example.com/{i}"))
                .collect()
        )
        .is_err());
    }

    #[tokio::test]
    async fn fallback_skips_errors_invalid_csv_and_timeouts_and_stops_on_success() {
        let sources: Vec<String> = ["error", "invalid", "timeout", "good", "unused"]
            .map(str::to_string)
            .into();
        let mut attempted = Vec::new();
        let csv = sample_csv(&ovpn("203.0.113.9"), "203.0.113.9", "vpn-a");
        let result = fetch_in_order(&sources, Duration::from_millis(30), |source| {
            attempted.push(source.clone());
            let csv = csv.clone();
            async move {
                match source.as_str() {
                    "error" => Err("HTTP 503".into()),
                    "invalid" => Ok("<html>not a directory</html>".into()),
                    "timeout" => {
                        std::future::pending::<()>().await;
                        unreachable!()
                    }
                    "good" => Ok(csv),
                    _ => panic!("must stop after first usable catalog"),
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(attempted, ["error", "invalid", "timeout", "good"]);
        assert_eq!(result.source, "good");
        assert_eq!(result.servers.len(), 1);
    }

    #[tokio::test]
    async fn all_failures_are_reported() {
        let error = fetch_in_order(
            &["a".into(), "b".into()],
            Duration::from_secs(1),
            |_| async { Err("HTTP 503".into()) },
        )
        .await
        .err()
        .unwrap();
        assert!(error.contains("Source 1: HTTP 503"));
        assert!(error.contains("Source 2: HTTP 503"));
    }

    #[tokio::test]
    async fn rejects_private_source_addresses() {
        assert!(fetch_source("http://127.0.0.1/".into())
            .await
            .unwrap_err()
            .contains("public IPv4"));
    }

    #[test]
    #[ignore = "set VPNGATE_TEST_CSV to a downloaded public CSV file"]
    fn parses_downloaded_source_with_the_application_parser() {
        let path = std::env::var("VPNGATE_TEST_CSV").unwrap();
        let csv = std::fs::read_to_string(path).unwrap();
        assert_eq!(
            csv.lines().last().map(str::trim),
            Some("*"),
            "incomplete catalog"
        );
        let relays = parse_csv(&csv).unwrap();
        println!("Parsed {} compatible relays", relays.len());
        assert!(relays.len() > 10);
    }

    #[tokio::test]
    #[ignore = "downloads public directories; set VPNGATE_TEST_SOURCE to verify a specific source"]
    async fn live_fetch_parses_the_public_directory() {
        let sources = std::env::var("VPNGATE_TEST_SOURCE")
            .map(|url| vec![url])
            .unwrap_or_else(|_| default_sources());
        let directory = fetch_directory(&sources).await.unwrap();
        assert!(directory.servers.len() > 10, "{}", directory.servers.len());
    }
}
