use std::collections::HashSet;
use std::fs::{self, DirBuilder, File};
use std::io::Read;
use std::net::Ipv4Addr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

use crate::directory::{self, MAX_BODY};
use crate::model::{Proto, Server};
use crate::probe;
use crate::profile::{render, ProfileInput};
use crate::protocol::is_public_ipv4;
use crate::recovery_log::RecoveryLog;

const TOTAL_TIME: Duration = Duration::from_secs(120);
const ATTEMPT_TIME: Duration = Duration::from_secs(35);
const MAX_MIRRORS: usize = 5;
const DEFAULT_MIRRORS: &[&str] = &[
    "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv",
    "https://raw.githubusercontent.com/funcra/vg-mirror/main/servers.csv",
];

pub fn default_mirrors() -> Vec<String> {
    DEFAULT_MIRRORS.iter().map(|url| (*url).into()).collect()
}

pub fn validate_mirrors(mirrors: Vec<String>) -> Result<Vec<String>, String> {
    let mut result = Vec::new();
    for line in mirrors {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.len() > 1024 {
            return Err("Each mirror URL must be at most 1,024 bytes.".into());
        }
        let url = directory::mirror_url(line)?.to_string();
        if !result.contains(&url) {
            if result.len() == MAX_MIRRORS {
                return Err(format!("Use at most {MAX_MIRRORS} mirror URLs."));
            }
            result.push(url);
        }
    }
    Ok(result)
}

fn binaries() -> Result<(PathBuf, PathBuf), String> {
    let exe = std::env::current_exe().map_err(|err| err.to_string())?;
    let parent = exe.parent().ok_or("Missing app executable directory.")?;
    let mut engine = parent.join("openvpn");
    let worker = parent.join("directory-worker");
    if cfg!(debug_assertions) && !crate::macos::packaged() && !engine.is_file() {
        engine = crate::helper_runtime::openvpn_bin();
    }
    for binary in [&engine, &worker] {
        if !binary
            .metadata()
            .is_ok_and(|file| file.is_file() && file.permissions().mode() & 0o111 != 0)
        {
            return Err(format!(
                "Directory recovery needs the executable at {}. Quit this copy and open the packaged app printed by bash scripts/package-macos.sh.",
                binary.display()
            ));
        }
    }
    Ok((engine, worker))
}

pub async fn fetch(mirrors: &[String], log: Arc<RecoveryLog>) -> Result<String, String> {
    let (engine, worker) = binaries()?;
    log.record("Found the OpenVPN engine and directory worker.");
    tokio::time::timeout(TOTAL_TIME, async {
        let work = Workspace::create()?;
        let mut attempted = HashSet::new();
        let mut attempt_number = 0;
        let mut had_candidates = false;

        for (index, mirror) in std::iter::once(None).chain(mirrors.iter().map(Some)).enumerate() {
            let label = if index == 0 { "Official HTTP".into() } else { format!("Mirror {index}") };
            log.record(format_args!("{label}: fetching candidates."));
            let download = match mirror {
                None => directory::unverified_candidates().await.map(|(csv, ip)| (csv, Some(ip))),
                Some(url) => directory::mirror_candidates(url).await.map(|csv| (csv, None)),
            };
            let (relays, hint) = match download.and_then(|(csv, hint)| directory::parse_csv(&csv).map(|relays| (relays, hint))) {
                Ok(parsed) => parsed,
                Err(error) => {
                    log.record(format_args!("{label}: {error}"));
                    continue;
                }
            };
            let mut relays = candidates(relays, hint);
            let checked = relays.len().min(8);
            let reachable = prefer_reachable(&mut relays).await;
            log.record(format_args!("{label}: {} usable candidates, {reachable}/{checked} answered OpenVPN probes.", relays.len()));
            for (index, relay) in relays
                .iter()
                .filter(|relay| attempted.insert((relay.ip, relay.port, relay.proto.as_str())))
                .take(3)
                .enumerate()
            {
                // Use the public IPv4 address that answered official HTTP once.
                // Following attempts resolve the official hostname through a different relay.
                let destination = if index == 0 { hint } else { None };
                had_candidates = true;
                attempt_number += 1;
                let mode = if destination.is_some() { "HTTP endpoint IPv4" } else { "DNS in tunnel" };
                log.record(format_args!(
                    "Attempt {attempt_number}: {label}, {}:{}/{} from {} ({mode})",
                    relay.ip, relay.port, relay.proto.as_str(), relay.country_short
                ));
                let result = tokio::time::timeout(
                    ATTEMPT_TIME,
                    attempt(&work.0, &engine, &worker, relay, destination, attempt_number, &log),
                ).await;
                match result {
                    Ok(Ok(csv)) => match directory::parse_csv(&csv) {
                        Ok(relays) => {
                            log.record(format_args!("Attempt {attempt_number}: verified directory contains {} relays.", relays.len()));
                            return Ok(csv);
                        }
                        Err(error) => log.record(format_args!("Attempt {attempt_number}: official response was not a valid directory: {error}")),
                    },
                    Ok(Err(error)) => log.record(format_args!("Attempt {attempt_number}: {error}")),
                    Err(_) => log.record(format_args!("Attempt {attempt_number}: exceeded the {}-second attempt limit.", ATTEMPT_TIME.as_secs())),
                }
            }
        }
        Err(if had_candidates {
            "The official HTTPS directory could not be downloaded through the recovery relays. Open the Recovery Log in Settings for details."
        } else {
            "VPN Gate HTTP and the configured mirrors returned no usable recovery relays."
        }
        .into())
    })
    .await
    .map_err(|_| {
        "Directory recovery timed out before the official HTTPS list arrived.".to_string()
    })?
}

fn candidates(mut relays: Vec<Server>, hint: Option<Ipv4Addr>) -> Vec<Server> {
    relays.retain(|relay| {
        matches!(relay.ip, std::net::IpAddr::V4(ip) if is_public_ipv4(ip) && Some(ip) != hint)
    });
    relays.sort_by_key(|relay| (relay.proto != Proto::Tcp, std::cmp::Reverse(relay.score)));
    // Avoid dialing several relays on the same network before trying a different one.
    let mut networks = HashSet::new();
    let (first_networks, remaining): (Vec<_>, Vec<_>) = relays.into_iter().partition(|relay| {
        let std::net::IpAddr::V4(ip) = relay.ip else {
            return false;
        };
        networks.insert(u32::from(ip) >> 8)
    });
    let mut countries = HashSet::new();
    let (mut first_countries, other_networks): (Vec<_>, Vec<_>) = first_networks
        .into_iter()
        .partition(|relay| countries.insert(relay.country_short.clone()));
    first_countries.extend(other_networks);
    first_countries.extend(remaining);
    first_countries
}

async fn prefer_reachable(relays: &mut [Server]) -> usize {
    let mut checks = tokio::task::JoinSet::new();
    for relay in relays.iter().take(8) {
        let (ip, port, proto) = (relay.ip, relay.port, relay.proto);
        checks.spawn(async move {
            probe::hard_reset(ip, port, proto)
                .await
                .map(|_| (ip, port, proto.as_str()))
        });
    }
    let mut reachable = HashSet::new();
    while let Some(result) = checks.join_next().await {
        if let Ok(Some(address)) = result {
            reachable.insert(address);
        }
    }
    relays.sort_by_key(|relay| !reachable.contains(&(relay.ip, relay.port, relay.proto.as_str())));
    reachable.len()
}

async fn attempt(
    work: &Path,
    engine: &Path,
    worker: &Path,
    relay: &Server,
    destination: Option<Ipv4Addr>,
    attempt: usize,
    log: &Arc<RecoveryLog>,
) -> Result<String, String> {
    let result = work.join(format!("verified-{attempt}.csv"));
    let worker_failed = result.with_extension("failed");
    let profile = render(&ProfileInput {
        ip: relay.ip,
        port: relay.port,
        proto: relay.proto,
        cert_pem: relay.cert_pem.clone(),
        key_pem: relay.key_pem.clone(),
        management_socket: work.join("unused.sock"),
    })?;
    let profile = profile
        .lines()
        .filter(|line| !line.starts_with("management ") && *line != "persist-tun")
        .collect::<Vec<_>>()
        .join("\n");
    let mut command = tokio::process::Command::new(engine);
    command
        .args(["--config", "stdin"])
        .arg("--dev-node")
        .arg(format!("unix:{}", worker.display()))
        .args([
            "--script-security",
            "2",
            "--route-noexec",
            "--ifconfig-noexec",
            "--route-nopull",
            "--pull-filter",
            "ignore",
            "setenv",
            "--pull-filter",
            "ignore",
            "dns",
            "--pull-filter",
            "ignore",
            "dhcp-option",
        ])
        .args(["--setenv", "VG_RESULT"])
        .arg(&result)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    if let Some(destination) = destination {
        command
            .args(["--setenv", "VG_DESTINATION"])
            .arg(destination.to_string());
    }
    let mut child = command.spawn().map_err(|err| err.to_string())?;
    let process = ProcessGroup(child.id().ok_or("Could not start the recovery engine.")? as i32);
    let mut output = tokio::task::JoinSet::new();
    if let Some(stdout) = child.stdout.take() {
        let log = Arc::clone(log);
        output.spawn(async move { log.subprocess(attempt, stdout).await });
    }
    if let Some(stderr) = child.stderr.take() {
        let log = Arc::clone(log);
        output.spawn(async move { log.subprocess(attempt, stderr).await });
    }
    let mut input = child
        .stdin
        .take()
        .ok_or("Could not send the relay profile.")?;
    input
        .write_all(profile.as_bytes())
        .await
        .map_err(|err| err.to_string())?;
    drop(input);
    loop {
        if let Ok(file) = File::open(&result) {
            let mut bytes = Vec::new();
            file.take(MAX_BODY + 1)
                .read_to_end(&mut bytes)
                .map_err(|err| err.to_string())?;
            if bytes.len() as u64 > MAX_BODY {
                return Err("Recovery directory is too large.".into());
            }
            return String::from_utf8(bytes).map_err(|err| err.to_string());
        }
        let status = child.try_wait().map_err(|err| err.to_string())?;
        if status.is_some() || worker_failed.is_file() {
            drop(process);
            let _ = tokio::time::timeout(Duration::from_millis(200), async {
                while output.join_next().await.is_some() {}
            })
            .await;
            return Err(match status {
                Some(status) => {
                    format!("OpenVPN exited before returning a verified directory ({status}).")
                }
                None => "The HTTPS worker failed. Trying the next relay.".into(),
            });
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

struct ProcessGroup(i32);
impl Drop for ProcessGroup {
    fn drop(&mut self) {
        unsafe { libc::kill(-self.0, libc::SIGKILL) };
    }
}

struct Workspace(PathBuf);
impl Workspace {
    fn create() -> Result<Self, String> {
        let directory = std::env::temp_dir().join(format!("vg-{:032x}", rand::random::<u128>()));
        DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .map_err(|err| err.to_string())?;
        Ok(Self(directory))
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirror_preferences_preserve_order_and_reject_unsafe_urls() {
        let mirrors = default_mirrors();
        let mut edited = vec![format!("  {}  ", mirrors[1]), mirrors[0].clone()];
        edited.extend(mirrors.clone());
        assert_eq!(
            validate_mirrors(edited).unwrap(),
            vec![mirrors[1].clone(), mirrors[0].clone()]
        );
        assert_eq!(
            validate_mirrors(vec!["".into()]).unwrap(),
            Vec::<String>::new()
        );
        for url in [
            "http://example.com/list.csv",
            "https://user:pass@example.com/list.csv",
            "https://example.com:444/list.csv",
        ] {
            assert!(validate_mirrors(vec![url.into()]).is_err());
        }
    }

    #[test]
    fn recovery_endpoint_addresses_must_be_public() {
        for address in [
            "127.0.0.1",
            "192.168.1.2",
            "100.64.0.5",
            "224.0.0.1",
            "169.254.169.254",
        ] {
            assert!(!is_public_ipv4(address.parse().unwrap()));
        }
        assert!(is_public_ipv4(Ipv4Addr::new(9, 9, 9, 9)));
    }
}
