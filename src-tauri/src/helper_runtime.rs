use std::collections::VecDeque;
use std::ffi::{c_char, CStr, CString};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::macos;
use crate::profile::{render, ProfileInput};
use crate::protocol::*;
use crate::store::unix_seconds;

const MAX_REQUEST: usize = 256 * 1024;
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(35);
const DNS_SERVER: &str = "9.9.9.9";

type Job = (Request, mpsc::SyncSender<Snapshot>);
static JOBS: OnceLock<mpsc::SyncSender<Job>> = OnceLock::new();

pub fn run() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("the helper has to run as root".into());
    }
    secure_directory(HELPER_DIR, 0o755)?;
    secure_directory(SESSION_DIR, 0o700)?;

    let (tx, rx) = mpsc::sync_channel::<Job>(32);
    JOBS.set(tx).map_err(|_| "helper is already running")?;
    let packaged = macos::packaged();
    thread::spawn(move || session(rx, packaged));
    if packaged {
        return macos::serve(xpc_request, free_response);
    }

    let _ = fs::remove_file(HELPER_SOCK);
    let listener = UnixListener::bind(HELPER_SOCK).map_err(|err| err.to_string())?;
    let console = fs::metadata("/dev/console").map_err(|err| err.to_string())?;
    let socket = CString::new(HELPER_SOCK).unwrap();
    if unsafe { libc::chown(socket.as_ptr(), console.uid(), console.gid()) } != 0 {
        return Err("could not set development socket owner".into());
    }
    fs::set_permissions(HELPER_SOCK, fs::Permissions::from_mode(0o600))
        .map_err(|err| err.to_string())?;
    for stream in listener.incoming().flatten() {
        thread::spawn(move || {
            let _ = handle_dev(stream);
        });
    }
    Ok(())
}

fn secure_directory(path: &str, mode: u32) -> Result<(), String> {
    match fs::create_dir(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err.to_string()),
    }
    let metadata = fs::symlink_metadata(path).map_err(|err| err.to_string())?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(format!("Unexpected ownership or permissions for {path}"));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|err| err.to_string())
}

extern "C" fn xpc_request(raw: *const c_char) -> *mut c_char {
    if raw.is_null() {
        return std::ptr::null_mut();
    }
    let raw = unsafe { CStr::from_ptr(raw) };
    serde_json::from_slice(raw.to_bytes())
        .map_err(|err| err.to_string())
        .and_then(submit)
        .ok()
        .and_then(|snapshot| serde_json::to_string(&snapshot).ok())
        .and_then(|text| CString::new(text).ok())
        .map_or(std::ptr::null_mut(), CString::into_raw)
}

extern "C" fn free_response(raw: *mut c_char) {
    if !raw.is_null() {
        drop(unsafe { CString::from_raw(raw) });
    }
}

fn handle_dev(mut stream: UnixStream) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    let mut uid = 0;
    let mut gid = 0;
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0
        || fs::metadata("/dev/console")
            .map_err(|err| err.to_string())?
            .uid()
            != uid
    {
        return Err("development socket caller is not the console user".into());
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|err| err.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|err| err.to_string())?;
    let mut raw = Vec::new();
    BufReader::new(&stream)
        .take(MAX_REQUEST as u64)
        .read_until(b'\n', &mut raw)
        .map_err(|err| err.to_string())?;
    if raw.len() >= MAX_REQUEST {
        return Err("request is too large".into());
    }
    let request: Request = serde_json::from_slice(&raw).map_err(|err| err.to_string())?;
    let stream_progress =
        matches!(&request, Request::Connect { operation_id, .. } if operation_id.is_empty());
    let mut snapshot = submit(request)?;
    loop {
        serde_json::to_writer(&mut stream, &snapshot).map_err(|err| err.to_string())?;
        stream.write_all(b"\n").map_err(|err| err.to_string())?;
        if !stream_progress
            || snapshot.status.is_terminal()
            || snapshot.status.state == STATE_CONNECTED
        {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(500));
        snapshot = submit(Request::Status)?;
    }
}

fn submit(request: Request) -> Result<Snapshot, String> {
    let (tx, rx) = mpsc::sync_channel(1);
    JOBS.get()
        .ok_or("helper is not ready")?
        .try_send((request, tx))
        .map_err(|err| err.to_string())?;
    rx.recv_timeout(Duration::from_secs(7))
        .map_err(|err| err.to_string())
}

struct Tunnel {
    child: Child,
    listener: UnixListener,
    management: Option<UnixStream>,
    input: Vec<u8>,
    deadline: Instant,
    interface: Option<String>,
    verified_at: Instant,
}

struct Session {
    snapshot: Snapshot,
    tunnel: Option<Tunnel>,
    last_seen: Instant,
    cancelled: VecDeque<String>,
    cleanup_interface: Option<String>,
}

impl Session {
    fn publish(&mut self, state: &str, reason: Option<String>) {
        self.snapshot.status.state = state.into();
        self.snapshot.status.reason = reason;
        if state == STATE_CONNECTED && self.snapshot.connected_at.is_none() {
            self.snapshot.connected_at = Some(unix_seconds());
        }
    }

    fn stop(&mut self) -> bool {
        let interface = self
            .tunnel
            .as_ref()
            .and_then(|tunnel| tunnel.interface.clone())
            .or_else(|| self.cleanup_interface.take());
        if let Some(mut tunnel) = self.tunnel.take() {
            let pid = tunnel.child.id() as i32;
            if !matches!(tunnel.child.try_wait(), Ok(Some(_))) {
                unsafe { libc::kill(-pid, libc::SIGTERM) };
            }
            let deadline = Instant::now() + Duration::from_secs(4);
            while !matches!(tunnel.child.try_wait(), Ok(Some(_))) {
                if Instant::now() >= deadline {
                    unsafe { libc::kill(-pid, libc::SIGKILL) };
                    let _ = tunnel.child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
        macos::set_dns(false);
        let _ = fs::remove_file(CONFIG_PATH);
        let _ = fs::remove_file(MGMT_SOCK);
        self.snapshot.connected_at = None;
        self.cleanup_interface =
            interface.filter(|interface| inet_routes(interface) != Some(false));
        self.cleanup_interface.is_none()
    }

    fn disconnect(&mut self) {
        if self.stop() {
            self.snapshot.status = StatusEvent::disconnected();
            self.snapshot.relay = None;
        } else {
            self.publish(STATE_FAILED, Some(REASON_ROUTES_REMAIN.into()));
        }
    }

    fn fail(&mut self, reason: impl Into<String>) {
        let clean = self.stop();
        self.publish(
            STATE_FAILED,
            Some(if clean {
                reason.into()
            } else {
                REASON_ROUTES_REMAIN.into()
            }),
        );
    }

    fn start(&mut self, valid: ValidatedConnect) -> Result<(), String> {
        let profile = render(&ProfileInput {
            ip: valid.ip,
            port: valid.port,
            proto: valid.proto,
            cert_pem: valid.cert_pem,
            key_pem: valid.key_pem,
            management_socket: PathBuf::from(MGMT_SOCK),
        })?;
        let profile = format!("{profile}\nmanagement-client\nmanagement-hold\n            pull-filter ignore \"dhcp-option\"\npull-filter ignore \"dns\"\npull-filter ignore \"ifconfig-ipv6\"\n            pull-filter ignore \"redirect-gateway\"\npull-filter ignore \"redirect-private\"\npull-filter ignore \"route \"\npull-filter ignore \"route-ipv6 \"\nifconfig-ipv6 fd15:53b6:dead::2/64 fd15:53b6:dead::1\nredirect-gateway def1 ipv6\nblock-ipv6\n");
        let mut config = private_file(CONFIG_PATH)?;
        config
            .write_all(profile.as_bytes())
            .map_err(|err| err.to_string())?;
        let listener = UnixListener::bind(MGMT_SOCK).map_err(|err| err.to_string())?;
        listener
            .set_nonblocking(true)
            .map_err(|err| err.to_string())?;
        let engine = openvpn_bin();
        macos::validate_engine(&engine)?;
        let child = Command::new(engine)
            .args(["--config", CONFIG_PATH])
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|err| format!("Could not start OpenVPN: {err}"))?;
        self.tunnel = Some(Tunnel {
            child,
            listener,
            management: None,
            input: Vec::new(),
            deadline: Instant::now() + CONNECT_TIMEOUT,
            interface: None,
            verified_at: Instant::now(),
        });
        Ok(())
    }

    fn poll(&mut self, packaged: bool) {
        let Some(tunnel) = self.tunnel.as_mut() else {
            return;
        };
        if packaged && self.last_seen.elapsed() >= HEARTBEAT_TIMEOUT {
            self.disconnect();
            return;
        }
        if self.snapshot.status.state != STATE_CONNECTED && Instant::now() >= tunnel.deadline {
            self.fail(REASON_TIMEOUT);
            return;
        }
        let exited = matches!(tunnel.child.try_wait(), Ok(Some(_)));
        let progress = tunnel.progress();
        let event = match progress {
            Ok(Some(event)) => event,
            Ok(None) if exited => {
                self.fail("The relay closed the connection.");
                return;
            }
            Ok(None) => {
                if self.snapshot.status.state == STATE_CONNECTED
                    && tunnel.verified_at.elapsed() >= Duration::from_secs(3)
                {
                    tunnel.verified_at = Instant::now();
                    if !tunnel.interface.as_deref().is_some_and(|interface| {
                        expected_routes(interface) && dns_is_routed(interface)
                    }) {
                        self.fail("The VPN routes or DNS changed.");
                    }
                }
                return;
            }
            Err(reason) => {
                self.fail(reason);
                return;
            }
        };
        match event {
            ManagementState::Connected(local) => {
                let Some(interface) = interface_for(local) else {
                    self.fail(REASON_NOT_REDIRECTED);
                    return;
                };
                tunnel.interface = Some(interface.clone());
                if !expected_routes(&interface) {
                    self.fail(REASON_NOT_REDIRECTED);
                    return;
                }
                if !macos::set_dns(true) {
                    self.fail("The VPN DNS resolver could not be installed.");
                    return;
                }
                // The resolver store is updated asynchronously by macOS.
                for _ in 0..15 {
                    if dns_is_routed(&interface) {
                        tunnel.verified_at = Instant::now();
                        self.publish(STATE_CONNECTED, None);
                        return;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                self.fail("macOS did not confirm the VPN DNS resolver.");
            }
            ManagementState::Reconnecting => {
                tunnel.deadline = Instant::now() + CONNECT_TIMEOUT;
                macos::set_dns(false);
                self.publish(STATE_RECONNECTING, None);
            }
            ManagementState::AuthFailed => self.fail(REASON_AUTH_FAILED),
        }
    }
}

fn session(rx: mpsc::Receiver<Job>, packaged: bool) {
    let mut session = Session {
        snapshot: Snapshot {
            version: 1,
            operation_id: String::new(),
            relay: None,
            connected_at: None,
            status: StatusEvent::disconnected(),
        },
        tunnel: None,
        last_seen: Instant::now(),
        cancelled: VecDeque::new(),
        cleanup_interface: None,
    };
    loop {
        match rx.recv_timeout(Duration::from_millis(150)) {
            Ok((request, reply)) => {
                session.last_seen = Instant::now();
                match request {
                    Request::Status => {}
                    Request::Disconnect => session.disconnect(),
                    Request::Cancel { operation_id } => {
                        if session.cancelled.len() == 32 {
                            session.cancelled.pop_front();
                        }
                        if session.snapshot.operation_id == operation_id {
                            session.disconnect();
                        }
                        session.cancelled.push_back(operation_id);
                    }
                    Request::Connect {
                        ip,
                        port,
                        proto,
                        cert,
                        key,
                        relay,
                        operation_id,
                    } => {
                        if session.cancelled.contains(&operation_id) {
                            let mut cancelled = session.snapshot.clone();
                            cancelled.operation_id = operation_id;
                            cancelled.status = StatusEvent::failed(REASON_CANCELLED, None);
                            let _ = reply.send(cancelled);
                            continue;
                        }
                        match validate_connect(&ip, port, &proto, &cert, &key) {
                            Ok(valid)
                                if !packaged
                                    || matches!(valid.ip, IpAddr::V4(ip) if crate::protocol::is_public_ipv4(ip)) =>
                            {
                                session.disconnect();
                                session.snapshot.operation_id = operation_id;
                                session.snapshot.relay = relay;
                                if session.snapshot.status.state != STATE_FAILED {
                                    session.snapshot.status.ip = Some(ip);
                                    session.publish(STATE_CONNECTING, None);
                                    if let Err(reason) = session.start(valid) {
                                        session.fail(reason);
                                    }
                                }
                            }
                            rejected_config => {
                                let reason = rejected_config
                                    .err()
                                    .unwrap_or_else(|| "A public IPv4 relay is required.".into());
                                let mut rejected = session.snapshot.clone();
                                rejected.operation_id = operation_id;
                                rejected.status = StatusEvent::failed(reason, None);
                                let _ = reply.send(rejected);
                                continue;
                            }
                        }
                    }
                }
                let _ = reply.send(session.snapshot.clone());
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                session.disconnect();
                return;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if packaged
                    && session.tunnel.is_none()
                    && session.last_seen.elapsed() >= Duration::from_secs(30)
                {
                    std::process::exit(0);
                }
            }
        }
        session.poll(packaged);
    }
}

enum ManagementState {
    Connected(Ipv4Addr),
    Reconnecting,
    AuthFailed,
}

impl Tunnel {
    fn progress(&mut self) -> Result<Option<ManagementState>, String> {
        if self.management.is_none() {
            let (mut stream, _) = match self.listener.accept() {
                Ok(value) => value,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
                Err(err) => return Err(err.to_string()),
            };
            stream
                .set_write_timeout(Some(Duration::from_millis(200)))
                .map_err(|err| err.to_string())?;
            stream
                .write_all(b"state on\nhold release\n")
                .map_err(|err| err.to_string())?;
            stream
                .set_nonblocking(true)
                .map_err(|err| err.to_string())?;
            self.management = Some(stream);
        }
        let stream = self.management.as_mut().unwrap();
        let mut buffer = [0; 4096];
        match stream.read(&mut buffer) {
            Ok(0) => return Err("OpenVPN closed its management channel.".into()),
            Ok(count) => self.input.extend_from_slice(&buffer[..count]),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(err) => return Err(err.to_string()),
        }
        if self.input.len() > 65536 {
            return Err("OpenVPN sent an oversized management message.".into());
        }
        let Some(last) = self.input.iter().rposition(|byte| *byte == b'\n') else {
            return Ok(None);
        };
        let lines: Vec<u8> = self.input.drain(..=last).collect();
        Ok(String::from_utf8_lossy(&lines)
            .lines()
            .filter_map(map_management_line)
            .next_back())
    }
}

fn map_management_line(line: &str) -> Option<ManagementState> {
    if line.contains("AUTH_FAILED") || line.contains("auth-failure") {
        return Some(ManagementState::AuthFailed);
    }
    let mut fields = line.strip_prefix(">STATE:")?.split(',');
    let _ = fields.next()?;
    match fields.next()? {
        "CONNECTED" => {
            let _ = fields.next()?;
            fields.next()?.parse().ok().map(ManagementState::Connected)
        }
        "RECONNECTING" => Some(ManagementState::Reconnecting),
        _ => None,
    }
}

fn private_file(path: &str) -> Result<fs::File, String> {
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)
        .map_err(|err| err.to_string())
}

pub fn openvpn_bin() -> PathBuf {
    if macos::packaged() {
        return std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join("openvpn")))
            .unwrap_or_else(|| PathBuf::from("/nonexistent/openvpn"));
    }
    PathBuf::from("/opt/homebrew/sbin/openvpn")
}

fn command_text(path: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(path).args(args).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

fn route_interface(family: &str, destination: &str) -> Option<String> {
    let route = command_text("/sbin/route", &["-n", "get", family, destination])?;
    route.lines().find_map(|line| {
        line.trim()
            .strip_prefix("interface:")
            .map(str::trim)
            .map(str::to_string)
    })
}

fn interface_for(local: Ipv4Addr) -> Option<String> {
    let interfaces = command_text("/sbin/ifconfig", &[])?;
    let mut name = "";
    let mut has_ipv4 = false;
    let mut has_ipv6 = false;
    for line in interfaces.lines().chain(std::iter::once("")) {
        if !line.starts_with(char::is_whitespace) {
            if has_ipv4 && has_ipv6 && name.starts_with("utun") {
                return Some(name.to_string());
            }
            name = line.split_once(':').map_or("", |(name, _)| name);
            has_ipv4 = false;
            has_ipv6 = false;
        } else {
            let mut fields = line.split_whitespace();
            match (fields.next(), fields.next()) {
                (Some("inet"), Some(address)) => {
                    has_ipv4 |= address.parse::<Ipv4Addr>() == Ok(local)
                }
                (Some("inet6"), Some(address)) => has_ipv6 |= address == "fd15:53b6:dead::2",
                _ => {}
            }
        }
    }
    None
}

fn expected_routes(interface: &str) -> bool {
    [
        ("-inet", DNS_SERVER),
        ("-inet", "129.0.0.1"),
        ("-inet6", "2001:4860::1"),
        ("-inet6", "3000::1"),
    ]
    .iter()
    .all(|(family, ip)| route_interface(family, ip).as_deref() == Some(interface))
}

fn dns_is_routed(interface: &str) -> bool {
    let Some(dns) = command_text("/usr/sbin/scutil", &["--dns"]) else {
        return false;
    };
    default_dns_is_vpn(&dns) && route_interface("-inet", DNS_SERVER).as_deref() == Some(interface)
}

fn default_dns_is_vpn(dns: &str) -> bool {
    let Some(resolver) = dns
        .split("\n\n")
        .take_while(|block| !block.starts_with("DNS configuration ("))
        .find(|block| block.lines().next() == Some("resolver #1"))
    else {
        return false;
    };
    let fields = resolver
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim(), value.trim()));
    let mut servers = fields
        .clone()
        .filter(|(key, _)| key.starts_with("nameserver["))
        .map(|(_, value)| value);
    servers.next() == Some(DNS_SERVER)
        && servers.next().is_none()
        && fields
            .clone()
            .any(|(key, value)| key == "order" && value == "1")
        && !fields.clone().any(|(key, _)| key == "domain")
}

fn inet_routes(interface: &str) -> Option<bool> {
    for family in ["inet", "inet6"] {
        let table = command_text("/usr/sbin/netstat", &["-rn", "-f", family])?;
        if table
            .lines()
            .any(|line| line.split_whitespace().any(|column| column == interface))
        {
            return Some(true);
        }
    }
    Some(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_verification_requires_the_vpn_to_be_the_default_resolver() {
        let vpn = "resolver #1\n  nameserver[0] : 9.9.9.9\n  order    : 1";
        let normal = "resolver #1\n  nameserver[0] : 192.0.2.53";
        let prefix = "DNS configuration\n\n";
        assert!(default_dns_is_vpn(&format!("{prefix}{vpn}")));
        assert!(!default_dns_is_vpn(&format!(
            "{prefix}{vpn}\n  nameserver[1] : 192.0.2.53"
        )));
        assert!(!default_dns_is_vpn(&format!(
            "{prefix}{normal}\n\n{}",
            vpn.replace("#1", "#2")
        )));
    }

    #[test]
    fn connected_requires_the_management_reported_tunnel_address() {
        assert!(matches!(
            map_management_line(">STATE:1690000000,CONNECTED,SUCCESS,10.8.0.2,,,,,"),
            Some(ManagementState::Connected(ip)) if ip == Ipv4Addr::new(10, 8, 0, 2)
        ));
        assert!(map_management_line(">STATE:1690000000,CONNECTED,SUCCESS,,,,,").is_none());
        assert!(matches!(
            map_management_line(">STATE:1,EXITING,auth-failure"),
            Some(ManagementState::AuthFailed)
        ));
    }
}
