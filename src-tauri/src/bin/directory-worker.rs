// OpenVPN passes this unprivileged worker a packet socket instead of a kernel TUN.
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::dns::{GetQueryResultError, Socket as DnsSocket};
use smoltcp::socket::tcp::{Socket, SocketBuffer, State};
use smoltcp::time::Instant as NetInstant;
use smoltcp::wire::{DnsQueryType, HardwareAddress, IpAddress, IpCidr};

const HOST: &str = "www.vpngate.net";
const MAX_BODY: usize = 8 * 1024 * 1024;
const DOWNLOAD_TIME: Duration = Duration::from_secs(28);
const RESOLVERS: [Ipv4Addr; 2] = [Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(1, 1, 1, 1)];
type DownloadResult<T> = Result<T, Box<dyn std::error::Error>>;

fn main() {
    if let Err(error) = run() {
        eprintln!("recovery-worker: failed: {error}");
        if let Some(output) = std::env::var_os("VG_RESULT") {
            let _ = std::fs::File::create_new(PathBuf::from(output).with_extension("failed"));
        }
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    if unsafe { libc::geteuid() } == 0 || std::env::var("TUNTAP_DEV_TYPE")? != "tun" {
        return Err("the directory worker requires an unprivileged packet socket".into());
    }
    let fd = std::env::var("TUNTAP_SOCKET_FD")?.parse::<i32>()?;
    let mut socket_type: libc::c_int = 0;
    let mut size = std::mem::size_of_val(&socket_type) as libc::socklen_t;
    let valid = fd >= 3
        && unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut socket_type as *mut libc::c_int).cast(),
                &mut size,
            ) == 0
        }
        && socket_type == libc::SOCK_DGRAM;
    if !valid {
        return Err("invalid packet descriptor".into());
    }
    let socket = unsafe { UnixDatagram::from_raw_fd(fd) };
    socket.peer_addr()?;
    socket.set_nonblocking(true)?;
    if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
        return Err(io::Error::last_os_error().into());
    }
    let receive_buffer: libc::c_int = 512 * 1024;
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&receive_buffer as *const libc::c_int).cast(),
            std::mem::size_of_val(&receive_buffer) as libc::socklen_t,
        );
    }
    let local: Ipv4Addr = std::env::var("ifconfig_local")?.parse()?;
    eprintln!("recovery-worker: private packet socket ready");
    let destination = std::env::var("VG_DESTINATION")
        .ok()
        .map(|ip| ip.parse::<Ipv4Addr>())
        .transpose()?;
    let output = PathBuf::from(std::env::var_os("VG_RESULT").ok_or("missing output path")?);
    let mtu = std::env::var("TUNTAP_MTU")?
        .parse::<usize>()?
        .clamp(576, 1_500);
    let bytes = download(socket, local, destination, mtu, &output, system_tls_command)?;
    eprintln!(
        "recovery-worker: received {} verified HTTPS body bytes",
        bytes.len()
    );
    let temporary = output.with_extension("tmp");
    std::fs::write(&temporary, bytes)?;
    std::fs::rename(temporary, output)?;
    Ok(())
}

struct Tunnel {
    socket: UnixDatagram,
    mtu: usize,
}

struct Incoming(Vec<u8>);
impl RxToken for Incoming {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, callback: F) -> R {
        callback(&self.0)
    }
}

struct Outgoing<'a>(&'a UnixDatagram);
impl TxToken for Outgoing<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, length: usize, callback: F) -> R {
        let mut packet = vec![0; length];
        let result = callback(&mut packet);
        let _ = self.0.send(&packet);
        result
    }
}

impl Device for Tunnel {
    type RxToken<'a> = Incoming;
    type TxToken<'a> = Outgoing<'a>;

    fn receive(&mut self, _: NetInstant) -> Option<(Incoming, Outgoing<'_>)> {
        let mut packet = vec![0; 1500];
        let count = self.socket.recv(&mut packet).ok()?;
        packet.truncate(count);
        Some((Incoming(packet), Outgoing(&self.socket)))
    }

    fn transmit(&mut self, _: NetInstant) -> Option<Outgoing<'_>> {
        Some(Outgoing(&self.socket))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities
    }
}

fn download(
    socket: UnixDatagram,
    local: Ipv4Addr,
    destination: Option<Ipv4Addr>,
    mtu: usize,
    output: &Path,
    command: impl FnOnce(&Path, &Path) -> Command,
) -> DownloadResult<Vec<u8>> {
    let start = Instant::now();
    // Advertise a smaller TCP segment size to leave room for VPN encapsulation.
    let mut device = Tunnel {
        socket,
        mtu: mtu.min(1280),
    };
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = rand::random();
    let mut interface = Interface::new(config, &mut device, NetInstant::from_millis(0));
    // With a raw IP medium every packet goes to the point-to-point peer.
    interface.update_ip_addrs(|addresses| {
        addresses
            .push(IpCidr::new(IpAddress::Ipv4(local), 32))
            .unwrap();
    });
    interface
        .routes_mut()
        .add_default_ipv4_route(RESOLVERS[0])?;
    let mut sockets = SocketSet::new(vec![]);
    let destination = match destination {
        Some(ip) => ip,
        None => {
            eprintln!("recovery-worker: looking up {HOST} through the relay");
            resolve_in_tunnel(&mut interface, &mut device, &mut sockets, start)?
        }
    };
    eprintln!(
        "recovery-worker: opening official HTTPS at {destination}:443 with system curl and TLS 1.2"
    );
    let handle = connect_tcp(&mut interface, &mut sockets, destination)?;
    download_system_tls(
        &mut interface,
        &mut device,
        &mut sockets,
        handle,
        start,
        output,
        command,
    )
}

fn connect_tcp(
    interface: &mut Interface,
    sockets: &mut SocketSet,
    destination: Ipv4Addr,
) -> DownloadResult<SocketHandle> {
    let handle = sockets.add(Socket::new(
        SocketBuffer::new(vec![0; 512 * 1024]),
        SocketBuffer::new(vec![0; 64 * 1024]),
    ));
    sockets.get_mut::<Socket>(handle).connect(
        interface.context(),
        (IpAddress::Ipv4(destination), 443),
        rand::random_range(49152..=65535),
    )?;
    Ok(handle)
}

fn system_tls_command(socket: &Path, body: &Path) -> Command {
    // curl uses the Unix socket for all HTTP traffic and the fixed URL for TLS identity.
    let mut command = Command::new("/usr/bin/curl");
    command
        .args(["-q", "--noproxy", "*", "--proto", "=https", "--unix-socket"])
        .arg(socket)
        .args([
            "--tlsv1.2",
            "--tls-max",
            "1.2",
            "--http1.1",
            "--header",
            "Connection: close",
            "--compressed",
            "--silent",
            "--fail",
            "--max-time",
            "23",
            "--speed-time",
            "8",
            "--speed-limit",
            "1",
            "--max-filesize",
        ])
        .arg(MAX_BODY.to_string())
        .args(["--cacert", "/etc/ssl/cert.pem"])
        .args([
            "--write-out",
            "%{response_code} %{size_download} %{time_appconnect} %{time_starttransfer}",
            "--output",
        ])
        .arg(body)
        .arg(vpngate_connect::directory::HTTPS_URL)
        .env_clear()
        // Use the local CA bundle with LibreSSL so validation stays in the client.
        .env("CURL_SSL_BACKEND", "libressl")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command
}

struct TlsChild(Child);

impl Drop for TlsChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn download_system_tls(
    interface: &mut Interface,
    device: &mut Tunnel,
    sockets: &mut SocketSet,
    handle: SocketHandle,
    start: Instant,
    output: &Path,
    command: impl FnOnce(&Path, &Path) -> Command,
) -> DownloadResult<Vec<u8>> {
    let unix = output.with_extension("sock");
    let body = output.with_extension("body");
    let listener = UnixListener::bind(&unix)?;
    listener.set_nonblocking(true)?;
    let mut curl = TlsChild(command(&unix, &body).spawn()?);
    let mut stream = None;
    let mut remote_closed = false;
    let mut last_reported = 0;
    while start.elapsed() < DOWNLOAD_TIME {
        if let Some(status) = curl.0.try_wait()? {
            let mut metrics = String::new();
            if let Some(stdout) = curl.0.stdout.take() {
                stdout.take(128).read_to_string(&mut metrics)?;
            }
            let mut values = metrics.split_whitespace();
            let code = values.next().unwrap_or("000");
            let received = values.next().unwrap_or("0");
            let handshake = values.next().unwrap_or("0");
            let first_byte = values.next().unwrap_or("0");
            let stored = std::fs::metadata(&body).map_or(0, |file| file.len());
            eprintln!(
                "recovery-worker: HTTP {code}, {received} response bytes received, {stored} body bytes written, TLS {handshake}s, first byte {first_byte}s ({status})"
            );
            if !status.success() || code != "200" {
                return Err(format!(
                    "official HTTPS transfer failed ({status}, HTTP {code}, {stored} body bytes)"
                )
                .into());
            }
            let mut bytes = Vec::new();
            std::fs::File::open(body)?
                .take((MAX_BODY + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_BODY {
                return Err("HTTPS directory is too large".into());
            }
            eprintln!("recovery-worker: system curl verified the official HTTPS response");
            return Ok(bytes);
        }
        if stream.is_none() {
            if let Some((client, _)) = nonblocking(listener.accept())? {
                client.set_nonblocking(true)?;
                stream = Some(client);
            }
        }
        let written = std::fs::metadata(&body).map_or(0, |info| info.len());
        if written > MAX_BODY as u64 {
            return Err("HTTPS directory is too large".into());
        }
        if written > 0 && (last_reported == 0 || written >= last_reported + 256 * 1024) {
            eprintln!("recovery-worker: writing verified HTTPS body, {written} bytes so far");
            last_reported = written;
        }
        interface.poll(
            NetInstant::from_millis(start.elapsed().as_millis() as i64),
            device,
            sockets,
        );
        let tcp = sockets.get_mut::<Socket>(handle);
        let mut moved_data = false;
        if let Some(stream) = stream.as_mut() {
            if tcp.can_send() {
                let count = tcp.send(|buffer| {
                    let result = nonblocking(stream.read(buffer));
                    (result.as_ref().ok().copied().flatten().unwrap_or(0), result)
                })??;
                if let Some(count) = count {
                    moved_data = count > 0;
                    if count == 0 {
                        tcp.close();
                    }
                }
            }
            if tcp.can_recv() {
                let count = tcp.recv(|buffer| {
                    let result = nonblocking(stream.write(buffer));
                    (result.as_ref().ok().copied().flatten().unwrap_or(0), result)
                })??;
                moved_data |= count.is_some_and(|count| count > 0);
            }
            if !remote_closed
                && (!tcp.is_open() || (!tcp.may_recv() && tcp.state() != State::SynSent))
            {
                stream.shutdown(Shutdown::Write)?;
                remote_closed = true;
            }
        }
        if !moved_data {
            std::thread::sleep(Duration::from_millis(4));
        }
    }
    Err("official HTTPS transfer exceeded the recovery tunnel deadline".into())
}

fn nonblocking<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error),
    }
}

fn resolve_in_tunnel(
    interface: &mut Interface,
    device: &mut Tunnel,
    sockets: &mut SocketSet,
    start: Instant,
) -> DownloadResult<Ipv4Addr> {
    let mut queries = Vec::new();
    for resolver in RESOLVERS {
        let handle = sockets.add(DnsSocket::new(&[IpAddress::Ipv4(resolver)], vec![None]));
        let query = sockets.get_mut::<DnsSocket>(handle).start_query(
            interface.context(),
            HOST,
            DnsQueryType::A,
        )?;
        queries.push((resolver, handle, query));
    }
    loop {
        let elapsed = start.elapsed();
        if elapsed >= Duration::from_secs(4) {
            return Err("DNS lookup timed out inside the recovery tunnel".into());
        }
        interface.poll(
            NetInstant::from_millis(elapsed.as_millis() as i64),
            device,
            sockets,
        );
        let mut result = None;
        queries.retain(|&(resolver, handle, query)| {
            match sockets.get_mut::<DnsSocket>(handle).get_query_result(query) {
                Ok(addresses) => {
                    let address = addresses.into_iter().find_map(|IpAddress::Ipv4(ip)| {
                        vpngate_connect::protocol::is_public_ipv4(ip).then_some(ip)
                    });
                    if let Some(address) = address {
                        eprintln!("recovery-worker: in-tunnel DNS resolver {resolver} returned an official host address");
                        result = Some(address);
                    }
                }
                Err(GetQueryResultError::Pending) => return true,
                Err(GetQueryResultError::Failed) => {}
            }
            sockets.remove(handle);
            false
        });
        if let Some(result) = result {
            for (_, handle, _) in queries {
                sockets.remove(handle);
            }
            return Ok(result);
        }
        if queries.is_empty() {
            return Err("DNS returned no public address for the official host".into());
        }
        std::thread::sleep(Duration::from_millis(4));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Cursor;
    use std::sync::Arc;

    #[test]
    fn downloads_a_directory_sized_body_that_takes_more_than_eight_seconds() {
        let expected = vec![b'x'; 1_320_050];
        let start = Instant::now();
        assert_eq!(
            serve_fixture(expected.clone(), expected.len(), true).unwrap(),
            expected
        );
        assert!(start.elapsed() > Duration::from_secs(8));
    }

    #[test]
    fn rejects_a_truncated_body_after_verified_http_200() {
        let body = vec![b'x'; 128 * 1024];
        let declared_length = body.len() + 1;
        let error = serve_fixture(body, declared_length, false).unwrap_err();
        assert!(error.to_string().contains("HTTP 200"));
    }

    fn serve_fixture(
        transfer: Vec<u8>,
        declared_length: usize,
        throttle: bool,
    ) -> DownloadResult<Vec<u8>> {
        use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};

        let work =
            std::env::temp_dir().join(format!("vpngate-tls-test-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&work).unwrap();
        std::fs::write(
            work.join("ca.pem"),
            include_bytes!("../../fixtures/test.crt"),
        )
        .unwrap();
        std::fs::write(
            work.join("ca.key"),
            include_bytes!("../../fixtures/test.key"),
        )
        .unwrap();
        std::fs::write(
            work.join("extensions"),
            format!("subjectAltName=DNS:{HOST}\nextendedKeyUsage=serverAuth\n"),
        )
        .unwrap();
        for args in [
            &[
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                "server.key",
                "-out",
                "server.csr",
                "-subj",
                "/CN=www.vpngate.net",
            ][..],
            &[
                "x509",
                "-req",
                "-in",
                "server.csr",
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-set_serial",
                "1",
                "-days",
                "1",
                "-extfile",
                "extensions",
                "-out",
                "server.pem",
            ],
        ] {
            let result = std::process::Command::new("/usr/bin/openssl")
                .args(args)
                .current_dir(&work)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_file(work.join("server.pem")).unwrap()],
            PrivateKeyDer::from_pem_file(work.join("server.key")).unwrap(),
        )
        .unwrap();
        let (client, server) = UnixDatagram::pair().unwrap();
        client.set_nonblocking(true).unwrap();
        server.set_nonblocking(true).unwrap();
        let remote = Ipv4Addr::new(198, 51, 100, 8);
        let (finished, observe_finished) = std::sync::mpsc::channel();
        let serving = std::thread::spawn(move || {
            let mut link = Tunnel {
                socket: server,
                mtu: 1500,
            };
            let mut net = Interface::new(
                Config::new(HardwareAddress::Ip),
                &mut link,
                NetInstant::from_millis(0),
            );
            net.update_ip_addrs(|addresses| {
                addresses
                    .push(IpCidr::new(IpAddress::Ipv4(remote), 24))
                    .unwrap()
            });
            let mut sockets = SocketSet::new(vec![]);
            let handle = sockets.add(Socket::new(
                SocketBuffer::new(vec![0; 65536]),
                SocketBuffer::new(vec![0; 65536]),
            ));
            sockets.get_mut::<Socket>(handle).listen(443).unwrap();
            let mut tls = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
            tls.set_buffer_limit(None);
            let start = Instant::now();
            let mut request = Vec::new();
            let mut next_chunk = None;
            let mut written = 0;
            let mut sent_eof = false;
            while start.elapsed() < Duration::from_secs(16) && observe_finished.try_recv().is_err()
            {
                net.poll(
                    NetInstant::from_millis(start.elapsed().as_millis() as i64),
                    &mut link,
                    &mut sockets,
                );
                let tcp = sockets.get_mut::<Socket>(handle);
                if tcp.can_recv() {
                    tcp.recv(|buffer| {
                        let mut bytes = Cursor::new(buffer);
                        tls.read_tls(&mut bytes).unwrap();
                        (bytes.position() as usize, ())
                    })
                    .unwrap();
                    tls.process_new_packets().unwrap();
                    let _ = tls.reader().read_to_end(&mut request);
                }
                if next_chunk.is_none() && request.ends_with(b"\r\n\r\n") {
                    assert!(request
                        .starts_with(b"GET /api/iphone/ HTTP/1.1\r\nHost: www.vpngate.net\r\n"));
                    write!(
                        tls.writer(),
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {declared_length}\r\n\r\n"
                    )
                    .unwrap();
                    next_chunk = Some(Instant::now());
                }
                if written < transfer.len() && next_chunk.is_some_and(|due| Instant::now() >= due) {
                    let end = if throttle {
                        (written + 64 * 1024).min(transfer.len())
                    } else {
                        transfer.len()
                    };
                    tls.writer().write_all(&transfer[written..end]).unwrap();
                    written = end;
                    next_chunk = Some(Instant::now() + Duration::from_millis(450));
                    if written == transfer.len() {
                        tls.send_close_notify();
                    }
                }
                if tls.wants_write() && tcp.can_send() {
                    tcp.send(|buffer| {
                        let mut bytes = Cursor::new(buffer);
                        tls.write_tls(&mut bytes).unwrap();
                        (bytes.position() as usize, ())
                    })
                    .unwrap();
                }
                if !sent_eof && written == transfer.len() && !tls.wants_write() {
                    tcp.close();
                    sent_eof = true;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            assert_eq!(
                written,
                transfer.len(),
                "the fixture did not send its complete body"
            );
        });
        let result = download(
            client,
            Ipv4Addr::new(198, 51, 100, 9),
            Some(remote),
            1500,
            &work.join("result.csv"),
            |socket, body| {
                let mut command = system_tls_command(socket, body);
                command.arg("--cacert").arg(work.join("ca.pem"));
                command
            },
        );
        let _ = finished.send(());
        serving.join().unwrap();
        std::fs::remove_dir_all(&work).unwrap();
        result
    }
}
