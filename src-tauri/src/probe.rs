use std::net::IpAddr;

use rand::RngCore;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::model::{Proto, Server};

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

pub fn client_hard_reset(session_id: &[u8; 8]) -> [u8; 14] {
    let mut packet = [0_u8; 14];
    // P_CONTROL_HARD_RESET_CLIENT_V2 is opcode 7. OpenVPN stores it in the top 5 bits.
    packet[0] = 7 << 3;
    packet[1..9].copy_from_slice(session_id);
    packet
}

pub fn is_server_hard_reset(first: u8) -> bool {
    first >> 3 == 8
}

pub fn tcp_frame(packet: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(packet.len() + 2);
    framed.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    framed.extend_from_slice(packet);
    framed
}

pub async fn hard_reset(ip: IpAddr, port: u16, proto: Proto) -> Option<Duration> {
    let mut session = [0_u8; 8];
    rand::rng().fill_bytes(&mut session);
    let packet = client_hard_reset(&session);
    let started = Instant::now();
    let ok = timeout(PROBE_TIMEOUT, async move {
        match proto {
            Proto::Tcp => probe_tcp(ip, port, &packet).await,
            Proto::Udp => probe_udp(ip, port, &packet).await,
        }
    })
    .await
    .ok()
    .flatten()
    .unwrap_or(false);
    ok.then(|| started.elapsed())
}

async fn probe_tcp(ip: IpAddr, port: u16, packet: &[u8; 14]) -> Option<bool> {
    let mut stream = TcpStream::connect((ip, port)).await.ok()?;
    stream.write_all(&tcp_frame(packet)).await.ok()?;
    let mut len_buf = [0_u8; 2];
    stream.read_exact(&mut len_buf).await.ok()?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 || len > 512 {
        return Some(false);
    }
    let mut body = vec![0_u8; len];
    stream.read_exact(&mut body).await.ok()?;
    Some(is_server_hard_reset(body[0]))
}

async fn probe_udp(ip: IpAddr, port: u16, packet: &[u8; 14]) -> Option<bool> {
    let socket = UdpSocket::bind((IpAddr::from([0, 0, 0, 0]), 0))
        .await
        .ok()?;
    socket.connect((ip, port)).await.ok()?;
    socket.send(packet).await.ok()?;
    let mut buf = [0_u8; 512];
    let n = socket.recv(&mut buf).await.ok()?;
    Some(n > 0 && is_server_hard_reset(buf[0]))
}

/// Highest VPN Gate score first, eight at most, then lowest probe RTT.
///
/// Cap each protocol at four. On the night this was written the eight highest
/// scores were all UDP hosts on 219.100.37.0/24, and none of them answered the
/// handshake from this network. An uncapped prefilter would never look at the
/// TCP relays that have completed a session.
pub async fn fastest_candidates(servers: &[Server]) -> Vec<(Server, Duration)> {
    let ranked = prefilter(servers);
    let mut joined = Vec::with_capacity(ranked.len());
    let mut tasks = tokio::task::JoinSet::new();
    for (index, server) in ranked.into_iter().enumerate() {
        let server = server.clone();
        tasks.spawn(async move {
            let elapsed = hard_reset(server.ip, server.port, server.proto).await?;
            Some((index, server, elapsed))
        });
    }
    while let Some(result) = tasks.join_next().await {
        if let Ok(Some(candidate)) = result {
            joined.push(candidate);
        }
    }
    joined.sort_by(|left, right| left.2.cmp(&right.2).then(left.0.cmp(&right.0)));
    joined
        .into_iter()
        .map(|(_, server, rtt)| (server, rtt))
        .collect()
}

pub fn prefilter(servers: &[Server]) -> Vec<&Server> {
    let mut ranked: Vec<&Server> = servers.iter().collect();
    ranked.sort_by(|left, right| {
        right
            .score
            .cmp(&left.score)
            .then_with(|| left.hostname.cmp(&right.hostname))
    });
    let mut chosen = Vec::new();
    let mut tcp = 0;
    let mut udp = 0;
    for server in &ranked {
        let count = if server.proto == Proto::Tcp {
            &mut tcp
        } else {
            &mut udp
        };
        if *count >= 4 {
            continue;
        }
        *count += 1;
        chosen.push(*server);
        if chosen.len() == 8 {
            return chosen;
        }
    }
    for server in &ranked {
        if chosen.iter().any(|picked| picked.id == server.id) {
            continue;
        }
        chosen.push(*server);
        if chosen.len() == 8 {
            break;
        }
    }
    chosen
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_matches_the_opcode_that_the_relays_answered() {
        let packet = client_hard_reset(&[0xc0, 0x60, 0x7b, 0xdf, 0xa0, 0x56, 0xa6, 0x60]);
        assert_eq!(packet.len(), 14);
        assert_eq!(packet[0], 0x38);
        assert_eq!(packet[0] >> 3, 7);
        assert!(packet[9..].iter().all(|byte| *byte == 0));
        assert!(is_server_hard_reset(0x40));
        assert!(!is_server_hard_reset(0x38));
        let framed = tcp_frame(&packet);
        assert_eq!(&framed[..2], &14_u16.to_be_bytes());
        assert_eq!(&framed[2..], &packet);
    }

    #[test]
    fn prefilter_does_not_let_one_protocol_fill_every_slot() {
        fn server(id: &str, score: i64, proto: Proto) -> Server {
            Server {
                id: id.into(),
                hostname: id.into(),
                ip: "203.0.113.1".parse().unwrap(),
                port: 443,
                proto,
                score,
                ping_ms: None,
                country_long: "Japan".into(),
                country_short: "JP".into(),
                cert_pem: String::new(),
                key_pem: String::new(),
                ca_pem: String::new(),
            }
        }
        let mut servers = Vec::new();
        for index in 0..8 {
            servers.push(server(&format!("udp{index}"), 1000 - index, Proto::Udp));
        }
        for index in 0..4 {
            servers.push(server(&format!("tcp{index}"), index, Proto::Tcp));
        }
        let chosen = prefilter(&servers);
        assert_eq!(chosen.len(), 8);
        assert_eq!(
            chosen
                .iter()
                .filter(|server| server.proto == Proto::Tcp)
                .count(),
            4
        );
        assert_eq!(
            chosen
                .iter()
                .filter(|server| server.proto == Proto::Udp)
                .count(),
            4
        );
    }
}
