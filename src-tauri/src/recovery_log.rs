use std::collections::HashSet;
use std::fmt::Display;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt};

const MAX_LOG: usize = 64 * 1024;
const MAX_LINE: usize = 1024;
const WORKER_EVENT: &str = "recovery-worker: ";

pub struct RecoveryLog {
    started: Instant,
    output: Mutex<Option<(File, usize)>>,
}

impl RecoveryLog {
    pub fn path() -> Option<PathBuf> {
        Some(dirs::home_dir()?.join("Library/Logs/VPN Gate Connect/recovery.log"))
    }

    pub fn start() -> Self {
        let output = Self::path().and_then(|path| Self::open(&path).ok());
        Self {
            started: Instant::now(),
            output: Mutex::new(output.map(|file| (file, 0))),
        }
    }

    fn open(path: &Path) -> io::Result<File> {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("missing log directory"))?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        let temporary = path.with_extension(format!("{:016x}.tmp", rand::random::<u64>()));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        if let Err(error) = fs::rename(&temporary, path) {
            let _ = fs::remove_file(&temporary);
            return Err(error);
        }
        Ok(file)
    }

    pub fn record(&self, message: impl Display) {
        let mut output = self.output.lock().unwrap();
        let Some((file, written)) = output.as_mut() else {
            return;
        };
        let message: String = message
            .to_string()
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_LINE)
            .collect();
        let line = format!(
            "[+{:7.3}s] {message}\n",
            self.started.elapsed().as_secs_f64()
        );
        if *written + line.len() <= MAX_LOG {
            let _ = file.write_all(line.as_bytes());
            *written += line.len();
        }
    }

    pub async fn subprocess(&self, attempt: usize, mut output: impl AsyncRead + Unpin) {
        let mut buffer = [0; 4096];
        let mut line = Vec::new();
        let mut truncated = false;
        let mut seen = HashSet::new();
        while let Ok(read) = output.read(&mut buffer).await {
            if read == 0 {
                if !truncated {
                    self.record_subprocess(attempt, &line, &mut seen);
                }
                break;
            }
            for byte in &buffer[..read] {
                if *byte == b'\n' {
                    if !truncated {
                        self.record_subprocess(attempt, &line, &mut seen);
                    }
                    line.clear();
                    truncated = false;
                } else if line.len() < MAX_LINE {
                    line.push(*byte);
                } else {
                    truncated = true;
                }
            }
        }
    }

    fn record_subprocess(&self, attempt: usize, line: &[u8], seen: &mut HashSet<&'static str>) {
        let line = String::from_utf8_lossy(line);
        if let Some(message) = line.strip_prefix(WORKER_EVENT) {
            // The worker emits only local milestones and errors. OpenVPN's raw output
            // can contain pushed auth tokens, addresses, or other peer-supplied text.
            self.record(format_args!("Attempt {attempt} HTTPS worker: {message}"));
        } else if let Some(event) = engine_event(&line) {
            if seen.insert(event) {
                self.record(format_args!("Attempt {attempt} OpenVPN: {event}"));
            }
        }
    }
}

fn engine_event(line: &str) -> Option<&'static str> {
    let markers = [
        (
            "TCP connection established",
            "relay TCP connection established",
        ),
        (
            "TLS: Initial packet from",
            "relay began the VPN TLS handshake",
        ),
        (
            "VERIFY OK: depth=0",
            "relay certificate passed verification",
        ),
        ("VERIFY ERROR", "relay certificate failed verification"),
        (
            "VERIFY X509NAME ERROR",
            "relay certificate name did not match",
        ),
        ("AUTH_FAILED", "relay rejected VPN authentication"),
        ("AUTH_PENDING", "relay put VPN authentication on hold"),
        ("PUSH_REPLY", "relay sent its tunnel configuration"),
        (
            "[internal:af_unix] opened",
            "opened the private packet socket",
        ),
        (
            "Initialization Sequence Completed",
            "VPN handshake completed",
        ),
        (
            "failure executing process for tun",
            "failed to start the HTTPS worker",
        ),
        ("failed to obtain", "could not obtain tunnel configuration"),
        ("TLS Error:", "VPN TLS negotiation failed"),
        ("Options error:", "the engine rejected a connection option"),
        ("Connection refused", "relay network connection refused"),
        ("Connection reset", "relay network connection reset"),
        ("Network is unreachable", "relay network was unreachable"),
        (
            "Exiting due to fatal error",
            "engine exited after a fatal error",
        ),
    ];
    markers
        .iter()
        .find_map(|(pattern, event)| line.contains(pattern).then_some(*event))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_text_and_auth_tokens_are_never_written_verbatim() {
        assert_eq!(
            engine_event("PUSH_REPLY,auth-token secret"),
            Some("relay sent its tunnel configuration")
        );
        assert_eq!(
            engine_event("AUTH_FAILED,server supplied details"),
            Some("relay rejected VPN authentication")
        );
        assert_eq!(
            engine_event("remote text with PRIVATE KEY or user info"),
            None
        );
    }

    #[tokio::test]
    async fn log_captures_milestones_and_omits_raw_child_output() {
        let path = std::env::temp_dir().join(format!("vpngate-log-{:016x}", rand::random::<u64>()));
        let log = RecoveryLog {
            started: Instant::now(),
            output: Mutex::new(Some((RecoveryLog::open(&path).unwrap(), 0))),
        };
        log.subprocess(
            1,
            &b"PUSH_REPLY,auth-token test-secret\nrecovery-worker: private packet socket ready\n"[..],
        )
        .await;
        let text = fs::read_to_string(&path).unwrap();
        fs::remove_file(path).unwrap();
        assert!(text.contains("relay sent its tunnel configuration"));
        assert!(text.contains("HTTPS worker: private packet socket ready"));
        assert!(!text.contains("test-secret"));
    }
}
