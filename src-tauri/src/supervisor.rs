use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::macos;
use crate::model::Server;
use crate::protocol::{Request, SessionRelay, Snapshot, HELPER_SOCK};

pub fn relay_for(server: &Server) -> SessionRelay {
    SessionRelay {
        id: server.id.clone(),
        hostname: server.hostname.clone(),
        country: server.country_long.clone(),
        protocol: server.proto.as_str().to_uppercase(),
    }
}

pub async fn status() -> Result<Snapshot, String> {
    exchange(Request::Status).await
}

pub async fn disconnect(operation_id: Option<String>) -> Result<Snapshot, String> {
    exchange(match operation_id {
        Some(operation_id) => Request::Cancel { operation_id },
        None => Request::Disconnect,
    })
    .await
}

pub async fn begin(server: &Server, operation_id: String) -> Result<Snapshot, String> {
    exchange(Request::Connect {
        ip: server.ip.to_string(),
        port: server.port,
        proto: server.proto.as_str().to_string(),
        cert: server.cert_pem.clone(),
        key: server.key_pem.clone(),
        relay: Some(relay_for(server)),
        operation_id,
    })
    .await
}

async fn exchange(request: Request) -> Result<Snapshot, String> {
    let mut payload = serde_json::to_string(&request).map_err(|err| err.to_string())?;
    let text = if macos::packaged() {
        tokio::task::spawn_blocking(move || macos::request(&payload))
            .await
            .map_err(|err| err.to_string())??
    } else {
        tokio::time::timeout(Duration::from_secs(8), async {
            let mut stream = UnixStream::connect(HELPER_SOCK)
                .await
                .map_err(|_| "helper-unavailable".to_string())?;
            payload.push('\n');
            stream
                .write_all(payload.as_bytes())
                .await
                .map_err(|err| err.to_string())?;
            let mut line = String::new();
            BufReader::new(stream)
                .read_line(&mut line)
                .await
                .map_err(|err| err.to_string())?;
            Ok::<_, String>(line)
        })
        .await
        .map_err(|_| "The VPN helper did not respond.".to_string())??
    };
    let snapshot: Snapshot = serde_json::from_str(&text)
        .map_err(|_| "The VPN helper is incompatible with this build.".to_string())?;
    if snapshot.version != 1 {
        return Err("The VPN helper is incompatible with this build.".into());
    }
    Ok(snapshot)
}
