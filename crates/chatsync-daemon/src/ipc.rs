use crate::engine::Engine;
use chatsync_core::{IpcCommand, IpcResponse};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcEndpoint {
    pub port: u16,
    pub token: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct WireRequest {
    token: String,
    command: IpcCommand,
}

pub fn write_ipc_endpoint(home: &Path, ep: &IpcEndpoint) -> std::io::Result<()> {
    std::fs::create_dir_all(home)?;
    let path = home.join("ipc.json");
    let raw = serde_json::to_vec_pretty(ep)?;
    std::fs::write(path, raw)?;
    Ok(())
}

pub fn read_ipc_endpoint(home: &Path) -> Option<IpcEndpoint> {
    let raw = std::fs::read(home.join("ipc.json")).ok()?;
    serde_json::from_slice(&raw).ok()
}

pub fn remove_ipc_endpoint(home: &Path) {
    let _ = std::fs::remove_file(home.join("ipc.json"));
}

pub async fn send_ipc_command(home: &Path, command: IpcCommand) -> Result<IpcResponse, String> {
    let ep = read_ipc_endpoint(home).ok_or_else(|| "chatsync daemon is not running".to_string())?;
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", ep.port))
        .await
        .map_err(|e| format!("Could not connect to daemon: {e}"))?;
    let req = WireRequest {
        token: ep.token,
        command,
    };
    let mut line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader
        .read_line(&mut resp_line)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_str::<IpcResponse>(&resp_line).map_err(|e| format!("Bad IPC response: {e}"))
}

pub async fn spawn_ipc_server(
    home: std::path::PathBuf,
    engine: Arc<Engine>,
    shutdown_tx: Arc<tokio::sync::Notify>,
) -> std::io::Result<IpcEndpoint> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = listener.local_addr()?.port();
    let mut token_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut token_bytes);
    let token = hex::encode(token_bytes);
    let ep = IpcEndpoint {
        port,
        token: token.clone(),
    };
    write_ipc_endpoint(&home, &ep)?;

    tokio::spawn(async move {
        let notify = shutdown_tx;
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let eng = Arc::clone(&engine);
            let expected = token.clone();
            let sd = Arc::clone(&notify);
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_err() {
                    return;
                }
                let Ok(req) = serde_json::from_str::<WireRequest>(&line) else {
                    return;
                };
                if req.token != expected {
                    let denied = IpcResponse {
                        ok: false,
                        message: "Unauthorized IPC token".into(),
                        snapshot: None,
                        pairing_code: None,
                    };
                    if let Ok(mut out) = serde_json::to_string(&denied) {
                        out.push('\n');
                        let _ = w.write_all(out.as_bytes()).await;
                    }
                    return;
                }
                let is_quit = matches!(req.command, IpcCommand::Quit);
                let resp = eng.handle_command(req.command).await;
                if let Ok(mut out) = serde_json::to_string(&resp) {
                    out.push('\n');
                    let _ = w.write_all(out.as_bytes()).await;
                }
                if is_quit {
                    sd.notify_one();
                }
            });
        }
    });

    Ok(ep)
}
