use chatsync_core::VaultKey;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, RwLock};

pub const LAN_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 42, 99);
pub const LAN_DISCOVERY_PORT: u16 = 45890;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanBeacon {
    pub device_id: String,
    pub device_name: String,
    pub tcp_port: u16,
    pub ts: i64,
    pub mac_hex: String,
}

#[derive(Debug, Clone)]
pub struct DiscoveredPeer {
    pub device_id: String,
    pub device_name: String,
    pub addr: SocketAddr,
    pub last_seen: DateTime<Utc>,
}

/// Encrypted P2P message exchanged directly over Wi-Fi TCP streams.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum LanMessage {
    /// Push a sealed pack bundle directly (instant <300ms 2-PC Wi-Fi path!).
    PushPack {
        sender_device_id: String,
        pack_hash: String,
        sealed_pack: Vec<u8>,
    },
    /// Acknowledge receipt so sender knows direct LAN delivery succeeded (skips immediate R2 PUT!).
    Ack {
        pack_hash: String,
    },
    Ping,
}

fn create_multicast_socket(port: u16) -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
    sock.bind(&bind_addr.into())?;
    let _ = sock.join_multicast_v4(&LAN_MULTICAST_ADDR, &Ipv4Addr::UNSPECIFIED);
    let _ = sock.set_multicast_loop_v4(false);
    sock.set_nonblocking(true)?;
    UdpSocket::from_std(sock.into())
}

/// Start authenticated LAN discovery beacon (event-driven UDP multicast, negligible CPU).
pub fn spawn_lan_discovery(
    device_id: String,
    device_name: String,
    tcp_port: u16,
    vault_key: Arc<VaultKey>,
    peers: Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
) {
    tokio::spawn(async move {
        let sock = match create_multicast_socket(LAN_DISCOVERY_PORT) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("LAN multicast discovery unavailable: {e}");
                return;
            }
        };
        let sock = Arc::new(sock);
        let recv_sock = Arc::clone(&sock);
        let recv_key = Arc::clone(&vault_key);
        let self_id = device_id.clone();
        let recv_peers = Arc::clone(&peers);

        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                match recv_sock.recv_from(&mut buf).await {
                    Ok((n, src)) => {
                        let Ok(beacon) = serde_json::from_slice::<LanBeacon>(&buf[..n]) else {
                            continue;
                        };
                        if beacon.device_id == self_id {
                            continue;
                        }
                        // Reject beacons older than 60s or missing valid Vault Key HMAC!
                        let now_ts = Utc::now().timestamp();
                        if (now_ts - beacon.ts).abs() > 60 {
                            continue;
                        }
                        let payload = format!(
                            "{}|{}|{}|{}",
                            beacon.device_id, beacon.device_name, beacon.tcp_port, beacon.ts
                        );
                        let Ok(mac_bytes) = hex::decode(&beacon.mac_hex) else {
                            continue;
                        };
                        if !recv_key.verify_lan_beacon_mac(payload.as_bytes(), &mac_bytes) {
                            continue;
                        }
                        let peer_addr = SocketAddr::new(src.ip(), beacon.tcp_port);
                        let mut guard = recv_peers.write().await;
                        guard.insert(
                            beacon.device_id.clone(),
                            DiscoveredPeer {
                                device_id: beacon.device_id,
                                device_name: beacon.device_name,
                                addr: peer_addr,
                                last_seen: Utc::now(),
                            },
                        );
                    }
                    Err(e) => {
                        tracing::debug!("LAN beacon recv error: {e}");
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
            }
        });

        let target = SocketAddr::V4(SocketAddrV4::new(LAN_MULTICAST_ADDR, LAN_DISCOVERY_PORT));
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        loop {
            tick.tick().await;
            let ts = Utc::now().timestamp();
            let payload = format!("{device_id}|{device_name}|{tcp_port}|{ts}");
            let mac_hex = hex::encode(vault_key.lan_beacon_mac(payload.as_bytes()));
            let beacon = LanBeacon {
                device_id: device_id.clone(),
                device_name: device_name.clone(),
                tcp_port,
                ts,
                mac_hex,
            };
            if let Ok(bytes) = serde_json::to_vec(&beacon) {
                let _ = sock.send_to(&bytes, target).await;
            }
            // Prune peers silent for > 35s.
            let cutoff = Utc::now() - chrono::Duration::seconds(35);
            let mut guard = peers.write().await;
            guard.retain(|_, p| p.last_seen > cutoff);
        }
    });
}

/// Start encrypted direct Wi-Fi TCP listener accepting incoming packs from paired peers.
pub async fn spawn_lan_server(
    port: u16,
    vault_key: Arc<VaultKey>,
    inbound_tx: mpsc::UnboundedSender<(String, String, Vec<u8>)>,
) -> std::io::Result<u16> {
    let listener = TcpListener::bind(("0.0.0.0", port)).await?;
    let actual_port = listener.local_addr()?.port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let key = Arc::clone(&vault_key);
            let tx = inbound_tx.clone();
            tokio::spawn(async move {
                let Ok(len) = stream.read_u32().await else {
                    return;
                };
                if len == 0 || len > 128 * 1024 * 1024 {
                    return;
                }
                let mut sealed = vec![0u8; len as usize];
                if stream.read_exact(&mut sealed).await.is_err() {
                    return;
                }
                let Ok(plain) = key.open(&sealed, b"chatsync-lan-frame-v1") else {
                    return;
                };
                let Ok(msg) = serde_json::from_slice::<LanMessage>(&plain) else {
                    return;
                };
                if let LanMessage::PushPack {
                    sender_device_id,
                    pack_hash,
                    sealed_pack,
                } = msg
                {
                    let _ = tx.send((sender_device_id, pack_hash.clone(), sealed_pack));
                    if let Ok(ack_raw) = serde_json::to_vec(&LanMessage::Ack { pack_hash }) {
                        if let Ok(ack_sealed) = key.seal(&ack_raw, b"chatsync-lan-frame-v1") {
                            let _ = stream.write_u32(ack_sealed.len() as u32).await;
                            let _ = stream.write_all(&ack_sealed).await;
                        }
                    }
                }
            });
        }
    });
    Ok(actual_port)
}

/// Send a sealed pack directly over Wi-Fi TCP and wait for an encrypted Ack.
pub async fn send_pack_lan(
    addr: SocketAddr,
    vault_key: &VaultKey,
    sender_device_id: &str,
    pack_hash: &str,
    sealed_pack: &[u8],
) -> Result<(), String> {
    let mut stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .map_err(|_| "LAN connect timeout".to_string())?
        .map_err(|e| format!("LAN connect failed: {e}"))?;
    let msg = LanMessage::PushPack {
        sender_device_id: sender_device_id.to_string(),
        pack_hash: pack_hash.to_string(),
        sealed_pack: sealed_pack.to_vec(),
    };
    let raw = serde_json::to_vec(&msg).map_err(|e| e.to_string())?;
    let frame = vault_key
        .seal(&raw, b"chatsync-lan-frame-v1")
        .map_err(|e| e.to_string())?;
    stream
        .write_u32(frame.len() as u32)
        .await
        .map_err(|e| e.to_string())?;
    stream.write_all(&frame).await.map_err(|e| e.to_string())?;

    let ack_len = tokio::time::timeout(Duration::from_secs(10), stream.read_u32())
        .await
        .map_err(|_| "LAN ack timeout".to_string())?
        .map_err(|e| format!("LAN ack read failed: {e}"))?;
    if ack_len == 0 || ack_len > 65536 {
        return Err("Invalid LAN ack size".into());
    }
    let mut ack_buf = vec![0u8; ack_len as usize];
    stream
        .read_exact(&mut ack_buf)
        .await
        .map_err(|e| e.to_string())?;
    let plain = vault_key
        .open(&ack_buf, b"chatsync-lan-frame-v1")
        .map_err(|e| e.to_string())?;
    match serde_json::from_slice::<LanMessage>(&plain) {
        Ok(LanMessage::Ack { pack_hash: acked }) if acked == pack_hash => Ok(()),
        _ => Err("Invalid LAN ack payload".into()),
    }
}
