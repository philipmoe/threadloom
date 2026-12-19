use crate::pairing::{read_pair_body, PairWireMsg, PAIR_MAGIC};
use chatsync_core::VaultKey;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, RwLock};

pub const LAN_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 42, 99);
pub const LAN_DISCOVERY_PORT: u16 = 45890;
/// Distinct binary frame header for direct `PushPack` transfers (avoids JSON byte-array bloat!).
pub const PACK_MAGIC: u32 = u32::from_be_bytes(*b"PK01");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanBeacon {
    pub device_id: String,
    pub device_name: String,
    pub tcp_port: u16,
    pub ts: i64,
    pub mac_hex: String,
    #[serde(default)]
    pub vault_fingerprint: String,
}

#[derive(Debug, Clone)]
pub struct DiscoveredPeer {
    pub device_id: String,
    pub device_name: String,
    pub addr: SocketAddr,
    pub last_seen: DateTime<Utc>,
    pub paired: bool,
    pub vault_fingerprint: String,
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

/// Determine the OS-selected primary local IPv4 address using a non-transmitting UDP route lookup.
fn primary_local_ipv4() -> Option<Ipv4Addr> {
    let probe = std::net::UdpSocket::bind(("0.0.0.0", 0)).ok()?;
    probe.connect(("1.1.1.1", 80)).ok()?;
    match probe.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

/// Compute beacon targets: multicast group + limited broadcast + primary /24 directed broadcast.
pub fn discovery_targets(port: u16, primary_ip: Option<Ipv4Addr>) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push = |ip: Ipv4Addr| {
        if seen.insert(ip) {
            out.push(SocketAddr::V4(SocketAddrV4::new(ip, port)));
        }
    };
    push(LAN_MULTICAST_ADDR);
    push(Ipv4Addr::BROADCAST);
    if let Some(ip) = primary_ip {
        let [a, b, c, _] = ip.octets();
        push(Ipv4Addr::new(a, b, c, 255));
    }
    out
}

fn create_discovery_socket(port: u16, primary_ip: Option<Ipv4Addr>) -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_broadcast(true)?;
    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
    sock.bind(&bind_addr.into())?;
    let _ = sock.join_multicast_v4(&LAN_MULTICAST_ADDR, &Ipv4Addr::UNSPECIFIED);
    if let Some(ip) = primary_ip {
        let _ = sock.join_multicast_v4(&LAN_MULTICAST_ADDR, &ip);
        let _ = sock.set_multicast_if_v4(&ip);
    }
    let _ = sock.set_multicast_loop_v4(false);
    sock.set_nonblocking(true)?;
    UdpSocket::from_std(sock.into())
}

/// Evaluate an incoming beacon against the active Vault Key.
/// Returns a `DiscoveredPeer` for every valid beacon on the same network (displaying PC names
/// immediately even before pairing!), while setting `paired = true` ONLY when HMAC matches.
pub fn evaluate_beacon(
    beacon: LanBeacon,
    src_ip: IpAddr,
    self_id: &str,
    vault_key: &VaultKey,
    now: DateTime<Utc>,
) -> Option<DiscoveredPeer> {
    if beacon.device_id.is_empty() || beacon.device_id == self_id {
        return None;
    }
    if (now.timestamp() - beacon.ts).abs() > 60 {
        return None;
    }
    let name = beacon.device_name.trim();
    if name.is_empty() || name.len() > 128 {
        return None;
    }
    let payload = format!(
        "{}|{}|{}|{}",
        beacon.device_id, beacon.device_name, beacon.tcp_port, beacon.ts
    );
    let paired = hex::decode(&beacon.mac_hex)
        .map(|mac| vault_key.verify_lan_beacon_mac(payload.as_bytes(), &mac))
        .unwrap_or(false);
    Some(DiscoveredPeer {
        device_id: beacon.device_id,
        device_name: name.to_string(),
        addr: SocketAddr::new(src_ip, beacon.tcp_port),
        last_seen: now,
        paired,
        vault_fingerprint: beacon.vault_fingerprint.chars().take(32).collect(),
    })
}

/// Start LAN discovery using UDP multicast + broadcast with hot-swappable Vault Key.
/// Shows all detected `threadloom` PCs by name; ONLY Vault-Key HMAC-verified peers are marked `paired`.
pub fn spawn_lan_discovery(
    device_id: String,
    device_name: String,
    tcp_port: u16,
    vault_key: Arc<RwLock<Arc<VaultKey>>>,
    peers: Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
    on_change: Arc<dyn Fn() + Send + Sync>,
) {
    tokio::spawn(async move {
        let primary_ip = primary_local_ipv4();
        let sock = match create_discovery_socket(LAN_DISCOVERY_PORT, primary_ip) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("LAN discovery socket unavailable on port {LAN_DISCOVERY_PORT}: {e}");
                return;
            }
        };
        let sock = Arc::new(sock);
        let recv_sock = Arc::clone(&sock);
        let recv_key = Arc::clone(&vault_key);
        let self_id = device_id.clone();
        let recv_peers = Arc::clone(&peers);
        let recv_notify = Arc::clone(&on_change);

        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                match recv_sock.recv_from(&mut buf).await {
                    Ok((n, src)) => {
                        let Ok(beacon) = serde_json::from_slice::<LanBeacon>(&buf[..n]) else {
                            continue;
                        };
                        let active_key = Arc::clone(&*recv_key.read().await);
                        let Some(peer) =
                            evaluate_beacon(beacon, src.ip(), &self_id, &active_key, Utc::now())
                        else {
                            continue;
                        };
                        let changed = {
                            let mut guard = recv_peers.write().await;
                            let prev = guard.get(&peer.device_id);
                            let diff = match prev {
                                None => true,
                                Some(old) => {
                                    old.device_name != peer.device_name
                                        || old.addr != peer.addr
                                        || old.paired != peer.paired
                                        || old.vault_fingerprint != peer.vault_fingerprint
                                }
                            };
                            guard.insert(peer.device_id.clone(), peer);
                            diff
                        };
                        if changed {
                            recv_notify();
                        }
                    }
                    Err(e) => {
                        tracing::debug!("LAN beacon recv error: {e}");
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
            }
        });

        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            let active_key = Arc::clone(&*vault_key.read().await);
            let ts = Utc::now().timestamp();
            let payload = format!("{device_id}|{device_name}|{tcp_port}|{ts}");
            let mac_hex = hex::encode(active_key.lan_beacon_mac(payload.as_bytes()));
            let beacon = LanBeacon {
                device_id: device_id.clone(),
                device_name: device_name.clone(),
                tcp_port,
                ts,
                mac_hex,
                vault_fingerprint: active_key.fingerprint(),
            };
            if let Ok(bytes) = serde_json::to_vec(&beacon) {
                for target in discovery_targets(LAN_DISCOVERY_PORT, primary_local_ipv4()) {
                    let _ = sock.send_to(&bytes, target).await;
                }
            }
            // Prune peers silent for > 35s.
            let cutoff = Utc::now() - chrono::Duration::seconds(35);
            let removed = {
                let mut guard = peers.write().await;
                let before = guard.len();
                guard.retain(|_, p| p.last_seen > cutoff);
                guard.len() != before
            };
            if removed {
                on_change();
            }
        }
    });
}

/// Start encrypted direct Wi-Fi TCP listener accepting incoming packs from paired peers
/// as well as X25519 pairing handshakes (distinguished by `PAIR_MAGIC`).
pub async fn spawn_lan_server(
    port: u16,
    vault_key: Arc<RwLock<Arc<VaultKey>>>,
    inbound_tx: mpsc::UnboundedSender<(String, String, Vec<u8>)>,
    pair_tx: mpsc::UnboundedSender<(SocketAddr, PairWireMsg, TcpStream)>,
) -> std::io::Result<u16> {
    let listener = TcpListener::bind(("0.0.0.0", port)).await?;
    let actual_port = listener.local_addr()?.port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, peer_addr)) = listener.accept().await else {
                continue;
            };
            let key_handle = Arc::clone(&vault_key);
            let tx = inbound_tx.clone();
            let ptx = pair_tx.clone();
            tokio::spawn(async move {
                let Ok(len_or_magic) = stream.read_u32().await else {
                    return;
                };
                if len_or_magic == PAIR_MAGIC {
                    if let Ok(msg) = read_pair_body(&mut stream).await {
                        let _ = ptx.send((peer_addr, msg, stream));
                    }
                    return;
                }
                if len_or_magic == PACK_MAGIC {
                    let key = Arc::clone(&*key_handle.read().await);
                    let Ok(sender_len) = stream.read_u16().await else {
                        return;
                    };
                    if sender_len == 0 || sender_len > 256 {
                        return;
                    }
                    let mut sender_buf = vec![0u8; sender_len as usize];
                    if stream.read_exact(&mut sender_buf).await.is_err() {
                        return;
                    }
                    let Ok(sender_device_id) = String::from_utf8(sender_buf) else {
                        return;
                    };
                    let Ok(hash_len) = stream.read_u16().await else {
                        return;
                    };
                    if hash_len == 0 || hash_len > 128 {
                        return;
                    }
                    let mut hash_buf = vec![0u8; hash_len as usize];
                    if stream.read_exact(&mut hash_buf).await.is_err() {
                        return;
                    }
                    let Ok(pack_hash) = String::from_utf8(hash_buf) else {
                        return;
                    };
                    let Ok(sealed_len) = stream.read_u32().await else {
                        return;
                    };
                    if sealed_len == 0 || sealed_len > 64 * 1024 * 1024 {
                        return;
                    }
                    let mut sealed_pack = vec![0u8; sealed_len as usize];
                    if stream.read_exact(&mut sealed_pack).await.is_err() {
                        return;
                    }
                    // Verify BLAKE3 integrity + VaultKey authenticity before accepting!
                    if blake3::hash(&sealed_pack).to_hex().as_str() != pack_hash {
                        return;
                    }
                    if key.open(&sealed_pack, b"chatsync-pack-v1").is_err() {
                        return;
                    }
                    let _ = tx.send((sender_device_id, pack_hash.clone(), sealed_pack));
                    if let Ok(ack_raw) = serde_json::to_vec(&LanMessage::Ack { pack_hash }) {
                        if let Ok(ack_sealed) = key.seal(&ack_raw, b"chatsync-lan-frame-v1") {
                            let _ = stream.write_u32(ack_sealed.len() as u32).await;
                            let _ = stream.write_all(&ack_sealed).await;
                        }
                    }
                    return;
                }
                let len = len_or_magic;
                let key = Arc::clone(&*key_handle.read().await);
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

/// Send a sealed pack directly over Wi-Fi TCP using raw binary framing (zero JSON bloat!)
/// and wait for an encrypted Ack.
pub async fn send_pack_lan(
    addr: SocketAddr,
    vault_key: &VaultKey,
    sender_device_id: &str,
    pack_hash: &str,
    sealed_pack: &[u8],
) -> Result<(), String> {
    if sender_device_id.len() > 256 || pack_hash.len() > 128 {
        return Err("Invalid sender or pack hash length".into());
    }
    if sealed_pack.is_empty() || sealed_pack.len() > 64 * 1024 * 1024 {
        return Err(format!(
            "Refusing to send oversized LAN pack ({} bytes)",
            sealed_pack.len()
        ));
    }
    let mut stream = tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(addr))
        .await
        .map_err(|_| "LAN connect timeout".to_string())?
        .map_err(|e| format!("LAN connect failed: {e}"))?;
    stream
        .write_u32(PACK_MAGIC)
        .await
        .map_err(|e| e.to_string())?;
    stream
        .write_u16(sender_device_id.len() as u16)
        .await
        .map_err(|e| e.to_string())?;
    stream
        .write_all(sender_device_id.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream
        .write_u16(pack_hash.len() as u16)
        .await
        .map_err(|e| e.to_string())?;
    stream
        .write_all(pack_hash.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream
        .write_u32(sealed_pack.len() as u32)
        .await
        .map_err(|e| e.to_string())?;
    stream
        .write_all(sealed_pack)
        .await
        .map_err(|e| e.to_string())?;

    let ack_len = tokio::time::timeout(Duration::from_secs(15), stream.read_u32())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beacon_displays_unpaired_pc_name_and_marks_paired_on_matching_key() {
        let key_a = VaultKey::generate();
        let key_b = VaultKey::generate();
        let now = Utc::now();
        let ts = now.timestamp();
        let payload = format!("dev-b|GAMING-PC|45891|{ts}");
        let beacon = LanBeacon {
            device_id: "dev-b".into(),
            device_name: "GAMING-PC".into(),
            tcp_port: 45891,
            ts,
            mac_hex: hex::encode(key_b.lan_beacon_mac(payload.as_bytes())),
            vault_fingerprint: key_b.fingerprint(),
        };
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42));

        // Before pairing: still detected by name, strictly marked unpaired!
        let unpaired = evaluate_beacon(beacon.clone(), ip, "dev-a", &key_a, now).unwrap();
        assert_eq!(unpaired.device_name, "GAMING-PC");
        assert!(!unpaired.paired);
        assert_eq!(unpaired.vault_fingerprint, key_b.fingerprint());

        // After pairing (same VaultKey): flipped cleanly to paired!
        let paired = evaluate_beacon(beacon.clone(), ip, "dev-a", &key_b, now).unwrap();
        assert_eq!(paired.device_name, "GAMING-PC");
        assert!(paired.paired);

        // Self beacons and stale beacons are ignored.
        assert!(evaluate_beacon(beacon.clone(), ip, "dev-b", &key_b, now).is_none());
        let future = now + chrono::Duration::seconds(120);
        assert!(evaluate_beacon(beacon, ip, "dev-a", &key_b, future).is_none());
    }

    #[test]
    fn discovery_targets_include_multicast_global_and_subnet_broadcast() {
        let targets = discovery_targets(45890, Some(Ipv4Addr::new(192, 168, 1, 15)));
        assert!(targets.contains(&SocketAddr::V4(SocketAddrV4::new(LAN_MULTICAST_ADDR, 45890))));
        assert!(targets.contains(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, 45890))));
        assert!(targets.contains(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 255), 45890))));
    }
}
