use chatsync_core::VaultKey;
use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::rand::SystemRandom;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Distinct first u32 sent on TCP `lan_port` to separate pairing handshakes from
/// normal encrypted `PushPack` frames (whose lengths are always <= 128 MB).
pub const PAIR_MAGIC: u32 = u32::from_be_bytes(*b"PR01");
const MAX_PAIR_FRAME: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PairWireMsg {
    Request {
        request_id: String,
        device_id: String,
        device_name: String,
        tcp_port: u16,
        pub_key_hex: String,
    },
    Challenge {
        request_id: String,
        pub_key_hex: String,
    },
    Busy {
        request_id: String,
        message: String,
    },
    Accept {
        request_id: String,
        auth_blob: Vec<u8>,
    },
    Decline {
        request_id: String,
    },
    KeyTransfer {
        request_id: String,
        sealed_vault_key: Vec<u8>,
    },
    Done {
        request_id: String,
        ok: bool,
        message: String,
    },
}

pub struct EphemeralPairKey {
    priv_key: EphemeralPrivateKey,
    pub pub_bytes: [u8; 32],
}

impl EphemeralPairKey {
    pub fn generate() -> Result<Self, String> {
        let rng = SystemRandom::new();
        let priv_key = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| "Failed to generate ephemeral X25519 key".to_string())?;
        let pub_raw = priv_key
            .compute_public_key()
            .map_err(|_| "Failed to compute X25519 public key".to_string())?;
        let mut pub_bytes = [0u8; 32];
        pub_bytes.copy_from_slice(pub_raw.as_ref());
        Ok(Self {
            priv_key,
            pub_bytes,
        })
    }

    pub fn pub_key_hex(&self) -> String {
        hex::encode(self.pub_bytes)
    }

    /// Complete X25519 ECDH and derive `(session_key, 6-digit SAS code)`.
    pub fn agree(self, peer_pub_hex: &str) -> Result<(VaultKey, String), String> {
        let peer_vec = hex::decode(peer_pub_hex.trim())
            .map_err(|_| "Invalid peer public key hex".to_string())?;
        if peer_vec.len() != 32 {
            return Err("Invalid peer public key length".into());
        }
        let mut peer_bytes = [0u8; 32];
        peer_bytes.copy_from_slice(&peer_vec);
        let peer_pub = UnparsedPublicKey::new(&X25519, peer_bytes);
        let sas_code = derive_sas_code(&self.pub_bytes, &peer_bytes);
        let session_bytes = agree_ephemeral(self.priv_key, &peer_pub, |secret| {
            blake3::derive_key("threadloom lan pair session v1", secret)
        })
        .map_err(|_| "X25519 key agreement failed".to_string())?;
        Ok((VaultKey::from_bytes(session_bytes), sas_code))
    }
}

/// Derive a symmetric human-verifiable 6-digit SAS code (e.g. `"482 917"`).
/// Sorting the two public keys guarantees both PCs display the exact same digits.
pub fn derive_sas_code(pub_a: &[u8; 32], pub_b: &[u8; 32]) -> String {
    let mut combined = [0u8; 64];
    if pub_a <= pub_b {
        combined[..32].copy_from_slice(pub_a);
        combined[32..].copy_from_slice(pub_b);
    } else {
        combined[..32].copy_from_slice(pub_b);
        combined[32..].copy_from_slice(pub_a);
    }
    let digest = blake3::derive_key("threadloom lan pair sas v1", &combined);
    let num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{:03} {:03}", num / 1000, num % 1000)
}

pub fn seal_accept_proof(session_key: &VaultKey, request_id: &str) -> Result<Vec<u8>, String> {
    session_key
        .seal(b"threadloom-accept", request_id.as_bytes())
        .map_err(|e| e.to_string())
}

pub fn verify_accept_proof(
    session_key: &VaultKey,
    request_id: &str,
    blob: &[u8],
) -> bool {
    session_key
        .open(blob, request_id.as_bytes())
        .map(|pt| pt == b"threadloom-accept")
        .unwrap_or(false)
}

pub fn seal_vault_key_for_pair(
    session_key: &VaultKey,
    request_id: &str,
    vault_key: &VaultKey,
) -> Result<Vec<u8>, String> {
    let aad = format!("threadloom-vault:{request_id}");
    session_key
        .seal(vault_key.as_bytes(), aad.as_bytes())
        .map_err(|e| e.to_string())
}

pub fn open_vault_key_for_pair(
    session_key: &VaultKey,
    request_id: &str,
    sealed: &[u8],
) -> Result<VaultKey, String> {
    let aad = format!("threadloom-vault:{request_id}");
    let pt = session_key
        .open(sealed, aad.as_bytes())
        .map_err(|e| format!("Failed to decrypt paired Vault Key: {e}"))?;
    if pt.len() != 32 {
        return Err("Invalid decrypted Vault Key length".into());
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&pt);
    Ok(VaultKey::from_bytes(bytes))
}

pub async fn write_pair_frame(
    stream: &mut TcpStream,
    msg: &PairWireMsg,
    include_magic: bool,
) -> Result<(), String> {
    let raw = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
    if raw.is_empty() || raw.len() > MAX_PAIR_FRAME {
        return Err("Invalid pairing message size".into());
    }
    if include_magic {
        stream
            .write_u32(PAIR_MAGIC)
            .await
            .map_err(|e| e.to_string())?;
    }
    stream
        .write_u32(raw.len() as u32)
        .await
        .map_err(|e| e.to_string())?;
    stream.write_all(&raw).await.map_err(|e| e.to_string())?;
    Ok(())
}

pub async fn read_pair_body(stream: &mut TcpStream) -> Result<PairWireMsg, String> {
    let len = tokio::time::timeout(Duration::from_secs(10), stream.read_u32())
        .await
        .map_err(|_| "Pairing read timeout".to_string())?
        .map_err(|e| format!("Pairing read failed: {e}"))? as usize;
    if len == 0 || len > MAX_PAIR_FRAME {
        return Err("Invalid pairing frame length".into());
    }
    let mut buf = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut buf))
        .await
        .map_err(|_| "Pairing body timeout".to_string())?
        .map_err(|e| format!("Pairing body read failed: {e}"))?;
    serde_json::from_slice(&buf).map_err(|e| format!("Invalid pairing JSON: {e}"))
}

pub async fn pair_connect_and_send(
    addr: SocketAddr,
    msg: &PairWireMsg,
    expect_reply: bool,
) -> Result<Option<PairWireMsg>, String> {
    let mut stream = tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(addr))
        .await
        .map_err(|_| format!("Timed out connecting to {addr} (check Windows Firewall)"))?
        .map_err(|e| format!("Could not connect to {addr}: {e}"))?;
    write_pair_frame(&mut stream, msg, true).await?;
    if expect_reply {
        Ok(Some(read_pair_body(&mut stream).await?))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_pairing_derives_matching_sas_and_transfers_vault_key() {
        let a = EphemeralPairKey::generate().unwrap();
        let b = EphemeralPairKey::generate().unwrap();
        let a_pub = a.pub_key_hex();
        let b_pub = b.pub_key_hex();

        let (sess_a, sas_a) = a.agree(&b_pub).unwrap();
        let (sess_b, sas_b) = b.agree(&a_pub).unwrap();
        assert_eq!(sas_a, sas_b);
        assert_eq!(sas_a.len(), 7);
        assert_eq!(sas_a.as_bytes()[3], b' ');

        let req_id = "req-123";
        let proof = seal_accept_proof(&sess_b, req_id).unwrap();
        assert!(verify_accept_proof(&sess_a, req_id, &proof));
        assert!(!verify_accept_proof(&sess_a, "wrong-req", &proof));

        let vault_a = VaultKey::generate();
        let sealed = seal_vault_key_for_pair(&sess_a, req_id, &vault_a).unwrap();
        let opened = open_vault_key_for_pair(&sess_b, req_id, &sealed).unwrap();
        assert_eq!(vault_a.as_bytes(), opened.as_bytes());
        assert!(open_vault_key_for_pair(&sess_b, "wrong-req", &sealed).is_err());

        let stranger = VaultKey::generate();
        assert!(open_vault_key_for_pair(&stranger, req_id, &sealed).is_err());
    }
}
