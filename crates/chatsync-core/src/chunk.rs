use crate::crypto::{CryptoError, VaultKey};
use crate::types::{AgentKind, GitContext};
use chrono::{DateTime, Utc};
use fastcdc::v2020::FastCDC;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use thiserror::Error;

pub const MIN_CHUNK: u32 = 8 * 1024;
pub const AVG_CHUNK: u32 = 32 * 1024;
pub const MAX_CHUNK: u32 = 128 * 1024;

#[derive(Debug, Error)]
pub enum PackError {
    #[error("compression error: {0}")]
    Compression(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkRef {
    pub blake3_hash: String,
    pub raw_len: usize,
}

/// A single delta entry carried inside a coalesced pack bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackEntry {
    pub agent: AgentKind,
    pub session_id: String,
    /// Path relative to the agent's root (e.g., `projects/<slug>/<id>.jsonl`).
    pub rel_path: String,
    /// If true, `payload` is an appended tail slice starting at `offset`.
    /// If false, `payload` is the full file content.
    pub is_append: bool,
    pub offset: u64,
    pub total_size: u64,
    pub full_blake3: String,
    pub parent_hash: Option<String>,
    pub project_id: Option<String>,
    pub original_cwd: Option<String>,
    pub title: Option<String>,
    pub git: Option<GitContext>,
    #[serde(with = "base64_bytes")]
    pub payload: Vec<u8>,
}

mod base64_bytes {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(d)?;
        STANDARD.decode(encoded.as_bytes()).map_err(serde::de::Error::custom)
    }
}

/// Coalesced bundle of deltas compressed with Zstd and encrypted once per flush
/// so Cloudflare R2 spends only 1 Class A PUT for many updates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackBundle {
    pub pack_id: String,
    pub device_id: String,
    pub device_name: String,
    pub seq: u64,
    pub created_at: DateTime<Utc>,
    pub entries: Vec<PackEntry>,
}

/// Lightweight pointer stored at `heads/<device_id>.enc` for zero-LIST ETag polling.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceHead {
    pub device_id: String,
    pub device_name: String,
    pub seq: u64,
    pub latest_pack_hash: String,
    pub recent_packs: Vec<String>,
    pub updated_at: DateTime<Utc>,
}

pub fn chunk_bytes(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    if data.is_empty() {
        return Vec::new();
    }
    let chunker = FastCDC::new(data, MIN_CHUNK, AVG_CHUNK, MAX_CHUNK);
    chunker
        .map(|c| {
            let slice = &data[c.offset..c.offset + c.length];
            let hash = blake3::hash(slice).to_hex().to_string();
            (hash, slice.to_vec())
        })
        .collect()
}

pub fn compress_zstd(data: &[u8], level: i32) -> Result<Vec<u8>, std::io::Error> {
    let mut encoder = zstd::Encoder::new(Vec::new(), level)?;
    encoder.write_all(data)?;
    encoder.finish()
}

pub fn decompress_zstd(compressed: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let mut decoder = zstd::Decoder::new(compressed)?;
    let mut out = Vec::new();
    decoder.read_to_end(&mut out)?;
    Ok(out)
}

/// Seal a pack using a deterministic vault-scoped AAD so any paired device can open by hash alone.
pub fn seal_pack_portable(key: &VaultKey, pack: &PackBundle) -> Result<(String, Vec<u8>), PackError> {
    let json = serde_json::to_vec(pack)?;
    let compressed = compress_zstd(&json, 3)?;
    let sealed = key.seal(&compressed, b"chatsync-pack-v1")?;
    let hash = blake3::hash(&sealed).to_hex().to_string();
    Ok((hash, sealed))
}

pub fn open_pack_portable(
    key: &VaultKey,
    sealed: &[u8],
    expected_hash: Option<&str>,
) -> Result<PackBundle, PackError> {
    if let Some(exp) = expected_hash {
        let actual = blake3::hash(sealed).to_hex().to_string();
        if actual != exp {
            return Err(PackError::Crypto(CryptoError::InvalidEnvelope));
        }
    }
    let compressed = key.open(sealed, b"chatsync-pack-v1")?;
    let json = decompress_zstd(&compressed)?;
    Ok(serde_json::from_slice(&json)?)
}

pub fn seal_head(key: &VaultKey, head: &DeviceHead) -> Result<Vec<u8>, PackError> {
    let json = serde_json::to_vec(head)?;
    let aad = format!("chatsync-head-v1:{}", head.device_id);
    Ok(key.seal(&json, aad.as_bytes())?)
}

pub fn open_head(key: &VaultKey, device_id: &str, sealed: &[u8]) -> Result<DeviceHead, PackError> {
    let aad = format!("chatsync-head-v1:{device_id}");
    let json = key.open(sealed, aad.as_bytes())?;
    Ok(serde_json::from_slice(&json)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_pack_roundtrip() {
        let key = VaultKey::generate();
        let pack = PackBundle {
            pack_id: "p1".into(),
            device_id: "dev1".into(),
            device_name: "Desktop".into(),
            seq: 1,
            created_at: Utc::now(),
            entries: vec![PackEntry {
                agent: AgentKind::ClaudeCode,
                session_id: "s1".into(),
                rel_path: "projects/C--dev/s1.jsonl".into(),
                is_append: true,
                offset: 0,
                total_size: 12,
                full_blake3: blake3::hash(b"{\"a\":1}\n").to_hex().to_string(),
                parent_hash: None,
                project_id: Some("github.com/u/r".into()),
                original_cwd: Some("C:\\dev".into()),
                title: Some("Test".into()),
                git: None,
                payload: b"{\"a\":1}\n".to_vec(),
            }],
        };
        let (hash, sealed) = seal_pack_portable(&key, &pack).unwrap();
        let opened = open_pack_portable(&key, &sealed, Some(&hash)).unwrap();
        assert_eq!(opened.entries.len(), 1);
        assert_eq!(opened.entries[0].session_id, "s1");
        assert_eq!(opened.entries[0].payload, b"{\"a\":1}\n");
        assert!(open_pack_portable(&key, &sealed, Some("badhash")).is_err());

        // Ensure payload is base64-encoded instead of a 3.6x-inflated JSON byte array.
        let json = serde_json::to_string(&pack).unwrap();
        assert!(json.contains("eyJhIjoxfQo="));
    }

    #[test]
    fn fastcdc_splits_and_hashes() {
        let data = vec![42u8; 200 * 1024];
        let chunks = chunk_bytes(&data);
        assert!(!chunks.is_empty());
        let rebuilt: usize = chunks.iter().map(|(_, b)| b.len()).sum();
        assert_eq!(rebuilt, data.len());
    }
}
