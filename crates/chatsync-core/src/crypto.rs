use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use thiserror::Error;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
const ENVELOPE_MAGIC: &[u8; 4] = b"CSY1";

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed (wrong Vault Key or tampered data)")]
    Decrypt,
    #[error("invalid envelope format")]
    InvalidEnvelope,
    #[error("invalid pairing code")]
    InvalidPairingCode,
}

/// 256-bit zero-knowledge symmetric Vault Key shared across paired devices.
#[derive(Clone)]
pub struct VaultKey([u8; KEY_LEN]);

impl std::fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VaultKey([REDACTED])")
    }
}

impl VaultKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_LEN];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Encode as human-pasteable pairing / recovery code with a 4-byte checksum.
    pub fn to_pairing_code(&self) -> String {
        let mut buf = Vec::with_capacity(KEY_LEN + 4);
        buf.extend_from_slice(&self.0);
        let hash = blake3::hash(&self.0);
        buf.extend_from_slice(&hash.as_bytes()[..4]);
        format!("cs1-{}", URL_SAFE_NO_PAD.encode(buf))
    }

    pub fn from_pairing_code(code: &str) -> Result<Self, CryptoError> {
        let trimmed = code.trim();
        let body = trimmed
            .strip_prefix("cs1-")
            .ok_or(CryptoError::InvalidPairingCode)?;
        let decoded = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| CryptoError::InvalidPairingCode)?;
        if decoded.len() != KEY_LEN + 4 {
            return Err(CryptoError::InvalidPairingCode);
        }
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&decoded[..KEY_LEN]);
        let expected = blake3::hash(&key);
        if &decoded[KEY_LEN..] != &expected.as_bytes()[..4] {
            return Err(CryptoError::InvalidPairingCode);
        }
        Ok(Self(key))
    }

    /// Short non-secret fingerprint for UI confirmation across devices.
    pub fn fingerprint(&self) -> String {
        let h = blake3::derive_key("chatsync vault fingerprint v1", &self.0);
        hex::encode(&h[..6])
    }

    /// Derive domain-separated subkey using BLAKE3 KDF.
    pub fn derive_subkey(&self, context: &str) -> [u8; KEY_LEN] {
        blake3::derive_key(context, &self.0)
    }

    /// Encrypt bytes into `MAGIC (4) | NONCE (24) | CIPHERTEXT+TAG`.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let cipher = XChaCha20Poly1305::new((&self.0).into());
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::Encrypt)?;
        let mut out = Vec::with_capacity(ENVELOPE_MAGIC.len() + NONCE_LEN + ct.len());
        out.extend_from_slice(ENVELOPE_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypt envelope produced by `seal`, verifying `aad`.
    pub fn open(&self, envelope: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if envelope.len() < ENVELOPE_MAGIC.len() + NONCE_LEN + 16 {
            return Err(CryptoError::InvalidEnvelope);
        }
        if &envelope[..4] != ENVELOPE_MAGIC {
            return Err(CryptoError::InvalidEnvelope);
        }
        let nonce = XNonce::from_slice(&envelope[4..4 + NONCE_LEN]);
        let ct = &envelope[4 + NONCE_LEN..];
        let cipher = XChaCha20Poly1305::new((&self.0).into());
        cipher
            .decrypt(nonce, Payload { msg: ct, aad })
            .map_err(|_| CryptoError::Decrypt)
    }

    /// Compute HMAC-SHA256 tag for authenticated LAN discovery beacons.
    pub fn lan_beacon_mac(&self, payload: &[u8]) -> [u8; 32] {
        let subkey = self.derive_subkey("chatsync lan beacon hmac v1");
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&subkey).expect("32-byte key valid");
        mac.update(payload);
        let result = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&result);
        out
    }

    pub fn verify_lan_beacon_mac(&self, payload: &[u8], tag: &[u8]) -> bool {
        let subkey = self.derive_subkey("chatsync lan beacon hmac v1");
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&subkey).expect("32-byte key valid");
        mac.update(payload);
        mac.verify_slice(tag).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_code_roundtrip_and_checksum() {
        let key = VaultKey::generate();
        let code = key.to_pairing_code();
        assert!(code.starts_with("cs1-"));
        let decoded = VaultKey::from_pairing_code(&code).unwrap();
        assert_eq!(key.as_bytes(), decoded.as_bytes());
        assert_eq!(key.fingerprint(), decoded.fingerprint());

        let mut bad = code.into_bytes();
        let last = bad.len() - 1;
        bad[last] = if bad[last] == b'A' { b'B' } else { b'A' };
        let bad_str = String::from_utf8(bad).unwrap();
        assert!(VaultKey::from_pairing_code(&bad_str).is_err());
    }

    #[test]
    fn seal_open_aad_binding() {
        let key = VaultKey::generate();
        let ct = key.seal(b"secret chat transcript", b"claude/session-1").unwrap();
        let pt = key.open(&ct, b"claude/session-1").unwrap();
        assert_eq!(pt, b"secret chat transcript");
        assert!(key.open(&ct, b"claude/session-2").is_err());
        let other = VaultKey::generate();
        assert!(other.open(&ct, b"claude/session-1").is_err());
    }

    #[test]
    fn lan_beacon_hmac_roundtrip() {
        let key = VaultKey::generate();
        let mac = key.lan_beacon_mac(b"device-a:45891");
        assert!(key.verify_lan_beacon_mac(b"device-a:45891", &mac));
        assert!(!key.verify_lan_beacon_mac(b"device-b:45891", &mac));
    }
}
