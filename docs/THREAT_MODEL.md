# Threat Model

## What Is Protected
- **Confidentiality in transit & at rest (Cloud/Hub):** All packs and head pointers are encrypted client-side with **XChaCha20-Poly1305** using your 256-bit Vault Key. R2/B2/Hub only see opaque BLAKE3 hashes and ciphertext.
- **LAN privacy:** Peer discovery beacons include an HMAC-SHA256 tag derived from the Vault Key, preventing unauthenticated LAN observers from spoofing peers or probing sessions. LAN data streams use XChaCha20-Poly1305 framing with unique per-message nonces.
- **Credential isolation:** Strict denylist blocks `auth.json`, `.credentials.json`, `mcp_oauth_tokens.json`, `*.env`, `*.key`, `*.pem`, lock files, caches, and telemetry logs.
- **Local corruption safety:** Rollback snapshots are saved under `~/.chatsync/rollback/` before any import mutates local agent files. Unknown schema changes pause only the affected adapter.

## What Is NOT Protected Against
- **Compromised local machine:** If malware owns your logged-in desktop session, it can read unencrypted local agent transcripts directly.
- **Lost Vault Key:** Zero-knowledge means no one (including the project authors) can recover R2 blobs without your pairing/recovery key.
- **Timing / size metadata in R2:** Object sizes and upload timestamps are visible to the storage provider (mitigated slightly by Zstd + packed batching).
