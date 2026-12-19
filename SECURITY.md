# Security Policy

`chatsync` is local-first, zero-knowledge software. There is no hosted server operated by the project.

## Core Guarantees
- All conversation transcripts, manifests, and metadata are encrypted client-side with **XChaCha20-Poly1305** before leaving your device.
- Auth tokens (`auth.json`, `.credentials.json`, `mcp_oauth_tokens.json`, `*.env`, lock/cache/log files) are strictly denylisted and never read or synced.
- Cloud credentials (e.g., BYO Cloudflare R2 API token) are stored in the OS Keyring rather than plaintext config files.
- Local IPC binds strictly to `127.0.0.1` and requires a per-launch random 256-bit bearer token stored in `~/.chatsync/ipc.json`.
- Adapters fail closed on unexpected schema changes and keep bounded rollback snapshots before mutating local agent files.

## Reporting a Vulnerability
Please report security issues privately through GitHub Security Advisories on the repository rather than opening a public issue.
