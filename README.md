# threadloom

**Local-first, zero-knowledge, open-source conversation sync for Claude Code, OpenAI Codex, and Google Antigravity.** *(Built as the `chatsync` Rust workspace and binaries.)*

Written in **Rust** for minimal idle CPU (~0%), tiny memory (~8–15 MB resident), low battery draw (Windows EcoQoS / Efficiency Mode), and fast direct Wi-Fi handoffs when two PCs are open simultaneously—paired with **BYO free-tier Cloudflare R2** (or any S3-compatible store / local hub) so you can carry on chats even when the other PC is closed.

> **Status:** Phase 0 schema verification, Phase 1 MVP, and Phase 2 write-capable adapters complete (`chatsync-core`, `chatsync-net`, `chatsync-power`, `chatsync-adapter-claude`, `chatsync-adapter-codex`, `chatsync-adapter-antigravity`, day-one system tray daemon, and on-demand dashboard UI). Codex and Antigravity sync toggles start OFF by default until enabled in the Dashboard (safe Inspect-first defaults).

## Features
- **Smart Hybrid Routing:**
  - **`Auto` (default):** Direct encrypted Wi-Fi P2P (authenticated UDP multicast discovery + XChaCha20-Poly1305 TCP stream) whenever another paired PC is awake on the same network—bypassing R2 completely during live turns. Lazily checkpoints to R2 when idle, on peer disconnect, or on sleep/lid-close.
  - **`Wi-Fi / LAN Only`:** Zero cloud traffic; direct LAN P2P or optional always-on `--mode hub` folder/server.
  - **`Cloud Only (BYO R2)`:** Routes through your encrypted R2/B2/S3 bucket even on the same Wi-Fi (great workaround for hotel/campus AP isolation).
  - **`Paused`:** Halts sync cleanly.
- **Built for Free-Tier R2 ($0/mo):** Zero steady-state `LIST` polling—uses single-key `HEAD`/`GET` with `If-None-Match` (ETag) on `heads/<device_id>.enc` and Zstd-compressed packed delta blobs, keeping typical usage around ~1–2% of Cloudflare R2's free tier, with a hard local safety circuit breaker.
- **Day-One System Tray + On-Demand Dashboard:** Native blocking Win32/OS tray loop (`tray-icon` + `muda`) with zero polling. Clicking **Open Dashboard…** spawns a separate short-lived `chatsync-ui` (`eframe`/`egui`) window that exits completely on close, freeing 100% of GUI RAM.
- **Low-Power Engineering:** Kernel event-driven file watchers (`notify`), append-only JSONL byte-offset tailing, WAL-header change gating for SQLite, Windows **EcoQoS** (`ProcessPowerThrottling`) + `BELOW_NORMAL_PRIORITY_CLASS`, and AC vs. battery adaptive debouncing.
- **Three Agent Adapters (Phase 2 Complete):**
  - **Claude Code (`chatsync-adapter-claude`):** Append-only byte-offset tailing up to depth 6 (including nested subagent `.jsonl`), subpath-preserving project slug remapping, non-blocking Git mismatch warnings, and opt-in safe WIP patch export/apply (`chatsync-daemon apply-wip`).
  - **OpenAI Codex (`chatsync-adapter-codex`):** Append-tail `.jsonl` + hash-gated `.jsonl.zst` rollouts, LWW `session_index.jsonl` merge, and WAL-gated per-thread SQLite logical row upsert with `cwd`/`rollout_path` remapping (never overwrites full 251 MB DBs).
  - **Google Antigravity (`chatsync-adapter-antigravity`):** WAL-gated per-conversation SQLite snapshots with `PRAGMA quick_check`, per-conversation `conversation_summaries.db` row merge with `workspace_uris` remapping (preserving `conversations_fts`), incremental `brain/` artifacts, and read-only `agyhub_summaries_proto.pb` protection.
- **Safety First:** Strict auth/token/log denylist, zero-knowledge client-side XChaCha20-Poly1305 encryption, causal conflict detection with zero-data-loss session forking, schema-drift fail-closed checks, bounded local rollback snapshots, and persistent `pending_cloud/` checkpoint staging (100 MB cap, AC-only stale cleanup > 7 days).

## Install (Windows — No PowerShell Needed)
1. Go to the **[Latest Release](https://github.com/philipmoe/threadloom/releases/latest)**.
2. Download **`threadloom-Setup-0.2.3-x64.exe`** and double-click it.
3. Click through the installer (installs per-user with **no admin rights required**; adds Start Menu shortcuts, optional Windows login autostart, and a clean Add/Remove Programs uninstaller).
4. It launches the background tray daemon and opens the Dashboard right away — and stays in safe **Inspect Mode** until you opt in.
5. **Auto-Updates:** Future releases check GitHub Releases automatically (`If-None-Match` ETag 304 polling — 2 min on AC / 10 min on battery + instant on launch or **Check Now**), verify the installer's **SHA-256 digest** against GitHub, silently swap binaries with zero console flash or UAC prompt, and seamlessly relaunch the tray daemon (plus the Dashboard if it was open).

> **Note:** The installer is currently unsigned, so Windows SmartScreen may show *"Windows protected your PC"*. Click **More info → Run anyway** (you can verify the SHA-256 checksum listed on the release page).

## Build from Source (Developers)
```bash
# Run Phase 0/2 read-only schema check against your installed agents
cargo run -p chatsync-daemon -- phase0-check

# Build release binaries
cargo build --release

# Start daemon + system tray icon (safe inspect-first mode until sync is enabled)
./target/release/chatsync-daemon

# Optional: enable/disable Windows login autostart (HKCU Run entry)
./target/release/chatsync-daemon enable-autostart
./target/release/chatsync-daemon disable-autostart

# Optional: safely apply a Git WIP patch (refuses dirty trees + runs git apply --check)
./target/release/chatsync-daemon apply-wip --cwd <repo> --patch <file.patch>

# Run an always-on pure-LAN mailbox hub (e.g., home mini-PC / Raspberry Pi)
./target/release/chatsync-daemon --mode hub --dir /srv/chatsync-hub
```

## Documentation
- [Phase 0 Verified Schemas](docs/PHASE0_SCHEMAS.md)
- [3-Minute Free-Tier Cloudflare R2 Setup](docs/R2_FREE_TIER_SETUP.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Troubleshooting & Workarounds](docs/TROUBLESHOOTING.md)

## License
Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
