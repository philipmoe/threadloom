use chatsync_adapter_antigravity::AntigravityAdapter;
use chatsync_adapter_claude::ClaudeCodeAdapter;
use chatsync_adapter_codex::CodexAdapter;
use chatsync_core::adapter::{AgentAdapter, ImportOutcome};
use chatsync_core::chunk::{
    open_head, open_pack_portable, seal_head, seal_pack_portable, DeviceHead, PackBundle,
};
use chatsync_core::config::{save_config, Config, SyncMode};
use chatsync_core::denylist::is_denylisted;
use chatsync_core::secrets::{load_cloud_secret, save_vault_key, store_cloud_secret};
use chatsync_core::{
    AgentKind, AgentStatus, Catalog, DaemonSnapshot, IpcCommand, IpcResponse, PairingPromptKind,
    PairingPromptSnapshot, PeerInfo, PendingImportRecord, RollbackStore, SchemaCheckResult,
    TrayHealth, UpdateState, UpdateStatusSnapshot, VaultKey, WorkaroundCard,
};
use chatsync_net::{
    choose_route, is_writable_installer_dir, open_vault_key_for_pair, pair_connect_and_send,
    seal_accept_proof, seal_vault_key_for_pair, send_pack_lan, spawn_installer_update,
    spawn_lan_discovery, spawn_lan_server, verify_accept_proof, write_pair_frame, DiscoveredPeer,
    EphemeralPairKey, GetObjectResult, LocalHubMailbox, PairWireMsg, ReleaseInfo, RouteDecision,
    S3MailboxClient, UpdateCheckOutcome, UpdateClient,
};
use chatsync_power::{is_on_battery, spawn_power_listener, DebouncePolicy, PowerEvent};
use chrono::{DateTime, Utc};
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use chatsync_core::hidden_command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{mpsc, RwLock};
use uuid::Uuid;

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_PENDING_CLOUD_BYTES: u64 = 100 * 1024 * 1024;
const STALE_PENDING_CLOUD_SECS: u64 = 7 * 24 * 3600;
const UPLOADED_CLOUD_PACKS_KV: &str = "uploaded_cloud_packs";
const FAILED_UPDATE_VERSION_KV: &str = "failed_update_version";
const AUTOSTART_REG_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const AUTOSTART_VALUE_NAME: &str = "chatsync";

#[cfg(windows)]
fn is_ui_currently_open() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::OpenMutexW;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    let name: Vec<u16> = "Local\\chatsync-ui.singleton\0".encode_utf16().collect();
    let handle = unsafe { OpenMutexW(SYNCHRONIZE, 0, name.as_ptr()) };
    if handle.is_null() {
        false
    } else {
        unsafe { CloseHandle(handle) };
        true
    }
}

#[cfg(not(windows))]
fn is_ui_currently_open() -> bool {
    false
}

pub fn is_autostart_enabled() -> bool {
    #[cfg(windows)]
    {
        hidden_command("reg")
            .args(["query", AUTOSTART_REG_KEY, "/v", AUTOSTART_VALUE_NAME])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn set_autostart(enabled: bool) -> Result<String, String> {
    #[cfg(windows)]
    {
        if enabled {
            let exe = std::env::current_exe().map_err(|e| format!("Cannot locate executable: {e}"))?;
            let value = format!("\"{}\"", exe.display());
            let out = hidden_command("reg")
                .args([
                    "add",
                    AUTOSTART_REG_KEY,
                    "/v",
                    AUTOSTART_VALUE_NAME,
                    "/t",
                    "REG_SZ",
                    "/d",
                    &value,
                    "/f",
                ])
                .output()
                .map_err(|e| format!("Failed to invoke reg.exe: {e}"))?;
            if out.status.success() {
                Ok(format!("Enabled Windows autostart ({})", exe.display()))
            } else {
                Err(format!(
                    "reg.exe add failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            }
        } else {
            let out = hidden_command("reg")
                .args(["delete", AUTOSTART_REG_KEY, "/v", AUTOSTART_VALUE_NAME, "/f"])
                .output()
                .map_err(|e| format!("Failed to invoke reg.exe: {e}"))?;
            if out.status.success() {
                Ok("Disabled Windows autostart".into())
            } else {
                let stderr = String::from_utf8_lossy(&out.stderr).to_lowercase();
                if stderr.contains("unable to find") || stderr.contains("not found") {
                    Ok("Windows autostart was already disabled".into())
                } else {
                    Err(format!(
                        "reg.exe delete failed: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ))
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Err("Windows autostart via registry is only supported on Windows. On macOS/Linux, add chatsync-daemon to Login Items or systemd --user.".into())
    }
}

fn pending_cloud_dir(home: &Path) -> PathBuf {
    home.join("pending_cloud")
}

fn is_valid_pack_hash(pack_hash: &str) -> bool {
    !pack_hash.is_empty()
        && pack_hash
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn list_pending_cloud_packs(home: &Path) -> Vec<(String, PathBuf, u64, SystemTime)> {
    let dir = pending_cloud_dir(home);
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("enc") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_valid_pack_hash(stem) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        items.push((stem.to_string(), path, meta.len(), mtime));
    }
    items.sort_by_key(|(_, _, _, mtime)| *mtime);
    items
}

fn has_pending_cloud_packs(home: &Path) -> bool {
    !list_pending_cloud_packs(home).is_empty()
}

fn save_pending_cloud_pack(
    home: &Path,
    pack_hash: &str,
    bytes: &[u8],
    max_bytes: u64,
) -> Result<(), String> {
    if !is_valid_pack_hash(pack_hash) {
        return Err("Invalid pack hash for pending_cloud storage".into());
    }
    let new_len = bytes.len() as u64;
    if new_len > max_bytes {
        return Err(format!(
            "Sealed pack ({new_len} bytes) exceeds pending_cloud budget ({max_bytes} bytes)"
        ));
    }
    let dir = pending_cloud_dir(home);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

    let target = dir.join(format!("{pack_hash}.enc"));
    if target.exists() {
        return Ok(());
    }

    let existing = list_pending_cloud_packs(home);
    let mut total: u64 = existing.iter().map(|(_, _, sz, _)| *sz).sum();
    for (_, path, sz, _) in existing {
        if total + new_len <= max_bytes {
            break;
        }
        if std::fs::remove_file(&path).is_ok() {
            total = total.saturating_sub(sz);
        }
    }

    let tmp = dir.join(format!("{pack_hash}.enc.tmp"));
    std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &target).map_err(|e| e.to_string())?;
    Ok(())
}

fn remove_pending_cloud_pack(home: &Path, pack_hash: &str) {
    if !is_valid_pack_hash(pack_hash) {
        return;
    }
    let _ = std::fs::remove_file(pending_cloud_dir(home).join(format!("{pack_hash}.enc")));
}

fn uploaded_cloud_packs(catalog: &Catalog) -> HashSet<String> {
    catalog
        .get_kv(UPLOADED_CLOUD_PACKS_KV)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .map(|v| v.into_iter().collect())
        .unwrap_or_default()
}

fn mark_cloud_pack_uploaded(catalog: &Catalog, pack_hash: &str) {
    let mut list: Vec<String> = catalog
        .get_kv(UPLOADED_CLOUD_PACKS_KV)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .unwrap_or_default();
    if !list.iter().any(|h| h == pack_hash) {
        list.push(pack_hash.to_string());
    }
    if list.len() > 200 {
        let start = list.len() - 200;
        list = list.split_off(start);
    }
    if let Ok(json) = serde_json::to_string(&list) {
        let _ = catalog.set_kv(UPLOADED_CLOUD_PACKS_KV, &json);
    }
}

fn cleanup_stale_pending_cloud(
    home: &Path,
    catalog: &Catalog,
    on_battery: bool,
    max_age: Duration,
) -> usize {
    if on_battery {
        return 0;
    }
    let dir = pending_cloud_dir(home);
    if !dir.exists() {
        return 0;
    }
    let now = SystemTime::now();
    let uploaded = uploaded_cloud_packs(catalog);
    let mut removed = 0usize;

    for (hash, path, _, mtime) in list_pending_cloud_packs(home) {
        let age = now.duration_since(mtime).unwrap_or_default();
        if uploaded.contains(&hash) || age > max_age {
            if std::fs::remove_file(&path).is_ok() {
                removed += 1;
            }
        }
    }

    if let Ok(rd) = std::fs::read_dir(&dir) {
        for entry in rd.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("tmp") {
                if let Ok(meta) = entry.metadata() {
                    let age = now
                        .duration_since(meta.modified().unwrap_or(SystemTime::UNIX_EPOCH))
                        .unwrap_or_default();
                    if age > Duration::from_secs(3600) {
                        let _ = std::fs::remove_file(&path);
                    }
                }
            }
        }
    }
    removed
}

struct EngineState {
    config: Config,
    vault_key: Arc<VaultKey>,
    syncing: bool,
    on_battery: bool,
    eco_qos: bool,
    active_route: String,
    last_sync_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    claude_schema: SchemaCheckResult,
    codex_schema: SchemaCheckResult,
    antigravity_schema: SchemaCheckResult,
    peer_head_etags: HashMap<String, String>,
    seen_packs: HashMap<String, Instant>,
    recent_sent_packs: Vec<String>,
    dirty_since: Option<Instant>,
    last_change: Option<Instant>,
    last_cloud_checkpoint: Instant,
    known_cloud_peers: Vec<String>,
    update_etag: Option<String>,
    update_status: UpdateStatusSnapshot,
    available_release: Option<ReleaseInfo>,
    update_in_progress: bool,
    active_pair: Option<ActivePairSession>,
}

struct ActivePairSession {
    prompt: PairingPromptSnapshot,
    session_key: Option<VaultKey>,
    peer_tcp_addr: std::net::SocketAddr,
}

#[derive(Debug, Clone, Copy)]
pub enum UpdateTrigger {
    Check { manual: bool },
    InstallNow,
}

pub struct Engine {
    home: PathBuf,
    catalog: Mutex<Catalog>,
    rollback: RollbackStore,
    claude: Arc<ClaudeCodeAdapter>,
    codex: Arc<CodexAdapter>,
    antigravity: Arc<AntigravityAdapter>,
    peers: Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
    lan_vault_key: Arc<RwLock<Arc<VaultKey>>>,
    state: RwLock<EngineState>,
    sync_trigger: mpsc::UnboundedSender<SyncReason>,
    update_trigger: mpsc::UnboundedSender<UpdateTrigger>,
    update_rx: Mutex<Option<mpsc::UnboundedReceiver<UpdateTrigger>>>,
    shutdown_handle: Mutex<Option<Arc<tokio::sync::Notify>>>,
    on_snapshot_cb: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    open_ui_cb: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    lan_tcp_port: Mutex<u16>,
    can_auto_install: bool,
}

#[derive(Debug, Clone, Copy)]
pub enum SyncReason {
    FileChanged,
    Manual,
    ForceCloudCheckpoint,
    PollCloud,
}

impl Engine {
    pub fn new(
        home: PathBuf,
        mut config: Config,
        vault_key: VaultKey,
        eco_qos: bool,
    ) -> anyhow::Result<(Arc<Self>, mpsc::UnboundedReceiver<SyncReason>)> {
        #[cfg(windows)]
        {
            config.autostart_enabled = is_autostart_enabled();
        }
        let catalog = Catalog::open(&home)?;
        let rollback = RollbackStore::new(&home, config.rollback_max_bytes)?;
        let claude = Arc::new(ClaudeCodeAdapter::new(ClaudeCodeAdapter::default_root()));
        let codex = Arc::new(CodexAdapter::new(CodexAdapter::default_root()));
        let antigravity = Arc::new(AntigravityAdapter::new(AntigravityAdapter::default_root()));
        let claude_schema = claude.verify_schema();
        let codex_schema = codex.verify_schema();
        let antigravity_schema = antigravity.verify_schema();
        let (sync_tx, sync_rx) = mpsc::unbounded_channel();
        let (update_tx, update_rx) = mpsc::unbounded_channel();
        let can_auto_install = std::env::current_exe()
            .map(|p| is_writable_installer_dir(&p))
            .unwrap_or(false);

        let vault_key_arc = Arc::new(vault_key);
        let lan_vault_key = Arc::new(RwLock::new(Arc::clone(&vault_key_arc)));

        let eng = Arc::new(Self {
            home,
            catalog: Mutex::new(catalog),
            rollback,
            claude,
            codex,
            antigravity,
            peers: Arc::new(RwLock::new(HashMap::new())),
            lan_vault_key,
            state: RwLock::new(EngineState {
                config,
                vault_key: vault_key_arc,
                syncing: false,
                on_battery: is_on_battery(),
                eco_qos,
                active_route: "Idle (Inspect mode)".into(),
                last_sync_at: None,
                last_error: None,
                claude_schema,
                codex_schema,
                antigravity_schema,
                peer_head_etags: HashMap::new(),
                seen_packs: HashMap::new(),
                recent_sent_packs: Vec::new(),
                dirty_since: None,
                last_change: None,
                last_cloud_checkpoint: Instant::now(),
                known_cloud_peers: Vec::new(),
                update_etag: None,
                update_status: UpdateStatusSnapshot {
                    can_auto_install,
                    ..Default::default()
                },
                available_release: None,
                update_in_progress: false,
                active_pair: None,
            }),
            sync_trigger: sync_tx,
            update_trigger: update_tx,
            update_rx: Mutex::new(Some(update_rx)),
            shutdown_handle: Mutex::new(None),
            on_snapshot_cb: Mutex::new(None),
            open_ui_cb: Mutex::new(None),
            lan_tcp_port: Mutex::new(0),
            can_auto_install,
        });
        Ok((eng, sync_rx))
    }

    pub fn set_open_ui_cb<F>(&self, cb: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        *self.open_ui_cb.lock().unwrap() = Some(Box::new(cb));
    }

    fn open_ui(&self) {
        if let Some(cb) = self.open_ui_cb.lock().unwrap().as_ref() {
            cb();
        }
    }

    pub fn set_shutdown_handle(&self, notify: Arc<tokio::sync::Notify>) {
        *self.shutdown_handle.lock().unwrap() = Some(notify);
    }

    pub fn trigger_update_check(&self, manual: bool) {
        let _ = self.update_trigger.send(UpdateTrigger::Check { manual });
    }

    pub fn trigger_update_install(&self) {
        let _ = self.update_trigger.send(UpdateTrigger::InstallNow);
    }

    pub fn set_ui_notifier<F>(&self, cb: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        *self.on_snapshot_cb.lock().unwrap() = Some(Box::new(cb));
    }

    fn notify_ui(&self) {
        if let Some(cb) = self.on_snapshot_cb.lock().unwrap().as_ref() {
            cb();
        }
    }

    fn home_key_id(&self) -> String {
        blake3::hash(self.home.to_string_lossy().as_bytes())
            .to_hex()
            .chars()
            .take(12)
            .collect()
    }

    /// Start event-driven watchers, LAN discovery/server, power hooks, and adaptive sync loop.
    pub async fn start_background(self: &Arc<Self>, mut sync_rx: mpsc::UnboundedReceiver<SyncReason>) {
        let (device_id, device_name, lan_port) = {
            let st = self.state.read().await;
            (
                st.config.device_id.clone(),
                st.config.device_name.clone(),
                st.config.lan_port,
            )
        };

        // 1. Direct Wi-Fi LAN listener & multicast/broadcast discovery (hot-swappable Vault Key).
        let (inbound_tx, mut inbound_rx) = mpsc::unbounded_channel::<(String, String, Vec<u8>)>();
        let (pair_tx, mut pair_rx) =
            mpsc::unbounded_channel::<(std::net::SocketAddr, PairWireMsg, tokio::net::TcpStream)>();
        let bound_port = match spawn_lan_server(
            lan_port,
            Arc::clone(&self.lan_vault_key),
            inbound_tx.clone(),
            pair_tx.clone(),
        )
        .await
        {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!("Could not bind LAN port {lan_port}: {e}; trying ephemeral port");
                spawn_lan_server(0, Arc::clone(&self.lan_vault_key), inbound_tx, pair_tx)
                    .await
                    .unwrap_or(lan_port)
            }
        };
        *self.lan_tcp_port.lock().unwrap() = bound_port;
        let eng_notify = Arc::clone(self);
        spawn_lan_discovery(
            device_id,
            device_name,
            bound_port,
            Arc::clone(&self.lan_vault_key),
            Arc::clone(&self.peers),
            Arc::new(move || eng_notify.notify_ui()),
        );

        // Handle 1-click X25519 LAN pairing handshakes (pops full-app prompt on receiving PC!).
        {
            let eng = Arc::clone(self);
            tokio::spawn(async move {
                while let Some((src_addr, msg, stream)) = pair_rx.recv().await {
                    let eng_task = Arc::clone(&eng);
                    tokio::spawn(async move {
                        eng_task.handle_incoming_pair_msg(src_addr, msg, stream).await;
                    });
                }
            });
        }

        // Process inbound direct Wi-Fi packs instantly (<100 ms latency!).
        {
            let eng = Arc::clone(self);
            tokio::spawn(async move {
                while let Some((sender_id, pack_hash, sealed)) = inbound_rx.recv().await {
                    eng.ingest_sealed_pack(&sender_id, &pack_hash, &sealed, "Wi-Fi P2P")
                        .await;
                }
            });
        }

        // 2. OS power listener (EcoQoS + suspend/lid-close flush + AC/battery switching).
        let (power_tx, mut power_rx) = mpsc::unbounded_channel::<PowerEvent>();
        spawn_power_listener(power_tx);
        // AC-only startup cleanup of stale (>7d) or already-uploaded pending_cloud packs.
        {
            let on_batt = self.state.read().await.on_battery;
            if !on_batt {
                let removed = {
                    let cat = self.catalog.lock().unwrap();
                    cleanup_stale_pending_cloud(
                        &self.home,
                        &cat,
                        false,
                        Duration::from_secs(STALE_PENDING_CLOUD_SECS),
                    )
                };
                if removed > 0 {
                    tracing::info!(removed, "Cleaned stale pending_cloud packs on AC startup");
                }
            }
        }
        {
            let eng = Arc::clone(self);
            tokio::spawn(async move {
                while let Some(ev) = power_rx.recv().await {
                    match ev {
                        PowerEvent::EnteringSleep => {
                            tracing::info!("OS entering sleep — running best-effort pre-sleep flush");
                            let _ = eng.sync_trigger.send(SyncReason::ForceCloudCheckpoint);
                        }
                        PowerEvent::Resumed => {
                            tracing::info!("OS resumed — checking peers and R2 head pointers");
                            let _ = eng.sync_trigger.send(SyncReason::PollCloud);
                        }
                        PowerEvent::PowerStatusChanged { on_battery } => {
                            {
                                let mut st = eng.state.write().await;
                                st.on_battery = on_battery;
                            }
                            if !on_battery {
                                let cat = eng.catalog.lock().unwrap();
                                let removed = cleanup_stale_pending_cloud(
                                    &eng.home,
                                    &cat,
                                    false,
                                    Duration::from_secs(STALE_PENDING_CLOUD_SECS),
                                );
                                if removed > 0 {
                                    tracing::info!(removed, "Cleaned stale pending_cloud packs on AC switch");
                                }
                            }
                            eng.notify_ui();
                        }
                    }
                }
            });
        }

        // 3. Zero-polling OS kernel file watchers on STRICTLY allowlisted subdirs/files only!
        // Never watch logs_2.sqlite, cache/, crashes/, daemon/, or worktrees/.
        let claude_projects = self.claude.root_dir().join("projects");
        let codex_root = self.codex.root_dir();
        let ag_root = self.antigravity.root_dir();
        let has_any_watch = claude_projects.exists() || codex_root.exists() || ag_root.exists();
        if has_any_watch {
            let tx = self.sync_trigger.clone();
            let _ = std::thread::Builder::new()
                .name("chatsync-fs-watch".into())
                .spawn(move || {
                    let claude_root_filter = claude_projects.parent().map(PathBuf::from);
                    let codex_root_filter = codex_root.clone();
                    let ag_root_filter = ag_root.clone();
                    let watcher_res: notify::Result<RecommendedWatcher> =
                        notify::recommended_watcher(move |res: notify::Result<Event>| {
                            if let Ok(event) = res {
                                let relevant = event.paths.iter().any(|p| {
                                    is_allowlisted_watch_path(
                                        p,
                                        claude_root_filter.as_deref(),
                                        &codex_root_filter,
                                        &ag_root_filter,
                                    )
                                });
                                if relevant {
                                    let _ = tx.send(SyncReason::FileChanged);
                                }
                            }
                        });
                    if let Ok(mut watcher) = watcher_res {
                        if claude_projects.exists() {
                            let _ = watcher.watch(&claude_projects, RecursiveMode::Recursive);
                        }
                        // Codex allowlisted paths only (never root recursive!).
                        let codex_sessions = codex_root.join("sessions");
                        if codex_sessions.exists() {
                            let _ = watcher.watch(&codex_sessions, RecursiveMode::Recursive);
                        }
                        let codex_archived = codex_root.join("archived_sessions");
                        if codex_archived.exists() {
                            let _ = watcher.watch(&codex_archived, RecursiveMode::Recursive);
                        }
                        let codex_sqlite = codex_root.join("sqlite");
                        if codex_sqlite.exists() {
                            let _ = watcher.watch(&codex_sqlite, RecursiveMode::NonRecursive);
                        }
                        if codex_root.exists() {
                            let _ = watcher.watch(&codex_root, RecursiveMode::NonRecursive);
                        }
                        // Antigravity allowlisted paths only (never worktrees/, daemon/, crashes/, cache/!).
                        let ag_convs = ag_root.join("conversations");
                        if ag_convs.exists() {
                            let _ = watcher.watch(&ag_convs, RecursiveMode::NonRecursive);
                        }
                        let ag_brain = ag_root.join("brain");
                        if ag_brain.exists() {
                            let _ = watcher.watch(&ag_brain, RecursiveMode::Recursive);
                        }
                        if ag_root.exists() {
                            let _ = watcher.watch(&ag_root, RecursiveMode::NonRecursive);
                        }
                        // Keep thread parked without consuming CPU.
                        loop {
                            std::thread::park();
                        }
                    }
                });
        }

        // 4. Adaptive coalescing debounce & lazy checkpoint loop.
        let eng = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            let mut last_poll = Instant::now();
            let mut last_cleanup = Instant::now();
            loop {
                tokio::select! {
                    Some(reason) = sync_rx.recv() => {
                        match reason {
                            SyncReason::FileChanged => {
                                let mut st = eng.state.write().await;
                                let now = Instant::now();
                                st.last_change = Some(now);
                                if st.dirty_since.is_none() {
                                    st.dirty_since = Some(now);
                                }
                            }
                            SyncReason::Manual => {
                                eng.run_sync_cycle(true, true).await;
                            }
                            SyncReason::ForceCloudCheckpoint => {
                                eng.run_sync_cycle(false, true).await;
                            }
                            SyncReason::PollCloud => {
                                eng.poll_cloud_and_hub().await;
                                last_poll = Instant::now();
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        let (should_flush, force_cloud, should_poll) = {
                            let st = eng.state.read().await;
                            if !st.config.active_sync_enabled || st.config.sync_mode == SyncMode::Paused {
                                (false, false, false)
                            } else {
                                let policy = DebouncePolicy::for_power(
                                    st.on_battery,
                                    st.config.keep_fast_cloud_on_battery,
                                );
                                let has_lan_peer = eng
                                    .peers
                                    .read()
                                    .await
                                    .values()
                                    .any(|p| p.paired);
                                let (quiet, max_wait) = if has_lan_peer && st.config.sync_mode != SyncMode::CloudOnly {
                                    (policy.lan_quiet, policy.lan_max_wait)
                                } else {
                                    (policy.cloud_quiet, policy.cloud_max_wait)
                                };
                                let now = Instant::now();
                                let flush = match (st.dirty_since, st.last_change) {
                                    (Some(ds), Some(lc)) => {
                                        now.duration_since(lc) >= quiet || now.duration_since(ds) >= max_wait
                                    }
                                    _ => false,
                                };
                                let lazy_cp = has_lan_peer
                                    && st.config.sync_mode == SyncMode::Auto
                                    && st.config.cloud.enabled
                                    && now.duration_since(st.last_cloud_checkpoint) >= policy.lazy_r2_checkpoint
                                    && (!st.recent_sent_packs.is_empty()
                                        || has_pending_cloud_packs(&eng.home));
                                let poll_interval = if has_lan_peer && st.config.sync_mode == SyncMode::Auto {
                                    // Pause aggressive R2 polling while peers are live on Wi-Fi!
                                    Duration::from_secs(300)
                                } else if st.dirty_since.is_some() {
                                    policy.cloud_poll_active
                                } else {
                                    policy.cloud_poll_idle
                                };
                                let do_poll = (st.config.cloud.enabled || st.config.lan_hub_dir.is_some())
                                    && st.config.sync_mode != SyncMode::Paused
                                    && now.duration_since(last_poll) >= poll_interval;
                                (flush, lazy_cp, do_poll)
                            }
                        };
                        if should_flush || force_cloud {
                            eng.run_sync_cycle(false, force_cloud).await;
                        }
                        if should_poll {
                            eng.poll_cloud_and_hub().await;
                            last_poll = Instant::now();
                        }
                        if last_cleanup.elapsed() >= Duration::from_secs(3600) {
                            last_cleanup = Instant::now();
                            let on_batt = eng.state.read().await.on_battery;
                            if !on_batt {
                                let cat = eng.catalog.lock().unwrap();
                                let _ = cleanup_stale_pending_cloud(
                                    &eng.home,
                                    &cat,
                                    false,
                                    Duration::from_secs(STALE_PENDING_CLOUD_SECS),
                                );
                            }
                        }
                    }
                }
            }
        });

        // 5. Fast GitHub Releases auto-updater (ETag 304 checks + SHA-256 verified silent installs).
        if let Some(mut update_rx) = self.update_rx.lock().unwrap().take() {
            let eng = Arc::clone(self);
            tokio::spawn(async move {
                let client = UpdateClient::new(APP_VERSION);
                // Fast first check 3s after launch so startup stays instantaneous.
                tokio::time::sleep(Duration::from_secs(3)).await;
                eng.run_update_check(&client, false).await;

                let mut last_check = Instant::now();
                let mut tick = tokio::time::interval(Duration::from_secs(30));
                loop {
                    tokio::select! {
                        Some(trig) = update_rx.recv() => {
                            match trig {
                                UpdateTrigger::Check { manual } => {
                                    eng.run_update_check(&client, manual).await;
                                    last_check = Instant::now();
                                }
                                UpdateTrigger::InstallNow => {
                                    eng.run_update_install(&client, false).await;
                                }
                            }
                        }
                        _ = tick.tick() => {
                            let (enabled, on_batt) = {
                                let st = eng.state.read().await;
                                (st.config.auto_update_enabled, st.on_battery)
                            };
                            if !enabled {
                                continue;
                            }
                            // ETag 304 checks don't burn GitHub's core rate limit -> fast 2 min AC checks.
                            let interval = if on_batt {
                                Duration::from_secs(600)
                            } else {
                                Duration::from_secs(120)
                            };
                            if last_check.elapsed() >= interval {
                                eng.run_update_check(&client, false).await;
                                last_check = Instant::now();
                            }
                        }
                    }
                }
            });
        }
    }

    async fn run_update_check(&self, client: &UpdateClient, manual: bool) {
        let etag = {
            let mut st = self.state.write().await;
            if st.update_in_progress {
                return;
            }
            st.update_in_progress = true;
            st.update_status.state = UpdateState::Checking;
            st.update_status.message = Some("Checking GitHub Releases…".into());
            // Always bypass cached ETag on manual click so the user gets a fresh answer.
            if manual { None } else { st.update_etag.clone() }
        };
        self.notify_ui();

        let res = client.check_latest(etag.as_deref()).await;
        let now = Utc::now();
        let mut should_auto_install = false;
        let mut new_release: Option<ReleaseInfo> = None;

        {
            let mut st = self.state.write().await;
            st.update_status.last_checked_at = Some(now);
            match res {
                Ok(UpdateCheckOutcome::NotModified) => {
                    if let Some(rel) = st.available_release.clone() {
                        let ver = rel.version.clone();
                        let previously_failed = self
                            .catalog
                            .lock()
                            .unwrap()
                            .get_kv(FAILED_UPDATE_VERSION_KV)
                            .ok()
                            .flatten()
                            .as_deref()
                            == Some(ver.as_str());
                        st.update_status.state = UpdateState::Available;
                        st.update_status.available_version = Some(ver.clone());
                        st.update_status.release_url = Some(rel.html_url.clone());
                        st.update_status.message = Some(format!("Update v{ver} available"));
                        if st.config.auto_update_enabled
                            && self.can_auto_install
                            && !st.syncing
                            && (!previously_failed || manual)
                        {
                            should_auto_install = true;
                        }
                        new_release = Some(rel);
                    } else {
                        st.update_status.state = UpdateState::UpToDate;
                        st.update_status.message = Some(format!("Up to date (v{APP_VERSION})"));
                    }
                }
                Ok(UpdateCheckOutcome::UpToDate { etag }) => {
                    if let Some(t) = etag {
                        st.update_etag = Some(t);
                    }
                    st.available_release = None;
                    st.update_status.state = UpdateState::UpToDate;
                    st.update_status.available_version = None;
                    st.update_status.release_url = None;
                    st.update_status.message = Some(format!("Up to date (v{APP_VERSION})"));
                }
                Ok(UpdateCheckOutcome::Available { release, etag }) => {
                    if let Some(t) = etag {
                        st.update_etag = Some(t);
                    }
                    let ver = release.version.clone();
                    let url = release.html_url.clone();
                    let previously_failed = self
                        .catalog
                        .lock()
                        .unwrap()
                        .get_kv(FAILED_UPDATE_VERSION_KV)
                        .ok()
                        .flatten()
                        .as_deref()
                        == Some(ver.as_str());
                    st.available_release = Some(release.clone());
                    st.update_status.state = UpdateState::Available;
                    st.update_status.available_version = Some(ver.clone());
                    st.update_status.release_url = Some(url);
                    st.update_status.message = Some(if self.can_auto_install {
                        format!("Update v{ver} ready")
                    } else {
                        format!("Update v{ver} available (click Update Now)")
                    });
                    if st.config.auto_update_enabled
                        && self.can_auto_install
                        && !st.syncing
                        && (!previously_failed || manual)
                    {
                        should_auto_install = true;
                    }
                    new_release = Some(release);
                }
                Err(e) => {
                    st.update_status.state = UpdateState::Error;
                    st.update_status.message = Some(e);
                }
            }
            st.update_in_progress = false;
        }
        self.notify_ui();

        if should_auto_install && new_release.is_some() {
            self.run_update_install(client, true).await;
        }
    }

    async fn run_update_install(&self, client: &UpdateClient, is_auto: bool) {
        let release = {
            let mut st = self.state.write().await;
            if st.update_in_progress {
                return;
            }
            let Some(rel) = st.available_release.clone() else {
                return;
            };
            if is_auto && st.syncing {
                st.update_status.message =
                    Some(format!("Update v{} waiting for active sync to finish…", rel.version));
                return;
            }
            st.update_in_progress = true;
            st.update_status.state = UpdateState::Downloading;
            st.update_status.message = Some(format!(
                "Downloading v{} & verifying SHA-256…",
                rel.version
            ));
            rel
        };
        self.notify_ui();

        let cache_dir = self.home.join("updates");
        match client.download_verified_installer(&release, &cache_dir).await {
            Ok(installer_path) => {
                let install_dir = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(PathBuf::from))
                    .unwrap_or_else(|| PathBuf::from("."));
                let silent = self.can_auto_install;
                let reopen_ui = is_ui_currently_open();
                let log_path = self.home.join("update.log");

                {
                    let mut st = self.state.write().await;
                    st.update_status.state = UpdateState::Installing;
                    st.update_status.message = Some(if silent {
                        format!("Installing v{} silently and restarting…", release.version)
                    } else {
                        format!("Launched v{} installer wizard…", release.version)
                    });
                }
                self.notify_ui();

                if let Err(e) = spawn_installer_update(
                    &installer_path,
                    &install_dir,
                    silent,
                    reopen_ui,
                    &log_path,
                ) {
                    let _ = self
                        .catalog
                        .lock()
                        .unwrap()
                        .set_kv(FAILED_UPDATE_VERSION_KV, &release.version);
                    let mut st = self.state.write().await;
                    st.update_status.state = UpdateState::Error;
                    st.update_status.message = Some(e);
                    st.update_in_progress = false;
                    self.notify_ui();
                    return;
                }

                tracing::info!(
                    version = %release.version,
                    silent,
                    reopen_ui,
                    "Verified update installer launched — shutting down daemon cleanly"
                );
                // Clear any previous failure marker once we successfully hand off to the installer.
                let _ = self
                    .catalog
                    .lock()
                    .unwrap()
                    .set_kv(FAILED_UPDATE_VERSION_KV, "");
                tokio::time::sleep(Duration::from_millis(120)).await;
                if let Some(sd) = self.shutdown_handle.lock().unwrap().as_ref() {
                    sd.notify_one();
                }
            }
            Err(e) => {
                let _ = self
                    .catalog
                    .lock()
                    .unwrap()
                    .set_kv(FAILED_UPDATE_VERSION_KV, &release.version);
                let mut st = self.state.write().await;
                st.update_status.state = UpdateState::Error;
                st.update_status.message = Some(e);
                st.update_in_progress = false;
                self.notify_ui();
            }
        }
    }

    fn build_s3_client(&self, cfg: &Config) -> Option<S3MailboxClient> {
        if !cfg.cloud.enabled {
            return None;
        }
        let secret = load_cloud_secret(&self.home_key_id()).ok().flatten()?;
        S3MailboxClient::new(&cfg.cloud, secret).ok()
    }

    async fn run_sync_cycle(&self, manual: bool, force_cloud_checkpoint: bool) {
        let (cfg, vault_key, claude_ok, codex_ok, ag_ok) = {
            let mut st = self.state.write().await;
            if !manual && (!st.config.active_sync_enabled || st.config.sync_mode == SyncMode::Paused)
            {
                return;
            }
            if st.syncing {
                return;
            }
            st.syncing = true;
            st.dirty_since = None;
            (
                st.config.clone(),
                Arc::clone(&st.vault_key),
                st.claude_schema.compatible,
                st.codex_schema.compatible,
                st.antigravity_schema.compatible,
            )
        };
        self.notify_ui();

        let result: Result<String, String> = async {
            let run_claude = claude_ok && cfg.enable_claude_code;
            let run_codex = codex_ok && cfg.enable_codex;
            let run_ag = ag_ok && cfg.enable_antigravity;
            if !run_claude && !run_codex && !run_ag {
                return Ok("No writable adapters active".into());
            }

            // Decide route FIRST so offline/unpaired idle ticks read 0 bytes and spawn 0 git processes!
            let lan_peers: Vec<DiscoveredPeer> = self
                .peers
                .read()
                .await
                .values()
                .filter(|p| p.paired)
                .cloned()
                .collect();
            let usage = {
                let cat = self.catalog.lock().unwrap();
                cat.get_r2_usage(
                    cfg.cloud.class_a_monthly_cap,
                    cfg.cloud.class_b_monthly_cap,
                    cfg.cloud.storage_cap_bytes,
                )
                .map_err(|e| e.to_string())?
            };
            let hub = cfg.lan_hub_dir.clone().map(LocalHubMailbox::new);
            let s3 = self.build_s3_client(&cfg);

            let route = choose_route(
                cfg.sync_mode,
                !lan_peers.is_empty(),
                hub.is_some(),
                s3.is_some(),
                usage.circuit_breaker_tripped,
                force_cloud_checkpoint,
            );
            if matches!(route, RouteDecision::Paused) {
                return Ok("Paused".into());
            }
            if matches!(route, RouteDecision::WaitOffline) {
                return Ok(route_label(route, false));
            }

            let home_for_export = self.home.clone();
            let claude_for_export = Arc::clone(&self.claude);
            let codex_for_export = Arc::clone(&self.codex);
            let ag_for_export = Arc::clone(&self.antigravity);
            let (deltas, export_errors, succeeded_any) = tokio::task::spawn_blocking(move || {
                let mut deltas = Vec::new();
                let mut export_errors = Vec::new();
                let mut succeeded_any = false;
                let cat = Catalog::open(&home_for_export).map_err(|e| e.to_string())?;
                if run_claude {
                    match claude_for_export.export_deltas(&cat) {
                        Ok(d) => {
                            succeeded_any = true;
                            deltas.extend(d);
                        }
                        Err(e) => {
                            tracing::warn!("Claude export failed: {e}");
                            export_errors.push(format!("Claude: {e}"));
                        }
                    }
                }
                if run_codex {
                    match codex_for_export.export_deltas(&cat) {
                        Ok(d) => {
                            succeeded_any = true;
                            deltas.extend(d);
                        }
                        Err(e) => {
                            tracing::warn!("Codex export failed: {e}");
                            export_errors.push(format!("Codex: {e}"));
                        }
                    }
                }
                if run_ag {
                    match ag_for_export.export_deltas(&cat) {
                        Ok(d) => {
                            succeeded_any = true;
                            deltas.extend(d);
                        }
                        Err(e) => {
                            tracing::warn!("Antigravity export failed: {e}");
                            export_errors.push(format!("Antigravity: {e}"));
                        }
                    }
                }
                Ok::<_, String>((deltas, export_errors, succeeded_any))
            })
            .await
            .map_err(|e| format!("Delta export task failed: {e}"))??;
            if !succeeded_any && !export_errors.is_empty() {
                return Err(export_errors.join("; "));
            }

            if deltas.is_empty() && !force_cloud_checkpoint {
                return Ok(route_label(route, !lan_peers.is_empty()));
            }
            if deltas.is_empty() && force_cloud_checkpoint {
                self.state.write().await.last_cloud_checkpoint = Instant::now();
                if let Some(client) = &s3 {
                    if !usage.circuit_breaker_tripped && has_pending_cloud_packs(&self.home) {
                        let count = self
                            .flush_pending_cloud_packs(client, &cfg, &vault_key)
                            .await?;
                        let on_batt = self.state.read().await.on_battery;
                        if !on_batt {
                            let cat = self.catalog.lock().unwrap();
                            let _ = cleanup_stale_pending_cloud(
                                &self.home,
                                &cat,
                                false,
                                Duration::from_secs(STALE_PENDING_CLOUD_SECS),
                            );
                        }
                        return Ok(format!("Cloud R2 (checkpointed {count} pack(s))"));
                    }
                }
                return Ok(route_label(route, !lan_peers.is_empty()));
            }

            // Capture lightweight offset updates (including sqlrow:// rows!) and MOVE deltas.
            let raw_batch_bytes: usize = deltas.iter().map(|e| e.payload.len()).sum();
            let entry_count = deltas.len();
            let offset_updates: Vec<(AgentKind, String, u64, String)> = deltas
                .iter()
                .map(|e| (e.agent, e.rel_path.clone(), e.total_size, e.full_blake3.clone()))
                .collect();

            let seq = {
                let cat = self.catalog.lock().unwrap();
                cat.next_seq().map_err(|e| e.to_string())?
            };
            let pack = PackBundle {
                pack_id: Uuid::new_v4().to_string(),
                device_id: cfg.device_id.clone(),
                device_name: cfg.device_name.clone(),
                seq,
                created_at: Utc::now(),
                entries: deltas,
            };
            let key_for_seal = Arc::clone(&vault_key);
            let (pack_hash, sealed_pack) = tokio::task::spawn_blocking(move || {
                seal_pack_portable(&key_for_seal, &pack).map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| format!("Pack compression task failed: {e}"))??;

            let mut delivered_route = route_label(route, !lan_peers.is_empty());
            match route {
                RouteDecision::DirectLanOnly => {
                    let mut ok_any = false;
                    for peer in &lan_peers {
                        match send_pack_lan(
                            peer.addr,
                            &vault_key,
                            &cfg.device_id,
                            &pack_hash,
                            &sealed_pack,
                        )
                        .await
                        {
                            Ok(()) => ok_any = true,
                            Err(e) => tracing::warn!("LAN push to {} failed: {e}", peer.device_name),
                        }
                    }
                    if ok_any && cfg.sync_mode == SyncMode::Auto && cfg.cloud.enabled {
                        if let Err(e) = save_pending_cloud_pack(
                            &self.home,
                            &pack_hash,
                            &sealed_pack,
                            MAX_PENDING_CLOUD_BYTES,
                        ) {
                            tracing::warn!("Could not persist pending_cloud pack {pack_hash}: {e}");
                        }
                    }
                    if !ok_any {
                        if let Some(client) = &s3 {
                            self.upload_pack_to_s3(client, &cfg, &vault_key, seq, &pack_hash, &sealed_pack)
                                .await?;
                            delivered_route = "Cloud R2 (LAN fallback)".into();
                        } else if let Some(h) = &hub {
                            self.upload_pack_to_hub(h, &cfg, &vault_key, seq, &pack_hash, &sealed_pack)?;
                            delivered_route = "Local Hub (LAN fallback)".into();
                        } else {
                            return Err("Direct Wi-Fi push failed and no R2/Hub fallback configured".into());
                        }
                    }
                }
                RouteDecision::LanHubOnly => {
                    if let Some(h) = &hub {
                        self.upload_pack_to_hub(h, &cfg, &vault_key, seq, &pack_hash, &sealed_pack)?;
                    }
                }
                RouteDecision::CloudR2Only => {
                    if let Some(client) = &s3 {
                        self.upload_pack_to_s3(client, &cfg, &vault_key, seq, &pack_hash, &sealed_pack)
                            .await?;
                        if force_cloud_checkpoint && has_pending_cloud_packs(&self.home) {
                            let _ = self
                                .flush_pending_cloud_packs(client, &cfg, &vault_key)
                                .await;
                        }
                        self.state.write().await.last_cloud_checkpoint = Instant::now();
                    }
                }
                RouteDecision::WaitOffline => {
                    return Err("Waiting offline (no Wi-Fi peer, hub, or active R2 bucket)".into());
                }
                RouteDecision::Paused => return Ok("Paused".into()),
            }

            // Record exported offsets only after pack delivery succeeds!
            {
                let cat = self.catalog.lock().unwrap();
                for (agent, rel_path, total_size, full_blake3) in &offset_updates {
                    let _ = cat.set_file_offset(
                        *agent,
                        rel_path,
                        *total_size,
                        full_blake3,
                        *total_size,
                    );
                }
            }
            {
                let mut st = self.state.write().await;
                st.recent_sent_packs.push(pack_hash);
                if st.recent_sent_packs.len() > 20 {
                    st.recent_sent_packs.remove(0);
                }
                // If this batch hit either the size or entry-count cap, schedule the next batch smoothly!
                if raw_batch_bytes >= 12 * 1024 * 1024 || entry_count >= 48 {
                    let now = Instant::now();
                    st.dirty_since = Some(now);
                    st.last_change = Some(now);
                }
            }
            Ok(delivered_route)
        }
        .await;

        {
            let mut st = self.state.write().await;
            st.syncing = false;
            match result {
                Ok(route_desc) => {
                    st.active_route = route_desc;
                    st.last_sync_at = Some(Utc::now());
                    st.last_error = None;
                }
                Err(e) => {
                    st.last_error = Some(e);
                }
            }
        }
        self.notify_ui();
    }

    async fn upload_pack_to_s3(
        &self,
        client: &S3MailboxClient,
        cfg: &Config,
        vault_key: &VaultKey,
        seq: u64,
        pack_hash: &str,
        sealed_pack: &[u8],
    ) -> Result<(), String> {
        client
            .put_object(&format!("packs/{pack_hash}.enc"), sealed_pack)
            .await
            .map_err(|e| e.to_string())?;
        let mut recent = self.state.read().await.recent_sent_packs.clone();
        recent.push(pack_hash.to_string());
        if recent.len() > 20 {
            recent = recent.split_off(recent.len() - 20);
        }
        let head = DeviceHead {
            device_id: cfg.device_id.clone(),
            device_name: cfg.device_name.clone(),
            seq,
            latest_pack_hash: pack_hash.to_string(),
            recent_packs: recent,
            updated_at: Utc::now(),
        };
        let sealed_head = seal_head(vault_key, &head).map_err(|e| e.to_string())?;
        client
            .put_object(&format!("heads/{}.enc", cfg.device_id), &sealed_head)
            .await
            .map_err(|e| e.to_string())?;
        {
            let cat = self.catalog.lock().unwrap();
            let _ = cat.record_r2_ops(2, 0, sealed_pack.len() as i64);
            mark_cloud_pack_uploaded(&cat, pack_hash);
        }
        remove_pending_cloud_pack(&self.home, pack_hash);
        Ok(())
    }

    async fn flush_pending_cloud_packs(
        &self,
        client: &S3MailboxClient,
        cfg: &Config,
        vault_key: &VaultKey,
    ) -> Result<usize, String> {
        let pending = list_pending_cloud_packs(&self.home);
        if pending.is_empty() {
            return Ok(0);
        }
        let already_uploaded = {
            let cat = self.catalog.lock().unwrap();
            uploaded_cloud_packs(&cat)
        };
        let mut uploaded: Vec<(String, PathBuf, usize)> = Vec::new();
        let mut total_bytes: i64 = 0;

        for (pack_hash, path, _, _) in pending {
            if already_uploaded.contains(&pack_hash) {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            let bytes = match std::fs::read(&path) {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!("Skipping unreadable pending_cloud pack {pack_hash}: {e}");
                    continue;
                }
            };
            client
                .put_object(&format!("packs/{pack_hash}.enc"), &bytes)
                .await
                .map_err(|e| e.to_string())?;
            total_bytes += bytes.len() as i64;
            uploaded.push((pack_hash, path, bytes.len()));
        }

        if uploaded.is_empty() {
            return Ok(0);
        }

        let seq = {
            let cat = self.catalog.lock().unwrap();
            cat.next_seq().map_err(|e| e.to_string())?
        };
        let mut recent = self.state.read().await.recent_sent_packs.clone();
        for (h, _, _) in &uploaded {
            if !recent.iter().any(|r| r == h) {
                recent.push(h.clone());
            }
        }
        if recent.len() > 20 {
            recent = recent.split_off(recent.len() - 20);
        }
        let latest_pack_hash = uploaded.last().map(|(h, _, _)| h.clone()).unwrap_or_default();
        let head = DeviceHead {
            device_id: cfg.device_id.clone(),
            device_name: cfg.device_name.clone(),
            seq,
            latest_pack_hash,
            recent_packs: recent,
            updated_at: Utc::now(),
        };
        let sealed_head = seal_head(vault_key, &head).map_err(|e| e.to_string())?;
        client
            .put_object(&format!("heads/{}.enc", cfg.device_id), &sealed_head)
            .await
            .map_err(|e| e.to_string())?;

        // Delete persisted packs only after confirmed R2 PUT for both packs and head pointer!
        let count = uploaded.len();
        {
            let cat = self.catalog.lock().unwrap();
            let _ = cat.record_r2_ops((count + 1) as u64, 0, total_bytes);
            for (pack_hash, path, _) in uploaded {
                mark_cloud_pack_uploaded(&cat, &pack_hash);
                let _ = std::fs::remove_file(&path);
            }
        }
        Ok(count)
    }

    fn upload_pack_to_hub(
        &self,
        hub: &LocalHubMailbox,
        cfg: &Config,
        vault_key: &VaultKey,
        seq: u64,
        pack_hash: &str,
        sealed_pack: &[u8],
    ) -> Result<(), String> {
        hub.put_pack(pack_hash, sealed_pack)
            .map_err(|e| e.to_string())?;
        let head = DeviceHead {
            device_id: cfg.device_id.clone(),
            device_name: cfg.device_name.clone(),
            seq,
            latest_pack_hash: pack_hash.to_string(),
            recent_packs: vec![pack_hash.to_string()],
            updated_at: Utc::now(),
        };
        let sealed_head = seal_head(vault_key, &head).map_err(|e| e.to_string())?;
        hub.put_head(&cfg.device_id, &sealed_head)
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn poll_cloud_and_hub(&self) {
        let (cfg, vault_key, mut known_peers) = {
            let st = self.state.read().await;
            if !st.config.active_sync_enabled || st.config.sync_mode == SyncMode::Paused {
                return;
            }
            (
                st.config.clone(),
                Arc::clone(&st.vault_key),
                st.known_cloud_peers.clone(),
            )
        };

        // 1. Check optional local hub mailbox (pure Wi-Fi / zero internet).
        if let Some(hub_dir) = &cfg.lan_hub_dir {
            let hub = LocalHubMailbox::new(hub_dir.clone());
            if let Ok(heads) = hub.list_other_heads(&cfg.device_id) {
                for (peer_id, sealed_head) in heads {
                    if let Ok(head) = open_head(&vault_key, &peer_id, &sealed_head) {
                        for pack_hash in head.recent_packs {
                            if self.state.read().await.seen_packs.contains_key(&pack_hash) {
                                continue;
                            }
                            if let Ok(Some(sealed_pack)) = hub.get_pack(&pack_hash) {
                                self.ingest_sealed_pack(&peer_id, &pack_hash, &sealed_pack, "Local Hub")
                                    .await;
                            }
                        }
                    }
                }
            }
        }

        // 2. Check optional Cloudflare R2 mailbox using ETag `If-None-Match` (0 Class A ops!).
        if cfg.sync_mode == SyncMode::LanOnly {
            return;
        }
        let Some(s3) = self.build_s3_client(&cfg) else {
            return;
        };
        if known_peers.is_empty() {
            if let Ok(found) = s3.list_head_device_ids().await {
                {
                    let cat = self.catalog.lock().unwrap();
                    let _ = cat.record_r2_ops(1, 0, 0);
                }
                known_peers = found
                    .into_iter()
                    .filter(|id| id != &cfg.device_id)
                    .collect();
                self.state.write().await.known_cloud_peers = known_peers.clone();
            }
        }
        for peer_id in known_peers {
            let known_etag = self.state.read().await.peer_head_etags.get(&peer_id).cloned();
            match s3
                .get_object_if_changed(&format!("heads/{peer_id}.enc"), known_etag.as_deref())
                .await
            {
                Ok(GetObjectResult::NotModified) | Ok(GetObjectResult::NotFound) => {
                    let cat = self.catalog.lock().unwrap();
                    let _ = cat.record_r2_ops(0, 1, 0);
                }
                Ok(GetObjectResult::Found { bytes, etag }) => {
                    {
                        let cat = self.catalog.lock().unwrap();
                        let _ = cat.record_r2_ops(0, 1, 0);
                    }
                    if let Some(et) = etag {
                        self.state.write().await.peer_head_etags.insert(peer_id.clone(), et);
                    }
                    if let Ok(head) = open_head(&vault_key, &peer_id, &bytes) {
                        for pack_hash in head.recent_packs {
                            if self.state.read().await.seen_packs.contains_key(&pack_hash) {
                                continue;
                            }
                            if let Ok(GetObjectResult::Found { bytes: pack_bytes, .. }) = s3
                                .get_object_if_changed(&format!("packs/{pack_hash}.enc"), None)
                                .await
                            {
                                {
                                    let cat = self.catalog.lock().unwrap();
                                    let _ = cat.record_r2_ops(0, 1, 0);
                                }
                                self.ingest_sealed_pack(&peer_id, &pack_hash, &pack_bytes, "Cloud R2")
                                    .await;
                            }
                        }
                    }
                }
                Err(e) => {
                    tracing::debug!("R2 head check failed for {peer_id}: {e}");
                }
            }
        }
    }

    async fn ingest_sealed_pack(
        &self,
        sender_id: &str,
        pack_hash: &str,
        sealed: &[u8],
        via: &str,
    ) {
        let (vault_key, cfg, claude_ok, codex_ok, ag_ok) = {
            let st = self.state.read().await;
            (
                Arc::clone(&st.vault_key),
                st.config.clone(),
                st.claude_schema.compatible,
                st.codex_schema.compatible,
                st.antigravity_schema.compatible,
            )
        };
        let key_for_open = Arc::clone(&vault_key);
        let sealed_owned = sealed.to_vec();
        let hash_owned = pack_hash.to_string();
        let open_res = tokio::task::spawn_blocking(move || {
            open_pack_portable(&key_for_open, &sealed_owned, Some(&hash_owned))
        })
        .await;
        let Ok(Ok(pack)) = open_res else {
            tracing::warn!("Rejected invalid/tampered pack {pack_hash} via {via}");
            return;
        };
        {
            let mut st = self.state.write().await;
            st.seen_packs.insert(pack_hash.to_string(), Instant::now());
            st.active_route = format!("Received via {via}");
            st.last_sync_at = Some(Utc::now());
        }
        // Process one entry at a time so `catalog.lock()` is released between items and IPC stays instant!
        for entry in &pack.entries {
            let res = {
                let cat = self.catalog.lock().unwrap();
                match entry.agent {
                    AgentKind::ClaudeCode => {
                        if !cfg.enable_claude_code || !claude_ok {
                            continue;
                        }
                        self.claude
                            .import_entry(entry, sender_id, &cat, &self.rollback, false)
                    }
                    AgentKind::Codex => {
                        if !cfg.enable_codex || !codex_ok {
                            continue;
                        }
                        self.codex
                            .import_entry(entry, sender_id, &cat, &self.rollback, false)
                    }
                    AgentKind::Antigravity => {
                        if !cfg.enable_antigravity || !ag_ok {
                            continue;
                        }
                        self.antigravity
                            .import_entry(entry, sender_id, &cat, &self.rollback, false)
                    }
                }
            };
            match res {
                Ok(ImportOutcome::Queued { reason }) => {
                    if let Ok(raw) = serde_json::to_vec(entry) {
                        let rec = PendingImportRecord {
                            id: Uuid::new_v4().to_string(),
                            agent: entry.agent,
                            session_id: entry.session_id.clone(),
                            target_path: entry.rel_path.clone(),
                            pack_hash: pack_hash.to_string(),
                            reason,
                            created_at: Utc::now(),
                        };
                        let cat = self.catalog.lock().unwrap();
                        let _ = cat.queue_pending_import(&rec, &raw);
                    }
                }
                Ok(ImportOutcome::Applied { .. })
                | Ok(ImportOutcome::Forked { .. })
                | Ok(ImportOutcome::SkippedNoOp) => {}
                Err(e) => tracing::warn!(
                    "Import failed for {} ({}): {e}",
                    entry.session_id,
                    entry.agent.as_str()
                ),
            }
            tokio::task::yield_now().await;
        }
        self.notify_ui();
    }

    pub async fn apply_pending_imports(&self) -> Result<usize, String> {
        // Load metadata ONLY first, then fetch/apply/drop ONE payload blob at a time (tiny peak RAM!).
        let records = {
            let cat = self.catalog.lock().unwrap();
            cat.list_pending_import_metadata().map_err(|e| e.to_string())?
        };
        let mut applied = 0usize;
        for rec in records {
            let payload_opt = {
                let cat = self.catalog.lock().unwrap();
                cat.get_pending_import_payload(&rec.id)
                    .map_err(|e| e.to_string())?
            };
            let Some(payload) = payload_opt else {
                continue;
            };
            let Ok(entry) = serde_json::from_slice::<chatsync_core::PackEntry>(&payload) else {
                continue;
            };
            drop(payload);
            let res = {
                let cat = self.catalog.lock().unwrap();
                match entry.agent {
                    AgentKind::ClaudeCode => self
                        .claude
                        .import_entry(&entry, "pending", &cat, &self.rollback, true),
                    AgentKind::Codex => self
                        .codex
                        .import_entry(&entry, "pending", &cat, &self.rollback, true),
                    AgentKind::Antigravity => self
                        .antigravity
                        .import_entry(&entry, "pending", &cat, &self.rollback, true),
                }
            };
            match res {
                Ok(ImportOutcome::Applied { .. })
                | Ok(ImportOutcome::Forked { .. })
                | Ok(ImportOutcome::SkippedNoOp) => {
                    let cat = self.catalog.lock().unwrap();
                    let _ = cat.delete_pending_import(&rec.id);
                    applied += 1;
                }
                Ok(ImportOutcome::Queued { .. }) => {}
                Err(e) => tracing::warn!("Pending apply error ({}): {e}", entry.agent.as_str()),
            }
            tokio::task::yield_now().await;
        }
        self.notify_ui();
        Ok(applied)
    }

    pub async fn build_snapshot(&self) -> DaemonSnapshot {
        let st = self.state.read().await;
        let peers_raw = self.peers.read().await;
        let mut peers: Vec<PeerInfo> = peers_raw
            .values()
            .map(|p| PeerInfo {
                device_id: p.device_id.clone(),
                device_name: p.device_name.clone(),
                addr: p.addr.to_string(),
                on_lan: true,
                last_seen: p.last_seen,
                paired: p.paired,
                vault_fingerprint: p.vault_fingerprint.clone(),
            })
            .collect();
        peers.sort_by(|a, b| {
            b.paired
                .cmp(&a.paired)
                .then_with(|| a.device_name.to_lowercase().cmp(&b.device_name.to_lowercase()))
        });

        let (r2_usage, pending_imports, conflicts, path_mappings) = {
            let cat = self.catalog.lock().unwrap();
            let u = cat
                .get_r2_usage(
                    st.config.cloud.class_a_monthly_cap,
                    st.config.cloud.class_b_monthly_cap,
                    st.config.cloud.storage_cap_bytes,
                )
                .unwrap_or_default();
            let p = cat.list_pending_import_metadata().unwrap_or_default();
            let c = cat.list_unresolved_conflicts().unwrap_or_default();
            let m = cat.list_path_mappings().unwrap_or_default();
            (u, p, c, m)
        };

        let claude_retention = self.claude.retention_days();
        let claude_warning = match claude_retention {
            None => Some("Default 30-day cleanup active — raise cleanupPeriodDays to keep chats longer.".into()),
            Some(d) if d < 90 => Some(format!("cleanupPeriodDays is {d} days — consider raising to 365.")),
            _ => None,
        };

        let last_ago = st.last_sync_at.map(format_ago);
        let pending_claude = pending_imports
            .iter()
            .filter(|p| p.agent == AgentKind::ClaudeCode)
            .count();
        let pending_codex = pending_imports
            .iter()
            .filter(|p| p.agent == AgentKind::Codex)
            .count();
        let pending_ag = pending_imports
            .iter()
            .filter(|p| p.agent == AgentKind::Antigravity)
            .count();
        let agent_status_label = |schema: &SchemaCheckResult, enabled: bool, pending: usize| {
            if !schema.detected {
                "Not detected".into()
            } else if !schema.compatible {
                "Paused (schema)".into()
            } else if pending > 0 {
                format!("{pending} pending")
            } else if !enabled {
                "Off (safe default)".into()
            } else if st.config.active_sync_enabled {
                "Active".into()
            } else {
                "Inspect mode".into()
            }
        };
        let agents = vec![
            AgentStatus {
                agent: AgentKind::ClaudeCode,
                status: agent_status_label(
                    &st.claude_schema,
                    st.config.enable_claude_code,
                    pending_claude,
                ),
                detail: st.claude_schema.summary.clone(),
                last_sync_ago: last_ago.clone(),
                pending_imports: pending_claude,
                warning: claude_warning.clone(),
                schema_ok: st.claude_schema.compatible,
                write_enabled: st.claude_schema.compatible
                    && st.config.active_sync_enabled
                    && st.config.enable_claude_code,
            },
            AgentStatus {
                agent: AgentKind::Codex,
                status: agent_status_label(&st.codex_schema, st.config.enable_codex, pending_codex),
                detail: st.codex_schema.summary.clone(),
                last_sync_ago: if st.config.enable_codex {
                    last_ago.clone()
                } else {
                    None
                },
                pending_imports: pending_codex,
                warning: None,
                schema_ok: st.codex_schema.compatible,
                write_enabled: st.codex_schema.compatible
                    && st.config.active_sync_enabled
                    && st.config.enable_codex,
            },
            AgentStatus {
                agent: AgentKind::Antigravity,
                status: agent_status_label(
                    &st.antigravity_schema,
                    st.config.enable_antigravity,
                    pending_ag,
                ),
                detail: st.antigravity_schema.summary.clone(),
                last_sync_ago: if st.config.enable_antigravity {
                    last_ago.clone()
                } else {
                    None
                },
                pending_imports: pending_ag,
                warning: None,
                schema_ok: st.antigravity_schema.compatible,
                write_enabled: st.antigravity_schema.compatible
                    && st.config.active_sync_enabled
                    && st.config.enable_antigravity,
            },
        ];

        let mut workarounds = Vec::new();
        if !st.config.active_sync_enabled {
            workarounds.push(WorkaroundCard {
                severity: "info".into(),
                title: "Running in safe Inspect Mode".into(),
                explanation: "chatsync will not upload or modify any agent chats until you turn Active Sync ON.".into(),
                workaround: "Pair a second PC or configure free-tier R2, then toggle 'Enable Active Sync' in the Dashboard.".into(),
            });
        }
        if !pending_imports.is_empty() {
            workarounds.push(WorkaroundCard {
                severity: "warn".into(),
                title: format!("{} chat update(s) queued safely", pending_imports.len()),
                explanation: "An agent app is open, so incoming updates wait safely instead of overwriting active files/DBs.".into(),
                workaround: "Close the affected agent and click 'Apply Pending Imports' in the tray or dashboard.".into(),
            });
        }
        if !conflicts.is_empty() {
            workarounds.push(WorkaroundCard {
                severity: "warn".into(),
                title: format!("{} offline conflict fork(s) preserved", conflicts.len()),
                explanation: "Both PCs edited the same conversation while offline; zero turns were lost.".into(),
                workaround: "Review under Conflicts & Pending, then mark resolved once you pick your preferred branch.".into(),
            });
        }
        if let Some(w) = claude_warning {
            workarounds.push(WorkaroundCard {
                severity: "info".into(),
                title: "Claude Code 30-day cleanup window".into(),
                explanation: w,
                workaround: "Click 'Raise Retention to 365 Days' in the Agents tab (creates a rollback backup first).".into(),
            });
        }
        if r2_usage.circuit_breaker_tripped {
            workarounds.push(WorkaroundCard {
                severity: "error".into(),
                title: "R2 free-tier safety cap reached".into(),
                explanation: "Cloud pushes paused automatically so you never incur unexpected charges.".into(),
                workaround: "Use Wi-Fi / LAN Only mode until next month, or raise your cap in Sync Mode & R2 Setup.".into(),
            });
        }
        {
            let notices_raw = self
                .catalog
                .lock()
                .unwrap()
                .get_kv("git_mismatch_notices")
                .ok()
                .flatten();
            if let Some(raw) = notices_raw {
                if let Ok(items) = serde_json::from_str::<Vec<serde_json::Value>>(&raw) {
                    for item in items.iter().rev().take(5) {
                        if let Some(msg) = item.get("message").and_then(|v| v.as_str()) {
                            workarounds.push(WorkaroundCard {
                                severity: "warn".into(),
                                title: "Git branch/HEAD mismatch on imported chat".into(),
                                explanation: msg.to_string(),
                                workaround: "Switch branch / pull on this PC, or apply an opt-in patch via `chatsync-daemon apply-wip --cwd <repo> --patch <file>`.".into(),
                            });
                        }
                    }
                }
            }
        }

        let schema_drift = (st.config.enable_claude_code
            && st.claude_schema.detected
            && !st.claude_schema.compatible)
            || (st.config.enable_codex && st.codex_schema.detected && !st.codex_schema.compatible)
            || (st.config.enable_antigravity
                && st.antigravity_schema.detected
                && !st.antigravity_schema.compatible);
        let health = if st.last_error.is_some() || r2_usage.circuit_breaker_tripped {
            TrayHealth::Error
        } else if st.config.sync_mode == SyncMode::Paused {
            TrayHealth::Paused
        } else if st.syncing {
            TrayHealth::Syncing
        } else if !pending_imports.is_empty() || !conflicts.is_empty() || schema_drift {
            TrayHealth::ActionNeeded
        } else if peers.iter().any(|p| p.paired) && st.config.sync_mode != SyncMode::CloudOnly {
            TrayHealth::UpToDateLan
        } else if st.config.cloud.enabled {
            TrayHealth::UpToDateCloud
        } else {
            TrayHealth::Paused
        };

        let snapshot_cfg = st.config.clone();
        let update_snap = st.update_status.clone();
        let pairing_prompt = st.active_pair.as_ref().and_then(|sess| {
            if let Some(exp) = sess.prompt.expires_at {
                if Utc::now() > exp {
                    return None;
                }
            }
            Some(sess.prompt.clone())
        });
        DaemonSnapshot {
            app_version: APP_VERSION.to_string(),
            config: snapshot_cfg,
            vault_fingerprint: st.vault_key.fingerprint(),
            health,
            active_route: st.active_route.clone(),
            on_battery: st.on_battery,
            eco_qos_enabled: st.eco_qos,
            last_sync_at: st.last_sync_at,
            last_error: st.last_error.clone(),
            peers,
            agents,
            r2_usage,
            pending_imports,
            conflicts,
            path_mappings,
            workarounds,
            update: update_snap,
            pairing_prompt,
        }
    }

    pub async fn handle_command(self: &Arc<Self>, cmd: IpcCommand) -> IpcResponse {
        match cmd {
            IpcCommand::GetSnapshot => IpcResponse {
                ok: true,
                message: "ok".into(),
                snapshot: Some(self.build_snapshot().await),
                pairing_code: None,
            },
            IpcCommand::SyncNow => {
                let _ = self.sync_trigger.send(SyncReason::Manual);
                IpcResponse {
                    ok: true,
                    message: "Sync triggered".into(),
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                }
            }
            IpcCommand::SetSyncMode { mode } => {
                {
                    let mut st = self.state.write().await;
                    st.config.sync_mode = mode;
                    let _ = save_config(&self.home, &st.config);
                }
                self.notify_ui();
                IpcResponse {
                    ok: true,
                    message: format!("Mode switched to {}", mode.label()),
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                }
            }
            IpcCommand::SetActiveSync { enabled } => {
                {
                    let mut st = self.state.write().await;
                    st.config.active_sync_enabled = enabled;
                    st.active_route = if enabled {
                        "Active — watching for changes".into()
                    } else {
                        "Idle (Inspect mode)".into()
                    };
                    let _ = save_config(&self.home, &st.config);
                }
                self.notify_ui();
                IpcResponse {
                    ok: true,
                    message: if enabled {
                        "Active sync enabled".into()
                    } else {
                        "Switched to safe Inspect mode".into()
                    },
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                }
            }
            IpcCommand::SetAgentEnabled { agent, enabled } => {
                let should_trigger = {
                    let mut st = self.state.write().await;
                    match agent {
                        AgentKind::ClaudeCode => st.config.enable_claude_code = enabled,
                        AgentKind::Codex => st.config.enable_codex = enabled,
                        AgentKind::Antigravity => st.config.enable_antigravity = enabled,
                    }
                    let _ = save_config(&self.home, &st.config);
                    enabled && st.config.active_sync_enabled && st.config.sync_mode != SyncMode::Paused
                };
                if should_trigger {
                    let _ = self.sync_trigger.send(SyncReason::FileChanged);
                }
                self.notify_ui();
                IpcResponse {
                    ok: true,
                    message: format!(
                        "{} sync {}",
                        agent.display_name(),
                        if enabled { "enabled" } else { "paused" }
                    ),
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                }
            }
            IpcCommand::SetAutostart { enabled } => match set_autostart(enabled) {
                Ok(msg) => {
                    {
                        let mut st = self.state.write().await;
                        st.config.autostart_enabled = enabled;
                        let _ = save_config(&self.home, &st.config);
                    }
                    self.notify_ui();
                    IpcResponse {
                        ok: true,
                        message: msg,
                        snapshot: Some(self.build_snapshot().await),
                        pairing_code: None,
                    }
                }
                Err(msg) => IpcResponse {
                    ok: false,
                    message: msg,
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                },
            },
            IpcCommand::SetBatteryFastCloud { enabled } => {
                {
                    let mut st = self.state.write().await;
                    st.config.keep_fast_cloud_on_battery = enabled;
                    let _ = save_config(&self.home, &st.config);
                }
                self.notify_ui();
                IpcResponse {
                    ok: true,
                    message: "Battery preference saved".into(),
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                }
            }
            IpcCommand::ApplyPendingImports => match self.apply_pending_imports().await {
                Ok(n) => IpcResponse {
                    ok: true,
                    message: format!("Applied {n} pending import(s)"),
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                },
                Err(e) => IpcResponse {
                    ok: false,
                    message: e,
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                },
            },
            IpcCommand::RollbackLast => match self.rollback.restore_latest() {
                Ok(entry) => IpcResponse {
                    ok: true,
                    message: format!("Rolled back {}", entry.original_path.display()),
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                },
                Err(e) => IpcResponse {
                    ok: false,
                    message: e.to_string(),
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                },
            },
            IpcCommand::AddPathMapping {
                project_id,
                label,
                local_path,
            } => {
                let res = self.catalog.lock().unwrap().upsert_path_mapping(
                    &project_id,
                    &label,
                    &PathBuf::from(local_path),
                );
                self.notify_ui();
                IpcResponse {
                    ok: res.is_ok(),
                    message: res.err().map(|e| e.to_string()).unwrap_or_else(|| "Path mapping saved".into()),
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                }
            }
            IpcCommand::ResolveConflict { conflict_id } => {
                let res = self.catalog.lock().unwrap().resolve_conflict(&conflict_id);
                self.notify_ui();
                IpcResponse {
                    ok: res.is_ok(),
                    message: res.err().map(|e| e.to_string()).unwrap_or_else(|| "Conflict marked resolved".into()),
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                }
            }
            IpcCommand::SaveCloudConfig {
                provider,
                endpoint,
                region,
                bucket,
                access_key_id,
                secret_access_key,
                prefix,
                enabled,
            } => {
                if let Some(secret) = secret_access_key {
                    if !secret.trim().is_empty() {
                        if let Err(e) = store_cloud_secret(&self.home_key_id(), secret.trim()) {
                            return IpcResponse {
                                ok: false,
                                message: format!("Could not store secret in OS Keyring: {e}"),
                                snapshot: Some(self.build_snapshot().await),
                                pairing_code: None,
                            };
                        }
                    }
                }
                {
                    let mut st = self.state.write().await;
                    st.config.cloud.provider = provider;
                    st.config.cloud.endpoint = endpoint;
                    st.config.cloud.region = region;
                    st.config.cloud.bucket = bucket;
                    st.config.cloud.access_key_id = access_key_id;
                    st.config.cloud.prefix = prefix;
                    st.config.cloud.enabled = enabled;
                    st.known_cloud_peers.clear();
                    st.peer_head_etags.clear();
                    let _ = save_config(&self.home, &st.config);
                }
                self.notify_ui();
                IpcResponse {
                    ok: true,
                    message: "Cloud mailbox settings saved (secret stored in OS Keyring)".into(),
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                }
            }
            IpcCommand::SetLanHubDir { path } => {
                {
                    let mut st = self.state.write().await;
                    st.config.lan_hub_dir = path.filter(|s| !s.trim().is_empty()).map(PathBuf::from);
                    let _ = save_config(&self.home, &st.config);
                }
                self.notify_ui();
                IpcResponse {
                    ok: true,
                    message: "LAN hub folder updated".into(),
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                }
            }
            IpcCommand::ExportPairingCode => {
                let code = self.state.read().await.vault_key.to_pairing_code();
                IpcResponse {
                    ok: true,
                    message: "Keep this code private — paste it into your other PC to pair".into(),
                    snapshot: None,
                    pairing_code: Some(code),
                }
            }
            IpcCommand::ImportPairingCode { code } => match VaultKey::from_pairing_code(&code) {
                Ok(new_key) => {
                    if let Err(e) = save_vault_key(&self.home_key_id(), &new_key) {
                        return IpcResponse {
                            ok: false,
                            message: format!("Keyring save failed: {e}"),
                            snapshot: None,
                            pairing_code: None,
                        };
                    }
                    let new_key_arc = Arc::new(new_key);
                    *self.lan_vault_key.write().await = Arc::clone(&new_key_arc);
                    {
                        // Require fresh HMAC verification on the next beacon (<= 5s) before trusting paired=true.
                        let mut peers_guard = self.peers.write().await;
                        for p in peers_guard.values_mut() {
                            p.paired = false;
                        }
                    }
                    let mut st = self.state.write().await;
                    st.vault_key = new_key_arc;
                    st.peer_head_etags.clear();
                    st.known_cloud_peers.clear();
                    drop(st);
                    self.notify_ui();
                    IpcResponse {
                        ok: true,
                        message: "Vault Key imported — restart chatsync to re-bind LAN beacon key".into(),
                        snapshot: Some(self.build_snapshot().await),
                        pairing_code: None,
                    }
                }
                Err(e) => IpcResponse {
                    ok: false,
                    message: e.to_string(),
                    snapshot: None,
                    pairing_code: None,
                },
            },
            IpcCommand::RaiseClaudeRetention { days } => {
                match self.claude.raise_retention_days(days, &self.rollback) {
                    Ok(()) => {
                        let new_schema = self.claude.verify_schema();
                        self.state.write().await.claude_schema = new_schema;
                        self.notify_ui();
                        IpcResponse {
                            ok: true,
                            message: format!("Set Claude Code cleanupPeriodDays = {days} (rollback snapshot saved)"),
                            snapshot: Some(self.build_snapshot().await),
                            pairing_code: None,
                        }
                    }
                    Err(e) => IpcResponse {
                        ok: false,
                        message: e,
                        snapshot: Some(self.build_snapshot().await),
                        pairing_code: None,
                    },
                }
            }
            IpcCommand::TestCloudConnection => {
                let cfg = self.state.read().await.config.clone();
                let Some(client) = self.build_s3_client(&cfg) else {
                    return IpcResponse {
                        ok: false,
                        message: "Cloud mailbox is incomplete or missing Secret Access Key in OS Keyring.".into(),
                        snapshot: None,
                        pairing_code: None,
                    };
                };
                match client.test_connection().await {
                    Ok(()) => {
                        let _ = self.catalog.lock().unwrap().record_r2_ops(0, 1, 0);
                        IpcResponse {
                            ok: true,
                            message: "Cloud connection OK (1 Class B HEAD check used)".into(),
                            snapshot: Some(self.build_snapshot().await),
                            pairing_code: None,
                        }
                    }
                    Err(e) => IpcResponse {
                        ok: false,
                        message: e.to_string(),
                        snapshot: None,
                        pairing_code: None,
                    },
                }
            }
            IpcCommand::SetAutoUpdate { enabled } => {
                {
                    let mut st = self.state.write().await;
                    st.config.auto_update_enabled = enabled;
                    let _ = save_config(&self.home, &st.config);
                }
                if enabled {
                    self.trigger_update_check(false);
                }
                self.notify_ui();
                IpcResponse {
                    ok: true,
                    message: if enabled {
                        "Automatic GitHub updates enabled".into()
                    } else {
                        "Automatic GitHub updates disabled (manual checks still available)".into()
                    },
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                }
            }
            IpcCommand::CheckForUpdates => {
                self.trigger_update_check(true);
                IpcResponse {
                    ok: true,
                    message: "Checking GitHub Releases for updates…".into(),
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                }
            }
            IpcCommand::InstallUpdate => {
                let has_release = self.state.read().await.available_release.is_some();
                if has_release {
                    self.trigger_update_install();
                    IpcResponse {
                        ok: true,
                        message: "Downloading & verifying update…".into(),
                        snapshot: Some(self.build_snapshot().await),
                        pairing_code: None,
                    }
                } else {
                    self.trigger_update_check(true);
                    IpcResponse {
                        ok: true,
                        message: "No cached update yet — checking GitHub now…".into(),
                        snapshot: Some(self.build_snapshot().await),
                        pairing_code: None,
                    }
                }
            }
            IpcCommand::InitiateLanPair { device_id } => {
                let peer_opt = self.peers.read().await.get(&device_id).cloned();
                let Some(peer) = peer_opt else {
                    return IpcResponse {
                        ok: false,
                        message: "PC is no longer detected on the local network.".into(),
                        snapshot: Some(self.build_snapshot().await),
                        pairing_code: None,
                    };
                };
                let (self_id, self_name) = {
                    let st = self.state.read().await;
                    (st.config.device_id.clone(), st.config.device_name.clone())
                };
                let self_port = *self.lan_tcp_port.lock().unwrap();
                let req_id = Uuid::new_v4().to_string();
                let peer_name = peer.device_name.clone();
                let peer_addr = peer.addr;
                let eph = match EphemeralPairKey::generate() {
                    Ok(k) => k,
                    Err(e) => {
                        return IpcResponse {
                            ok: false,
                            message: e,
                            snapshot: Some(self.build_snapshot().await),
                            pairing_code: None,
                        };
                    }
                };
                let pub_hex = eph.pub_key_hex();
                {
                    let mut st = self.state.write().await;
                    st.active_pair = Some(ActivePairSession {
                        prompt: PairingPromptSnapshot {
                            kind: PairingPromptKind::OutgoingWaiting,
                            request_id: req_id.clone(),
                            peer_device_id: peer.device_id.clone(),
                            peer_device_name: peer_name.clone(),
                            peer_addr: peer_addr.to_string(),
                            sas_code: "…".into(),
                            message: format!("Connecting to {peer_name}…"),
                            expires_at: Some(Utc::now() + chrono::Duration::seconds(60)),
                        },
                        session_key: None,
                        peer_tcp_addr: peer_addr,
                    });
                }
                self.notify_ui();

                let eng = Arc::clone(self);
                let peer_dev_id = peer.device_id.clone();
                let req_id_bg = req_id.clone();
                let peer_name_bg = peer_name.clone();
                tokio::spawn(async move {
                    let peer_name = peer_name_bg;
                    let msg = PairWireMsg::Request {
                        request_id: req_id_bg.clone(),
                        device_id: self_id,
                        device_name: self_name,
                        tcp_port: self_port,
                        pub_key_hex: pub_hex,
                    };
                    match pair_connect_and_send(peer_addr, &msg, true).await {
                        Ok(Some(PairWireMsg::Challenge {
                            request_id,
                            pub_key_hex: peer_pub,
                        })) if request_id == req_id_bg => {
                            match eph.agree(&peer_pub) {
                                Ok((session_key, sas_code)) => {
                                    let mut st = eng.state.write().await;
                                    if let Some(sess) = st.active_pair.as_mut() {
                                        if sess.prompt.request_id == req_id_bg {
                                            sess.session_key = Some(session_key);
                                            sess.prompt.sas_code = sas_code;
                                            sess.prompt.message = format!(
                                                "Waiting for {peer_name} to accept the pairing popup…"
                                            );
                                            sess.prompt.expires_at =
                                                Some(Utc::now() + chrono::Duration::seconds(60));
                                        }
                                    }
                                    drop(st);
                                    eng.notify_ui();
                                }
                                Err(e) => eng.set_pair_error(&req_id_bg, &peer_dev_id, &peer_name, peer_addr, e).await,
                            }
                        }
                        Ok(Some(PairWireMsg::Busy { message, .. })) => {
                            eng.set_pair_error(&req_id_bg, &peer_dev_id, &peer_name, peer_addr, message).await;
                        }
                        Ok(_) => {
                            eng.set_pair_error(&req_id_bg, &peer_dev_id, &peer_name, peer_addr, "Unexpected pairing reply.".into()).await;
                        }
                        Err(e) => {
                            eng.set_pair_error(&req_id_bg, &peer_dev_id, &peer_name, peer_addr, e).await;
                        }
                    }
                });
                IpcResponse {
                    ok: true,
                    message: format!("Sent pairing request to {peer_name}…"),
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                }
            }
            IpcCommand::RespondLanPair { request_id, accept } => {
                let sess_opt = {
                    let st = self.state.read().await;
                    st.active_pair.as_ref().and_then(|s| {
                        if s.prompt.request_id == request_id {
                            Some((
                                s.prompt.kind,
                                s.prompt.peer_device_id.clone(),
                                s.prompt.peer_device_name.clone(),
                                s.peer_tcp_addr,
                                s.session_key.clone(),
                            ))
                        } else {
                            None
                        }
                    })
                };
                let Some((kind, peer_dev_id, peer_name, peer_addr, session_key_opt)) = sess_opt
                else {
                    return IpcResponse {
                        ok: false,
                        message: "Pairing request expired or no longer active.".into(),
                        snapshot: Some(self.build_snapshot().await),
                        pairing_code: None,
                    };
                };

                if !accept || kind == PairingPromptKind::OutgoingWaiting {
                    self.state.write().await.active_pair = None;
                    self.notify_ui();
                    tokio::spawn(async move {
                        let _ = pair_connect_and_send(
                            peer_addr,
                            &PairWireMsg::Decline { request_id },
                            false,
                        )
                        .await;
                    });
                    return IpcResponse {
                        ok: true,
                        message: if kind == PairingPromptKind::OutgoingWaiting {
                            "Pairing cancelled.".into()
                        } else {
                            format!("Declined pairing request from {peer_name}.")
                        },
                        snapshot: Some(self.build_snapshot().await),
                        pairing_code: None,
                    };
                }

                let Some(session_key) = session_key_opt else {
                    return IpcResponse {
                        ok: false,
                        message: "Missing pairing session key.".into(),
                        snapshot: Some(self.build_snapshot().await),
                        pairing_code: None,
                    };
                };
                let proof = match seal_accept_proof(&session_key, &request_id) {
                    Ok(p) => p,
                    Err(e) => {
                        return IpcResponse {
                            ok: false,
                            message: e,
                            snapshot: Some(self.build_snapshot().await),
                            pairing_code: None,
                        };
                    }
                };
                {
                    let mut st = self.state.write().await;
                    if let Some(s) = st.active_pair.as_mut() {
                        s.prompt.message = format!("Completing secure pairing with {peer_name}…");
                    }
                }
                self.notify_ui();

                let eng = Arc::clone(self);
                let req_id_bg = request_id.clone();
                let peer_name_bg = peer_name.clone();
                tokio::spawn(async move {
                    let peer_name = peer_name_bg;
                    let msg = PairWireMsg::Accept {
                        request_id: req_id_bg.clone(),
                        auth_blob: proof,
                    };
                    match pair_connect_and_send(peer_addr, &msg, true).await {
                        Ok(Some(PairWireMsg::KeyTransfer {
                            request_id,
                            sealed_vault_key,
                        })) if request_id == req_id_bg => {
                            match open_vault_key_for_pair(&session_key, &req_id_bg, &sealed_vault_key) {
                                Ok(new_vault_key) => {
                                    if let Err(e) = save_vault_key(&eng.home_key_id(), &new_vault_key) {
                                        eng.set_pair_error(&req_id_bg, &peer_dev_id, &peer_name, peer_addr, format!("Keyring save failed: {e}")).await;
                                        return;
                                    }
                                    let new_arc = Arc::new(new_vault_key);
                                    *eng.lan_vault_key.write().await = Arc::clone(&new_arc);
                                    {
                                        let mut peers_g = eng.peers.write().await;
                                        for p in peers_g.values_mut() {
                                            p.paired = false;
                                        }
                                    }
                                    {
                                        let mut st = eng.state.write().await;
                                        st.vault_key = new_arc;
                                        st.peer_head_etags.clear();
                                        st.known_cloud_peers.clear();
                                        st.active_pair = Some(ActivePairSession {
                                            prompt: PairingPromptSnapshot {
                                                kind: PairingPromptKind::Completed,
                                                request_id: req_id_bg.clone(),
                                                peer_device_id: peer_dev_id,
                                                peer_device_name: peer_name.clone(),
                                                peer_addr: peer_addr.to_string(),
                                                sas_code: String::new(),
                                                message: format!("Connected & paired with {peer_name}! Wi-Fi sync activates in seconds."),
                                                expires_at: Some(Utc::now() + chrono::Duration::seconds(5)),
                                            },
                                            session_key: None,
                                            peer_tcp_addr: peer_addr,
                                        });
                                    }
                                    eng.notify_ui();
                                }
                                Err(e) => eng.set_pair_error(&req_id_bg, &peer_dev_id, &peer_name, peer_addr, e).await,
                            }
                        }
                        Ok(Some(PairWireMsg::Done { ok: false, message, .. })) => {
                            eng.set_pair_error(&req_id_bg, &peer_dev_id, &peer_name, peer_addr, message).await;
                        }
                        Ok(_) => {
                            eng.set_pair_error(&req_id_bg, &peer_dev_id, &peer_name, peer_addr, "Unexpected response while finishing pairing.".into()).await;
                        }
                        Err(e) => {
                            eng.set_pair_error(&req_id_bg, &peer_dev_id, &peer_name, peer_addr, e).await;
                        }
                    }
                });
                IpcResponse {
                    ok: true,
                    message: format!("Accepted pairing request from {peer_name}…"),
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                }
            }
            IpcCommand::DismissPairingPrompt => {
                self.state.write().await.active_pair = None;
                self.notify_ui();
                IpcResponse {
                    ok: true,
                    message: "ok".into(),
                    snapshot: Some(self.build_snapshot().await),
                    pairing_code: None,
                }
            }
            IpcCommand::Quit => IpcResponse {
                ok: true,
                message: "Shutting down chatsync".into(),
                snapshot: None,
                pairing_code: None,
            },
        }
    }

    async fn set_pair_error(
        &self,
        request_id: &str,
        peer_device_id: &str,
        peer_name: &str,
        peer_addr: std::net::SocketAddr,
        message: String,
    ) {
        let mut st = self.state.write().await;
        st.active_pair = Some(ActivePairSession {
            prompt: PairingPromptSnapshot {
                kind: PairingPromptKind::Error,
                request_id: request_id.to_string(),
                peer_device_id: peer_device_id.to_string(),
                peer_device_name: peer_name.to_string(),
                peer_addr: peer_addr.to_string(),
                sas_code: String::new(),
                message,
                expires_at: Some(Utc::now() + chrono::Duration::seconds(15)),
            },
            session_key: None,
            peer_tcp_addr: peer_addr,
        });
        drop(st);
        self.notify_ui();
    }

    async fn handle_incoming_pair_msg(
        &self,
        src_addr: std::net::SocketAddr,
        msg: PairWireMsg,
        mut stream: tokio::net::TcpStream,
    ) {
        match msg {
            PairWireMsg::Request {
                request_id,
                device_id,
                device_name,
                tcp_port,
                pub_key_hex,
            } => {
                let busy = {
                    let st = self.state.read().await;
                    st.active_pair.as_ref().map_or(false, |s| {
                        matches!(
                            s.prompt.kind,
                            PairingPromptKind::IncomingRequest | PairingPromptKind::OutgoingWaiting
                        ) && s
                            .prompt
                            .expires_at
                            .map_or(false, |exp| Utc::now() < exp)
                    })
                };
                if busy {
                    let _ = write_pair_frame(
                        &mut stream,
                        &PairWireMsg::Busy {
                            request_id,
                            message: "That PC already has an active pairing popup open.".into(),
                        },
                        false,
                    )
                    .await;
                    return;
                }
                let eph = match EphemeralPairKey::generate() {
                    Ok(k) => k,
                    Err(e) => {
                        let _ = write_pair_frame(
                            &mut stream,
                            &PairWireMsg::Busy {
                                request_id,
                                message: e,
                            },
                            false,
                        )
                        .await;
                        return;
                    }
                };
                let pub_b_hex = eph.pub_key_hex();
                let (session_key, sas_code) = match eph.agree(&pub_key_hex) {
                    Ok(pair) => pair,
                    Err(e) => {
                        let _ = write_pair_frame(
                            &mut stream,
                            &PairWireMsg::Busy {
                                request_id,
                                message: e,
                            },
                            false,
                        )
                        .await;
                        return;
                    }
                };
                let peer_tcp_addr = std::net::SocketAddr::new(src_addr.ip(), tcp_port);
                let clean_name: String = device_name.trim().chars().take(64).collect();
                {
                    let mut st = self.state.write().await;
                    st.active_pair = Some(ActivePairSession {
                        prompt: PairingPromptSnapshot {
                            kind: PairingPromptKind::IncomingRequest,
                            request_id: request_id.clone(),
                            peer_device_id: device_id,
                            peer_device_name: clean_name.clone(),
                            peer_addr: peer_tcp_addr.to_string(),
                            sas_code,
                            message: format!("{clean_name} is trying to pair with this PC."),
                            expires_at: Some(Utc::now() + chrono::Duration::seconds(60)),
                        },
                        session_key: Some(session_key),
                        peer_tcp_addr,
                    });
                }
                let _ = write_pair_frame(
                    &mut stream,
                    &PairWireMsg::Challenge {
                        request_id,
                        pub_key_hex: pub_b_hex,
                    },
                    false,
                )
                .await;
                self.notify_ui();
                // Immediately pop open the Dashboard so the user sees the full-app popup!
                self.open_ui();
            }
            PairWireMsg::Accept {
                request_id,
                auth_blob,
            } => {
                let verified = {
                    let st = self.state.read().await;
                    match &st.active_pair {
                        Some(s)
                            if s.prompt.kind == PairingPromptKind::OutgoingWaiting
                                && s.prompt.request_id == request_id
                                && s.prompt.expires_at.map_or(true, |exp| Utc::now() < exp) =>
                        {
                            s.session_key.as_ref().and_then(|sk| {
                                if verify_accept_proof(sk, &request_id, &auth_blob) {
                                    Some((
                                        sk.clone(),
                                        Arc::clone(&st.vault_key),
                                        s.prompt.peer_device_id.clone(),
                                        s.prompt.peer_device_name.clone(),
                                        s.peer_tcp_addr,
                                    ))
                                } else {
                                    None
                                }
                            })
                        }
                        _ => None,
                    }
                };
                let Some((session_key, vault_key, peer_dev_id, peer_name, peer_addr)) = verified
                else {
                    let _ = write_pair_frame(
                        &mut stream,
                        &PairWireMsg::Done {
                            request_id,
                            ok: false,
                            message: "Pairing session expired or authentication failed.".into(),
                        },
                        false,
                    )
                    .await;
                    return;
                };
                match seal_vault_key_for_pair(&session_key, &request_id, &vault_key) {
                    Ok(sealed_vault_key) => {
                        let _ = write_pair_frame(
                            &mut stream,
                            &PairWireMsg::KeyTransfer {
                                request_id: request_id.clone(),
                                sealed_vault_key,
                            },
                            false,
                        )
                        .await;
                        let mut st = self.state.write().await;
                        st.active_pair = Some(ActivePairSession {
                            prompt: PairingPromptSnapshot {
                                kind: PairingPromptKind::Completed,
                                request_id,
                                peer_device_id: peer_dev_id,
                                peer_device_name: peer_name.clone(),
                                peer_addr: peer_addr.to_string(),
                                sas_code: String::new(),
                                message: format!("Connected & paired with {peer_name}! Wi-Fi sync activates in seconds."),
                                expires_at: Some(Utc::now() + chrono::Duration::seconds(5)),
                            },
                            session_key: None,
                            peer_tcp_addr: peer_addr,
                        });
                        drop(st);
                        self.notify_ui();
                    }
                    Err(e) => {
                        let _ = write_pair_frame(
                            &mut stream,
                            &PairWireMsg::Done {
                                request_id,
                                ok: false,
                                message: e,
                            },
                            false,
                        )
                        .await;
                    }
                }
            }
            PairWireMsg::Decline { request_id } => {
                let mut changed = false;
                {
                    let mut st = self.state.write().await;
                    if let Some(s) = &st.active_pair {
                        if s.prompt.request_id == request_id {
                            let peer_name = s.prompt.peer_device_name.clone();
                            let peer_dev_id = s.prompt.peer_device_id.clone();
                            let peer_addr = s.peer_tcp_addr;
                            st.active_pair = Some(ActivePairSession {
                                prompt: PairingPromptSnapshot {
                                    kind: PairingPromptKind::Declined,
                                    request_id,
                                    peer_device_id: peer_dev_id,
                                    peer_device_name: peer_name.clone(),
                                    peer_addr: peer_addr.to_string(),
                                    sas_code: String::new(),
                                    message: format!("{peer_name} declined or cancelled pairing."),
                                    expires_at: Some(Utc::now() + chrono::Duration::seconds(8)),
                                },
                                session_key: None,
                                peer_tcp_addr: peer_addr,
                            });
                            changed = true;
                        }
                    }
                }
                if changed {
                    self.notify_ui();
                }
            }
            _ => {}
        }
    }
}

fn is_allowlisted_watch_path(
    path: &Path,
    claude_root: Option<&Path>,
    codex_root: &Path,
    ag_root: &Path,
) -> bool {
    if let Some(cr) = claude_root {
        if let Ok(rel) = path.strip_prefix(cr) {
            let norm = rel.to_string_lossy().replace('\\', "/");
            return norm.starts_with("projects/")
                && !is_denylisted(AgentKind::ClaudeCode, &norm)
                && path.extension().and_then(|e| e.to_str()) == Some("jsonl");
        }
    }
    if let Ok(rel) = path.strip_prefix(codex_root) {
        let norm = rel.to_string_lossy().replace('\\', "/");
        if is_denylisted(AgentKind::Codex, &norm) {
            return false;
        }
        let lower = norm.to_lowercase();
        if lower.starts_with("sessions/") || lower.starts_with("archived_sessions/") {
            return lower.ends_with(".jsonl") || lower.ends_with(".jsonl.zst");
        }
        return matches!(
            lower.as_str(),
            "session_index.jsonl"
                | "state_5.sqlite"
                | "state_5.sqlite-wal"
                | "thread_history_1.sqlite"
                | "thread_history_1.sqlite-wal"
                | "sqlite/codex.db"
                | "sqlite/codex.db-wal"
        );
    }
    if let Ok(rel) = path.strip_prefix(ag_root) {
        let norm = rel.to_string_lossy().replace('\\', "/");
        if is_denylisted(AgentKind::Antigravity, &norm) {
            return false;
        }
        let lower = norm.to_lowercase();
        if lower.starts_with("conversations/") {
            return lower.ends_with(".db") || lower.ends_with(".db-wal");
        }
        if lower.starts_with("brain/") {
            return true;
        }
        return matches!(
            lower.as_str(),
            "conversation_summaries.db" | "conversation_summaries.db-wal"
        );
    }
    false
}

fn route_label(route: RouteDecision, has_lan: bool) -> String {
    match route {
        RouteDecision::DirectLanOnly => "Wi-Fi P2P (direct)".into(),
        RouteDecision::LanHubOnly => "Local Hub (LAN)".into(),
        RouteDecision::CloudR2Only => {
            if has_lan {
                "Cloud R2 (checkpoint)".into()
            } else {
                "Cloud R2 (peer offline)".into()
            }
        }
        RouteDecision::WaitOffline => "Waiting offline".into(),
        RouteDecision::Paused => "Paused".into(),
    }
}

fn format_ago(ts: DateTime<Utc>) -> String {
    let secs = (Utc::now() - ts).num_seconds().max(0);
    if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else {
        format!("{}h ago", secs / 3600)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_cloud_bounds_size_and_cleans_only_on_ac() {
        let home = std::env::temp_dir().join(format!("cs-pending-cloud-{}", Uuid::new_v4()));
        let cat = Catalog::open(&home).unwrap();

        // Save three 40-byte packs with a 90-byte cap -> oldest evicted!
        save_pending_cloud_pack(&home, "pack1", &[1u8; 40], 90).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        save_pending_cloud_pack(&home, "pack2", &[2u8; 40], 90).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        save_pending_cloud_pack(&home, "pack3", &[3u8; 40], 90).unwrap();

        let listed = list_pending_cloud_packs(&home);
        assert_eq!(listed.len(), 2);
        let hashes: Vec<String> = listed.into_iter().map(|(h, _, _, _)| h).collect();
        assert_eq!(hashes, vec!["pack2".to_string(), "pack3".to_string()]);

        // Mark pack2 as already uploaded.
        mark_cloud_pack_uploaded(&cat, "pack2");

        // On battery: cleanup MUST be a no-op!
        assert_eq!(
            cleanup_stale_pending_cloud(&home, &cat, true, Duration::from_secs(0)),
            0
        );
        assert_eq!(list_pending_cloud_packs(&home).len(), 2);

        // On AC: pack2 is removed (already uploaded), pack3 kept with 7d max age.
        assert_eq!(
            cleanup_stale_pending_cloud(
                &home,
                &cat,
                false,
                Duration::from_secs(STALE_PENDING_CLOUD_SECS)
            ),
            1
        );
        let remaining: Vec<String> = list_pending_cloud_packs(&home)
            .into_iter()
            .map(|(h, _, _, _)| h)
            .collect();
        assert_eq!(remaining, vec!["pack3".to_string()]);

        // Oversized single pack rejected cleanly.
        assert!(save_pending_cloud_pack(&home, "huge", &[9u8; 100], 90).is_err());

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn allowlisted_watcher_blocks_denylisted_and_log_paths() {
        let claude = Path::new("/home/.claude");
        let codex = Path::new("/home/.codex");
        let ag = Path::new("/home/.gemini/antigravity");

        assert!(is_allowlisted_watch_path(
            Path::new("/home/.claude/projects/slug/sess.jsonl"),
            Some(claude),
            codex,
            ag
        ));
        assert!(!is_allowlisted_watch_path(
            Path::new("/home/.claude/backups/x.jsonl"),
            Some(claude),
            codex,
            ag
        ));

        assert!(is_allowlisted_watch_path(
            Path::new("/home/.codex/sessions/2026/12/19/r.jsonl.zst"),
            Some(claude),
            codex,
            ag
        ));
        assert!(is_allowlisted_watch_path(
            Path::new("/home/.codex/state_5.sqlite-wal"),
            Some(claude),
            codex,
            ag
        ));
        assert!(is_allowlisted_watch_path(
            Path::new("/home/.codex/sqlite/codex.db-wal"),
            Some(claude),
            codex,
            ag
        ));
        assert!(!is_allowlisted_watch_path(
            Path::new("/home/.codex/logs_2.sqlite"),
            Some(claude),
            codex,
            ag
        ));
        assert!(!is_allowlisted_watch_path(
            Path::new("/home/.codex/logs_2.sqlite-wal"),
            Some(claude),
            codex,
            ag
        ));
        assert!(!is_allowlisted_watch_path(
            Path::new("/home/.codex/auth.json"),
            Some(claude),
            codex,
            ag
        ));

        assert!(is_allowlisted_watch_path(
            Path::new("/home/.gemini/antigravity/conversations/abc.db-wal"),
            Some(claude),
            codex,
            ag
        ));
        assert!(is_allowlisted_watch_path(
            Path::new("/home/.gemini/antigravity/brain/abc/notes.md"),
            Some(claude),
            codex,
            ag
        ));
        assert!(is_allowlisted_watch_path(
            Path::new("/home/.gemini/antigravity/conversation_summaries.db"),
            Some(claude),
            codex,
            ag
        ));
        assert!(!is_allowlisted_watch_path(
            Path::new("/home/.gemini/antigravity/worktrees/foo/bar.md"),
            Some(claude),
            codex,
            ag
        ));
        assert!(!is_allowlisted_watch_path(
            Path::new("/home/.gemini/antigravity/daemon/state.db"),
            Some(claude),
            codex,
            ag
        ));
        assert!(!is_allowlisted_watch_path(
            Path::new("/home/.gemini/antigravity/crashes/dump.log"),
            Some(claude),
            codex,
            ag
        ));
        assert!(!is_allowlisted_watch_path(
            Path::new("/home/.gemini/antigravity/cache/item.json"),
            Some(claude),
            codex,
            ag
        ));
    }
}
