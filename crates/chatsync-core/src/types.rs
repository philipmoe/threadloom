use crate::config::{Config, SyncMode};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentKind {
    ClaudeCode,
    Codex,
    Antigravity,
}

impl AgentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AgentKind::ClaudeCode => "claude_code",
            AgentKind::Codex => "codex",
            AgentKind::Antigravity => "antigravity",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            AgentKind::ClaudeCode => "Claude Code",
            AgentKind::Codex => "OpenAI Codex",
            AgentKind::Antigravity => "Google Antigravity",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitContext {
    pub remote_url: Option<String>,
    pub branch: Option<String>,
    pub head_sha: Option<String>,
    pub dirty_files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRevision {
    pub agent: AgentKind,
    pub session_id: String,
    pub device_id: String,
    pub seq: u64,
    pub blake3_hash: String,
    pub parent_hash: Option<String>,
    pub project_id: Option<String>,
    pub original_cwd: Option<String>,
    pub title: Option<String>,
    pub git: Option<GitContext>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevisionOutcome {
    NoOp,
    FastForward,
    Conflict {
        local_hash: String,
        remote_hash: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConflictRecord {
    pub id: String,
    pub agent: AgentKind,
    pub session_id: String,
    pub fork_session_id: String,
    pub local_device_id: String,
    pub remote_device_id: String,
    pub created_at: DateTime<Utc>,
    pub resolved: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingImportRecord {
    pub id: String,
    pub agent: AgentKind,
    pub session_id: String,
    pub target_path: String,
    pub pack_hash: String,
    pub reason: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathMappingRecord {
    pub project_id: String,
    pub label: String,
    pub local_path: PathBuf,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaCheckResult {
    pub agent: AgentKind,
    pub detected: bool,
    pub compatible: bool,
    pub write_enabled: bool,
    pub summary: String,
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentStatus {
    pub agent: AgentKind,
    pub status: String,
    pub detail: String,
    pub last_sync_ago: Option<String>,
    pub pending_imports: usize,
    pub warning: Option<String>,
    pub schema_ok: bool,
    pub write_enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct R2UsageSnapshot {
    pub month_key: String,
    pub class_a_ops: u64,
    pub class_a_cap: u64,
    pub class_b_ops: u64,
    pub class_b_cap: u64,
    pub stored_bytes: u64,
    pub storage_cap_bytes: u64,
    pub circuit_breaker_tripped: bool,
}

impl R2UsageSnapshot {
    pub fn class_a_pct_free_tier(&self) -> f32 {
        (self.class_a_ops as f32 / 1_000_000.0) * 100.0
    }
    pub fn class_b_pct_free_tier(&self) -> f32 {
        (self.class_b_ops as f32 / 10_000_000.0) * 100.0
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub device_id: String,
    pub device_name: String,
    pub addr: String,
    pub on_lan: bool,
    pub last_seen: DateTime<Utc>,
    #[serde(default = "default_true")]
    pub paired: bool,
    #[serde(default)]
    pub vault_fingerprint: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayHealth {
    UpToDateLan,
    Syncing,
    UpToDateCloud,
    ActionNeeded,
    Paused,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkaroundCard {
    pub severity: String,
    pub title: String,
    pub explanation: String,
    pub workaround: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateState {
    #[default]
    Idle,
    Checking,
    UpToDate,
    Available,
    Downloading,
    Installing,
    Error,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateStatusSnapshot {
    pub state: UpdateState,
    pub available_version: Option<String>,
    pub release_url: Option<String>,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub message: Option<String>,
    pub can_auto_install: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingPromptKind {
    IncomingRequest,
    OutgoingWaiting,
    Completed,
    Declined,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingPromptSnapshot {
    pub kind: PairingPromptKind,
    pub request_id: String,
    pub peer_device_id: String,
    pub peer_device_name: String,
    pub peer_addr: String,
    pub sas_code: String,
    pub message: String,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonSnapshot {
    #[serde(default)]
    pub app_version: String,
    pub config: Config,
    pub vault_fingerprint: String,
    pub health: TrayHealth,
    pub active_route: String,
    pub on_battery: bool,
    pub eco_qos_enabled: bool,
    pub last_sync_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub peers: Vec<PeerInfo>,
    pub agents: Vec<AgentStatus>,
    pub r2_usage: R2UsageSnapshot,
    pub pending_imports: Vec<PendingImportRecord>,
    pub conflicts: Vec<ConflictRecord>,
    pub path_mappings: Vec<PathMappingRecord>,
    pub workarounds: Vec<WorkaroundCard>,
    #[serde(default)]
    pub update: UpdateStatusSnapshot,
    #[serde(default)]
    pub pairing_prompt: Option<PairingPromptSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcCommand {
    GetSnapshot,
    SyncNow,
    SetSyncMode { mode: SyncMode },
    SetActiveSync { enabled: bool },
    SetAgentEnabled { agent: AgentKind, enabled: bool },
    SetAutostart { enabled: bool },
    SetBatteryFastCloud { enabled: bool },
    ApplyPendingImports,
    RollbackLast,
    AddPathMapping { project_id: String, label: String, local_path: String },
    ResolveConflict { conflict_id: String },
    SaveCloudConfig {
        provider: crate::config::CloudProvider,
        endpoint: String,
        region: String,
        bucket: String,
        access_key_id: String,
        secret_access_key: Option<String>,
        prefix: String,
        enabled: bool,
    },
    SetLanHubDir { path: Option<String> },
    ExportPairingCode,
    ImportPairingCode { code: String },
    InitiateLanPair { device_id: String },
    RespondLanPair { request_id: String, accept: bool },
    DismissPairingPrompt,
    RaiseClaudeRetention { days: u32 },
    TestCloudConnection,
    SetAutoUpdate { enabled: bool },
    CheckForUpdates,
    InstallUpdate,
    Quit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    pub message: String,
    #[serde(default)]
    pub snapshot: Option<DaemonSnapshot>,
    #[serde(default)]
    pub pairing_code: Option<String>,
}
