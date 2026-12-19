use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML parse error: {0}")]
    TomlDe(#[from] toml::de::Error),
    #[error("TOML serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    Auto,
    LanOnly,
    CloudOnly,
    Paused,
}

impl SyncMode {
    pub fn label(self) -> &'static str {
        match self {
            SyncMode::Auto => "Auto (Wi-Fi first, R2 backup)",
            SyncMode::LanOnly => "Wi-Fi / LAN Only",
            SyncMode::CloudOnly => "Cloud Only (BYO R2)",
            SyncMode::Paused => "Paused",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            SyncMode::Auto => {
                "Uses direct Wi-Fi P2P whenever another paired PC is awake; lazily checkpoints to R2 for closed-PC handoffs."
            }
            SyncMode::LanOnly => {
                "Zero cloud traffic. Syncs only over local Wi-Fi P2P or an optional local hub folder."
            }
            SyncMode::CloudOnly => {
                "Routes all deltas through encrypted R2/S3 even on the same Wi-Fi (use if router blocks LAN peers)."
            }
            SyncMode::Paused => "Stops network transfers and local imports safely.",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudProvider {
    CloudflareR2,
    BackblazeB2,
    CustomS3,
}

impl CloudProvider {
    pub fn label(self) -> &'static str {
        match self {
            CloudProvider::CloudflareR2 => "Cloudflare R2 (10 GB free, $0 egress)",
            CloudProvider::BackblazeB2 => "Backblaze B2 (10 GB free, no card)",
            CloudProvider::CustomS3 => "Custom S3 / MinIO",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudConfig {
    pub enabled: bool,
    pub provider: CloudProvider,
    /// Example for R2: https://<account_id>.r2.cloudflarestorage.com
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    /// Optional prefix inside the bucket (defaults to empty).
    #[serde(default)]
    pub prefix: String,
    /// Local monthly Class A circuit breaker cap (R2 free tier = 1,000,000).
    #[serde(default = "default_class_a_cap")]
    pub class_a_monthly_cap: u64,
    /// Local monthly Class B circuit breaker cap (R2 free tier = 10,000,000).
    #[serde(default = "default_class_b_cap")]
    pub class_b_monthly_cap: u64,
    /// Storage cap warning threshold in bytes (R2 free tier = 10 GB).
    #[serde(default = "default_storage_cap")]
    pub storage_cap_bytes: u64,
}

fn default_class_a_cap() -> u64 {
    500_000
}
fn default_class_b_cap() -> u64 {
    5_000_000
}
fn default_storage_cap() -> u64 {
    8 * 1024 * 1024 * 1024
}

impl Default for CloudConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: CloudProvider::CloudflareR2,
            endpoint: String::new(),
            region: "auto".to_string(),
            bucket: String::new(),
            access_key_id: String::new(),
            prefix: String::new(),
            class_a_monthly_cap: default_class_a_cap(),
            class_b_monthly_cap: default_class_b_cap(),
            storage_cap_bytes: default_storage_cap(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub device_id: String,
    pub device_name: String,
    pub sync_mode: SyncMode,
    /// Safe-by-default: starts in inspect-only until user enables active syncing in tray/dashboard.
    #[serde(default)]
    pub active_sync_enabled: bool,
    #[serde(default = "default_lan_port")]
    pub lan_port: u16,
    #[serde(default)]
    pub lan_hub_dir: Option<PathBuf>,
    #[serde(default)]
    pub keep_fast_cloud_on_battery: bool,
    #[serde(default)]
    pub enable_claude_code: bool,
    #[serde(default)]
    pub enable_codex: bool,
    #[serde(default)]
    pub enable_antigravity: bool,
    #[serde(default)]
    pub enable_codex_readonly: bool,
    #[serde(default)]
    pub enable_antigravity_readonly: bool,
    #[serde(default)]
    pub autostart_enabled: bool,
    /// Seamless background updates from GitHub Releases (SHA-256 verified, per-user silent installs).
    #[serde(default = "default_true")]
    pub auto_update_enabled: bool,
    #[serde(default)]
    pub cloud: CloudConfig,
    /// Max rollback storage budget in bytes (default 500 MB).
    #[serde(default = "default_rollback_bytes")]
    pub rollback_max_bytes: u64,
}

fn default_true() -> bool {
    true
}
fn default_lan_port() -> u16 {
    45891
}
fn default_rollback_bytes() -> u64 {
    500 * 1024 * 1024
}

impl Default for Config {
    fn default() -> Self {
        let hostname = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "my-pc".to_string());
        Self {
            device_id: Uuid::new_v4().simple().to_string(),
            device_name: hostname,
            sync_mode: SyncMode::Auto,
            active_sync_enabled: false,
            lan_port: default_lan_port(),
            lan_hub_dir: None,
            keep_fast_cloud_on_battery: false,
            enable_claude_code: true,
            enable_codex: false,
            enable_antigravity: false,
            enable_codex_readonly: true,
            enable_antigravity_readonly: true,
            autostart_enabled: false,
            auto_update_enabled: true,
            cloud: CloudConfig::default(),
            rollback_max_bytes: default_rollback_bytes(),
        }
    }
}

pub fn chatsync_home() -> PathBuf {
    if let Ok(custom) = std::env::var("CHATSYNC_HOME") {
        return PathBuf::from(custom);
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".chatsync")
}

pub fn config_path(home: &Path) -> PathBuf {
    home.join("config.toml")
}

pub fn load_or_create_config(home: &Path) -> Result<Config, ConfigError> {
    std::fs::create_dir_all(home)?;
    let path = config_path(home);
    if path.exists() {
        let raw = std::fs::read_to_string(&path)?;
        Ok(toml::from_str(&raw)?)
    } else {
        let cfg = Config::default();
        save_config(home, &cfg)?;
        Ok(cfg)
    }
}

pub fn save_config(home: &Path, cfg: &Config) -> Result<(), ConfigError> {
    std::fs::create_dir_all(home)?;
    let path = config_path(home);
    let tmp = home.join("config.toml.tmp");
    let raw = toml::to_string_pretty(cfg)?;
    std::fs::write(&tmp, raw)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}
