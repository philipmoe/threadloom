pub mod adapter;
pub mod catalog;
pub mod chunk;
pub mod config;
pub mod crypto;
pub mod denylist;
pub mod rollback;
pub mod secrets;
pub mod types;
pub mod wal;

pub use adapter::{AgentAdapter, ImportOutcome};
pub use catalog::Catalog;
pub use chunk::{
    chunk_bytes, open_head, open_pack_portable, seal_head, seal_pack_portable, DeviceHead,
    PackBundle, PackEntry,
};
pub use config::{chatsync_home, load_or_create_config, save_config, CloudConfig, CloudProvider, Config, SyncMode};
pub use crypto::VaultKey;
pub use denylist::{is_denylisted, looks_like_secret_path};
pub use rollback::RollbackStore;
pub use types::*;
pub use wal::{read_wal_fingerprint, safe_sqlite_snapshot, WalFingerprint};
