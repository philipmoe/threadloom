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

/// Build a `std::process::Command` that never flashes a console window on Windows
/// when invoked from a GUI-subsystem (`windows_subsystem = "windows"`) binary.
pub fn hidden_command(program: &str) -> std::process::Command {
    #[allow(unused_mut)]
    let mut cmd = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}
