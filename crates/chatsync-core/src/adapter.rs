use crate::catalog::Catalog;
use crate::chunk::PackEntry;
use crate::rollback::RollbackStore;
use crate::types::{AgentKind, SchemaCheckResult};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub enum ImportOutcome {
    Applied {
        target_path: PathBuf,
    },
    Forked {
        fork_session_id: String,
        target_path: PathBuf,
    },
    Queued {
        reason: String,
    },
    SkippedNoOp,
}

/// Unified trait implemented by each agent harness adapter (Claude Code, Codex, Antigravity).
pub trait AgentAdapter: Send + Sync {
    fn kind(&self) -> AgentKind;
    fn root_dir(&self) -> PathBuf;
    fn verify_schema(&self) -> SchemaCheckResult;
    fn is_app_running(&self) -> bool;
    /// Collect only newly appended / modified deltas since the last recorded catalog state.
    fn export_deltas(&self, catalog: &Catalog) -> Result<Vec<PackEntry>, String>;
    /// Safely import a remote delta entry, honoring rollback snapshots, path mapping,
    /// active-process locking, and conflict-fork preservation.
    fn import_entry(
        &self,
        entry: &PackEntry,
        remote_device_id: &str,
        catalog: &Catalog,
        rollback: &RollbackStore,
        allow_when_running: bool,
    ) -> Result<ImportOutcome, String>;
}
