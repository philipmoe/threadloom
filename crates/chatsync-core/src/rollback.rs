use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum RollbackError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("metadata error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("no rollback snapshots available")]
    Empty,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackEntry {
    pub id: String,
    pub original_path: PathBuf,
    pub backup_path: PathBuf,
    pub existed_before: bool,
    pub size_bytes: u64,
    pub created_at: String,
}

/// Bounded ring-buffer of pre-import local file snapshots so any bad import is reversible.
pub struct RollbackStore {
    root: PathBuf,
    max_bytes: u64,
}

impl RollbackStore {
    pub fn new(chatsync_home: &Path, max_bytes: u64) -> Result<Self, RollbackError> {
        let root = chatsync_home.join("rollback");
        std::fs::create_dir_all(&root)?;
        Ok(Self { root, max_bytes })
    }

    pub fn snapshot_before_write(&self, target: &Path) -> Result<RollbackEntry, RollbackError> {
        let id = format!("{}-{}", Utc::now().format("%Y%m%dT%H%M%S%3fZ"), Uuid::new_v4().simple());
        let backup_path = self.root.join(format!("{id}.bak"));
        let existed = target.exists();
        let size_bytes = if existed {
            std::fs::copy(target, &backup_path)?;
            std::fs::metadata(&backup_path)?.len()
        } else {
            0
        };
        let entry = RollbackEntry {
            id: id.clone(),
            original_path: target.to_path_buf(),
            backup_path,
            existed_before: existed,
            size_bytes,
            created_at: Utc::now().to_rfc3339(),
        };
        let meta_path = self.root.join(format!("{id}.meta.json"));
        std::fs::write(meta_path, serde_json::to_vec(&entry)?)?;
        self.prune()?;
        Ok(entry)
    }

    pub fn restore_latest(&self) -> Result<RollbackEntry, RollbackError> {
        let mut metas = self.list_entries()?;
        let latest = metas.pop().ok_or(RollbackError::Empty)?;
        if latest.existed_before {
            if let Some(parent) = latest.original_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let tmp = latest.original_path.with_extension("chatsync-rollback.tmp");
            std::fs::copy(&latest.backup_path, &tmp)?;
            std::fs::rename(&tmp, &latest.original_path)?;
        } else if latest.original_path.exists() {
            let _ = std::fs::remove_file(&latest.original_path);
        }
        let _ = std::fs::remove_file(&latest.backup_path);
        let _ = std::fs::remove_file(self.root.join(format!("{}.meta.json", latest.id)));
        Ok(latest)
    }

    pub fn list_entries(&self) -> Result<Vec<RollbackEntry>, RollbackError> {
        let mut entries = Vec::new();
        for item in std::fs::read_dir(&self.root)? {
            let path = item?.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                if let Ok(raw) = std::fs::read(&path) {
                    if let Ok(entry) = serde_json::from_slice::<RollbackEntry>(&raw) {
                        entries.push(entry);
                    }
                }
            }
        }
        entries.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(entries)
    }

    fn prune(&self) -> Result<(), RollbackError> {
        let mut entries = self.list_entries()?;
        let mut total: u64 = entries.iter().map(|e| e.size_bytes).sum();
        while total > self.max_bytes && !entries.is_empty() {
            let oldest = entries.remove(0);
            total = total.saturating_sub(oldest.size_bytes);
            let _ = std::fs::remove_file(&oldest.backup_path);
            let _ = std::fs::remove_file(self.root.join(format!("{}.meta.json", oldest.id)));
        }
        Ok(())
    }
}
