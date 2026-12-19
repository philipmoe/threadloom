use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chatsync_core::adapter::{AgentAdapter, ImportOutcome};
use chatsync_core::catalog::Catalog;
use chatsync_core::chunk::PackEntry;
use chatsync_core::denylist::is_denylisted;
use chatsync_core::rollback::RollbackStore;
use chatsync_core::types::{
    AgentKind, ConflictRecord, PathMappingRecord, RevisionOutcome, SchemaCheckResult,
};
use chatsync_core::wal::{read_wal_fingerprint, safe_sqlite_snapshot};
use chrono::{DateTime, Utc};
use rusqlite::types::{Value, ValueRef};
use rusqlite::{params_from_iter, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use chatsync_core::hidden_command;
use std::time::{Duration, UNIX_EPOCH};
use uuid::Uuid;

/// Logical row `rel_path` prefix for rows exported from `conversation_summaries.db`.
pub const SUMMARY_ROW_PREFIX: &str = "sqlrow://ag_summary/";

/// Maximum size for individual files synced under `brain/<conversation_id>/`.
pub const MAX_BRAIN_FILE_BYTES: u64 = 25 * 1024 * 1024;

/// Maximum combined raw payload bytes emitted in a single `export_deltas` batch
/// so LAN packs stay well below the 64 MiB frame cap and keep peak RAM low.
pub const MAX_EXPORT_BYTES: usize = 12 * 1024 * 1024;

/// Maximum number of entries emitted in a single `export_deltas` batch.
pub const MAX_EXPORT_ENTRIES: usize = 48;

/// Maximum single conversation DB snapshot size eligible for pack export.
pub const MAX_CONVERSATION_DB_BYTES: u64 = 48 * 1024 * 1024;

fn batch_full(entries: &[PackEntry], batch_bytes: usize) -> bool {
    !entries.is_empty() && (entries.len() >= MAX_EXPORT_ENTRIES || batch_bytes >= MAX_EXPORT_BYTES)
}

const SUMMARY_DB_NAME: &str = "conversation_summaries.db";
const SUMMARY_TABLE: &str = "conversation_summaries";
const SUMMARY_PK: &str = "conversation_id";
const PROTO_INDEX_NAME: &str = "agyhub_summaries_proto.pb";
const TRANSCRIPT_SUFFIX: &str = "/.system_generated/logs/transcript.jsonl";

const REQUIRED_SUMMARY_COLS: &[&str] = &[
    "conversation_id",
    "title",
    "workspace_uris",
    "last_modified_time",
    "step_count",
];

const BRAIN_MAX_DEPTH: usize = 10;

/// Portable, deterministic JSON representation of a single SQLite row.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SqlRowBundle {
    table: String,
    pk_column: String,
    pk_value: String,
    columns: BTreeMap<String, SqlValueJson>,
}

/// Typed SQLite value encoding so BLOBs survive JSON transport losslessly via base64.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", content = "v")]
enum SqlValueJson {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    BlobB64(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SummaryCacheState {
    fp_sig: String,
    rows: Vec<(String, String)>,
}

pub struct AntigravityAdapter {
    root: PathBuf,
}

impl AntigravityAdapter {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn default_root() -> PathBuf {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".gemini")
            .join("antigravity")
    }

    /// Create a rollback backup of `agyhub_summaries_proto.pb` without modifying or overwriting it.
    pub fn record_proto_backup(&self, rollback: &RollbackStore) -> Result<Option<PathBuf>, String> {
        let proto_path = self.root.join(PROTO_INDEX_NAME);
        if !proto_path.is_file() {
            return Ok(None);
        }
        let entry = rollback
            .snapshot_before_write(&proto_path)
            .map_err(|e| format!("failed to back up {PROTO_INDEX_NAME}: {e}"))?;
        Ok(Some(entry.backup_path))
    }

    fn record_proto_presence(&self, catalog: &Catalog) {
        let proto_path = self.root.join(PROTO_INDEX_NAME);
        if !proto_path.is_file() {
            return;
        }
        let Ok(meta) = std::fs::metadata(&proto_path) else {
            return;
        };
        let size = meta.len();
        let mtime_ns = file_mtime_nanos(&proto_path);
        let hash = hash_file(&proto_path).unwrap_or_default();
        let val = format!("present:{size}:{mtime_ns}:{hash}");
        if let Err(e) = catalog.set_kv("ag_proto_presence", &val) {
            tracing::debug!("failed to record {PROTO_INDEX_NAME} presence: {e}");
        }
    }

    fn export_summary_rows(
        &self,
        catalog: &Catalog,
        out: &mut Vec<PackEntry>,
        batch_bytes: &mut usize,
    ) -> Result<HashMap<String, (Option<String>, Option<String>)>, String> {
        let mut conv_meta: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
        let db_path = self.root.join(SUMMARY_DB_NAME);
        if !db_path.is_file() {
            return Ok(conv_meta);
        }
        if is_denylisted(AgentKind::Antigravity, SUMMARY_DB_NAME) {
            return Ok(conv_meta);
        }

        let fp_sig = db_fingerprint_sig(&db_path)?;

        // Zero-backup fast path when DB fingerprint is unchanged and every cached row is committed.
        if let Ok(Some(raw_cache)) = catalog.get_kv("ag_sum_cache") {
            if let Ok(cache) = serde_json::from_str::<SummaryCacheState>(&raw_cache) {
                if cache.fp_sig == fp_sig {
                    let mut all_committed = true;
                    for (rel_path, hash) in &cache.rows {
                        let committed = catalog
                            .get_file_offset(AgentKind::Antigravity, rel_path)
                            .map_err(|e| e.to_string())?;
                        match committed {
                            Some((_, prev_hash, _)) if &prev_hash == hash => {}
                            _ => {
                                all_committed = false;
                                break;
                            }
                        }
                    }
                    if all_committed {
                        return Ok(conv_meta);
                    }
                }
            }
        }

        let snap_path = temp_staging_path("ag-sum");
        let _cleanup = TempFileGuard::new(snap_path.clone());
        if let Err(e) = safe_sqlite_snapshot(&db_path, &snap_path) {
            tracing::warn!("Skipping {SUMMARY_DB_NAME} export: snapshot failed: {e}");
            return Ok(conv_meta);
        }

        let conn = Connection::open_with_flags(
            &snap_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("open summary snapshot failed: {e}"))?;

        let cols = read_table_columns(&conn, SUMMARY_TABLE)?;
        if !cols.iter().any(|c| c == SUMMARY_PK) {
            tracing::warn!(
                "Skipping {SUMMARY_DB_NAME} export: table '{SUMMARY_TABLE}' missing '{SUMMARY_PK}'"
            );
            return Ok(conv_meta);
        }

        let select_cols = cols
            .iter()
            .map(|c| quote_ident(c))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("SELECT {select_cols} FROM {}", quote_ident(SUMMARY_TABLE));
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("prepare summary select failed: {e}"))?;

        let mut cache_rows = Vec::new();
        let mut hit_cap = false;
        let mut rows = stmt
            .query([])
            .map_err(|e| format!("query summary rows failed: {e}"))?;

        while let Some(row) = rows
            .next()
            .map_err(|e| format!("read summary row failed: {e}"))?
        {
            let mut col_map = BTreeMap::new();
            for (idx, col_name) in cols.iter().enumerate() {
                let val_ref = row
                    .get_ref(idx)
                    .map_err(|e| format!("read col '{col_name}' failed: {e}"))?;
                col_map.insert(col_name.clone(), value_ref_to_json(val_ref));
            }

            let Some(conv_id) = col_map.get(SUMMARY_PK).and_then(|v| match v {
                SqlValueJson::Text(s) => Some(s.clone()),
                _ => None,
            }) else {
                continue;
            };
            if !is_safe_conversation_id(&conv_id) {
                tracing::warn!("Skipping summary row with invalid conversation_id: {conv_id:?}");
                continue;
            }

            let title = col_map.get("title").and_then(|v| match v {
                SqlValueJson::Text(s) if !s.is_empty() => Some(s.clone()),
                _ => None,
            });
            let first_cwd = col_map
                .get("workspace_uris")
                .and_then(|v| match v {
                    SqlValueJson::Text(s) => first_workspace_path(s),
                    _ => None,
                });
            conv_meta.insert(conv_id.clone(), (title.clone(), first_cwd.clone()));

            let rel_path = format!("{SUMMARY_ROW_PREFIX}{conv_id}");
            let bundle = SqlRowBundle {
                table: SUMMARY_TABLE.to_string(),
                pk_column: SUMMARY_PK.to_string(),
                pk_value: conv_id.clone(),
                columns: col_map,
            };
            let payload = serde_json::to_vec(&bundle)
                .map_err(|e| format!("serialize summary row failed: {e}"))?;
            let full_blake3 = blake3::hash(&payload).to_hex().to_string();
            cache_rows.push((rel_path.clone(), full_blake3.clone()));

            let prev = catalog
                .get_file_offset(AgentKind::Antigravity, &rel_path)
                .map_err(|e| e.to_string())?;
            if let Some((_, prev_hash, _)) = &prev {
                if prev_hash == &full_blake3 {
                    continue;
                }
            }

            let total_size = payload.len() as u64;
            let parent_hash = prev.map(|(_, h, _)| h);

            if batch_full(out, *batch_bytes) {
                hit_cap = true;
                break;
            }

            *batch_bytes += payload.len();
            out.push(PackEntry {
                agent: AgentKind::Antigravity,
                session_id: conv_id,
                rel_path,
                is_append: false,
                offset: 0,
                total_size,
                full_blake3,
                parent_hash,
                project_id: first_cwd.as_deref().map(normalize_project_id),
                original_cwd: first_cwd,
                title,
                git: None,
                payload,
            });
        }

        if !hit_cap {
            let cache_state = SummaryCacheState {
                fp_sig,
                rows: cache_rows,
            };
            if let Ok(json) = serde_json::to_string(&cache_state) {
                let _ = catalog.set_kv("ag_sum_cache", &json);
            }
        }

        Ok(conv_meta)
    }

    fn export_conversation_dbs(
        &self,
        catalog: &Catalog,
        conv_meta: &HashMap<String, (Option<String>, Option<String>)>,
        out: &mut Vec<PackEntry>,
        batch_bytes: &mut usize,
    ) -> Result<(), String> {
        let conv_dir = self.root.join("conversations");
        let Ok(rd) = std::fs::read_dir(&conv_dir) else {
            return Ok(());
        };

        let mut db_paths = Vec::new();
        for item in rd.flatten() {
            let path = item.path();
            if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("db") {
                db_paths.push(path);
            }
        }
        db_paths.sort();

        for db_path in db_paths {
            if batch_full(out, *batch_bytes) {
                break;
            }
            let Some(file_name) = db_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let rel_str = format!("conversations/{file_name}");
            if is_denylisted(AgentKind::Antigravity, &rel_str) {
                continue;
            }
            let Some(conv_id) = db_path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if !is_safe_conversation_id(conv_id) {
                continue;
            }
            let raw_db_len = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
            if raw_db_len > MAX_CONVERSATION_DB_BYTES {
                tracing::warn!(
                    "Skipping {rel_str}: size {raw_db_len} exceeds {} MiB cap",
                    MAX_CONVERSATION_DB_BYTES / (1024 * 1024)
                );
                continue;
            }

            let fp_sig = match db_fingerprint_sig(&db_path) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("Skipping {rel_str}: WAL fingerprint failed: {e}");
                    continue;
                }
            };
            let fp_key = format!("ag_walfp:{rel_str}");
            let prev = catalog
                .get_file_offset(AgentKind::Antigravity, &rel_str)
                .map_err(|e| e.to_string())?;

            // Zero-backup fast path: unchanged WAL fingerprint + committed catalog hash/size.
            if let (Some((prev_off, prev_hash, prev_size)), Ok(Some(cached))) =
                (&prev, catalog.get_kv(&fp_key))
            {
                let mut parts = cached.splitn(3, '|');
                if let (Some(c_fp), Some(c_hash), Some(c_size_s)) =
                    (parts.next(), parts.next(), parts.next())
                {
                    if let Ok(c_size) = c_size_s.parse::<u64>() {
                        if c_fp == fp_sig
                            && c_hash == prev_hash.as_str()
                            && c_size == *prev_off
                            && c_size == *prev_size
                        {
                            continue;
                        }
                    }
                }
            }

            let snap_path = temp_staging_path("ag-conv");
            let _cleanup = TempFileGuard::new(snap_path.clone());
            if let Err(e) = safe_sqlite_snapshot(&db_path, &snap_path) {
                tracing::warn!("Skipping {rel_str}: snapshot failed: {e}");
                continue;
            }

            let payload = std::fs::read(&snap_path).map_err(|e| e.to_string())?;
            if payload.is_empty() {
                continue;
            }
            if payload.len() as u64 > MAX_CONVERSATION_DB_BYTES {
                tracing::warn!(
                    "Skipping {rel_str}: snapshot size {} exceeds {} MiB cap",
                    payload.len(),
                    MAX_CONVERSATION_DB_BYTES / (1024 * 1024)
                );
                continue;
            }
            let total_size = payload.len() as u64;
            let full_blake3 = blake3::hash(&payload).to_hex().to_string();

            let _ = catalog.set_kv(&fp_key, &format!("{fp_sig}|{full_blake3}|{total_size}"));

            if let Some((_, prev_hash, _)) = &prev {
                if prev_hash == &full_blake3 {
                    continue;
                }
            }

            let (title, original_cwd) = conv_meta
                .get(conv_id)
                .cloned()
                .unwrap_or((None, None));
            let project_id = original_cwd.as_deref().map(normalize_project_id);
            let parent_hash = prev.map(|(_, h, _)| h);

            *batch_bytes += payload.len();
            out.push(PackEntry {
                agent: AgentKind::Antigravity,
                session_id: conv_id.to_string(),
                rel_path: rel_str,
                is_append: false,
                offset: 0,
                total_size,
                full_blake3,
                parent_hash,
                project_id,
                original_cwd,
                title,
                git: None,
                payload,
            });
        }

        Ok(())
    }

    fn export_brain_files(
        &self,
        catalog: &Catalog,
        conv_meta: &HashMap<String, (Option<String>, Option<String>)>,
        out: &mut Vec<PackEntry>,
        batch_bytes: &mut usize,
    ) -> Result<(), String> {
        let brain_dir = self.root.join("brain");
        if !brain_dir.is_dir() {
            return Ok(());
        }

        let mut files = Vec::new();
        walk_brain_dir(&brain_dir, &mut files, BRAIN_MAX_DEPTH, 0, false);
        files.sort();

        for path in files {
            if batch_full(out, *batch_bytes) {
                break;
            }
            let Ok(rel) = path.strip_prefix(&self.root) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if is_denylisted(AgentKind::Antigravity, &rel_str) {
                continue;
            }
            let Some(conv_id) = extract_brain_conversation_id(&rel_str) else {
                continue;
            };
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let size = meta.len();
            if size == 0 {
                continue;
            }
            if size > MAX_BRAIN_FILE_BYTES {
                tracing::debug!(
                    "Skipping brain artifact {rel_str}: size {size} exceeds 25 MiB cap"
                );
                continue;
            }

            let is_transcript = rel_str.ends_with(TRANSCRIPT_SUFFIX);
            let mtime_ns = file_mtime_nanos(&path);
            let mtime_key = format!("ag_bmtime:{rel_str}");

            let prev = catalog
                .get_file_offset(AgentKind::Antigravity, &rel_str)
                .map_err(|e| e.to_string())?;

            // Fast-path: skip unchanged files without reading contents.
            if let Some((prev_off, prev_hash, prev_size)) = &prev {
                if *prev_off == size && *prev_size == size {
                    if is_transcript {
                        continue;
                    }
                    if let Ok(Some(cached)) = catalog.get_kv(&mtime_key) {
                        if cached == format!("{mtime_ns}|{prev_hash}") {
                            continue;
                        }
                    }
                }
            }

            let (is_append, offset, payload, parent_hash) = if is_transcript {
                match &prev {
                    Some((prev_off, prev_hash, prev_size))
                        if size > *prev_off && size >= *prev_size =>
                    {
                        let mut f = File::open(&path).map_err(|e| e.to_string())?;
                        f.seek(SeekFrom::Start(*prev_off))
                            .map_err(|e| e.to_string())?;
                        let mut tail = Vec::with_capacity((size - *prev_off) as usize);
                        f.read_to_end(&mut tail).map_err(|e| e.to_string())?;
                        (true, *prev_off, tail, Some(prev_hash.clone()))
                    }
                    _ => {
                        let full = std::fs::read(&path).map_err(|e| e.to_string())?;
                        (false, 0, full, prev.as_ref().map(|(_, h, _)| h.clone()))
                    }
                }
            } else {
                let full = std::fs::read(&path).map_err(|e| e.to_string())?;
                (false, 0, full, prev.as_ref().map(|(_, h, _)| h.clone()))
            };

            if payload.is_empty() {
                continue;
            }

            let full_blake3 = if is_append {
                hash_file(&path).map_err(|e| e.to_string())?
            } else {
                blake3::hash(&payload).to_hex().to_string()
            };

            let _ = catalog.set_kv(&mtime_key, &format!("{mtime_ns}|{full_blake3}"));

            // Avoid re-exporting an artifact whose mtime changed without modifying bytes.
            if let Some((_, prev_hash, _)) = &prev {
                if prev_hash == &full_blake3 {
                    continue;
                }
            }

            let (title, original_cwd) = conv_meta
                .get(conv_id)
                .cloned()
                .unwrap_or((None, None));
            let project_id = original_cwd.as_deref().map(normalize_project_id);

            *batch_bytes += payload.len();
            out.push(PackEntry {
                agent: AgentKind::Antigravity,
                session_id: conv_id.to_string(),
                rel_path: rel_str,
                is_append,
                offset,
                total_size: size,
                full_blake3,
                parent_hash,
                project_id,
                original_cwd,
                title,
                git: None,
                payload,
            });
        }

        Ok(())
    }

    fn import_conversation_db(
        &self,
        entry: &PackEntry,
        norm_rel: &str,
        remote_device_id: &str,
        catalog: &Catalog,
        rollback: &RollbackStore,
    ) -> Result<ImportOutcome, String> {
        let file_name = norm_rel
            .strip_prefix("conversations/")
            .ok_or_else(|| format!("invalid conversation DB path: {norm_rel}"))?;
        if file_name.contains('/') || !file_name.ends_with(".db") {
            return Err(format!("invalid conversation DB filename: {norm_rel}"));
        }
        if entry.payload.is_empty() {
            return Err(format!("refusing to import empty DB payload for {norm_rel}"));
        }
        if entry.is_append {
            return Err(format!(
                "refusing append delta for binary SQLite DB {norm_rel}"
            ));
        }

        let target_path = self.root.join("conversations").join(file_name);
        let parent_dir = target_path
            .parent()
            .ok_or_else(|| "conversation DB target has no parent".to_string())?;
        std::fs::create_dir_all(parent_dir).map_err(|e| e.to_string())?;

        // Stage into a temp file on the same filesystem and verify PRAGMA quick_check BEFORE
        // touching the catalog DAG or any existing database file!
        let tmp_path = parent_dir.join(format!(".chatsync-{}.tmp", Uuid::new_v4().simple()));
        let cleanup = TempFileGuard::new(tmp_path.clone());
        std::fs::write(&tmp_path, &entry.payload).map_err(|e| e.to_string())?;
        verify_sqlite_quick_check(&tmp_path)?;

        let outcome = catalog
            .record_revision(
                AgentKind::Antigravity,
                &entry.session_id,
                remote_device_id,
                0,
                &entry.full_blake3,
                entry.parent_hash.as_deref(),
                entry.project_id.as_deref(),
                entry.title.as_deref(),
            )
            .map_err(|e| e.to_string())?;

        match outcome {
            RevisionOutcome::NoOp => Ok(ImportOutcome::SkippedNoOp),
            RevisionOutcome::FastForward => {
                let _ = rollback.snapshot_before_write(&target_path);
                std::fs::rename(&tmp_path, &target_path).map_err(|e| e.to_string())?;
                cleanup.disarm();

                // Remove stale WAL/SHM sidecars only when Antigravity is closed so SQLite never
                // replays old frames onto the newly replaced DB.
                if !self.is_app_running() {
                    remove_sqlite_sidecars(&target_path);
                }

                let new_size = std::fs::metadata(&target_path)
                    .map_err(|e| e.to_string())?
                    .len();
                let new_hash = hash_file(&target_path).map_err(|e| e.to_string())?;
                let _ = catalog.set_file_offset(
                    AgentKind::Antigravity,
                    norm_rel,
                    new_size,
                    &new_hash,
                    new_size,
                );
                if let Ok(fp_sig) = db_fingerprint_sig(&target_path) {
                    let _ = catalog.set_kv(
                        &format!("ag_walfp:{norm_rel}"),
                        &format!("{fp_sig}|{new_hash}|{new_size}"),
                    );
                }
                Ok(ImportOutcome::Applied { target_path })
            }
            RevisionOutcome::Conflict { .. } => {
                let short_dev = sanitize_short_dev(remote_device_id);
                let fork_session_id = format!("{}-fork-{short_dev}", entry.session_id);
                let fork_path = parent_dir.join(format!("{fork_session_id}.db"));
                if fork_path.exists() {
                    let _ = rollback.snapshot_before_write(&fork_path);
                }
                std::fs::rename(&tmp_path, &fork_path).map_err(|e| e.to_string())?;
                cleanup.disarm();

                let conflict = ConflictRecord {
                    id: Uuid::new_v4().to_string(),
                    agent: AgentKind::Antigravity,
                    session_id: entry.session_id.clone(),
                    fork_session_id: fork_session_id.clone(),
                    local_device_id: "local".into(),
                    remote_device_id: remote_device_id.to_string(),
                    created_at: Utc::now(),
                    resolved: false,
                    summary: format!(
                        "Both PCs edited '{}' offline. Saved remote DB as fork '{}' so zero turns were lost.",
                        entry.title.as_deref().unwrap_or(&entry.session_id),
                        fork_session_id
                    ),
                };
                let _ = catalog.record_conflict(&conflict);

                Ok(ImportOutcome::Forked {
                    fork_session_id,
                    target_path: fork_path,
                })
            }
        }
    }

    fn import_summary_row(
        &self,
        entry: &PackEntry,
        norm_rel: &str,
        catalog: &Catalog,
        rollback: &RollbackStore,
    ) -> Result<ImportOutcome, String> {
        let conv_id = norm_rel
            .strip_prefix(SUMMARY_ROW_PREFIX)
            .ok_or_else(|| format!("invalid summary row rel_path: {norm_rel}"))?;
        if !is_safe_conversation_id(conv_id) {
            return Err(format!("invalid summary row conversation_id: {conv_id:?}"));
        }

        if let Some((_, prev_hash, _)) = catalog
            .get_file_offset(AgentKind::Antigravity, norm_rel)
            .map_err(|e| e.to_string())?
        {
            if prev_hash == entry.full_blake3 {
                return Ok(ImportOutcome::SkippedNoOp);
            }
        }

        let bundle: SqlRowBundle = serde_json::from_slice(&entry.payload)
            .map_err(|e| format!("invalid summary row payload: {e}"))?;
        if bundle.table != SUMMARY_TABLE
            || bundle.pk_column != SUMMARY_PK
            || bundle.pk_value != conv_id
        {
            return Err(format!(
                "summary row envelope mismatch for {norm_rel}: got {}/{}={}",
                bundle.table, bundle.pk_column, bundle.pk_value
            ));
        }

        let db_path = self.root.join(SUMMARY_DB_NAME);
        if !db_path.is_file() {
            return Ok(ImportOutcome::Queued {
                reason: "conversation_summaries.db not initialized yet on destination — launch Antigravity once.".into(),
            });
        }

        let _ = rollback.snapshot_before_write(&db_path);

        let mut conn = Connection::open(&db_path)
            .map_err(|e| format!("open {SUMMARY_DB_NAME} failed: {e}"))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| format!("set busy_timeout failed: {e}"))?;

        let dest_cols: HashSet<String> = read_table_columns(&conn, SUMMARY_TABLE)?
            .into_iter()
            .collect();
        if !dest_cols.contains(SUMMARY_PK) {
            return Err(format!(
                "schema drift in {SUMMARY_DB_NAME}: table '{SUMMARY_TABLE}' missing '{SUMMARY_PK}'"
            ));
        }

        // Preserve newer local index rows when merging offline edits.
        if should_keep_existing_summary_row(&conn, &dest_cols, conv_id, &bundle.columns)? {
            return Ok(ImportOutcome::SkippedNoOp);
        }

        let mappings = catalog.list_path_mappings().unwrap_or_default();

        // Dynamically map only columns present in the destination schema.
        let mut insert_cols: Vec<String> = vec![SUMMARY_PK.to_string()];
        let mut insert_vals: Vec<Value> = vec![Value::Text(conv_id.to_string())];
        let mut update_assignments: Vec<String> = Vec::new();

        for (col_name, raw_val) in &bundle.columns {
            if col_name == SUMMARY_PK || !dest_cols.contains(col_name) {
                continue;
            }
            let sql_val = if col_name == "workspace_uris" {
                match raw_val {
                    SqlValueJson::Text(raw_uris) => {
                        let rewritten = rewrite_workspace_uris(
                            raw_uris,
                            entry.project_id.as_deref(),
                            &mappings,
                        );
                        Value::Text(rewritten)
                    }
                    other => json_to_sql_value(other)?,
                }
            } else {
                json_to_sql_value(raw_val)?
            };
            insert_cols.push(col_name.clone());
            insert_vals.push(sql_val);
            let q = quote_ident(col_name);
            update_assignments.push(format!("{q} = excluded.{q}"));
        }

        let col_list = insert_cols
            .iter()
            .map(|c| quote_ident(c))
            .collect::<Vec<_>>()
            .join(", ");
        let placeholders = (1..=insert_cols.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let pk_q = quote_ident(SUMMARY_PK);

        let sql = if update_assignments.is_empty() {
            format!(
                "INSERT OR IGNORE INTO {} ({col_list}) VALUES ({placeholders})",
                quote_ident(SUMMARY_TABLE)
            )
        } else {
            format!(
                "INSERT INTO {} ({col_list}) VALUES ({placeholders}) ON CONFLICT({pk_q}) DO UPDATE SET {}",
                quote_ident(SUMMARY_TABLE),
                update_assignments.join(", ")
            )
        };

        let tx = conn
            .transaction()
            .map_err(|e| format!("begin summary merge tx failed: {e}"))?;
        tx.execute(&sql, params_from_iter(insert_vals))
            .map_err(|e| format!("upsert summary row '{conv_id}' failed: {e}"))?;
        tx.commit()
            .map_err(|e| format!("commit summary merge tx failed: {e}"))?;

        let size = entry.payload.len() as u64;
        let _ = catalog.set_file_offset(
            AgentKind::Antigravity,
            norm_rel,
            size,
            &entry.full_blake3,
            size,
        );

        Ok(ImportOutcome::Applied {
            target_path: db_path,
        })
    }

    fn import_brain_file(
        &self,
        entry: &PackEntry,
        norm_rel: &str,
        remote_device_id: &str,
        catalog: &Catalog,
        rollback: &RollbackStore,
    ) -> Result<ImportOutcome, String> {
        if extract_brain_conversation_id(norm_rel).is_none() {
            return Err(format!("invalid brain artifact path: {norm_rel}"));
        }
        if entry.payload.len() as u64 > MAX_BRAIN_FILE_BYTES {
            return Ok(ImportOutcome::SkippedNoOp);
        }

        let target_path = self.root.join(norm_rel.replace('/', std::path::MAIN_SEPARATOR_STR));

        // Use per-file revision key so brain artifacts never collide with the conversation DB head.
        let outcome = catalog
            .record_revision(
                AgentKind::Antigravity,
                norm_rel,
                remote_device_id,
                0,
                &entry.full_blake3,
                entry.parent_hash.as_deref(),
                entry.project_id.as_deref(),
                entry.title.as_deref(),
            )
            .map_err(|e| e.to_string())?;

        match outcome {
            RevisionOutcome::NoOp => Ok(ImportOutcome::SkippedNoOp),
            RevisionOutcome::FastForward => {
                if let Some(parent) = target_path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                let _ = rollback.snapshot_before_write(&target_path);

                if entry.is_append {
                    if target_path.exists() {
                        let cur_len = std::fs::metadata(&target_path)
                            .map_err(|e| e.to_string())?
                            .len();
                        if cur_len == entry.offset {
                            let mut f = OpenOptions::new()
                                .append(true)
                                .open(&target_path)
                                .map_err(|e| e.to_string())?;
                            f.write_all(&entry.payload).map_err(|e| e.to_string())?;
                        } else {
                            return Ok(ImportOutcome::Queued {
                                reason: "Missing matching base chunk for brain transcript append; waiting for full snapshot.".into(),
                            });
                        }
                    } else if entry.offset == 0 {
                        let tmp = target_path
                            .parent()
                            .unwrap_or(&self.root)
                            .join(format!(".chatsync-{}.tmp", Uuid::new_v4().simple()));
                        let cleanup = TempFileGuard::new(tmp.clone());
                        std::fs::write(&tmp, &entry.payload).map_err(|e| e.to_string())?;
                        std::fs::rename(&tmp, &target_path).map_err(|e| e.to_string())?;
                        cleanup.disarm();
                    } else {
                        return Ok(ImportOutcome::Queued {
                            reason: "Missing base brain transcript for append delta; waiting for full snapshot.".into(),
                        });
                    }
                } else {
                    let tmp = target_path
                        .parent()
                        .unwrap_or(&self.root)
                        .join(format!(".chatsync-{}.tmp", Uuid::new_v4().simple()));
                    let cleanup = TempFileGuard::new(tmp.clone());
                    std::fs::write(&tmp, &entry.payload).map_err(|e| e.to_string())?;
                    std::fs::rename(&tmp, &target_path).map_err(|e| e.to_string())?;
                    cleanup.disarm();
                }

                let new_size = std::fs::metadata(&target_path)
                    .map_err(|e| e.to_string())?
                    .len();
                let new_hash = hash_file(&target_path).map_err(|e| e.to_string())?;
                let mtime_ns = file_mtime_nanos(&target_path);
                let _ = catalog.set_file_offset(
                    AgentKind::Antigravity,
                    norm_rel,
                    new_size,
                    &new_hash,
                    new_size,
                );
                let _ = catalog.set_kv(
                    &format!("ag_bmtime:{norm_rel}"),
                    &format!("{mtime_ns}|{new_hash}"),
                );
                Ok(ImportOutcome::Applied { target_path })
            }
            RevisionOutcome::Conflict { .. } => {
                let short_dev = sanitize_short_dev(remote_device_id);
                let fork_path = fork_file_path(&target_path, &short_dev);
                if let Some(parent) = fork_path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                if entry.is_append && target_path.exists() {
                    let cur_len = std::fs::metadata(&target_path)
                        .map_err(|e| e.to_string())?
                        .len();
                    if cur_len == entry.offset {
                        std::fs::copy(&target_path, &fork_path).map_err(|e| e.to_string())?;
                        let mut f = OpenOptions::new()
                            .append(true)
                            .open(&fork_path)
                            .map_err(|e| e.to_string())?;
                        f.write_all(&entry.payload).map_err(|e| e.to_string())?;
                    } else {
                        std::fs::write(&fork_path, &entry.payload).map_err(|e| e.to_string())?;
                    }
                } else {
                    std::fs::write(&fork_path, &entry.payload).map_err(|e| e.to_string())?;
                }

                let fork_session_id = format!("{}-fork-{short_dev}", entry.session_id);
                let conflict = ConflictRecord {
                    id: Uuid::new_v4().to_string(),
                    agent: AgentKind::Antigravity,
                    session_id: entry.session_id.clone(),
                    fork_session_id: fork_session_id.clone(),
                    local_device_id: "local".into(),
                    remote_device_id: remote_device_id.to_string(),
                    created_at: Utc::now(),
                    resolved: false,
                    summary: format!(
                        "Both PCs edited brain artifact '{}' offline. Saved remote copy as '{}' so nothing was lost.",
                        norm_rel,
                        fork_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("fork")
                    ),
                };
                let _ = catalog.record_conflict(&conflict);

                Ok(ImportOutcome::Forked {
                    fork_session_id,
                    target_path: fork_path,
                })
            }
        }
    }
}

impl AgentAdapter for AntigravityAdapter {
    fn kind(&self) -> AgentKind {
        AgentKind::Antigravity
    }

    fn root_dir(&self) -> PathBuf {
        self.root.clone()
    }

    fn verify_schema(&self) -> SchemaCheckResult {
        if !self.root.exists() {
            return SchemaCheckResult {
                agent: AgentKind::Antigravity,
                detected: false,
                compatible: false,
                write_enabled: false,
                summary: "Google Antigravity directory not found (~/.gemini/antigravity)".into(),
                details: vec!["Run Antigravity once to initialize local storage.".into()],
            };
        }

        let mut details = Vec::new();
        let mut compatible = true;

        let sum_db = self.root.join(SUMMARY_DB_NAME);
        if sum_db.is_file() {
            match check_required_columns_ro_immutable(
                &sum_db,
                SUMMARY_TABLE,
                REQUIRED_SUMMARY_COLS,
            ) {
                Ok(info) => details.push(format!("{SUMMARY_DB_NAME}: OK ({info})")),
                Err(e) => {
                    compatible = false;
                    details.push(format!("{SUMMARY_DB_NAME} schema drift: {e}"));
                }
            }
        } else {
            compatible = false;
            details.push(format!("{SUMMARY_DB_NAME} missing"));
        }

        let conv_dir = self.root.join("conversations");
        let mut db_count = 0usize;
        if conv_dir.is_dir() {
            db_count = std::fs::read_dir(&conv_dir)
                .map(|rd| {
                    rd.flatten()
                        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("db"))
                        .count()
                })
                .unwrap_or(0);
            details.push(format!("conversations/: {db_count} per-conversation .db files"));
        } else {
            compatible = false;
            details.push("conversations/ directory missing".into());
        }

        let proto = self.root.join(PROTO_INDEX_NAME);
        if proto.is_file() {
            let size = std::fs::metadata(&proto).map(|m| m.len()).unwrap_or(0);
            details.push(format!(
                "{PROTO_INDEX_NAME}: present ({size} bytes; preserved safely, never overwritten)"
            ));
        }

        SchemaCheckResult {
            agent: AgentKind::Antigravity,
            detected: true,
            compatible,
            write_enabled: compatible,
            summary: if compatible {
                format!(
                    "Compatible · {db_count} conversation DBs (WAL-gated snapshot & logical merge ready)"
                )
            } else {
                "Schema mismatch detected — adapter paused safely".into()
            },
            details,
        }
    }

    fn is_app_running(&self) -> bool {
        #[cfg(windows)]
        {
            if let Ok(out) = hidden_command("tasklist")
                .args(["/FI", "IMAGENAME eq antigravity.exe", "/NH"])
                .output()
            {
                let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
                return text.contains("antigravity.exe");
            }
            false
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    fn export_deltas(&self, catalog: &Catalog) -> Result<Vec<PackEntry>, String> {
        let mut entries = Vec::new();
        let mut batch_bytes = 0usize;
        if !self.root.exists() {
            return Ok(entries);
        }

        let conv_meta = self.export_summary_rows(catalog, &mut entries, &mut batch_bytes)?;
        if !batch_full(&entries, batch_bytes) {
            self.export_conversation_dbs(catalog, &conv_meta, &mut entries, &mut batch_bytes)?;
        }
        if !batch_full(&entries, batch_bytes) {
            self.export_brain_files(catalog, &conv_meta, &mut entries, &mut batch_bytes)?;
        }
        self.record_proto_presence(catalog);

        Ok(entries)
    }

    fn import_entry(
        &self,
        entry: &PackEntry,
        remote_device_id: &str,
        catalog: &Catalog,
        rollback: &RollbackStore,
        allow_when_running: bool,
    ) -> Result<ImportOutcome, String> {
        let norm_rel = entry.rel_path.replace('\\', "/");

        // Never overwrite or corrupt the opaque protobuf index.
        if norm_rel == PROTO_INDEX_NAME {
            tracing::warn!(
                "Ignoring incoming {PROTO_INDEX_NAME} write to avoid corrupting unknown protobuf fields"
            );
            let _ = catalog.set_kv("ag_proto_remote_seen", remote_device_id);
            return Ok(ImportOutcome::SkippedNoOp);
        }

        if let Some(conv_id) = norm_rel.strip_prefix(SUMMARY_ROW_PREFIX) {
            if !is_safe_conversation_id(conv_id) {
                return Err(format!("invalid summary row rel_path: {norm_rel}"));
            }
            if !allow_when_running && self.is_app_running() {
                return Ok(ImportOutcome::Queued {
                    reason: "Google Antigravity is currently running — close it or click Apply."
                        .into(),
                });
            }
            return self.import_summary_row(entry, &norm_rel, catalog, rollback);
        }

        if !is_safe_rel_path(&norm_rel) {
            return Err(format!("unsafe relative path rejected: {norm_rel}"));
        }
        if is_denylisted(AgentKind::Antigravity, &norm_rel) {
            return Ok(ImportOutcome::SkippedNoOp);
        }
        if !allow_when_running && self.is_app_running() {
            return Ok(ImportOutcome::Queued {
                reason: "Google Antigravity is currently running — close it or click Apply.".into(),
            });
        }

        if norm_rel.starts_with("conversations/") && norm_rel.ends_with(".db") {
            return self.import_conversation_db(entry, &norm_rel, remote_device_id, catalog, rollback);
        }

        if norm_rel.starts_with("brain/") {
            return self.import_brain_file(entry, &norm_rel, remote_device_id, catalog, rollback);
        }

        Ok(ImportOutcome::SkippedNoOp)
    }
}

/// Guard that deletes a temporary staging file on drop unless disarmed after atomic rename.
struct TempFileGuard {
    path: PathBuf,
    active: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn disarm(mut self) {
        self.active = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active && self.path.exists() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn temp_staging_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("chatsync-{tag}-{}.db", Uuid::new_v4().simple()))
}

fn sqlite_ro_immutable_uri(db_path: &Path) -> String {
    let raw = db_path.to_string_lossy();
    let stripped = raw.strip_prefix("\\\\?\\").unwrap_or(&raw);
    let slash = stripped.replace('\\', "/");
    let mut encoded = String::with_capacity(slash.len() + 16);
    for b in slash.bytes() {
        match b {
            b'%' => encoded.push_str("%25"),
            b' ' => encoded.push_str("%20"),
            b'#' => encoded.push_str("%23"),
            b'?' => encoded.push_str("%3F"),
            _ => encoded.push(b as char),
        }
    }
    if encoded.starts_with('/') {
        format!("file://{encoded}?mode=ro&immutable=1")
    } else {
        format!("file:///{encoded}?mode=ro&immutable=1")
    }
}

fn check_required_columns_ro_immutable(
    db_path: &Path,
    table: &str,
    required: &[&str],
) -> Result<String, String> {
    let uri = sqlite_ro_immutable_uri(db_path);
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("open failed: {e}"))?;

    let cols: HashSet<String> = read_table_columns(&conn, table)?.into_iter().collect();
    if cols.is_empty() {
        return Err(format!("table '{table}' missing"));
    }
    let missing: Vec<&&str> = required.iter().filter(|c| !cols.contains(**c)).collect();
    if !missing.is_empty() {
        return Err(format!("missing columns {missing:?} in '{table}'"));
    }
    let count: i64 = conn
        .query_row(
            &format!("SELECT COUNT(*) FROM {}", quote_ident(table)),
            [],
            |r| r.get(0),
        )
        .unwrap_or(-1);
    Ok(format!("{table}: {count} rows, {} cols", cols.len()))
}

fn read_table_columns(conn: &Connection, table: &str) -> Result<Vec<String>, String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({})", quote_ident(table)))
        .map_err(|e| format!("table_info({table}) failed: {e}"))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| format!("table_info query failed: {e}"))?;
    let mut cols = Vec::new();
    for r in rows {
        cols.push(r.map_err(|e| e.to_string())?);
    }
    Ok(cols)
}

fn verify_sqlite_quick_check(db_path: &Path) -> Result<(), String> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("SQLite open failed during quick_check: {e}"))?;

    let mut stmt = conn
        .prepare("PRAGMA quick_check;")
        .map_err(|e| format!("PRAGMA quick_check prepare failed: {e}"))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| format!("PRAGMA quick_check query failed: {e}"))?;
    let mut results = Vec::new();
    for r in rows {
        results.push(r.map_err(|e| format!("PRAGMA quick_check row failed: {e}"))?);
    }
    if results.len() == 1 && results[0] == "ok" {
        Ok(())
    } else {
        Err(format!("PRAGMA quick_check failed: {}", results.join("; ")))
    }
}

fn remove_sqlite_sidecars(db_path: &Path) {
    let ext = db_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("db");
    for suffix in ["wal", "shm"] {
        let sidecar = db_path.with_extension(format!("{ext}-{suffix}"));
        if sidecar.exists() {
            let _ = std::fs::remove_file(&sidecar);
        }
    }
}

fn db_fingerprint_sig(db_path: &Path) -> Result<String, String> {
    let fp = read_wal_fingerprint(db_path).map_err(|e| e.to_string())?;
    let ext = db_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("db");
    let wal_path = db_path.with_extension(format!("{ext}-wal"));
    let db_mtime = file_mtime_nanos(db_path);
    let wal_mtime = if wal_path.exists() {
        file_mtime_nanos(&wal_path)
    } else {
        0
    };
    Ok(format!(
        "{}:{}:{}:{}:{}",
        fp.db_size, fp.wal_size, fp.wal_header_hex, db_mtime, wal_mtime
    ))
}

fn file_mtime_nanos(path: &Path) -> u128 {
    std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn should_keep_existing_summary_row(
    conn: &Connection,
    dest_cols: &HashSet<String>,
    conv_id: &str,
    incoming: &BTreeMap<String, SqlValueJson>,
) -> Result<bool, String> {
    let has_mtime = dest_cols.contains("last_modified_time");
    if !has_mtime {
        return Ok(false);
    }
    let has_steps = dest_cols.contains("step_count");
    let sql = if has_steps {
        format!(
            "SELECT {}, {} FROM {} WHERE {} = ?1",
            quote_ident("last_modified_time"),
            quote_ident("step_count"),
            quote_ident(SUMMARY_TABLE),
            quote_ident(SUMMARY_PK)
        )
    } else {
        format!(
            "SELECT {} FROM {} WHERE {} = ?1",
            quote_ident("last_modified_time"),
            quote_ident(SUMMARY_TABLE),
            quote_ident(SUMMARY_PK)
        )
    };

    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("prepare existing summary lookup failed: {e}"))?;
    let mut rows = stmt
        .query([conv_id])
        .map_err(|e| format!("query existing summary lookup failed: {e}"))?;
    let Some(row) = rows
        .next()
        .map_err(|e| format!("read existing summary lookup failed: {e}"))?
    else {
        return Ok(false);
    };

    let local_mtime = value_ref_to_json(row.get_ref(0).map_err(|e| e.to_string())?);
    let Some(inc_mtime) = incoming.get("last_modified_time") else {
        return Ok(false);
    };

    match compare_sql_timestamps(&local_mtime, inc_mtime) {
        Some(std::cmp::Ordering::Greater) => Ok(true),
        Some(std::cmp::Ordering::Equal) if has_steps => {
            let local_steps = value_ref_to_json(row.get_ref(1).map_err(|e| e.to_string())?);
            if let (SqlValueJson::Integer(ls), Some(SqlValueJson::Integer(rs))) =
                (local_steps, incoming.get("step_count"))
            {
                Ok(ls > *rs)
            } else {
                Ok(false)
            }
        }
        _ => Ok(false),
    }
}

fn compare_sql_timestamps(a: &SqlValueJson, b: &SqlValueJson) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (SqlValueJson::Integer(x), SqlValueJson::Integer(y)) => Some(x.cmp(y)),
        (SqlValueJson::Real(x), SqlValueJson::Real(y)) => Some(x.total_cmp(y)),
        (SqlValueJson::Text(x), SqlValueJson::Text(y)) => {
            match (
                DateTime::parse_from_rfc3339(x),
                DateTime::parse_from_rfc3339(y),
            ) {
                (Ok(dx), Ok(dy)) => Some(dx.cmp(&dy)),
                _ => Some(x.cmp(y)),
            }
        }
        _ => None,
    }
}

fn value_ref_to_json(v: ValueRef<'_>) -> SqlValueJson {
    match v {
        ValueRef::Null => SqlValueJson::Null,
        ValueRef::Integer(i) => SqlValueJson::Integer(i),
        ValueRef::Real(f) => {
            if f.is_finite() {
                SqlValueJson::Real(f)
            } else {
                SqlValueJson::Null
            }
        }
        ValueRef::Text(bytes) => match std::str::from_utf8(bytes) {
            Ok(s) => SqlValueJson::Text(s.to_string()),
            Err(_) => SqlValueJson::BlobB64(BASE64.encode(bytes)),
        },
        ValueRef::Blob(bytes) => SqlValueJson::BlobB64(BASE64.encode(bytes)),
    }
}

fn json_to_sql_value(v: &SqlValueJson) -> Result<Value, String> {
    match v {
        SqlValueJson::Null => Ok(Value::Null),
        SqlValueJson::Integer(i) => Ok(Value::Integer(*i)),
        SqlValueJson::Real(f) => Ok(Value::Real(*f)),
        SqlValueJson::Text(s) => Ok(Value::Text(s.clone())),
        SqlValueJson::BlobB64(b64) => {
            let bytes = BASE64
                .decode(b64)
                .map_err(|e| format!("invalid base64 BLOB payload: {e}"))?;
            Ok(Value::Blob(bytes))
        }
    }
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn is_safe_conversation_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && !id.contains('/')
        && !id.contains('\\')
        && !id.contains(':')
        && !id.contains('\0')
}

fn is_safe_rel_path(norm_rel: &str) -> bool {
    if norm_rel.is_empty()
        || norm_rel.starts_with('/')
        || norm_rel.contains(':')
        || norm_rel.contains('\0')
    {
        return false;
    }
    norm_rel
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn extract_brain_conversation_id(norm_rel: &str) -> Option<&str> {
    let rest = norm_rel.strip_prefix("brain/")?;
    let mut parts = rest.splitn(2, '/');
    let conv_id = parts.next()?;
    let sub = parts.next()?;
    if sub.is_empty() || !is_safe_conversation_id(conv_id) {
        return None;
    }
    Some(conv_id)
}

fn sanitize_short_dev(remote_device_id: &str) -> String {
    let s: String = remote_device_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(6)
        .collect();
    if s.is_empty() {
        "remote".into()
    } else {
        s
    }
}

fn fork_file_path(target_path: &Path, short_dev: &str) -> PathBuf {
    let stem = target_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("artifact");
    match target_path.extension().and_then(|e| e.to_str()) {
        Some(ext) if !ext.is_empty() => target_path.with_file_name(format!("{stem}-fork-{short_dev}.{ext}")),
        _ => target_path.with_file_name(format!("{stem}-fork-{short_dev}")),
    }
}

fn walk_brain_dir(
    dir: &Path,
    out: &mut Vec<PathBuf>,
    max_depth: usize,
    depth: usize,
    in_sys_gen: bool,
) {
    if max_depth == 0 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            // Skip descending into high-noise ephemeral subtrees inside brain/<conversation_id>/.
            if depth == 1 && (name == "scratch" || name == "browser_sandbox") {
                continue;
            }
            if in_sys_gen && depth == 2 && (name == "steps" || name == "tasks") {
                continue;
            }
            let next_sys_gen = in_sys_gen || (depth == 1 && name == ".system_generated");
            walk_brain_dir(&path, out, max_depth - 1, depth + 1, next_sys_gen);
        } else if ft.is_file() {
            out.push(path);
        }
    }
}

fn hash_file(path: &Path) -> std::io::Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn is_windows_drive_path(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Convert a `file://` URI (Windows or POSIX, percent-encoded or plain) into a local path string.
fn file_uri_to_path(uri: &str) -> Option<String> {
    let trimmed = uri.trim();
    if let Some(rest) = trimmed.strip_prefix("file://") {
        let path_part = if let Some(after_lh) = rest.strip_prefix("localhost/") {
            format!("/{after_lh}")
        } else if rest.starts_with('/') {
            rest.to_string()
        } else {
            // Windows UNC URI: file://server/share/path
            let decoded = percent_decode(rest);
            return Some(format!("//{decoded}"));
        };
        let decoded = percent_decode(&path_part);
        if decoded.starts_with('/') && is_windows_drive_path(&decoded[1..]) {
            Some(decoded[1..].to_string())
        } else {
            Some(decoded)
        }
    } else if !trimmed.is_empty() {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Convert a Windows or POSIX path string into a properly percent-encoded `file:///` URI.
fn path_to_file_uri(local_path: &str) -> String {
    let slash = local_path.replace('\\', "/");
    let is_win = is_windows_drive_path(&slash);
    let mut encoded = String::with_capacity(slash.len() + 16);
    for (idx, b) in slash.bytes().enumerate() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/')
            || (is_win && idx == 1 && b == b':');
        if keep {
            encoded.push(b as char);
        } else {
            encoded.push_str(&format!("%{b:02X}"));
        }
    }
    if encoded.starts_with('/') {
        format!("file://{encoded}")
    } else {
        format!("file:///{encoded}")
    }
}

fn normalize_path_for_match(raw: &str) -> (String, String) {
    let decoded = file_uri_to_path(raw).unwrap_or_else(|| raw.to_string());
    let mut slash = decoded.replace('\\', "/");
    while slash.len() > 1 && slash.ends_with('/') {
        if slash.len() == 3 && is_windows_drive_path(&slash) {
            break;
        }
        slash.pop();
    }
    let key = if is_windows_drive_path(&slash) {
        slash.to_ascii_lowercase()
    } else {
        slash.clone()
    };
    (slash, key)
}

fn normalize_project_id(raw_path: &str) -> String {
    normalize_path_for_match(raw_path).1
}

fn first_workspace_path(raw_uris: &str) -> Option<String> {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_uris) {
        match val {
            serde_json::Value::Array(items) => {
                for item in items {
                    if let Some(s) = item.as_str() {
                        if let Some(p) = file_uri_to_path(s) {
                            return Some(p);
                        }
                    }
                }
            }
            serde_json::Value::String(s) => return file_uri_to_path(&s),
            _ => {}
        }
    }
    file_uri_to_path(raw_uris)
}

fn remap_single_workspace_uri(
    uri: &str,
    entry_project_id: Option<&str>,
    mappings: &[PathMappingRecord],
) -> String {
    if mappings.is_empty() {
        return uri.to_string();
    }
    let had_trailing_slash = uri.trim_end().ends_with('/');
    let (decoded_slash, match_key) = normalize_path_for_match(uri);

    // 1. Prefer the longest prefix match against mapping.project_id (handles raw paths & file:///).
    let mut best: Option<(usize, &PathMappingRecord, String)> = None;
    for m in mappings {
        let (_, map_key) = normalize_path_for_match(&m.project_id);
        if map_key.is_empty() {
            continue;
        }
        let is_match = if match_key == map_key {
            Some(String::new())
        } else if let Some(suffix) = match_key.strip_prefix(&map_key) {
            if map_key.ends_with('/') {
                let len = map_key.len();
                Some(decoded_slash[len..].to_string())
            } else if suffix.starts_with('/') {
                let len = map_key.len();
                Some(decoded_slash[len..].to_string())
            } else {
                None
            }
        } else {
            None
        };

        if let Some(rel_suffix) = is_match {
            let map_len = map_key.len();
            if best.as_ref().map(|(l, _, _)| map_len > *l).unwrap_or(true) {
                best = Some((map_len, m, rel_suffix));
            }
        }
    }

    if let Some((_, mapping, rel_suffix)) = best {
        let base = mapping.local_path.to_string_lossy();
        let base_slash = base.replace('\\', "/");
        let base_trim = if base_slash.len() > 1 && base_slash.ends_with('/') {
            if base_slash.len() == 3 && is_windows_drive_path(&base_slash) {
                base_slash.as_str()
            } else {
                base_slash.trim_end_matches('/')
            }
        } else {
            base_slash.as_str()
        };
        let mut combined = if rel_suffix.is_empty() {
            base_trim.to_string()
        } else if base_trim.ends_with('/') {
            format!("{base_trim}{}", rel_suffix.trim_start_matches('/'))
        } else {
            format!("{base_trim}{rel_suffix}")
        };
        if had_trailing_slash && !combined.ends_with('/') {
            combined.push('/');
        }
        return if uri.trim_start().starts_with("file://") {
            path_to_file_uri(&combined)
        } else {
            combined
        };
    }

    // 2. Fallback: exact non-path project_id match (e.g., normalized Git remote URL mapping)
    // so path-based mappings never clobber unrelated URIs in a multi-root workspace.
    if let Some(pid) = entry_project_id {
        if let Some(mapping) = mappings.iter().find(|m| {
            let mp = m.project_id.trim();
            !mp.starts_with("file://")
                && !mp.starts_with('/')
                && !is_windows_drive_path(mp)
                && mp == pid
        }) {
            let mut target = mapping.local_path.to_string_lossy().to_string();
            if had_trailing_slash && !target.ends_with('/') && !target.ends_with('\\') {
                target.push('/');
            }
            return if uri.trim_start().starts_with("file://") {
                path_to_file_uri(&target)
            } else {
                target
            };
        }
    }

    uri.to_string()
}

/// Rewrite `workspace_uris` (JSON array, JSON string, or raw URI/path) across Windows/POSIX.
pub fn rewrite_workspace_uris(
    raw: &str,
    entry_project_id: Option<&str>,
    mappings: &[PathMappingRecord],
) -> String {
    if mappings.is_empty() || raw.is_empty() {
        return raw.to_string();
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
        match val {
            serde_json::Value::Array(items) => {
                let mapped: Vec<serde_json::Value> = items
                    .into_iter()
                    .map(|item| match item {
                        serde_json::Value::String(s) => serde_json::Value::String(
                            remap_single_workspace_uri(&s, entry_project_id, mappings),
                        ),
                        other => other,
                    })
                    .collect();
                return serde_json::to_string(&mapped).unwrap_or_else(|_| raw.to_string());
            }
            serde_json::Value::String(s) => {
                let mapped = remap_single_workspace_uri(&s, entry_project_id, mappings);
                return serde_json::to_string(&mapped).unwrap_or_else(|_| raw.to_string());
            }
            _ => return raw.to_string(),
        }
    }
    remap_single_workspace_uri(raw, entry_project_id, mappings)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestFixture {
        root_a: PathBuf,
        root_b: PathBuf,
        home_a: PathBuf,
        home_b: PathBuf,
    }

    impl TestFixture {
        fn new(name: &str) -> Self {
            let id = Uuid::new_v4().simple().to_string();
            let base = std::env::temp_dir().join(format!("cs-ag-{name}-{id}"));
            let root_a = base.join("root-a");
            let root_b = base.join("root-b");
            let home_a = base.join("home-a");
            let home_b = base.join("home-b");
            std::fs::create_dir_all(root_a.join("conversations")).unwrap();
            std::fs::create_dir_all(root_b.join("conversations")).unwrap();
            Self {
                root_a,
                root_b,
                home_a,
                home_b,
            }
        }
    }

    impl Drop for TestFixture {
        fn drop(&mut self) {
            if let Some(parent) = self.root_a.parent() {
                let _ = std::fs::remove_dir_all(parent);
            }
        }
    }

    fn init_summary_db(root: &Path, include_fts: bool, include_extra_col: bool) -> PathBuf {
        let db = root.join(SUMMARY_DB_NAME);
        let conn = Connection::open(&db).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        let extra = if include_extra_col {
            ", local_extra TEXT"
        } else {
            ""
        };
        conn.execute_batch(&format!(
            "CREATE TABLE conversation_summaries (
                conversation_id TEXT PRIMARY KEY,
                title TEXT,
                preview TEXT,
                step_count INTEGER,
                last_modified_time TEXT,
                workspace_uris TEXT,
                raw_summary BLOB
                {extra}
            );"
        ))
        .unwrap();
        if include_fts {
            conn.execute_batch(
                "CREATE VIRTUAL TABLE conversations_fts USING fts5(conversation_id, title);
                 INSERT INTO conversations_fts(conversation_id, title) VALUES('local-keep', 'Local Untouched');",
            )
            .unwrap();
        }
        db
    }

    fn init_conv_db(path: &Path, step_text: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let conn = Connection::open(path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS trajectory_meta (trajectory_id TEXT PRIMARY KEY, cascade_id TEXT);
             CREATE TABLE IF NOT EXISTS steps (idx INTEGER PRIMARY KEY, step_type TEXT, step_payload BLOB);",
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO trajectory_meta(trajectory_id, cascade_id) VALUES('t1', 'c1')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO steps(idx, step_type, step_payload) VALUES(0, 'user', ?1)",
            [step_text.as_bytes()],
        )
        .unwrap();
    }

    fn commit_offset(cat: &Catalog, e: &PackEntry) {
        cat.set_file_offset(
            AgentKind::Antigravity,
            &e.rel_path,
            e.total_size,
            &e.full_blake3,
            e.total_size,
        )
        .unwrap();
    }

    #[test]
    fn wal_snapshot_export_import_skip_unchanged_and_quick_check() {
        let fx = TestFixture::new("wal");
        let conv_a = fx.root_a.join("conversations").join("conv-1.db");
        let conn_a = {
            init_conv_db(&conv_a, "turn-1");
            // Keep a live WAL writer open while snapshotting!
            let c = Connection::open(&conv_a).unwrap();
            c.execute(
                "INSERT INTO steps(idx, step_type, step_payload) VALUES(1, 'assistant', ?1)",
                [b"turn-2".as_slice()],
            )
            .unwrap();
            c
        };

        let adapter_a = AntigravityAdapter::new(fx.root_a.clone());
        let adapter_b = AntigravityAdapter::new(fx.root_b.clone());
        let cat_a = Catalog::open(&fx.home_a).unwrap();
        let cat_b = Catalog::open(&fx.home_b).unwrap();
        let rb_b = RollbackStore::new(&fx.home_b, 20 * 1024 * 1024).unwrap();

        let deltas1 = adapter_a.export_deltas(&cat_a).unwrap();
        assert_eq!(deltas1.len(), 1);
        assert_eq!(deltas1[0].rel_path, "conversations/conv-1.db");
        assert!(!deltas1[0].is_append);
        commit_offset(&cat_a, &deltas1[0]);

        // Unchanged DB must be skipped with zero backup cost!
        let deltas_noop = adapter_a.export_deltas(&cat_a).unwrap();
        assert!(deltas_noop.is_empty());

        // Import onto B and verify WAL-committed turn-2 arrived intact.
        match adapter_b
            .import_entry(&deltas1[0], "devA111", &cat_b, &rb_b, true)
            .unwrap()
        {
            ImportOutcome::Applied { target_path } => {
                verify_sqlite_quick_check(&target_path).unwrap();
                let conn_b = Connection::open(&target_path).unwrap();
                let count: i64 = conn_b
                    .query_row("SELECT COUNT(*) FROM steps", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(count, 2);
            }
            other => panic!("expected Applied, got {other:?}"),
        }

        // Append turn-3 on A -> WAL changes -> must re-export and fast-forward B with rollback backup.
        conn_a
            .execute(
                "INSERT INTO steps(idx, step_type, step_payload) VALUES(2, 'user', ?1)",
                [b"turn-3".as_slice()],
            )
            .unwrap();
        let deltas2 = adapter_a.export_deltas(&cat_a).unwrap();
        assert_eq!(deltas2.len(), 1);
        assert_eq!(deltas2[0].parent_hash.as_deref(), Some(deltas1[0].full_blake3.as_str()));
        commit_offset(&cat_a, &deltas2[0]);

        let out2 = adapter_b
            .import_entry(&deltas2[0], "devA111", &cat_b, &rb_b, true)
            .unwrap();
        assert!(matches!(out2, ImportOutcome::Applied { .. }));
        assert!(!rb_b.list_entries().unwrap().is_empty());

        let conn_b = Connection::open(fx.root_b.join("conversations").join("conv-1.db")).unwrap();
        let count: i64 = conn_b
            .query_row("SELECT COUNT(*) FROM steps", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 3);

        // Corrupt payload must fail quick_check and NOT advance catalog head!
        let mut corrupt = deltas2[0].clone();
        corrupt.parent_hash = Some(deltas2[0].full_blake3.clone());
        corrupt.full_blake3 = "corrupt-hash".into();
        corrupt.payload = b"not a valid sqlite database at all".to_vec();
        let err = adapter_b.import_entry(&corrupt, "devA111", &cat_b, &rb_b, true);
        assert!(err.is_err());
        assert_eq!(
            cat_b
                .get_session_head(AgentKind::Antigravity, "conv-1")
                .unwrap()
                .as_deref(),
            Some(deltas2[0].full_blake3.as_str())
        );

        drop(conn_a);
    }

    #[test]
    fn conflict_fork_preserves_remote_db_and_records_conflict() {
        let fx = TestFixture::new("conflict");
        let conv_a = fx.root_a.join("conversations").join("conv-x.db");
        let conv_c = fx.root_a.join("conversations").join("conv-c.db");
        init_conv_db(&conv_a, "local-branch");
        init_conv_db(&conv_c, "remote-branch");

        let adapter_a = AntigravityAdapter::new(fx.root_a.clone());
        let adapter_b = AntigravityAdapter::new(fx.root_b.clone());
        let cat_a = Catalog::open(&fx.home_a).unwrap();
        let cat_b = Catalog::open(&fx.home_b).unwrap();
        let rb_b = RollbackStore::new(&fx.home_b, 20 * 1024 * 1024).unwrap();

        let deltas = adapter_a.export_deltas(&cat_a).unwrap();
        let local_entry = deltas
            .iter()
            .find(|e| e.session_id == "conv-x")
            .unwrap()
            .clone();
        let mut remote_entry = deltas
            .iter()
            .find(|e| e.session_id == "conv-c")
            .unwrap()
            .clone();

        // Seed B with local_entry.
        assert!(matches!(
            adapter_b
                .import_entry(&local_entry, "devA111", &cat_b, &rb_b, true)
                .unwrap(),
            ImportOutcome::Applied { .. }
        ));

        // Simulate divergent edit from devC999 pointing to a stale ancestor.
        remote_entry.session_id = "conv-x".into();
        remote_entry.rel_path = "conversations/conv-x.db".into();
        remote_entry.parent_hash = Some("stale-ancestor".into());
        remote_entry.full_blake3 = "divergent-remote-hash".into();

        match adapter_b
            .import_entry(&remote_entry, "devC999", &cat_b, &rb_b, true)
            .unwrap()
        {
            ImportOutcome::Forked {
                fork_session_id,
                target_path,
            } => {
                assert_eq!(fork_session_id, "conv-x-fork-devC99");
                assert_eq!(
                    target_path.file_name().unwrap().to_str().unwrap(),
                    "conv-x-fork-devC99.db"
                );
                verify_sqlite_quick_check(&target_path).unwrap();
                let conn = Connection::open(&target_path).unwrap();
                let payload: Vec<u8> = conn
                    .query_row("SELECT step_payload FROM steps WHERE idx = 0", [], |r| {
                        r.get(0)
                    })
                    .unwrap();
                assert_eq!(payload, b"remote-branch");
            }
            other => panic!("expected Forked, got {other:?}"),
        }

        // Original local DB must remain untouched with local-branch!
        let local_conn = Connection::open(fx.root_b.join("conversations").join("conv-x.db")).unwrap();
        let local_payload: Vec<u8> = local_conn
            .query_row("SELECT step_payload FROM steps WHERE idx = 0", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(local_payload, b"local-branch");

        let conflicts = cat_b.list_unresolved_conflicts().unwrap();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].fork_session_id, "conv-x-fork-devC99");
    }

    #[test]
    fn conversation_summaries_logical_merge_preserves_local_rows_fts_blobs_and_remaps_uris() {
        let fx = TestFixture::new("summaries");
        let db_a = init_summary_db(&fx.root_a, false, false);
        let db_b = init_summary_db(&fx.root_b, true, true);

        let raw_blob: Vec<u8> = vec![0x00, 0xFF, 0x10, 0x42, 0xAB];
        {
            let conn_a = Connection::open(&db_a).unwrap();
            conn_a
                .execute(
                    "INSERT INTO conversation_summaries(
                        conversation_id, title, preview, step_count, last_modified_time, workspace_uris, raw_summary
                    ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![
                        "conv-1",
                        "My Feature",
                        "hello preview",
                        12i64,
                        "2026-12-19T12:00:00Z",
                        "[\"file:///c%3A/dev/my%20app\",\"file:///home/bob/untouched\"]",
                        raw_blob.clone()
                    ],
                )
                .unwrap();
        }
        {
            let conn_b = Connection::open(&db_b).unwrap();
            conn_b
                .execute(
                    "INSERT INTO conversation_summaries(
                        conversation_id, title, preview, step_count, last_modified_time, workspace_uris, raw_summary, local_extra
                    ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    rusqlite::params![
                        "local-keep",
                        "Local Only",
                        "keep me",
                        5i64,
                        "2026-12-18T10:00:00Z",
                        "[\"file:///D:/local/only\"]",
                        vec![1u8, 2, 3],
                        "extra-ok"
                    ],
                )
                .unwrap();
        }

        let adapter_a = AntigravityAdapter::new(fx.root_a.clone());
        let adapter_b = AntigravityAdapter::new(fx.root_b.clone());
        let cat_a = Catalog::open(&fx.home_a).unwrap();
        let cat_b = Catalog::open(&fx.home_b).unwrap();
        let rb_b = RollbackStore::new(&fx.home_b, 20 * 1024 * 1024).unwrap();

        // Map Windows path C:\dev\my app -> POSIX path /Users/alice/my app
        cat_b
            .upsert_path_mapping("C:\\dev\\my app", "my-app", Path::new("/Users/alice/my app"))
            .unwrap();

        let deltas = adapter_a.export_deltas(&cat_a).unwrap();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].rel_path, "sqlrow://ag_summary/conv-1");
        commit_offset(&cat_a, &deltas[0]);

        // Unchanged summary DB skips export with zero backup!
        assert!(adapter_a.export_deltas(&cat_a).unwrap().is_empty());

        match adapter_b
            .import_entry(&deltas[0], "devA111", &cat_b, &rb_b, true)
            .unwrap()
        {
            ImportOutcome::Applied { .. } => {}
            other => panic!("expected Applied, got {other:?}"),
        }

        // Verify imported row (remapped URI + lossless BLOB), preserved local row, and intact FTS5.
        let conn_b = Connection::open(&db_b).unwrap();
        let (title, uris, blob): (String, String, Vec<u8>) = conn_b
            .query_row(
                "SELECT title, workspace_uris, raw_summary FROM conversation_summaries WHERE conversation_id = 'conv-1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(title, "My Feature");
        assert_eq!(
            uris,
            "[\"file:///Users/alice/my%20app\",\"file:///home/bob/untouched\"]"
        );
        assert_eq!(blob, raw_blob);

        let local_title: String = conn_b
            .query_row(
                "SELECT title FROM conversation_summaries WHERE conversation_id = 'local-keep'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(local_title, "Local Only");

        let fts_count: i64 = conn_b
            .query_row("SELECT COUNT(*) FROM conversations_fts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(fts_count, 1);

        // Also test POSIX -> Windows URI remapping with percent-encoding and boundary safety.
        cat_b
            .upsert_path_mapping(
                "/home/alice/proj",
                "proj",
                Path::new("D:\\Work Space\\proj"),
            )
            .unwrap();
        let mappings = cat_b.list_path_mappings().unwrap();
        assert_eq!(
            rewrite_workspace_uris(
                "[\"file:///home/alice/proj/sub\",\"file:///home/alice/proj2\"]",
                None,
                &mappings
            ),
            "[\"file:///D:/Work%20Space/proj/sub\",\"file:///home/alice/proj2\"]"
        );
    }

    #[test]
    fn brain_artifacts_relative_roundtrip_append_transcript_and_denylist() {
        let fx = TestFixture::new("brain");
        let brain_conv = fx.root_a.join("brain").join("conv-42");
        let log_dir = brain_conv.join(".system_generated").join("logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::write(brain_conv.join("notes.md"), "# Plan\nstep 1\n").unwrap();
        let transcript = log_dir.join("transcript.jsonl");
        let line1 = "{\"role\":\"user\",\"text\":\"hi\"}\n";
        std::fs::write(&transcript, line1).unwrap();

        // Denylisted paths + opaque protobuf index must never be emitted as mutating deltas.
        std::fs::create_dir_all(fx.root_a.join("worktrees").join("wt1")).unwrap();
        std::fs::write(fx.root_a.join("worktrees").join("wt1").join("a.txt"), "skip").unwrap();
        std::fs::create_dir_all(fx.root_a.join("daemon")).unwrap();
        std::fs::write(fx.root_a.join("daemon").join("state.json"), "skip").unwrap();
        std::fs::write(fx.root_a.join("mcp_oauth_tokens.json"), "secret").unwrap();
        std::fs::write(fx.root_a.join("installation_id"), "id-123").unwrap();
        std::fs::write(fx.root_a.join(PROTO_INDEX_NAME), b"\x0a\x03abc").unwrap();

        let adapter_a = AntigravityAdapter::new(fx.root_a.clone());
        let adapter_b = AntigravityAdapter::new(fx.root_b.clone());
        let cat_a = Catalog::open(&fx.home_a).unwrap();
        let cat_b = Catalog::open(&fx.home_b).unwrap();
        let rb_b = RollbackStore::new(&fx.home_b, 20 * 1024 * 1024).unwrap();

        let deltas1 = adapter_a.export_deltas(&cat_a).unwrap();
        assert_eq!(deltas1.len(), 2);
        assert!(cat_a
            .get_kv("ag_proto_presence")
            .unwrap()
            .unwrap()
            .starts_with("present:5:"));

        for d in &deltas1 {
            commit_offset(&cat_a, d);
            assert!(matches!(
                adapter_b
                    .import_entry(d, "devA111", &cat_b, &rb_b, true)
                    .unwrap(),
                ImportOutcome::Applied { .. }
            ));
        }
        assert_eq!(
            std::fs::read_to_string(fx.root_b.join("brain").join("conv-42").join("notes.md"))
                .unwrap(),
            "# Plan\nstep 1\n"
        );

        // Append line 2 to transcript.jsonl -> append-only fast path!
        let line2 = "{\"role\":\"assistant\",\"text\":\"hello\"}\n";
        let mut f = OpenOptions::new().append(true).open(&transcript).unwrap();
        f.write_all(line2.as_bytes()).unwrap();

        let deltas2 = adapter_a.export_deltas(&cat_a).unwrap();
        assert_eq!(deltas2.len(), 1);
        assert_eq!(
            deltas2[0].rel_path,
            "brain/conv-42/.system_generated/logs/transcript.jsonl"
        );
        assert!(deltas2[0].is_append);
        assert_eq!(deltas2[0].offset, line1.len() as u64);
        assert_eq!(deltas2[0].payload, line2.as_bytes());
        commit_offset(&cat_a, &deltas2[0]);

        assert!(matches!(
            adapter_b
                .import_entry(&deltas2[0], "devA111", &cat_b, &rb_b, true)
                .unwrap(),
            ImportOutcome::Applied { .. }
        ));
        assert_eq!(
            std::fs::read_to_string(
                fx.root_b
                    .join("brain")
                    .join("conv-42")
                    .join(".system_generated")
                    .join("logs")
                    .join("transcript.jsonl")
            )
            .unwrap(),
            format!("{line1}{line2}")
        );

        // Incoming protobuf overwrite attempt must be ignored safely!
        std::fs::write(fx.root_b.join(PROTO_INDEX_NAME), b"original-proto").unwrap();
        let proto_entry = PackEntry {
            agent: AgentKind::Antigravity,
            session_id: "proto".into(),
            rel_path: PROTO_INDEX_NAME.into(),
            is_append: false,
            offset: 0,
            total_size: 9,
            full_blake3: "x".into(),
            parent_hash: None,
            project_id: None,
            original_cwd: None,
            title: None,
            git: None,
            payload: b"corrupted".to_vec(),
        };
        assert!(matches!(
            adapter_b
                .import_entry(&proto_entry, "devA111", &cat_b, &rb_b, true)
                .unwrap(),
            ImportOutcome::SkippedNoOp
        ));
        assert_eq!(
            std::fs::read(fx.root_b.join(PROTO_INDEX_NAME)).unwrap(),
            b"original-proto"
        );
    }

    #[test]
    fn verify_schema_passes_valid_and_fails_closed_on_drift() {
        let fx = TestFixture::new("schema");
        init_summary_db(&fx.root_a, true, false);
        init_conv_db(&fx.root_a.join("conversations").join("c1.db"), "hi");
        std::fs::write(fx.root_a.join(PROTO_INDEX_NAME), b"pb").unwrap();

        let adapter_ok = AntigravityAdapter::new(fx.root_a.clone());
        let res_ok = adapter_ok.verify_schema();
        assert!(res_ok.detected);
        assert!(res_ok.compatible);
        assert!(res_ok.write_enabled);

        // Drift: missing required column 'workspace_uris' -> fail closed!
        let bad_db = fx.root_b.join(SUMMARY_DB_NAME);
        {
            let conn = Connection::open(&bad_db).unwrap();
            conn.execute_batch(
                "CREATE TABLE conversation_summaries(conversation_id TEXT PRIMARY KEY, title TEXT);",
            )
            .unwrap();
        }
        let adapter_bad = AntigravityAdapter::new(fx.root_b.clone());
        let res_bad = adapter_bad.verify_schema();
        assert!(res_bad.detected);
        assert!(!res_bad.compatible);
        assert!(!res_bad.write_enabled);

        // Drift: missing conversations/ dir -> fail closed!
        std::fs::remove_dir_all(fx.root_a.join("conversations")).unwrap();
        let res_no_conv = adapter_ok.verify_schema();
        assert!(res_no_conv.detected);
        assert!(!res_no_conv.compatible);
        assert!(!res_no_conv.write_enabled);
    }

    #[test]
    fn export_batches_cap_entries_and_skips_ephemeral_brain_dirs() {
        let fx = TestFixture::new("batchcap");
        let conv = fx.root_a.join("brain").join("c1");
        let sys_logs = conv.join(".system_generated").join("logs");
        let sys_steps = conv.join(".system_generated").join("steps").join("1");
        let sys_tasks = conv.join(".system_generated").join("tasks");
        let scratch = conv.join("scratch").join("chrome-profile");
        let sandbox = conv.join("browser_sandbox");
        for d in [&sys_logs, &sys_steps, &sys_tasks, &scratch, &sandbox] {
            std::fs::create_dir_all(d).unwrap();
        }
        // Ephemeral files that must never be exported.
        std::fs::write(sys_logs.join("transcript_full.jsonl"), "verbose").unwrap();
        std::fs::write(sys_steps.join("output.txt"), "dump").unwrap();
        std::fs::write(sys_tasks.join("task.log"), "log").unwrap();
        std::fs::write(scratch.join("model.tflite"), "bin").unwrap();
        std::fs::write(sandbox.join("page.html"), "html").unwrap();

        // 55 legitimate brain artifacts -> must split into 48 + 7 across two cycles.
        for i in 0..55 {
            std::fs::write(conv.join(format!("note-{i:02}.md")), format!("note {i}")).unwrap();
        }
        std::fs::write(sys_logs.join("transcript.jsonl"), "{\"ok\":true}\n").unwrap();

        let adapter = AntigravityAdapter::new(fx.root_a.clone());
        let cat = Catalog::open(&fx.home_a).unwrap();

        let batch1 = adapter.export_deltas(&cat).unwrap();
        assert_eq!(batch1.len(), MAX_EXPORT_ENTRIES);
        for e in &batch1 {
            assert!(!e.rel_path.contains("/scratch/"));
            assert!(!e.rel_path.contains("/browser_sandbox/"));
            assert!(!e.rel_path.contains("/.system_generated/steps/"));
            assert!(!e.rel_path.contains("/.system_generated/tasks/"));
            assert!(!e.rel_path.ends_with("transcript_full.jsonl"));
            commit_offset(&cat, e);
        }

        let batch2 = adapter.export_deltas(&cat).unwrap();
        assert_eq!(batch2.len(), 8); // 7 remaining notes + transcript.jsonl
        for e in &batch2 {
            commit_offset(&cat, e);
        }

        assert!(adapter.export_deltas(&cat).unwrap().is_empty());
    }
}
