use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use chatsync_core::adapter::{AgentAdapter, ImportOutcome};
use chatsync_core::catalog::Catalog;
use chatsync_core::chunk::PackEntry;
use chatsync_core::denylist::is_denylisted;
use chatsync_core::rollback::RollbackStore;
use chatsync_core::types::{
    AgentKind, ConflictRecord, GitContext, PathMappingRecord, RevisionOutcome, SchemaCheckResult,
};
use chatsync_core::wal::{read_wal_fingerprint, safe_sqlite_snapshot, WalFingerprint};
use chrono::{DateTime, Utc};
use rusqlite::types::{Value as SqliteValue, ValueRef};
use rusqlite::{params_from_iter, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
#[cfg(windows)]
use chatsync_core::hidden_command;
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};
use uuid::Uuid;

const ROLLOUT_DIRS: &[&str] = &["sessions", "archived_sessions"];
const ROLLOUT_MAX_DEPTH: usize = 8;
const SESSION_INDEX_REL: &str = "session_index.jsonl";
const SQLROW_PREFIX: &str = "sqlrow://";
const MAX_SQLITE_ROLLBACK_BYTES: u64 = 32 * 1024 * 1024;
const SKIPPED_COLUMNS: &[&str] = &["creator_account_id", "remote_control_enrollments"];

const STATE_REQUIRED_COLS: &[&str] = &["id", "rollout_path", "cwd", "updated_at_ms"];
const HISTORY_REQUIRED_COLS: &[&str] = &["thread_id", "turn_id", "status"];
const CATALOG_REQUIRED_COLS: &[&str] = &["host_id", "thread_id"];

#[derive(Debug, Clone, PartialEq, Eq)]
struct DbCacheKey {
    wal: WalFingerprint,
    db_mtime_nanos: Option<u128>,
    wal_mtime_nanos: Option<u128>,
}

#[derive(Debug, Clone)]
struct CachedDbState {
    key: DbCacheKey,
    row_hashes: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SqlDbKind {
    State5,
    ThreadHistory,
    CodexCatalog,
}

impl SqlDbKind {
    fn db_tag(self) -> &'static str {
        match self {
            SqlDbKind::State5 => "state_5",
            SqlDbKind::ThreadHistory => "thread_history",
            SqlDbKind::CodexCatalog => "codex_catalog",
        }
    }

    fn db_rel_path(self) -> &'static str {
        match self {
            SqlDbKind::State5 => "state_5.sqlite",
            SqlDbKind::ThreadHistory => "thread_history_1.sqlite",
            SqlDbKind::CodexCatalog => "sqlite/codex.db",
        }
    }

    fn db_path(self, root: &Path) -> PathBuf {
        match self {
            SqlDbKind::State5 => root.join("state_5.sqlite"),
            SqlDbKind::ThreadHistory => root.join("thread_history_1.sqlite"),
            SqlDbKind::CodexCatalog => root.join("sqlite").join("codex.db"),
        }
    }

    fn required_table_and_cols(self) -> (&'static str, &'static [&'static str]) {
        match self {
            SqlDbKind::State5 => ("threads", STATE_REQUIRED_COLS),
            SqlDbKind::ThreadHistory => ("thread_turns", HISTORY_REQUIRED_COLS),
            SqlDbKind::CodexCatalog => ("local_thread_catalog", CATALOG_REQUIRED_COLS),
        }
    }

    fn parse_tag(tag: &str) -> Option<Self> {
        match tag {
            "state_5" => Some(SqlDbKind::State5),
            "thread_history" => Some(SqlDbKind::ThreadHistory),
            "codex_catalog" => Some(SqlDbKind::CodexCatalog),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SqlRowBundle {
    version: u32,
    db: String,
    thread_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_id: Option<String>,
    /// Map of table_name -> list of row maps (column_name -> typed JSON value, BLOBs as base64).
    tables: BTreeMap<String, Vec<BTreeMap<String, SqlValue>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "t", content = "v")]
enum SqlValue {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    BlobBase64(String),
}

impl SqlValue {
    fn from_value_ref(v: ValueRef<'_>) -> Self {
        match v {
            ValueRef::Null => SqlValue::Null,
            ValueRef::Integer(i) => SqlValue::Int(i),
            ValueRef::Real(f) => {
                if f.is_finite() {
                    SqlValue::Real(f)
                } else {
                    SqlValue::Null
                }
            }
            ValueRef::Text(bytes) => SqlValue::Text(String::from_utf8_lossy(bytes).into_owned()),
            ValueRef::Blob(bytes) => SqlValue::BlobBase64(BASE64_STANDARD.encode(bytes)),
        }
    }

    fn to_sqlite_value(&self) -> Result<SqliteValue, String> {
        match self {
            SqlValue::Null => Ok(SqliteValue::Null),
            SqlValue::Int(i) => Ok(SqliteValue::Integer(*i)),
            SqlValue::Real(f) => Ok(SqliteValue::Real(*f)),
            SqlValue::Text(s) => Ok(SqliteValue::Text(s.clone())),
            SqlValue::BlobBase64(b64) => BASE64_STANDARD
                .decode(b64)
                .map(SqliteValue::Blob)
                .map_err(|e| format!("invalid base64 blob value: {e}")),
        }
    }

    fn as_text(&self) -> Option<&str> {
        match self {
            SqlValue::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

struct TableSchema {
    columns: HashSet<String>,
    pk_cols: Vec<String>,
}

struct TempSnapshotGuard {
    path: PathBuf,
}

impl Drop for TempSnapshotGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let wal = wal_sidecar_path(&self.path, "wal");
        let shm = wal_sidecar_path(&self.path, "shm");
        let _ = std::fs::remove_file(wal);
        let _ = std::fs::remove_file(shm);
    }
}

pub struct CodexAdapter {
    root: PathBuf,
    db_cache: Mutex<HashMap<String, CachedDbState>>,
}

impl CodexAdapter {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            db_cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn default_root() -> PathBuf {
        let env_home = std::env::var("CODEX_HOME").ok();
        resolve_default_root(env_home.as_deref())
    }

    fn collect_rollout_files(&self, out: &mut Vec<PathBuf>) {
        for sub in ROLLOUT_DIRS {
            let dir = self.root.join(sub);
            if dir.exists() {
                walk_rollouts(&dir, out, ROLLOUT_MAX_DEPTH);
            }
        }
        out.sort();
    }

    fn export_rollouts(&self, catalog: &Catalog, out: &mut Vec<PackEntry>) -> Result<(), String> {
        let mut files = Vec::new();
        self.collect_rollout_files(&mut files);

        for path in files {
            let Ok(rel) = path.strip_prefix(&self.root) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if is_codex_denied(&rel_str) {
                continue;
            }
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            let size = meta.len();
            if size == 0 {
                continue;
            }

            let is_zst = rel_str.to_lowercase().ends_with(".jsonl.zst");
            let prev = catalog
                .get_file_offset(AgentKind::Codex, &rel_str)
                .map_err(|e| e.to_string())?;

            let (is_append, offset, payload, parent_hash, full_blake3) = if is_zst {
                // Hash-gated full-file sync for Zstd-compressed rollouts.
                let full_hash = hash_file(&path).map_err(|e| e.to_string())?;
                if let Some((_, prev_hash, _)) = &prev {
                    if *prev_hash == full_hash {
                        continue;
                    }
                }
                let full = std::fs::read(&path).map_err(|e| e.to_string())?;
                let parent = prev.map(|(_, h, _)| h);
                (false, 0, full, parent, full_hash)
            } else {
                // Fast-path skip for unchanged plain .jsonl files.
                if let Some((prev_off, _, prev_size)) = &prev {
                    if *prev_off == size && *prev_size == size {
                        continue;
                    }
                }
                match prev {
                    Some((prev_off, prev_hash, prev_size)) if size > prev_off && size >= prev_size => {
                        let mut f = File::open(&path).map_err(|e| e.to_string())?;
                        f.seek(SeekFrom::Start(prev_off))
                            .map_err(|e| e.to_string())?;
                        let mut tail = Vec::with_capacity((size - prev_off) as usize);
                        f.read_to_end(&mut tail).map_err(|e| e.to_string())?;
                        if tail.is_empty() {
                            continue;
                        }
                        let full_hash = hash_file(&path).map_err(|e| e.to_string())?;
                        (true, prev_off, tail, Some(prev_hash), full_hash)
                    }
                    other => {
                        let full = std::fs::read(&path).map_err(|e| e.to_string())?;
                        if full.is_empty() {
                            continue;
                        }
                        let full_hash = blake3::hash(&full).to_hex().to_string();
                        if let Some((_, prev_hash, _)) = &other {
                            if *prev_hash == full_hash {
                                continue;
                            }
                        }
                        let parent = other.map(|(_, h, _)| h);
                        (false, 0, full, parent, full_hash)
                    }
                }
            };

            let session_id = rollout_session_id(&path);
            let (cwd, title, git) = extract_rollout_metadata(&path, is_zst);
            let project_id = normalize_project_id(
                git.as_ref().and_then(|g| g.remote_url.as_deref()),
                cwd.as_deref(),
            );

            out.push(PackEntry {
                agent: AgentKind::Codex,
                session_id,
                rel_path: rel_str,
                is_append,
                offset,
                total_size: size,
                full_blake3,
                parent_hash,
                project_id,
                original_cwd: cwd,
                title,
                git,
                payload,
            });
        }

        Ok(())
    }

    fn export_session_index(
        &self,
        catalog: &Catalog,
        out: &mut Vec<PackEntry>,
    ) -> Result<(), String> {
        if is_codex_denied(SESSION_INDEX_REL) {
            return Ok(());
        }
        let path = self.root.join(SESSION_INDEX_REL);
        if !path.exists() {
            return Ok(());
        }
        let Ok(meta) = std::fs::metadata(&path) else {
            return Ok(());
        };
        let size = meta.len();
        if size == 0 {
            return Ok(());
        }
        let full_hash = hash_file(&path).map_err(|e| e.to_string())?;
        let prev = catalog
            .get_file_offset(AgentKind::Codex, SESSION_INDEX_REL)
            .map_err(|e| e.to_string())?;
        if let Some((_, prev_hash, _)) = &prev {
            if *prev_hash == full_hash {
                return Ok(());
            }
        }
        let payload = std::fs::read(&path).map_err(|e| e.to_string())?;
        out.push(PackEntry {
            agent: AgentKind::Codex,
            session_id: "session_index".into(),
            rel_path: SESSION_INDEX_REL.into(),
            is_append: false,
            offset: 0,
            total_size: size,
            full_blake3: full_hash,
            parent_hash: prev.map(|(_, h, _)| h),
            project_id: None,
            original_cwd: None,
            title: Some("Codex session index".into()),
            git: None,
            payload,
        });
        Ok(())
    }

    fn export_sqlite_db(
        &self,
        kind: SqlDbKind,
        catalog: &Catalog,
        out: &mut Vec<PackEntry>,
    ) -> Result<(), String> {
        let db_path = kind.db_path(&self.root);
        if !db_path.exists() || is_codex_denied(kind.db_rel_path()) {
            return Ok(());
        }

        let cache_key = read_db_cache_key(&db_path)?;

        // Fast-path: if WAL fingerprint + mtimes are unchanged AND every previously
        // extracted row hash is already recorded in catalog, skip the online backup entirely.
        if let Ok(guard) = self.db_cache.lock() {
            if let Some(cached) = guard.get(kind.db_tag()) {
                if cached.key == cache_key {
                    let mut all_recorded = true;
                    for (rel_path, hash) in &cached.row_hashes {
                        match catalog.get_file_offset(AgentKind::Codex, rel_path) {
                            Ok(Some((_, prev_hash, _))) if prev_hash == *hash => {}
                            _ => {
                                all_recorded = false;
                                break;
                            }
                        }
                    }
                    if all_recorded {
                        return Ok(());
                    }
                }
            }
        }

        // Take a consistent temp snapshot without locking live Codex writer.
        let snap_path = std::env::temp_dir().join(format!(
            "chatsync-codex-snap-{}-{}.sqlite",
            kind.db_tag(),
            Uuid::new_v4()
        ));
        let _guard = TempSnapshotGuard {
            path: snap_path.clone(),
        };
        if let Err(e) = safe_sqlite_snapshot(&db_path, &snap_path) {
            tracing::warn!(
                db = kind.db_tag(),
                error = %e,
                "skipping Codex SQLite snapshot after error"
            );
            return Ok(());
        }

        let conn = Connection::open_with_flags(
            &snap_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("open {} snapshot failed: {e}", kind.db_tag()))?;

        let (req_table, req_cols) = kind.required_table_and_cols();
        let schema = match read_table_schema(&conn, req_table) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(db = kind.db_tag(), error = %e, "skipping DB with schema error");
                return Ok(());
            }
        };
        if req_cols.iter().any(|c| !schema.columns.contains(*c)) {
            tracing::warn!(
                db = kind.db_tag(),
                table = req_table,
                "skipping DB due to missing required columns"
            );
            return Ok(());
        }

        let bundles = match kind {
            SqlDbKind::State5 => extract_state5_bundles(&conn)?,
            SqlDbKind::ThreadHistory => extract_thread_history_bundles(&conn)?,
            SqlDbKind::CodexCatalog => extract_codex_catalog_bundles(&conn)?,
        };

        let mut row_hashes = Vec::with_capacity(bundles.len());
        for (rel_path, bundle, meta) in bundles {
            if is_codex_denied(&rel_path) {
                continue;
            }
            let payload = serde_json::to_vec(&bundle).map_err(|e| e.to_string())?;
            let full_hash = blake3::hash(&payload).to_hex().to_string();
            row_hashes.push((rel_path.clone(), full_hash.clone()));

            let prev = catalog
                .get_file_offset(AgentKind::Codex, &rel_path)
                .map_err(|e| e.to_string())?;
            if let Some((_, prev_hash, _)) = &prev {
                if *prev_hash == full_hash {
                    continue;
                }
            }
            let total_size = payload.len() as u64;
            out.push(PackEntry {
                agent: AgentKind::Codex,
                session_id: bundle.thread_id,
                rel_path,
                is_append: false,
                offset: 0,
                total_size,
                full_blake3: full_hash,
                parent_hash: prev.map(|(_, h, _)| h),
                project_id: meta.project_id,
                original_cwd: meta.cwd,
                title: meta.title,
                git: meta.git,
                payload,
            });
        }

        if let Ok(mut guard) = self.db_cache.lock() {
            guard.insert(
                kind.db_tag().to_string(),
                CachedDbState {
                    key: cache_key,
                    row_hashes,
                },
            );
        }

        Ok(())
    }

    fn import_rollout(
        &self,
        entry: &PackEntry,
        remote_device_id: &str,
        catalog: &Catalog,
        rollback: &RollbackStore,
    ) -> Result<ImportOutcome, String> {
        let norm_rel = entry.rel_path.replace('\\', "/");
        if !is_allowed_rollout_rel(&norm_rel) {
            return Ok(ImportOutcome::SkippedNoOp);
        }
        let target_path = safe_join_rel(&self.root, &norm_rel)
            .ok_or_else(|| format!("unsafe rollout relative path: {}", entry.rel_path))?;

        let is_zst = norm_rel.to_lowercase().ends_with(".jsonl.zst");

        // Pre-check append offset before advancing causal revision DAG so queued deltas retry cleanly.
        if entry.is_append && !is_zst && target_path.exists() {
            let cur_len = std::fs::metadata(&target_path)
                .map_err(|e| e.to_string())?
                .len();
            if cur_len < entry.offset {
                return Ok(ImportOutcome::Queued {
                    reason: "Missing earlier base chunk for Codex rollout append delta; waiting for full snapshot.".into(),
                });
            }
            if cur_len > entry.offset {
                return Ok(ImportOutcome::Queued {
                    reason: "Local Codex rollout length exceeds expected append offset; waiting for full snapshot.".into(),
                });
            }
        } else if entry.is_append && !is_zst && entry.offset > 0 && !target_path.exists() {
            return Ok(ImportOutcome::Queued {
                reason: "Missing local base rollout file for append delta; waiting for full snapshot.".into(),
            });
        }

        let outcome = catalog
            .record_revision(
                AgentKind::Codex,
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
                if let Some(parent) = target_path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                let _ = rollback.snapshot_before_write(&target_path);

                if entry.is_append && !is_zst && target_path.exists() {
                    let mut f = OpenOptions::new()
                        .append(true)
                        .open(&target_path)
                        .map_err(|e| e.to_string())?;
                    f.write_all(&entry.payload).map_err(|e| e.to_string())?;
                } else {
                    atomic_write(&target_path, &entry.payload)?;
                }

                let new_size = std::fs::metadata(&target_path)
                    .map_err(|e| e.to_string())?
                    .len();
                let new_hash = hash_file(&target_path).map_err(|e| e.to_string())?;
                let _ = catalog.set_file_offset(
                    AgentKind::Codex,
                    &norm_rel,
                    new_size,
                    &new_hash,
                    new_size,
                );
                Ok(ImportOutcome::Applied { target_path })
            }
            RevisionOutcome::Conflict { .. } => {
                let short_dev: String = remote_device_id.chars().take(6).collect();
                let fork_session_id = format!("{}-fork-{short_dev}", entry.session_id);
                let ext = if is_zst { "jsonl.zst" } else { "jsonl" };
                let fork_path = target_path.with_file_name(format!("{fork_session_id}.{ext}"));
                if let Some(parent) = fork_path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                if entry.is_append && !is_zst && target_path.exists() {
                    std::fs::copy(&target_path, &fork_path).map_err(|e| e.to_string())?;
                    let mut f = OpenOptions::new()
                        .append(true)
                        .open(&fork_path)
                        .map_err(|e| e.to_string())?;
                    f.write_all(&entry.payload).map_err(|e| e.to_string())?;
                } else {
                    atomic_write(&fork_path, &entry.payload)?;
                }
                record_codex_conflict(
                    catalog,
                    &entry.session_id,
                    &fork_session_id,
                    remote_device_id,
                    entry.title.as_deref(),
                    "rollout",
                );
                Ok(ImportOutcome::Forked {
                    fork_session_id,
                    target_path: fork_path,
                })
            }
        }
    }

    fn import_session_index(
        &self,
        entry: &PackEntry,
        catalog: &Catalog,
        rollback: &RollbackStore,
    ) -> Result<ImportOutcome, String> {
        let target_path = self.root.join(SESSION_INDEX_REL);
        let local_bytes = if target_path.exists() {
            std::fs::read(&target_path).map_err(|e| e.to_string())?
        } else {
            Vec::new()
        };

        let (merged, changed) = merge_session_index(&local_bytes, &entry.payload)?;
        if !changed && target_path.exists() {
            let cur_size = local_bytes.len() as u64;
            let cur_hash = blake3::hash(&local_bytes).to_hex().to_string();
            let _ = catalog.set_file_offset(
                AgentKind::Codex,
                SESSION_INDEX_REL,
                cur_size,
                &cur_hash,
                cur_size,
            );
            return Ok(ImportOutcome::SkippedNoOp);
        }
        if merged.is_empty() && !target_path.exists() {
            return Ok(ImportOutcome::SkippedNoOp);
        }

        if let Some(parent) = target_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let _ = rollback.snapshot_before_write(&target_path);
        atomic_write(&target_path, &merged)?;

        let new_size = merged.len() as u64;
        let new_hash = blake3::hash(&merged).to_hex().to_string();
        let _ = catalog.set_file_offset(
            AgentKind::Codex,
            SESSION_INDEX_REL,
            new_size,
            &new_hash,
            new_size,
        );
        Ok(ImportOutcome::Applied { target_path })
    }

    fn import_sqlrow(
        &self,
        entry: &PackEntry,
        remote_device_id: &str,
        catalog: &Catalog,
        rollback: &RollbackStore,
    ) -> Result<ImportOutcome, String> {
        let (kind, rel_host, rel_thread) = parse_sqlrow_rel(&entry.rel_path)
            .ok_or_else(|| format!("invalid sqlrow rel_path: {}", entry.rel_path))?;

        let bundle: SqlRowBundle = serde_json::from_slice(&entry.payload)
            .map_err(|e| format!("invalid SqlRowBundle JSON: {e}"))?;
        if SqlDbKind::parse_tag(&bundle.db) != Some(kind) {
            return Err(format!(
                "sqlrow db mismatch: rel_path expects '{}' but payload has '{}'",
                kind.db_tag(),
                bundle.db
            ));
        }
        if bundle.thread_id.trim().is_empty() || bundle.thread_id != rel_thread {
            return Err(format!(
                "sqlrow thread_id mismatch: rel_path='{rel_thread}', payload='{}'",
                bundle.thread_id
            ));
        }
        if is_codex_denied(&format!("sqlrow://{}/{}", kind.db_tag(), bundle.thread_id)) {
            return Ok(ImportOutcome::SkippedNoOp);
        }

        let db_path = kind.db_path(&self.root);
        if !db_path.exists() {
            return Ok(ImportOutcome::Queued {
                reason: format!(
                    "{} does not exist locally yet; open Codex once to initialize schema.",
                    kind.db_rel_path()
                ),
            });
        }

        // Verify destination schema (WAL-aware read-only) BEFORE recording revision so drift fails closed cleanly.
        let (req_table, req_cols) = kind.required_table_and_cols();
        {
            let ro_conn = Connection::open_with_flags(
                &db_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|e| format!("open {} ro failed: {e}", kind.db_rel_path()))?;
            let dest_schema = read_table_schema(&ro_conn, req_table)?;
            let missing: Vec<&&str> = req_cols
                .iter()
                .filter(|c| !dest_schema.columns.contains(**c))
                .collect();
            if !missing.is_empty() {
                return Err(format!(
                    "destination {} schema drift: table '{req_table}' missing columns {missing:?}",
                    kind.db_rel_path()
                ));
            }
        }

        let effective_host = bundle
            .host_id
            .as_deref()
            .or(rel_host.as_deref())
            .unwrap_or("default");
        let rev_key = match kind {
            SqlDbKind::State5 => format!("state_5:{}", bundle.thread_id),
            SqlDbKind::ThreadHistory => format!("thread_history:{}", bundle.thread_id),
            SqlDbKind::CodexCatalog => format!("codex_catalog:{effective_host}:{}", bundle.thread_id),
        };

        let outcome = catalog
            .record_revision(
                AgentKind::Codex,
                &rev_key,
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
                let mappings = catalog.list_path_mappings().unwrap_or_default();
                self.apply_sqlrow_bundle(kind, &db_path, &bundle, entry, &mappings, rollback)?;
                let payload_len = entry.payload.len() as u64;
                let _ = catalog.set_file_offset(
                    AgentKind::Codex,
                    &entry.rel_path,
                    payload_len,
                    &entry.full_blake3,
                    payload_len,
                );
                Ok(ImportOutcome::Applied {
                    target_path: db_path,
                })
            }
            RevisionOutcome::Conflict { .. } => {
                let short_dev: String = remote_device_id.chars().take(6).collect();
                let fork_thread_id = format!("{}-fork-{short_dev}", bundle.thread_id);
                let mut forked_bundle = bundle.clone();
                rewrite_bundle_thread_id(kind, &mut forked_bundle, &fork_thread_id);
                let mappings = catalog.list_path_mappings().unwrap_or_default();
                self.apply_sqlrow_bundle(
                    kind,
                    &db_path,
                    &forked_bundle,
                    entry,
                    &mappings,
                    rollback,
                )?;
                record_codex_conflict(
                    catalog,
                    &bundle.thread_id,
                    &fork_thread_id,
                    remote_device_id,
                    entry.title.as_deref(),
                    kind.db_tag(),
                );
                Ok(ImportOutcome::Forked {
                    fork_session_id: fork_thread_id,
                    target_path: db_path,
                })
            }
        }
    }

    fn apply_sqlrow_bundle(
        &self,
        kind: SqlDbKind,
        db_path: &Path,
        bundle: &SqlRowBundle,
        entry: &PackEntry,
        mappings: &[PathMappingRecord],
        rollback: &RollbackStore,
    ) -> Result<(), String> {
        if let Ok(meta) = std::fs::metadata(db_path) {
            if meta.len() <= MAX_SQLITE_ROLLBACK_BYTES {
                let _ = rollback.snapshot_before_write(db_path);
            }
        }

        let mut conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("open {} rw failed: {e}", kind.db_rel_path()))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| e.to_string())?;

        let tx = conn.transaction().map_err(|e| e.to_string())?;
        for (table, rows) in &bundle.tables {
            if is_skipped_identifier(table) {
                continue;
            }
            if !is_allowed_table(kind, table) {
                continue;
            }
            let schema = read_table_schema(&tx, table)?;
            if schema.columns.is_empty() {
                continue;
            }
            for row in rows {
                let mut filtered: BTreeMap<String, SqlValue> = BTreeMap::new();
                for (col, val) in row {
                    if is_skipped_identifier(col) || !schema.columns.contains(col) {
                        continue;
                    }
                    let rewritten = match (col.as_str(), val.as_text()) {
                        ("cwd", Some(raw_cwd)) => {
                            SqlValue::Text(remap_cwd(raw_cwd, entry, mappings))
                        }
                        ("rollout_path", Some(raw_rp)) => {
                            SqlValue::Text(remap_rollout_path(raw_rp, &self.root, entry, mappings))
                        }
                        _ => val.clone(),
                    };
                    filtered.insert(col.clone(), rewritten);
                }
                if filtered.is_empty() {
                    continue;
                }
                upsert_row(&tx, table, &schema, &filtered)?;
            }
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }
}

impl AgentAdapter for CodexAdapter {
    fn kind(&self) -> AgentKind {
        AgentKind::Codex
    }

    fn root_dir(&self) -> PathBuf {
        self.root.clone()
    }

    fn verify_schema(&self) -> SchemaCheckResult {
        if !self.root.exists() {
            return SchemaCheckResult {
                agent: AgentKind::Codex,
                detected: false,
                compatible: false,
                write_enabled: false,
                summary: "OpenAI Codex directory not found (~/.codex)".into(),
                details: vec!["Run Codex CLI or Desktop once to initialize ~/.codex/.".into()],
            };
        }

        let mut details = Vec::new();
        let mut compatible = true;

        let state_db = SqlDbKind::State5.db_path(&self.root);
        if state_db.exists() {
            match check_required_columns_ro(&state_db, "threads", STATE_REQUIRED_COLS) {
                Ok(info) => details.push(format!("state_5.sqlite: OK ({info})")),
                Err(e) => {
                    compatible = false;
                    details.push(format!("state_5.sqlite schema drift: {e}"));
                }
            }
        } else {
            compatible = false;
            details.push("state_5.sqlite missing".into());
        }

        let history_db = SqlDbKind::ThreadHistory.db_path(&self.root);
        if history_db.exists() {
            match check_required_columns_ro(&history_db, "thread_turns", HISTORY_REQUIRED_COLS) {
                Ok(info) => details.push(format!("thread_history_1.sqlite: OK ({info})")),
                Err(e) => {
                    compatible = false;
                    details.push(format!("thread_history_1.sqlite schema drift: {e}"));
                }
            }
        } else {
            details.push("thread_history_1.sqlite absent (older CLI-only install)".into());
        }

        let codex_db = SqlDbKind::CodexCatalog.db_path(&self.root);
        if codex_db.exists() {
            match check_required_columns_ro(&codex_db, "local_thread_catalog", CATALOG_REQUIRED_COLS)
            {
                Ok(info) => details.push(format!("sqlite/codex.db: OK ({info})")),
                Err(e) => {
                    compatible = false;
                    details.push(format!("sqlite/codex.db schema drift: {e}"));
                }
            }
        }

        let mut rollouts = Vec::new();
        self.collect_rollout_files(&mut rollouts);
        let zst_count = rollouts
            .iter()
            .filter(|p| {
                p.to_string_lossy()
                    .to_lowercase()
                    .ends_with(".jsonl.zst")
            })
            .count();
        let jsonl_count = rollouts.len().saturating_sub(zst_count);
        details.push(format!(
            "rollouts: {zst_count} .jsonl.zst + {jsonl_count} .jsonl (sessions/ + archived_sessions/)"
        ));

        if self.root.join(SESSION_INDEX_REL).exists() {
            details.push("session_index.jsonl: present (LWW merge by id)".into());
        }

        SchemaCheckResult {
            agent: AgentKind::Codex,
            detected: true,
            compatible,
            write_enabled: compatible,
            summary: if compatible {
                format!(
                    "Compatible · {zst_count} .zst + {jsonl_count} .jsonl rollouts, row-level SQLite merge ready"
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
                .args(["/FI", "IMAGENAME eq codex.exe", "/NH"])
                .output()
            {
                let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
                return text.contains("codex.exe");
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
        self.export_rollouts(catalog, &mut entries)?;
        self.export_session_index(catalog, &mut entries)?;
        self.export_sqlite_db(SqlDbKind::State5, catalog, &mut entries)?;
        self.export_sqlite_db(SqlDbKind::ThreadHistory, catalog, &mut entries)?;
        self.export_sqlite_db(SqlDbKind::CodexCatalog, catalog, &mut entries)?;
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
        if entry.agent != AgentKind::Codex {
            return Err(format!("expected Codex entry, got {:?}", entry.agent));
        }
        if is_codex_denied(&entry.rel_path) {
            return Ok(ImportOutcome::SkippedNoOp);
        }
        if !allow_when_running && self.is_app_running() {
            return Ok(ImportOutcome::Queued {
                reason: "OpenAI Codex is currently running — close it or click Apply.".into(),
            });
        }

        let norm_rel = entry.rel_path.replace('\\', "/");
        if norm_rel.starts_with(SQLROW_PREFIX) {
            self.import_sqlrow(entry, remote_device_id, catalog, rollback)
        } else if norm_rel == SESSION_INDEX_REL {
            self.import_session_index(entry, catalog, rollback)
        } else {
            self.import_rollout(entry, remote_device_id, catalog, rollback)
        }
    }
}

fn resolve_default_root(codex_home_env: Option<&str>) -> PathBuf {
    if let Some(custom) = codex_home_env {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".codex")
}

fn is_codex_denied(rel_path: &str) -> bool {
    if is_denylisted(AgentKind::Codex, rel_path) {
        return true;
    }
    let norm = rel_path.replace('\\', "/").to_lowercase();
    norm.contains("remote_control_enrollments")
        || norm.contains("creator_account_id")
        || norm.contains("logs_2.sqlite")
        || norm.ends_with("/auth.json")
        || norm == "auth.json"
}

fn is_skipped_identifier(ident: &str) -> bool {
    let lower = ident.to_lowercase();
    SKIPPED_COLUMNS.iter().any(|c| *c == lower)
        || lower == "logs_2.sqlite"
        || lower == "auth.json"
}

fn is_allowed_table(kind: SqlDbKind, table: &str) -> bool {
    match kind {
        SqlDbKind::State5 => matches!(
            table,
            "threads" | "thread_attachments" | "thread_read_receipts"
        ),
        SqlDbKind::ThreadHistory => matches!(
            table,
            "thread_turns" | "thread_items" | "thread_history_projection_state"
        ),
        SqlDbKind::CodexCatalog => table == "local_thread_catalog",
    }
}

fn is_allowed_rollout_rel(norm_rel: &str) -> bool {
    let lower = norm_rel.to_lowercase();
    let in_rollout_dir = lower.starts_with("sessions/") || lower.starts_with("archived_sessions/");
    let valid_ext = lower.ends_with(".jsonl") || lower.ends_with(".jsonl.zst");
    in_rollout_dir && valid_ext && !is_codex_denied(norm_rel)
}

fn safe_join_rel(root: &Path, norm_rel: &str) -> Option<PathBuf> {
    if norm_rel.starts_with('/') || norm_rel.starts_with('\\') || norm_rel.contains(':') {
        return None;
    }
    let mut out = root.to_path_buf();
    for seg in norm_rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        out.push(seg);
    }
    Some(out)
}

fn walk_rollouts(dir: &Path, out: &mut Vec<PathBuf>, max_depth: usize) {
    if max_depth == 0 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_rollouts(&path, out, max_depth - 1);
        } else if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            let lower = name.to_lowercase();
            if lower.ends_with(".jsonl") || lower.ends_with(".jsonl.zst") {
                out.push(path);
            }
        }
    }
}

fn rollout_session_id(path: &Path) -> String {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");
    let lower = name.to_lowercase();
    if lower.ends_with(".jsonl.zst") {
        name[..name.len() - ".jsonl.zst".len()].to_string()
    } else if lower.ends_with(".jsonl") {
        name[..name.len() - ".jsonl".len()].to_string()
    } else {
        name.to_string()
    }
}

fn extract_rollout_metadata(
    path: &Path,
    is_zst: bool,
) -> (Option<String>, Option<String>, Option<GitContext>) {
    let Ok(file) = File::open(path) else {
        return (None, None, None);
    };
    if is_zst {
        let Ok(decoder) = zstd::Decoder::new(file) else {
            return (None, None, None);
        };
        let reader = BufReader::new(decoder.take(64 * 1024));
        parse_rollout_metadata_lines(reader)
    } else {
        let reader = BufReader::new(file.take(64 * 1024));
        parse_rollout_metadata_lines(reader)
    }
}

fn parse_rollout_metadata_lines<R: BufRead>(
    reader: R,
) -> (Option<String>, Option<String>, Option<GitContext>) {
    let mut cwd: Option<String> = None;
    let mut title: Option<String> = None;
    let mut git: Option<GitContext> = None;

    for line in reader.lines().take(40).flatten() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        let payload = val.get("payload").unwrap_or(&val);
        if cwd.is_none() {
            cwd = payload
                .get("cwd")
                .or_else(|| val.get("cwd"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
        }
        if title.is_none() {
            title = payload
                .get("thread_name")
                .or_else(|| val.get("thread_name"))
                .or_else(|| val.get("title"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
        }
        if git.is_none() {
            if let Some(g) = payload.get("git").or_else(|| val.get("git")) {
                let remote_url = g
                    .get("repository_url")
                    .or_else(|| g.get("remote_url"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let branch = g.get("branch").and_then(|v| v.as_str()).map(|s| s.to_string());
                let head_sha = g
                    .get("commit_hash")
                    .or_else(|| g.get("head_sha"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                if remote_url.is_some() || branch.is_some() || head_sha.is_some() {
                    git = Some(GitContext {
                        remote_url,
                        branch,
                        head_sha,
                        dirty_files: 0,
                    });
                }
            }
        }
        if cwd.is_some() && title.is_some() && git.is_some() {
            break;
        }
    }
    (cwd, title, git)
}

fn normalize_project_id(remote_url: Option<&str>, cwd: Option<&str>) -> Option<String> {
    if let Some(url) = remote_url {
        let trimmed = url
            .trim()
            .trim_end_matches(".git")
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_start_matches("ssh://")
            .trim_start_matches("git@")
            .replace(':', "/")
            .to_lowercase();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    cwd.map(|c| c.to_string())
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

fn atomic_write(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp = target.with_file_name(format!("{file_name}.chatsync.tmp"));
    std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    if let Err(e) = std::fs::rename(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    Ok(())
}

fn merge_session_index(local: &[u8], remote: &[u8]) -> Result<(Vec<u8>, bool), String> {
    let mut records: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut extras: Vec<serde_json::Value> = Vec::new();
    let mut seen_extras: HashSet<String> = HashSet::new();

    for line in String::from_utf8_lossy(local).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        if let Some(id) = val.get("id").and_then(|v| v.as_str()) {
            let replace = match records.get(id) {
                None => true,
                Some(existing) => is_newer_updated_at(&val, existing),
            };
            if replace {
                records.insert(id.to_string(), val);
            }
        } else if let Ok(canon) = serde_json::to_string(&val) {
            if seen_extras.insert(canon) {
                extras.push(val);
            }
        }
    }

    let mut changed = false;
    for line in String::from_utf8_lossy(remote).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        if let Some(id) = val.get("id").and_then(|v| v.as_str()) {
            match records.get(id) {
                None => {
                    records.insert(id.to_string(), val);
                    changed = true;
                }
                Some(existing) => {
                    if is_newer_updated_at(&val, existing) {
                        records.insert(id.to_string(), val);
                        changed = true;
                    }
                }
            }
        } else if let Ok(canon) = serde_json::to_string(&val) {
            if seen_extras.insert(canon) {
                extras.push(val);
                changed = true;
            }
        }
    }

    if !changed {
        return Ok((local.to_vec(), false));
    }

    let mut ordered: Vec<(String, serde_json::Value)> = records.into_iter().collect();
    ordered.sort_by(|(id_a, a), (id_b, b)| {
        cmp_updated_at(a.get("updated_at"), b.get("updated_at")).then_with(|| id_a.cmp(id_b))
    });

    let mut out = Vec::new();
    for (_, val) in ordered {
        let line = serde_json::to_vec(&val).map_err(|e| e.to_string())?;
        out.extend_from_slice(&line);
        out.push(b'\n');
    }
    for val in extras {
        let line = serde_json::to_vec(&val).map_err(|e| e.to_string())?;
        out.extend_from_slice(&line);
        out.push(b'\n');
    }
    Ok((out, true))
}

fn is_newer_updated_at(candidate: &serde_json::Value, current: &serde_json::Value) -> bool {
    cmp_updated_at(candidate.get("updated_at"), current.get("updated_at")).is_gt()
}

fn cmp_updated_at(
    a: Option<&serde_json::Value>,
    b: Option<&serde_json::Value>,
) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (None, None) => Ordering::Equal,
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (Some(va), Some(vb)) => {
            if let (Some(na), Some(nb)) = (va.as_i64(), vb.as_i64()) {
                return na.cmp(&nb);
            }
            if let (Some(fa), Some(fb)) = (va.as_f64(), vb.as_f64()) {
                return fa.partial_cmp(&fb).unwrap_or(Ordering::Equal);
            }
            if let (Some(sa), Some(sb)) = (va.as_str(), vb.as_str()) {
                if let (Ok(da), Ok(db)) = (
                    DateTime::parse_from_rfc3339(sa),
                    DateTime::parse_from_rfc3339(sb),
                ) {
                    return da.cmp(&db);
                }
                return sa.cmp(sb);
            }
            Ordering::Equal
        }
    }
}

fn wal_sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    db_path.with_extension(format!(
        "{}-{suffix}",
        db_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("db")
    ))
}

fn file_mtime_nanos(path: &Path) -> Option<u128> {
    std::fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_nanos())
}

fn read_db_cache_key(db_path: &Path) -> Result<DbCacheKey, String> {
    let wal = read_wal_fingerprint(db_path).map_err(|e| e.to_string())?;
    let wal_path = wal_sidecar_path(db_path, "wal");
    Ok(DbCacheKey {
        wal,
        db_mtime_nanos: file_mtime_nanos(db_path),
        wal_mtime_nanos: if wal_path.exists() {
            file_mtime_nanos(&wal_path)
        } else {
            None
        },
    })
}

fn open_sqlite_readonly_immutable(db_path: &Path) -> Result<Connection, String> {
    let encoded = db_path
        .to_string_lossy()
        .replace('\\', "/")
        .replace('%', "%25")
        .replace(' ', "%20")
        .replace('#', "%23")
        .replace('?', "%3F");
    let uri = if cfg!(windows) {
        format!("file:///{encoded}?mode=ro&immutable=1")
    } else {
        format!("file://{encoded}?mode=ro&immutable=1")
    };
    Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("open failed: {e}"))
}

fn escape_ident(ident: &str) -> String {
    ident.replace('"', "\"\"")
}

fn read_table_schema(conn: &Connection, table: &str) -> Result<TableSchema, String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info(\"{}\")", escape_ident(table)))
        .map_err(|e| format!("table_info('{table}') failed: {e}"))?;
    let mut columns = HashSet::new();
    let mut pk_pairs: Vec<(i64, String)> = Vec::new();
    let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let name: String = row.get(1).map_err(|e| e.to_string())?;
        let pk_pos: i64 = row.get(5).map_err(|e| e.to_string())?;
        columns.insert(name.clone());
        if pk_pos > 0 {
            pk_pairs.push((pk_pos, name));
        }
    }
    pk_pairs.sort_by_key(|(pos, _)| *pos);
    Ok(TableSchema {
        columns,
        pk_cols: pk_pairs.into_iter().map(|(_, n)| n).collect(),
    })
}

fn check_required_columns_ro(db_path: &Path, table: &str, required: &[&str]) -> Result<String, String> {
    let conn = open_sqlite_readonly_immutable(db_path)?;
    let schema = read_table_schema(&conn, table)?;
    if schema.columns.is_empty() {
        return Err(format!("table '{table}' missing"));
    }
    let missing: Vec<&&str> = required
        .iter()
        .filter(|c| !schema.columns.contains(**c))
        .collect();
    if !missing.is_empty() {
        return Err(format!("missing columns {missing:?} in '{table}'"));
    }
    let count: i64 = conn
        .query_row(
            &format!("SELECT COUNT(*) FROM \"{}\"", escape_ident(table)),
            [],
            |r| r.get(0),
        )
        .unwrap_or(-1);
    Ok(format!("{table}: {count} rows, {} cols", schema.columns.len()))
}

struct RowMeta {
    project_id: Option<String>,
    cwd: Option<String>,
    title: Option<String>,
    git: Option<GitContext>,
}

fn query_table_rows(
    conn: &Connection,
    table: &str,
) -> Result<(Vec<String>, Vec<BTreeMap<String, SqlValue>>), String> {
    let schema = read_table_schema(conn, table)?;
    if schema.columns.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut stmt = conn
        .prepare(&format!("SELECT * FROM \"{}\"", escape_ident(table)))
        .map_err(|e| format!("select from '{table}' failed: {e}"))?;
    let col_names: Vec<String> = stmt
        .column_names()
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let mut rows_out = Vec::new();
    let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let mut map = BTreeMap::new();
        for (idx, col) in col_names.iter().enumerate() {
            if is_skipped_identifier(col) {
                continue;
            }
            let val = row.get_ref(idx).map_err(|e| e.to_string())?;
            map.insert(col.clone(), SqlValue::from_value_ref(val));
        }
        rows_out.push(map);
    }
    sort_rows_canonically(&mut rows_out);
    Ok((col_names, rows_out))
}

fn sort_rows_canonically(rows: &mut [BTreeMap<String, SqlValue>]) {
    rows.sort_by(|a, b| {
        let sa = serde_json::to_string(a).unwrap_or_default();
        let sb = serde_json::to_string(b).unwrap_or_default();
        sa.cmp(&sb)
    });
}

fn extract_row_meta(row: &BTreeMap<String, SqlValue>) -> RowMeta {
    let cwd = row.get("cwd").and_then(SqlValue::as_text).map(|s| s.to_string());
    let title = row
        .get("name")
        .or_else(|| row.get("title"))
        .and_then(SqlValue::as_text)
        .map(|s| s.to_string());
    let remote_url = row
        .get("git_origin_url")
        .and_then(SqlValue::as_text)
        .map(|s| s.to_string());
    let branch = row
        .get("git_branch")
        .and_then(SqlValue::as_text)
        .map(|s| s.to_string());
    let head_sha = row
        .get("git_sha")
        .and_then(SqlValue::as_text)
        .map(|s| s.to_string());
    let git = if remote_url.is_some() || branch.is_some() || head_sha.is_some() {
        Some(GitContext {
            remote_url: remote_url.clone(),
            branch,
            head_sha,
            dirty_files: 0,
        })
    } else {
        None
    };
    let project_id = normalize_project_id(remote_url.as_deref(), cwd.as_deref());
    RowMeta {
        project_id,
        cwd,
        title,
        git,
    }
}

fn extract_state5_bundles(
    conn: &Connection,
) -> Result<Vec<(String, SqlRowBundle, RowMeta)>, String> {
    let (_, thread_rows) = query_table_rows(conn, "threads")?;
    let mut by_thread: BTreeMap<String, BTreeMap<String, Vec<BTreeMap<String, SqlValue>>>> =
        BTreeMap::new();
    let mut metas: HashMap<String, RowMeta> = HashMap::new();

    for row in thread_rows {
        let Some(tid) = row.get("id").and_then(SqlValue::as_text) else {
            continue;
        };
        if tid.is_empty() {
            continue;
        }
        metas.insert(tid.to_string(), extract_row_meta(&row));
        by_thread
            .entry(tid.to_string())
            .or_default()
            .entry("threads".into())
            .or_default()
            .push(row);
    }

    for child_table in ["thread_attachments", "thread_read_receipts"] {
        let (cols, rows) = query_table_rows(conn, child_table)?;
        if !cols.iter().any(|c| c == "thread_id") {
            continue;
        }
        for row in rows {
            let Some(tid) = row.get("thread_id").and_then(SqlValue::as_text) else {
                continue;
            };
            if let Some(tables) = by_thread.get_mut(tid) {
                tables
                    .entry(child_table.into())
                    .or_default()
                    .push(row);
            }
        }
    }

    let mut out = Vec::with_capacity(by_thread.len());
    for (tid, tables) in by_thread {
        let rel_path = format!("sqlrow://state_5/{}", encode_segment(&tid));
        let meta = metas.remove(&tid).unwrap_or(RowMeta {
            project_id: None,
            cwd: None,
            title: None,
            git: None,
        });
        out.push((
            rel_path,
            SqlRowBundle {
                version: 1,
                db: "state_5".into(),
                thread_id: tid,
                host_id: None,
                tables,
            },
            meta,
        ));
    }
    Ok(out)
}

fn extract_thread_history_bundles(
    conn: &Connection,
) -> Result<Vec<(String, SqlRowBundle, RowMeta)>, String> {
    let mut by_thread: BTreeMap<String, BTreeMap<String, Vec<BTreeMap<String, SqlValue>>>> =
        BTreeMap::new();
    let mut thread_ids: BTreeSet<String> = BTreeSet::new();

    for tbl in ["thread_turns", "thread_items", "thread_history_projection_state"] {
        let (cols, rows) = query_table_rows(conn, tbl)?;
        if !cols.iter().any(|c| c == "thread_id") {
            continue;
        }
        for row in rows {
            let Some(tid) = row.get("thread_id").and_then(SqlValue::as_text) else {
                continue;
            };
            if tid.is_empty() {
                continue;
            }
            thread_ids.insert(tid.to_string());
            by_thread
                .entry(tid.to_string())
                .or_default()
                .entry(tbl.into())
                .or_default()
                .push(row);
        }
    }

    let mut out = Vec::with_capacity(thread_ids.len());
    for tid in thread_ids {
        let tables = by_thread.remove(&tid).unwrap_or_default();
        let rel_path = format!("sqlrow://thread_history/{}", encode_segment(&tid));
        out.push((
            rel_path,
            SqlRowBundle {
                version: 1,
                db: "thread_history".into(),
                thread_id: tid,
                host_id: None,
                tables,
            },
            RowMeta {
                project_id: None,
                cwd: None,
                title: None,
                git: None,
            },
        ));
    }
    Ok(out)
}

fn extract_codex_catalog_bundles(
    conn: &Connection,
) -> Result<Vec<(String, SqlRowBundle, RowMeta)>, String> {
    let (_, rows) = query_table_rows(conn, "local_thread_catalog")?;
    let mut out = Vec::new();
    for row in rows {
        let Some(host_id) = row
            .get("host_id")
            .and_then(SqlValue::as_text)
            .map(str::to_string)
        else {
            continue;
        };
        let Some(thread_id) = row
            .get("thread_id")
            .and_then(SqlValue::as_text)
            .map(str::to_string)
        else {
            continue;
        };
        if host_id.is_empty() || thread_id.is_empty() {
            continue;
        }
        let meta = extract_row_meta(&row);
        let rel_path = format!(
            "sqlrow://codex_catalog/{}/{}",
            encode_segment(&host_id),
            encode_segment(&thread_id)
        );
        let mut tables = BTreeMap::new();
        tables.insert("local_thread_catalog".into(), vec![row]);
        out.push((
            rel_path,
            SqlRowBundle {
                version: 1,
                db: "codex_catalog".into(),
                thread_id,
                host_id: Some(host_id),
                tables,
            },
            meta,
        ));
    }
    Ok(out)
}

fn encode_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

fn decode_segment(encoded: &str) -> Option<String> {
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn parse_sqlrow_rel(rel: &str) -> Option<(SqlDbKind, Option<String>, String)> {
    let norm = rel.replace('\\', "/");
    let rest = norm.strip_prefix(SQLROW_PREFIX)?;
    let parts: Vec<&str> = rest.split('/').collect();
    match parts.as_slice() {
        ["state_5", tid] => {
            let decoded = decode_segment(tid)?;
            if decoded.is_empty() || decoded == "." || decoded == ".." {
                return None;
            }
            Some((SqlDbKind::State5, None, decoded))
        }
        ["thread_history", tid] => {
            let decoded = decode_segment(tid)?;
            if decoded.is_empty() || decoded == "." || decoded == ".." {
                return None;
            }
            Some((SqlDbKind::ThreadHistory, None, decoded))
        }
        ["codex_catalog", host, tid] => {
            let h = decode_segment(host)?;
            let t = decode_segment(tid)?;
            if h.is_empty() || t.is_empty() || h == ".." || t == ".." {
                return None;
            }
            Some((SqlDbKind::CodexCatalog, Some(h), t))
        }
        _ => None,
    }
}

fn rewrite_bundle_thread_id(kind: SqlDbKind, bundle: &mut SqlRowBundle, new_thread_id: &str) {
    bundle.thread_id = new_thread_id.to_string();
    for (table, rows) in bundle.tables.iter_mut() {
        for row in rows.iter_mut() {
            match kind {
                SqlDbKind::State5 if table == "threads" => {
                    row.insert("id".into(), SqlValue::Text(new_thread_id.to_string()));
                }
                SqlDbKind::State5 | SqlDbKind::ThreadHistory | SqlDbKind::CodexCatalog => {
                    if row.contains_key("thread_id") {
                        row.insert(
                            "thread_id".into(),
                            SqlValue::Text(new_thread_id.to_string()),
                        );
                    }
                }
            }
        }
    }
}

fn upsert_row(
    conn: &Connection,
    table: &str,
    schema: &TableSchema,
    row: &BTreeMap<String, SqlValue>,
) -> Result<(), String> {
    let cols: Vec<String> = row.keys().cloned().collect();
    let mut values = Vec::with_capacity(cols.len());
    for col in &cols {
        values.push(row[col].to_sqlite_value()?);
    }

    let quoted_cols: Vec<String> = cols.iter().map(|c| format!("\"{}\"", escape_ident(c))).collect();
    let placeholders: Vec<String> = (1..=cols.len()).map(|i| format!("?{i}")).collect();
    let quoted_table = escape_ident(table);

    let pk_present = !schema.pk_cols.is_empty()
        && schema.pk_cols.iter().all(|pk| row.contains_key(pk));

    let sql = if pk_present {
        let pk_set: HashSet<&str> = schema.pk_cols.iter().map(String::as_str).collect();
        let update_cols: Vec<String> = cols
            .iter()
            .filter(|c| !pk_set.contains(c.as_str()))
            .map(|c| {
                let q = escape_ident(c);
                format!("\"{q}\" = excluded.\"{q}\"")
            })
            .collect();
        if update_cols.is_empty() {
            format!(
                "INSERT OR IGNORE INTO \"{quoted_table}\" ({}) VALUES ({})",
                quoted_cols.join(", "),
                placeholders.join(", ")
            )
        } else {
            let conflict_cols: Vec<String> = schema
                .pk_cols
                .iter()
                .map(|c| format!("\"{}\"", escape_ident(c)))
                .collect();
            format!(
                "INSERT INTO \"{quoted_table}\" ({}) VALUES ({}) ON CONFLICT ({}) DO UPDATE SET {}",
                quoted_cols.join(", "),
                placeholders.join(", "),
                conflict_cols.join(", "),
                update_cols.join(", ")
            )
        }
    } else if !schema.pk_cols.is_empty() {
        return Err(format!(
            "table '{table}' missing required primary key columns {:?} in incoming row",
            schema.pk_cols
        ));
    } else {
        format!(
            "INSERT OR REPLACE INTO \"{quoted_table}\" ({}) VALUES ({})",
            quoted_cols.join(", "),
            placeholders.join(", ")
        )
    };

    conn.execute(&sql, params_from_iter(values.iter()))
        .map_err(|e| format!("upsert into '{table}' failed: {e}"))?;
    Ok(())
}

fn remap_cwd(raw: &str, entry: &PackEntry, mappings: &[PathMappingRecord]) -> String {
    // 1. Prefer mapping matching entry.project_id.
    if let Some(pid) = &entry.project_id {
        if let Some(m) = mappings.iter().find(|m| &m.project_id == pid) {
            if let Some(orig) = &entry.original_cwd {
                if let Some(remapped) = replace_path_prefix(raw, orig, &m.local_path) {
                    return remapped;
                }
            }
            return m.local_path.to_string_lossy().to_string();
        }
    }
    // 2. Fallback: direct prefix match against any mapping's project_id (remote path keys).
    for m in mappings {
        if let Some(remapped) = replace_path_prefix(raw, &m.project_id, &m.local_path) {
            return remapped;
        }
    }
    raw.to_string()
}

fn remap_rollout_path(
    raw: &str,
    self_root: &Path,
    entry: &PackEntry,
    mappings: &[PathMappingRecord],
) -> String {
    let norm = raw.replace('\\', "/");
    let lower = norm.to_lowercase();
    for marker in ["sessions/", "archived_sessions/"] {
        let needle = format!("/{marker}");
        let rel_opt = if let Some(pos) = lower.rfind(&needle) {
            Some(&norm[pos + 1..])
        } else if lower.starts_with(marker) {
            Some(norm.as_str())
        } else {
            None
        };
        if let Some(rel) = rel_opt {
            if let Some(joined) = safe_join_rel(self_root, rel) {
                return joined.to_string_lossy().to_string();
            }
        }
    }
    remap_cwd(raw, entry, mappings)
}

fn replace_path_prefix(path: &str, old_prefix: &str, new_prefix: &Path) -> Option<String> {
    let norm_path = path.replace('\\', "/");
    let norm_old = old_prefix.replace('\\', "/");
    let trimmed_old = norm_old.trim_end_matches('/');
    if trimmed_old.is_empty() {
        return None;
    }
    let path_cmp = norm_path.to_lowercase();
    let old_cmp = trimmed_old.to_lowercase();
    if path_cmp == old_cmp || path_cmp == format!("{old_cmp}/") {
        return Some(new_prefix.to_string_lossy().to_string());
    }
    if path_cmp.starts_with(&format!("{old_cmp}/")) {
        let suffix = &norm_path[trimmed_old.len() + 1..];
        let mut out = new_prefix.to_path_buf();
        for seg in suffix.split('/') {
            if seg.is_empty() {
                continue;
            }
            let p = Path::new(seg);
            if matches!(p.components().next(), Some(Component::ParentDir)) {
                return None;
            }
            out.push(seg);
        }
        return Some(out.to_string_lossy().to_string());
    }
    None
}

fn record_codex_conflict(
    catalog: &Catalog,
    session_id: &str,
    fork_session_id: &str,
    remote_device_id: &str,
    title: Option<&str>,
    layer: &str,
) {
    let conflict = ConflictRecord {
        id: Uuid::new_v4().to_string(),
        agent: AgentKind::Codex,
        session_id: session_id.to_string(),
        fork_session_id: fork_session_id.to_string(),
        local_device_id: "local".into(),
        remote_device_id: remote_device_id.to_string(),
        created_at: Utc::now(),
        resolved: false,
        summary: format!(
            "Both PCs edited Codex {layer} '{}' offline. Saved remote data as fork '{}' so zero turns were lost.",
            title.unwrap_or(session_id),
            fork_session_id
        ),
    };
    let _ = catalog.record_conflict(&conflict);
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn init_state5_db(path: &Path, extra_col: Option<&str>) {
        let extra = extra_col
            .map(|c| format!(", \"{c}\" TEXT"))
            .unwrap_or_default();
        let conn = Connection::open(path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        conn.execute_batch(&format!(
            "CREATE TABLE threads (
                id TEXT PRIMARY KEY,
                rollout_path TEXT NOT NULL,
                cwd TEXT NOT NULL,
                git_sha TEXT,
                git_branch TEXT,
                git_origin_url TEXT,
                updated_at_ms INTEGER NOT NULL,
                name TEXT,
                is_pinned INTEGER DEFAULT 0,
                archived INTEGER DEFAULT 0,
                creator_account_id TEXT,
                raw_meta BLOB
                {extra}
            );
            CREATE TABLE thread_attachments (
                thread_id TEXT NOT NULL,
                attachment_id TEXT NOT NULL,
                payload BLOB,
                PRIMARY KEY (thread_id, attachment_id)
            );"
        ))
        .unwrap();
    }

    fn init_history_db(path: &Path) {
        let conn = Connection::open(path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        conn.execute_batch(
            "CREATE TABLE thread_turns (
                thread_id TEXT NOT NULL,
                turn_id TEXT NOT NULL,
                status TEXT NOT NULL,
                PRIMARY KEY (thread_id, turn_id)
            );
            CREATE TABLE thread_items (
                thread_id TEXT NOT NULL,
                turn_id TEXT NOT NULL,
                item_id TEXT NOT NULL,
                payload BLOB,
                PRIMARY KEY (thread_id, turn_id, item_id)
            );
            CREATE TABLE thread_history_projection_state (
                thread_id TEXT PRIMARY KEY,
                last_turn_id TEXT
            );",
        )
        .unwrap();
    }

    fn init_codex_catalog_db(path: &Path) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let conn = Connection::open(path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        conn.execute_batch(
            "CREATE TABLE local_thread_catalog (
                host_id TEXT NOT NULL,
                thread_id TEXT NOT NULL,
                cwd TEXT,
                rollout_path TEXT,
                title TEXT,
                creator_account_id TEXT,
                PRIMARY KEY (host_id, thread_id)
            );",
        )
        .unwrap();
    }

    fn compress(bytes: &[u8]) -> Vec<u8> {
        let mut enc = zstd::Encoder::new(Vec::new(), 3).unwrap();
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap()
    }

    fn decompress(bytes: &[u8]) -> Vec<u8> {
        let mut dec = zstd::Decoder::new(bytes).unwrap();
        let mut out = Vec::new();
        dec.read_to_end(&mut out).unwrap();
        out
    }

    #[test]
    fn default_root_respects_codex_home_override() {
        assert_eq!(
            resolve_default_root(Some("D:\\custom\\codex")),
            PathBuf::from("D:\\custom\\codex")
        );
        let fallback = resolve_default_root(Some("   "));
        assert!(fallback.ends_with(".codex"));
        assert_eq!(resolve_default_root(None), fallback);
    }

    #[test]
    fn verify_schema_compatible_and_fails_closed_on_drift() {
        let missing = std::env::temp_dir().join(format!("cs-codex-missing-{}", Uuid::new_v4()));
        let res = CodexAdapter::new(missing).verify_schema();
        assert!(!res.detected && !res.compatible && !res.write_enabled);

        let root = TempDirGuard::new("cs-codex-schema");
        init_state5_db(&root.path().join("state_5.sqlite"), None);
        init_history_db(&root.path().join("thread_history_1.sqlite"));
        init_codex_catalog_db(&root.path().join("sqlite").join("codex.db"));

        let ok = CodexAdapter::new(root.path().to_path_buf()).verify_schema();
        assert!(ok.detected && ok.compatible && ok.write_enabled, "{ok:?}");

        // Drift in state_5.sqlite -> fail closed.
        let drift_state = TempDirGuard::new("cs-codex-drift-state");
        {
            let conn = Connection::open(drift_state.path().join("state_5.sqlite")).unwrap();
            conn.execute_batch("CREATE TABLE threads (id TEXT PRIMARY KEY, cwd TEXT);")
                .unwrap();
        }
        let res = CodexAdapter::new(drift_state.path().to_path_buf()).verify_schema();
        assert!(res.detected && !res.compatible && !res.write_enabled, "{res:?}");

        // Drift in thread_history_1.sqlite -> fail closed.
        let drift_hist = TempDirGuard::new("cs-codex-drift-hist");
        init_state5_db(&drift_hist.path().join("state_5.sqlite"), None);
        {
            let conn =
                Connection::open(drift_hist.path().join("thread_history_1.sqlite")).unwrap();
            conn.execute_batch("CREATE TABLE thread_turns (thread_id TEXT, turn_id TEXT);")
                .unwrap();
        }
        let res = CodexAdapter::new(drift_hist.path().to_path_buf()).verify_schema();
        assert!(res.detected && !res.compatible && !res.write_enabled, "{res:?}");

        // Drift in sqlite/codex.db -> fail closed.
        let drift_cat = TempDirGuard::new("cs-codex-drift-cat");
        init_state5_db(&drift_cat.path().join("state_5.sqlite"), None);
        std::fs::create_dir_all(drift_cat.path().join("sqlite")).unwrap();
        {
            let conn = Connection::open(drift_cat.path().join("sqlite").join("codex.db")).unwrap();
            conn.execute_batch("CREATE TABLE unrelated (x INTEGER);")
                .unwrap();
        }
        let res = CodexAdapter::new(drift_cat.path().to_path_buf()).verify_schema();
        assert!(res.detected && !res.compatible && !res.write_enabled, "{res:?}");
    }

    #[test]
    fn jsonl_append_tail_archived_sessions_and_denylist() {
        let root_a = TempDirGuard::new("cs-codex-jsonl-a");
        let root_b = TempDirGuard::new("cs-codex-jsonl-b");
        let home_a = TempDirGuard::new("cs-codex-home-a");
        let home_b = TempDirGuard::new("cs-codex-home-b");

        let day_dir = root_a.path().join("sessions/2026/12/19");
        let arch_dir = root_a.path().join("archived_sessions/2026/11/01");
        std::fs::create_dir_all(&day_dir).unwrap();
        std::fs::create_dir_all(&arch_dir).unwrap();
        std::fs::create_dir_all(root_a.path().join("tmp")).unwrap();
        std::fs::create_dir_all(root_a.path().join(".sandbox")).unwrap();
        std::fs::write(root_a.path().join("auth.json"), "{\"secret\":true}").unwrap();
        std::fs::write(root_a.path().join("logs_2.sqlite"), b"noise").unwrap();
        std::fs::write(root_a.path().join("tmp/skip.jsonl"), "{}\n").unwrap();
        std::fs::write(root_a.path().join(".sandbox/skip.jsonl"), "{}\n").unwrap();

        let rollout = day_dir.join("rollout-t1.jsonl");
        let line1 = "{\"type\":\"session_meta\",\"payload\":{\"cwd\":\"C:\\\\dev\\\\demo\",\"thread_name\":\"Demo\"}}\n";
        std::fs::write(&rollout, line1).unwrap();
        let archived = arch_dir.join("rollout-old.jsonl");
        std::fs::write(&archived, "{\"type\":\"message\",\"text\":\"old\"}\n").unwrap();

        let adapter_a = CodexAdapter::new(root_a.path().to_path_buf());
        let adapter_b = CodexAdapter::new(root_b.path().to_path_buf());
        let cat_a = Catalog::open(home_a.path()).unwrap();
        let cat_b = Catalog::open(home_b.path()).unwrap();
        let rb_b = RollbackStore::new(home_b.path(), 10 * 1024 * 1024).unwrap();

        let d1 = adapter_a.export_deltas(&cat_a).unwrap();
        assert_eq!(d1.len(), 2, "expected only active + archived rollouts: {d1:?}");
        assert!(d1.iter().all(|e| !e.rel_path.contains("auth.json") && !e.rel_path.contains("logs_2")));

        for e in &d1 {
            cat_a
                .set_file_offset(AgentKind::Codex, &e.rel_path, e.total_size, &e.full_blake3, e.total_size)
                .unwrap();
            let out = adapter_b.import_entry(e, "devA", &cat_b, &rb_b, true).unwrap();
            assert!(matches!(out, ImportOutcome::Applied { .. }), "{out:?}");
        }

        // Unchanged second export is empty.
        assert!(adapter_a.export_deltas(&cat_a).unwrap().is_empty());

        // Append line 2 -> tail export sends only new bytes.
        let line2 = "{\"type\":\"message\",\"text\":\"turn2\"}\n";
        let mut f = OpenOptions::new().append(true).open(&rollout).unwrap();
        f.write_all(line2.as_bytes()).unwrap();
        let d2 = adapter_a.export_deltas(&cat_a).unwrap();
        assert_eq!(d2.len(), 1);
        assert!(d2[0].is_append);
        assert_eq!(d2[0].offset, line1.len() as u64);
        assert_eq!(d2[0].payload, line2.as_bytes());
        assert_eq!(d2[0].session_id, "rollout-t1");
        assert_eq!(d2[0].title.as_deref(), Some("Demo"));

        let out2 = adapter_b
            .import_entry(&d2[0], "devA", &cat_b, &rb_b, true)
            .unwrap();
        match out2 {
            ImportOutcome::Applied { target_path } => {
                assert_eq!(
                    std::fs::read_to_string(&target_path).unwrap(),
                    format!("{line1}{line2}")
                );
            }
            other => panic!("expected Applied, got {other:?}"),
        }

        // Denylisted / traversal imports are rejected or skipped cleanly.
        let mut bad_auth = d2[0].clone();
        bad_auth.rel_path = "auth.json".into();
        assert!(matches!(
            adapter_b.import_entry(&bad_auth, "devA", &cat_b, &rb_b, true).unwrap(),
            ImportOutcome::SkippedNoOp
        ));
        let mut bad_traversal = d2[0].clone();
        bad_traversal.rel_path = "sessions/../../evil.jsonl".into();
        assert!(adapter_b
            .import_entry(&bad_traversal, "devA", &cat_b, &rb_b, true)
            .is_err());
    }

    #[test]
    fn zst_rollout_hash_gated_sync_and_conflict_fork() {
        let root_a = TempDirGuard::new("cs-codex-zst-a");
        let root_b = TempDirGuard::new("cs-codex-zst-b");
        let home_a = TempDirGuard::new("cs-codex-zst-ha");
        let home_b = TempDirGuard::new("cs-codex-zst-hb");

        let dir_a = root_a.path().join("sessions/2026/12/19");
        std::fs::create_dir_all(&dir_a).unwrap();
        let zst_path = dir_a.join("rollout-z1.jsonl.zst");
        let raw_v1 = b"{\"type\":\"session_meta\",\"payload\":{\"cwd\":\"C:\\\\repo\",\"thread_name\":\"Zstd Run\",\"git\":{\"repository_url\":\"https://github.com/org/repo.git\",\"branch\":\"main\",\"commit_hash\":\"abc123\"}}}\n";
        std::fs::write(&zst_path, compress(raw_v1)).unwrap();

        let adapter_a = CodexAdapter::new(root_a.path().to_path_buf());
        let adapter_b = CodexAdapter::new(root_b.path().to_path_buf());
        let cat_a = Catalog::open(home_a.path()).unwrap();
        let cat_b = Catalog::open(home_b.path()).unwrap();
        let rb_b = RollbackStore::new(home_b.path(), 10 * 1024 * 1024).unwrap();

        let d1 = adapter_a.export_deltas(&cat_a).unwrap();
        assert_eq!(d1.len(), 1);
        assert!(!d1[0].is_append);
        assert_eq!(d1[0].session_id, "rollout-z1");
        assert_eq!(d1[0].project_id.as_deref(), Some("github.com/org/repo"));
        assert_eq!(d1[0].title.as_deref(), Some("Zstd Run"));
        cat_a
            .set_file_offset(AgentKind::Codex, &d1[0].rel_path, d1[0].total_size, &d1[0].full_blake3, d1[0].total_size)
            .unwrap();

        let imported_path = match adapter_b.import_entry(&d1[0], "devA", &cat_b, &rb_b, true).unwrap() {
            ImportOutcome::Applied { target_path } => target_path,
            other => panic!("expected Applied, got {other:?}"),
        };
        assert_eq!(decompress(&std::fs::read(&imported_path).unwrap()), raw_v1);

        // Unchanged hash -> skipped.
        assert!(adapter_a.export_deltas(&cat_a).unwrap().is_empty());

        // Updated content -> full re-export with parent_hash chaining to v1.
        let raw_v2 = [raw_v1.as_slice(), b"{\"type\":\"message\",\"text\":\"v2\"}\n"].concat();
        std::fs::write(&zst_path, compress(&raw_v2)).unwrap();
        let d2 = adapter_a.export_deltas(&cat_a).unwrap();
        assert_eq!(d2.len(), 1);
        assert!(!d2[0].is_append);
        assert_eq!(d2[0].parent_hash.as_deref(), Some(d1[0].full_blake3.as_str()));
        adapter_b.import_entry(&d2[0], "devA", &cat_b, &rb_b, true).unwrap();
        assert_eq!(decompress(&std::fs::read(&imported_path).unwrap()), raw_v2);

        // Divergent edit with stale parent triggers fork preserving original .jsonl.zst!
        let mut divergent = d2[0].clone();
        divergent.parent_hash = Some("stale-parent".into());
        let conflict_raw = b"{\"type\":\"message\",\"text\":\"offline branch\"}\n";
        divergent.payload = compress(conflict_raw);
        divergent.full_blake3 = blake3::hash(&divergent.payload).to_hex().to_string();

        match adapter_b
            .import_entry(&divergent, "devC9999", &cat_b, &rb_b, true)
            .unwrap()
        {
            ImportOutcome::Forked {
                fork_session_id,
                target_path,
            } => {
                assert_eq!(fork_session_id, "rollout-z1-fork-devC99");
                assert!(target_path.to_string_lossy().ends_with(".jsonl.zst"));
                assert_eq!(decompress(&std::fs::read(&target_path).unwrap()), conflict_raw);
                assert_eq!(decompress(&std::fs::read(&imported_path).unwrap()), raw_v2);
            }
            other => panic!("expected Forked, got {other:?}"),
        }
        assert_eq!(cat_b.list_unresolved_conflicts().unwrap().len(), 1);
    }

    #[test]
    fn session_index_merge_preserves_unrelated_rows_and_rolls_back() {
        let root_a = TempDirGuard::new("cs-codex-idx-a");
        let root_b = TempDirGuard::new("cs-codex-idx-b");
        let home_a = TempDirGuard::new("cs-codex-idx-ha");
        let home_b = TempDirGuard::new("cs-codex-idx-hb");

        let local_idx = concat!(
            "{\"id\":\"local-only\",\"thread_name\":\"Keep me\",\"updated_at\":\"2026-12-10T00:00:00Z\"}\n",
            "{\"id\":\"shared\",\"thread_name\":\"Local newer\",\"updated_at\":\"2026-12-19T12:00:00Z\"}\n",
            "{\"id\":\"stale\",\"thread_name\":\"Old\",\"updated_at\":\"2026-12-18T00:00:00Z\"}\n"
        );
        let remote_idx = concat!(
            "{\"id\":\"shared\",\"thread_name\":\"Remote older\",\"updated_at\":\"2026-12-19T11:00:00Z\"}\n",
            "{\"id\":\"stale\",\"thread_name\":\"New\",\"updated_at\":\"2026-12-19T13:00:00Z\"}\n",
            "{\"id\":\"remote-new\",\"thread_name\":\"Added\",\"updated_at\":\"2026-12-19T14:00:00Z\"}\n"
        );

        std::fs::write(root_b.path().join(SESSION_INDEX_REL), local_idx).unwrap();
        std::fs::write(root_a.path().join(SESSION_INDEX_REL), remote_idx).unwrap();

        let adapter_a = CodexAdapter::new(root_a.path().to_path_buf());
        let adapter_b = CodexAdapter::new(root_b.path().to_path_buf());
        let cat_a = Catalog::open(home_a.path()).unwrap();
        let cat_b = Catalog::open(home_b.path()).unwrap();
        let rb_b = RollbackStore::new(home_b.path(), 10 * 1024 * 1024).unwrap();

        let deltas = adapter_a.export_deltas(&cat_a).unwrap();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].rel_path, SESSION_INDEX_REL);

        let out = adapter_b
            .import_entry(&deltas[0], "devA", &cat_b, &rb_b, true)
            .unwrap();
        assert!(matches!(out, ImportOutcome::Applied { .. }));

        let merged_text = std::fs::read_to_string(root_b.path().join(SESSION_INDEX_REL)).unwrap();
        let mut by_id = HashMap::new();
        for line in merged_text.lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            by_id.insert(
                v["id"].as_str().unwrap().to_string(),
                v["thread_name"].as_str().unwrap().to_string(),
            );
        }
        assert_eq!(by_id.len(), 4);
        assert_eq!(by_id["local-only"], "Keep me");
        assert_eq!(by_id["shared"], "Local newer");
        assert_eq!(by_id["stale"], "New");
        assert_eq!(by_id["remote-new"], "Added");

        // Re-importing the exact same remote payload is a NoOp.
        let out_noop = adapter_b
            .import_entry(&deltas[0], "devA", &cat_b, &rb_b, true)
            .unwrap();
        assert!(matches!(out_noop, ImportOutcome::SkippedNoOp));

        // Rollback restores original session_index.jsonl byte-for-byte.
        rb_b.restore_latest().unwrap();
        assert_eq!(
            std::fs::read_to_string(root_b.path().join(SESSION_INDEX_REL)).unwrap(),
            local_idx
        );
    }

    #[test]
    fn sqlite_per_thread_upsert_remaps_paths_skips_secrets_and_forks_on_conflict() {
        let root_a = TempDirGuard::new("cs-codex-sql-a");
        let root_b = TempDirGuard::new("cs-codex-sql-b");
        let home_a = TempDirGuard::new("cs-codex-sql-ha");
        let home_b = TempDirGuard::new("cs-codex-sql-hb");

        // Source A has an extra column `future_src_col` that B does NOT have.
        init_state5_db(&root_a.path().join("state_5.sqlite"), Some("future_src_col"));
        init_history_db(&root_a.path().join("thread_history_1.sqlite"));
        init_codex_catalog_db(&root_a.path().join("sqlite").join("codex.db"));

        // Dest B has an extra column `local_only_col` that A does NOT have.
        init_state5_db(&root_b.path().join("state_5.sqlite"), Some("local_only_col"));
        init_history_db(&root_b.path().join("thread_history_1.sqlite"));
        init_codex_catalog_db(&root_b.path().join("sqlite").join("codex.db"));

        let blob_meta: Vec<u8> = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01];
        let blob_item: Vec<u8> = vec![1, 2, 3, 255, 0, 42];
        let blob_attach: Vec<u8> = vec![9, 8, 7, 6];

        // Populate A (keep connection open across WAL read to test non-blocking snapshot!).
        let conn_a_state = Connection::open(root_a.path().join("state_5.sqlite")).unwrap();
        conn_a_state
            .execute(
                "INSERT INTO threads(id, rollout_path, cwd, git_sha, git_branch, git_origin_url, updated_at_ms, name, creator_account_id, raw_meta, future_src_col)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    "t1",
                    "C:\\Users\\Alice\\.codex\\sessions\\2026\\12\\19\\t1.jsonl.zst",
                    "C:\\dev\\demo",
                    "deadbee",
                    "feat/sync",
                    "https://github.com/org/demo.git",
                    1_766_150_000_000i64,
                    "Sync Thread",
                    "acct-secret-alice",
                    blob_meta,
                    "ignored-on-b"
                ],
            )
            .unwrap();
        conn_a_state
            .execute(
                "INSERT INTO thread_attachments(thread_id, attachment_id, payload) VALUES(?1, ?2, ?3)",
                params!["t1", "att1", blob_attach],
            )
            .unwrap();

        let conn_a_hist = Connection::open(root_a.path().join("thread_history_1.sqlite")).unwrap();
        conn_a_hist
            .execute(
                "INSERT INTO thread_turns(thread_id, turn_id, status) VALUES('t1', 'turn1', 'completed')",
                [],
            )
            .unwrap();
        conn_a_hist
            .execute(
                "INSERT INTO thread_items(thread_id, turn_id, item_id, payload) VALUES('t1', 'turn1', 'item1', ?1)",
                params![blob_item],
            )
            .unwrap();
        conn_a_hist
            .execute(
                "INSERT INTO thread_history_projection_state(thread_id, last_turn_id) VALUES('t1', 'turn1')",
                [],
            )
            .unwrap();

        let conn_a_cat = Connection::open(root_a.path().join("sqlite").join("codex.db")).unwrap();
        conn_a_cat
            .execute(
                "INSERT INTO local_thread_catalog(host_id, thread_id, cwd, rollout_path, title, creator_account_id)
                 VALUES('hostA', 't1', 'C:\\dev\\demo', 'C:\\Users\\Alice\\.codex\\sessions\\2026\\12\\19\\t1.jsonl.zst', 'Sync Thread', 'acct-secret-alice')",
                [],
            )
            .unwrap();

        // Populate unrelated local thread `local-t` on B.
        {
            let conn_b_state = Connection::open(root_b.path().join("state_5.sqlite")).unwrap();
            conn_b_state
                .execute(
                    "INSERT INTO threads(id, rollout_path, cwd, updated_at_ms, name, creator_account_id, local_only_col)
                     VALUES('local-t', 'D:\\bob\\.codex\\sessions\\local.jsonl', 'D:\\bob\\other', 100, 'Local Only', 'acct-bob', 'keep-me')",
                    [],
                )
                .unwrap();
            let conn_b_hist = Connection::open(root_b.path().join("thread_history_1.sqlite")).unwrap();
            conn_b_hist
                .execute(
                    "INSERT INTO thread_turns(thread_id, turn_id, status) VALUES('local-t', 'lt1', 'completed')",
                    [],
                )
                .unwrap();
            let conn_b_cat = Connection::open(root_b.path().join("sqlite").join("codex.db")).unwrap();
            conn_b_cat
                .execute(
                    "INSERT INTO local_thread_catalog(host_id, thread_id, cwd, title, creator_account_id)
                     VALUES('hostB', 'local-t', 'D:\\bob\\other', 'Local Only', 'acct-bob')",
                    [],
                )
                .unwrap();
        }

        let adapter_a = CodexAdapter::new(root_a.path().to_path_buf());
        let adapter_b = CodexAdapter::new(root_b.path().to_path_buf());
        let cat_a = Catalog::open(home_a.path()).unwrap();
        let cat_b = Catalog::open(home_b.path()).unwrap();
        let rb_b = RollbackStore::new(home_b.path(), 10 * 1024 * 1024).unwrap();

        // Map git remote ID -> D:\laptop\demo on B.
        cat_b
            .upsert_path_mapping("github.com/org/demo", "demo", Path::new("D:\\laptop\\demo"))
            .unwrap();

        let deltas = adapter_a.export_deltas(&cat_a).unwrap();
        assert_eq!(deltas.len(), 3, "expected state_5, thread_history, codex_catalog: {deltas:?}");

        for e in &deltas {
            let payload_str = String::from_utf8_lossy(&e.payload);
            assert!(
                !payload_str.contains("creator_account_id"),
                "creator_account_id leaked into export: {payload_str}"
            );
            assert!(
                !payload_str.contains("acct-secret-alice"),
                "secret account id leaked into export: {payload_str}"
            );
            cat_a
                .set_file_offset(AgentKind::Codex, &e.rel_path, e.total_size, &e.full_blake3, e.total_size)
                .unwrap();
            let out = adapter_b.import_entry(e, "devA", &cat_b, &rb_b, true).unwrap();
            assert!(matches!(out, ImportOutcome::Applied { .. }), "{out:?}");
        }

        // Second export with unchanged WAL fingerprint returns empty cleanly.
        assert!(adapter_a.export_deltas(&cat_a).unwrap().is_empty());

        drop(conn_a_state);
        drop(conn_a_hist);
        drop(conn_a_cat);

        // Verify B state_5.sqlite: both local-t and t1 exist, cwd/rollout_path remapped, creator_account_id skipped, BLOB intact!
        let conn_b_state = Connection::open(root_b.path().join("state_5.sqlite")).unwrap();
        let count_state: i64 = conn_b_state
            .query_row("SELECT COUNT(*) FROM threads", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count_state, 2);
        let (cwd, rp, acct, got_blob): (String, String, Option<String>, Vec<u8>) = conn_b_state
            .query_row(
                "SELECT cwd, rollout_path, creator_account_id, raw_meta FROM threads WHERE id = 't1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(cwd, "D:\\laptop\\demo");
        assert!(rp.starts_with(&root_b.path().to_string_lossy().to_string()), "got rp={rp}");
        assert!(rp.replace('\\', "/").ends_with("sessions/2026/12/19/t1.jsonl.zst"));
        assert!(acct.is_none());
        assert_eq!(got_blob, blob_meta);
        let local_col: String = conn_b_state
            .query_row(
                "SELECT local_only_col FROM threads WHERE id = 'local-t'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(local_col, "keep-me");
        let got_att: Vec<u8> = conn_b_state
            .query_row(
                "SELECT payload FROM thread_attachments WHERE thread_id = 't1' AND attachment_id = 'att1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(got_att, blob_attach);

        // Verify B thread_history_1.sqlite: both local-t and t1 exist, BLOB intact!
        let conn_b_hist = Connection::open(root_b.path().join("thread_history_1.sqlite")).unwrap();
        let count_turns: i64 = conn_b_hist
            .query_row("SELECT COUNT(*) FROM thread_turns", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count_turns, 2);
        let got_item: Vec<u8> = conn_b_hist
            .query_row(
                "SELECT payload FROM thread_items WHERE thread_id = 't1' AND item_id = 'item1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(got_item, blob_item);
        let proj_turn: String = conn_b_hist
            .query_row(
                "SELECT last_turn_id FROM thread_history_projection_state WHERE thread_id = 't1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(proj_turn, "turn1");

        // Verify B sqlite/codex.db: both hostB/local-t and hostA/t1 exist, creator_account_id skipped!
        let conn_b_cat = Connection::open(root_b.path().join("sqlite").join("codex.db")).unwrap();
        let count_cat: i64 = conn_b_cat
            .query_row("SELECT COUNT(*) FROM local_thread_catalog", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count_cat, 2);
        let (cat_acct, cat_rp): (Option<String>, String) = conn_b_cat
            .query_row(
                "SELECT creator_account_id, rollout_path FROM local_thread_catalog WHERE host_id = 'hostA' AND thread_id = 't1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(cat_acct.is_none());
        assert!(cat_rp.replace('\\', "/").ends_with("sessions/2026/12/19/t1.jsonl.zst"));

        // Importing a matching rollout file for t1 does NOT collide with sqlrow:// revisions!
        let rollout_entry = PackEntry {
            agent: AgentKind::Codex,
            session_id: "t1".into(),
            rel_path: "sessions/2026/12/19/t1.jsonl.zst".into(),
            is_append: false,
            offset: 0,
            total_size: 4,
            full_blake3: "rollout-hash-t1".into(),
            parent_hash: None,
            project_id: Some("github.com/org/demo".into()),
            original_cwd: Some("C:\\dev\\demo".into()),
            title: Some("Sync Thread".into()),
            git: None,
            payload: compress(b"{}\n"),
        };
        assert!(matches!(
            adapter_b.import_entry(&rollout_entry, "devA", &cat_b, &rb_b, true).unwrap(),
            ImportOutcome::Applied { .. }
        ));

        // Conflict fork on state_5 & thread_history saves t1-fork-devC99 and preserves original t1!
        for e in &deltas {
            if e.rel_path.starts_with("sqlrow://state_5/")
                || e.rel_path.starts_with("sqlrow://thread_history/")
            {
                let mut conflict_entry = e.clone();
                conflict_entry.parent_hash = Some("stale-sql-parent".into());
                conflict_entry.full_blake3 = format!("divergent-{}", e.rel_path);
                match adapter_b
                    .import_entry(&conflict_entry, "devC9999", &cat_b, &rb_b, true)
                    .unwrap()
                {
                    ImportOutcome::Forked {
                        fork_session_id, ..
                    } => assert_eq!(fork_session_id, "t1-fork-devC99"),
                    other => panic!("expected Forked for {}, got {other:?}", e.rel_path),
                }
            }
        }
        let fork_exists_state: i64 = conn_b_state
            .query_row(
                "SELECT COUNT(*) FROM threads WHERE id = 't1-fork-devC99'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let fork_exists_hist: i64 = conn_b_hist
            .query_row(
                "SELECT COUNT(*) FROM thread_turns WHERE thread_id = 't1-fork-devC99'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(fork_exists_state, 1);
        assert_eq!(fork_exists_hist, 1);
        assert_eq!(cat_b.list_unresolved_conflicts().unwrap().len(), 2);
    }

    #[test]
    fn sqlrow_import_queues_when_db_missing_and_fails_closed_on_drift() {
        let root = TempDirGuard::new("cs-codex-sql-guard");
        let home = TempDirGuard::new("cs-codex-sql-guard-h");
        let adapter = CodexAdapter::new(root.path().to_path_buf());
        let cat = Catalog::open(home.path()).unwrap();
        let rb = RollbackStore::new(home.path(), 10 * 1024 * 1024).unwrap();

        let bundle = SqlRowBundle {
            version: 1,
            db: "state_5".into(),
            thread_id: "t99".into(),
            host_id: None,
            tables: BTreeMap::new(),
        };
        let payload = serde_json::to_vec(&bundle).unwrap();
        let entry = PackEntry {
            agent: AgentKind::Codex,
            session_id: "t99".into(),
            rel_path: "sqlrow://state_5/t99".into(),
            is_append: false,
            offset: 0,
            total_size: payload.len() as u64,
            full_blake3: blake3::hash(&payload).to_hex().to_string(),
            parent_hash: None,
            project_id: None,
            original_cwd: None,
            title: None,
            git: None,
            payload,
        };

        // Missing DB -> Queued without advancing catalog revision head.
        let out = adapter.import_entry(&entry, "devA", &cat, &rb, true).unwrap();
        assert!(matches!(out, ImportOutcome::Queued { .. }), "{out:?}");
        assert!(cat.get_session_head(AgentKind::Codex, "state_5:t99").unwrap().is_none());

        // Drifted destination DB -> returns Err without advancing revision head.
        {
            let conn = Connection::open(root.path().join("state_5.sqlite")).unwrap();
            conn.execute_batch("CREATE TABLE threads (id TEXT PRIMARY KEY);")
                .unwrap();
        }
        assert!(adapter.import_entry(&entry, "devA", &cat, &rb, true).is_err());
        assert!(cat.get_session_head(AgentKind::Codex, "state_5:t99").unwrap().is_none());
    }
}
