use crate::types::{
    AgentKind, ConflictRecord, PathMappingRecord, PendingImportRecord, R2UsageSnapshot,
    RevisionOutcome,
};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub struct Catalog {
    conn: Connection,
}

impl Catalog {
    pub fn open(home: &Path) -> Result<Self, CatalogError> {
        std::fs::create_dir_all(home)?;
        let path = home.join("catalog.sqlite");
        let conn = Connection::open(path)?;
        let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        let cat = Self { conn };
        cat.init_schema()?;
        Ok(cat)
    }

    fn init_schema(&self) -> Result<(), CatalogError> {
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS sessions (
                agent TEXT NOT NULL,
                session_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                blake3_hash TEXT NOT NULL,
                parent_hash TEXT,
                project_id TEXT,
                title TEXT,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (agent, session_id)
            );
            CREATE TABLE IF NOT EXISTS session_history (
                agent TEXT NOT NULL,
                session_id TEXT NOT NULL,
                blake3_hash TEXT NOT NULL,
                parent_hash TEXT,
                device_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (agent, session_id, blake3_hash)
            );
            CREATE TABLE IF NOT EXISTS file_offsets (
                agent TEXT NOT NULL,
                rel_path TEXT NOT NULL,
                byte_offset INTEGER NOT NULL,
                full_blake3 TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (agent, rel_path)
            );
            CREATE TABLE IF NOT EXISTS path_mappings (
                project_id TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                local_path TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pending_imports (
                id TEXT PRIMARY KEY,
                agent TEXT NOT NULL,
                session_id TEXT NOT NULL,
                target_path TEXT NOT NULL,
                pack_hash TEXT NOT NULL,
                reason TEXT NOT NULL,
                payload BLOB NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS conflicts (
                id TEXT PRIMARY KEY,
                agent TEXT NOT NULL,
                session_id TEXT NOT NULL,
                fork_session_id TEXT NOT NULL,
                local_device_id TEXT NOT NULL,
                remote_device_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                resolved INTEGER NOT NULL DEFAULT 0,
                summary TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS r2_meter (
                month_key TEXT PRIMARY KEY,
                class_a_ops INTEGER NOT NULL DEFAULT 0,
                class_b_ops INTEGER NOT NULL DEFAULT 0,
                stored_bytes INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS kv (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            );
            ",
        )?;
        Ok(())
    }

    pub fn next_seq(&self) -> Result<u64, CatalogError> {
        let cur: Option<String> = self
            .conn
            .query_row("SELECT v FROM kv WHERE k = 'local_seq'", [], |r| r.get(0))
            .optional()?;
        let next = cur.and_then(|s| s.parse::<u64>().ok()).unwrap_or(0) + 1;
        self.conn.execute(
            "INSERT INTO kv(k, v) VALUES('local_seq', ?1) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![next.to_string()],
        )?;
        Ok(next)
    }

    pub fn get_file_offset(&self, agent: AgentKind, rel_path: &str) -> Result<Option<(u64, String, u64)>, CatalogError> {
        let row = self
            .conn
            .query_row(
                "SELECT byte_offset, full_blake3, file_size FROM file_offsets WHERE agent = ?1 AND rel_path = ?2",
                params![agent.as_str(), rel_path],
                |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?, r.get::<_, i64>(2)? as u64)),
            )
            .optional()?;
        Ok(row)
    }

    pub fn set_file_offset(
        &self,
        agent: AgentKind,
        rel_path: &str,
        byte_offset: u64,
        full_blake3: &str,
        file_size: u64,
    ) -> Result<(), CatalogError> {
        self.conn.execute(
            "INSERT INTO file_offsets(agent, rel_path, byte_offset, full_blake3, file_size, updated_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(agent, rel_path) DO UPDATE SET
               byte_offset = excluded.byte_offset,
               full_blake3 = excluded.full_blake3,
               file_size = excluded.file_size,
               updated_at = excluded.updated_at",
            params![
                agent.as_str(),
                rel_path,
                byte_offset as i64,
                full_blake3,
                file_size as i64,
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn get_session_head(&self, agent: AgentKind, session_id: &str) -> Result<Option<String>, CatalogError> {
        let row = self
            .conn
            .query_row(
                "SELECT blake3_hash FROM sessions WHERE agent = ?1 AND session_id = ?2",
                params![agent.as_str(), session_id],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        Ok(row)
    }

    /// Record a revision in the causal DAG and detect offline split-brain conflicts.
    pub fn record_revision(
        &self,
        agent: AgentKind,
        session_id: &str,
        device_id: &str,
        seq: u64,
        blake3_hash: &str,
        parent_hash: Option<&str>,
        project_id: Option<&str>,
        title: Option<&str>,
    ) -> Result<RevisionOutcome, CatalogError> {
        let now = Utc::now().to_rfc3339();
        let existing = self.get_session_head(agent, session_id)?;

        let outcome = match existing {
            None => RevisionOutcome::FastForward,
            Some(local_hash) if local_hash == blake3_hash => RevisionOutcome::NoOp,
            Some(local_hash) if parent_hash == Some(local_hash.as_str()) => {
                RevisionOutcome::FastForward
            }
            Some(local_hash) => {
                // Check whether remote hash is already an ancestor of local head (stale remote).
                let seen_before: Option<i64> = self
                    .conn
                    .query_row(
                        "SELECT 1 FROM session_history WHERE agent = ?1 AND session_id = ?2 AND blake3_hash = ?3",
                        params![agent.as_str(), session_id, blake3_hash],
                        |r| r.get(0),
                    )
                    .optional()?;
                if seen_before.is_some() {
                    RevisionOutcome::NoOp
                } else {
                    RevisionOutcome::Conflict {
                        local_hash,
                        remote_hash: blake3_hash.to_string(),
                    }
                }
            }
        };

        self.conn.execute(
            "INSERT OR IGNORE INTO session_history(agent, session_id, blake3_hash, parent_hash, device_id, seq, created_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                agent.as_str(),
                session_id,
                blake3_hash,
                parent_hash,
                device_id,
                seq as i64,
                now
            ],
        )?;

        if outcome == RevisionOutcome::FastForward {
            self.conn.execute(
                "INSERT INTO sessions(agent, session_id, device_id, seq, blake3_hash, parent_hash, project_id, title, updated_at)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(agent, session_id) DO UPDATE SET
                   device_id = excluded.device_id,
                   seq = excluded.seq,
                   blake3_hash = excluded.blake3_hash,
                   parent_hash = excluded.parent_hash,
                   project_id = COALESCE(excluded.project_id, sessions.project_id),
                   title = COALESCE(excluded.title, sessions.title),
                   updated_at = excluded.updated_at",
                params![
                    agent.as_str(),
                    session_id,
                    device_id,
                    seq as i64,
                    blake3_hash,
                    parent_hash,
                    project_id,
                    title,
                    now
                ],
            )?;
        }

        Ok(outcome)
    }

    pub fn upsert_path_mapping(&self, project_id: &str, label: &str, local_path: &Path) -> Result<(), CatalogError> {
        self.conn.execute(
            "INSERT INTO path_mappings(project_id, label, local_path, updated_at)
             VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(project_id) DO UPDATE SET
               label = excluded.label,
               local_path = excluded.local_path,
               updated_at = excluded.updated_at",
            params![
                project_id,
                label,
                local_path.to_string_lossy().to_string(),
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn list_path_mappings(&self) -> Result<Vec<PathMappingRecord>, CatalogError> {
        let mut stmt = self.conn.prepare(
            "SELECT project_id, label, local_path, updated_at FROM path_mappings ORDER BY label ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let ts: String = r.get(3)?;
            Ok(PathMappingRecord {
                project_id: r.get(0)?,
                label: r.get(1)?,
                local_path: PathBuf::from(r.get::<_, String>(2)?),
                updated_at: DateTime::parse_from_rfc3339(&ts)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
            })
        })?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    pub fn record_conflict(&self, c: &ConflictRecord) -> Result<(), CatalogError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO conflicts(id, agent, session_id, fork_session_id, local_device_id, remote_device_id, created_at, resolved, summary)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                c.id,
                c.agent.as_str(),
                c.session_id,
                c.fork_session_id,
                c.local_device_id,
                c.remote_device_id,
                c.created_at.to_rfc3339(),
                if c.resolved { 1 } else { 0 },
                c.summary
            ],
        )?;
        Ok(())
    }

    pub fn resolve_conflict(&self, conflict_id: &str) -> Result<(), CatalogError> {
        self.conn.execute(
            "UPDATE conflicts SET resolved = 1 WHERE id = ?1",
            params![conflict_id],
        )?;
        Ok(())
    }

    pub fn list_unresolved_conflicts(&self) -> Result<Vec<ConflictRecord>, CatalogError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, agent, session_id, fork_session_id, local_device_id, remote_device_id, created_at, resolved, summary
             FROM conflicts WHERE resolved = 0 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            let agent_s: String = r.get(1)?;
            let ts: String = r.get(6)?;
            Ok(ConflictRecord {
                id: r.get(0)?,
                agent: parse_agent(&agent_s),
                session_id: r.get(2)?,
                fork_session_id: r.get(3)?,
                local_device_id: r.get(4)?,
                remote_device_id: r.get(5)?,
                created_at: DateTime::parse_from_rfc3339(&ts)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
                resolved: r.get::<_, i64>(7)? != 0,
                summary: r.get(8)?,
            })
        })?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    pub fn queue_pending_import(&self, rec: &PendingImportRecord, payload: &[u8]) -> Result<(), CatalogError> {
        let _ = self.conn.execute(
            "DELETE FROM pending_imports WHERE agent = ?1 AND target_path = ?2 AND pack_hash = ?3",
            params![rec.agent.as_str(), rec.target_path, rec.pack_hash],
        );
        self.conn.execute(
            "INSERT OR REPLACE INTO pending_imports(id, agent, session_id, target_path, pack_hash, reason, payload, created_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                rec.id,
                rec.agent.as_str(),
                rec.session_id,
                rec.target_path,
                rec.pack_hash,
                rec.reason,
                payload,
                rec.created_at.to_rfc3339()
            ],
        )?;
        Ok(())
    }

    /// Fast metadata-only query (NEVER reads the `payload` BLOB column!).
    /// Used by dashboard snapshots and tray refreshes so queued multi-hundred-MB imports stay <1 ms.
    pub fn list_pending_import_metadata(&self) -> Result<Vec<PendingImportRecord>, CatalogError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, agent, session_id, target_path, pack_hash, reason, created_at
             FROM pending_imports ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let agent_s: String = r.get(1)?;
            let ts: String = r.get(6)?;
            Ok(PendingImportRecord {
                id: r.get(0)?,
                agent: parse_agent(&agent_s),
                session_id: r.get(2)?,
                target_path: r.get(3)?,
                pack_hash: r.get(4)?,
                reason: r.get(5)?,
                created_at: DateTime::parse_from_rfc3339(&ts)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
            })
        })?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    /// Fetch a single queued import payload BLOB on demand during apply (bounded memory).
    pub fn get_pending_import_payload(&self, id: &str) -> Result<Option<Vec<u8>>, CatalogError> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload FROM pending_imports WHERE id = ?1")?;
        let mut rows = stmt.query(params![id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row.get::<_, Vec<u8>>(0)?))
        } else {
            Ok(None)
        }
    }

    pub fn list_pending_imports(&self) -> Result<Vec<(PendingImportRecord, Vec<u8>)>, CatalogError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, agent, session_id, target_path, pack_hash, reason, payload, created_at
             FROM pending_imports ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let agent_s: String = r.get(1)?;
            let ts: String = r.get(7)?;
            Ok((
                PendingImportRecord {
                    id: r.get(0)?,
                    agent: parse_agent(&agent_s),
                    session_id: r.get(2)?,
                    target_path: r.get(3)?,
                    pack_hash: r.get(4)?,
                    reason: r.get(5)?,
                    created_at: DateTime::parse_from_rfc3339(&ts)
                        .map(|d| d.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now()),
                },
                r.get::<_, Vec<u8>>(6)?,
            ))
        })?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    pub fn delete_pending_import(&self, id: &str) -> Result<(), CatalogError> {
        self.conn
            .execute("DELETE FROM pending_imports WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn record_r2_ops(&self, class_a: u64, class_b: u64, bytes_delta: i64) -> Result<(), CatalogError> {
        let month = Utc::now().format("%Y-%m").to_string();
        self.conn.execute(
            "INSERT INTO r2_meter(month_key, class_a_ops, class_b_ops, stored_bytes)
             VALUES(?1, ?2, ?3, MAX(0, ?4))
             ON CONFLICT(month_key) DO UPDATE SET
               class_a_ops = r2_meter.class_a_ops + excluded.class_a_ops,
               class_b_ops = r2_meter.class_b_ops + excluded.class_b_ops,
               stored_bytes = MAX(0, r2_meter.stored_bytes + ?4)",
            params![month, class_a as i64, class_b as i64, bytes_delta],
        )?;
        Ok(())
    }

    pub fn get_r2_usage(
        &self,
        class_a_cap: u64,
        class_b_cap: u64,
        storage_cap_bytes: u64,
    ) -> Result<R2UsageSnapshot, CatalogError> {
        let month = Utc::now().format("%Y-%m").to_string();
        let row = self
            .conn
            .query_row(
                "SELECT class_a_ops, class_b_ops, stored_bytes FROM r2_meter WHERE month_key = ?1",
                params![month],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get::<_, i64>(1)? as u64,
                        r.get::<_, i64>(2)? as u64,
                    ))
                },
            )
            .optional()?
            .unwrap_or((0, 0, 0));
        let tripped = row.0 >= class_a_cap || row.1 >= class_b_cap || row.2 >= storage_cap_bytes;
        Ok(R2UsageSnapshot {
            month_key: month,
            class_a_ops: row.0,
            class_a_cap,
            class_b_ops: row.1,
            class_b_cap,
            stored_bytes: row.2,
            storage_cap_bytes,
            circuit_breaker_tripped: tripped,
        })
    }

    pub fn get_kv(&self, key: &str) -> Result<Option<String>, CatalogError> {
        Ok(self
            .conn
            .query_row("SELECT v FROM kv WHERE k = ?1", params![key], |r| r.get(0))
            .optional()?)
    }

    pub fn set_kv(&self, key: &str, value: &str) -> Result<(), CatalogError> {
        self.conn.execute(
            "INSERT INTO kv(k, v) VALUES(?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![key, value],
        )?;
        Ok(())
    }
}

fn parse_agent(s: &str) -> AgentKind {
    match s {
        "codex" => AgentKind::Codex,
        "antigravity" => AgentKind::Antigravity,
        _ => AgentKind::ClaudeCode,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn causal_dag_detects_fast_forward_noop_and_conflict() {
        let dir = std::env::temp_dir().join(format!("chatsync-cat-test-{}", uuid::Uuid::new_v4()));
        let cat = Catalog::open(&dir).unwrap();
        assert_eq!(
            cat.record_revision(AgentKind::ClaudeCode, "s1", "devA", 1, "h1", None, None, None)
                .unwrap(),
            RevisionOutcome::FastForward
        );
        assert_eq!(
            cat.record_revision(AgentKind::ClaudeCode, "s1", "devA", 1, "h1", None, None, None)
                .unwrap(),
            RevisionOutcome::NoOp
        );
        assert_eq!(
            cat.record_revision(
                AgentKind::ClaudeCode,
                "s1",
                "devA",
                2,
                "h2",
                Some("h1"),
                None,
                None
            )
            .unwrap(),
            RevisionOutcome::FastForward
        );
        // Divergent edit from devB based on h1 (not h2!) must trigger Conflict!
        assert_eq!(
            cat.record_revision(
                AgentKind::ClaudeCode,
                "s1",
                "devB",
                2,
                "h3",
                Some("h1"),
                None,
                None
            )
            .unwrap(),
            RevisionOutcome::Conflict {
                local_hash: "h2".into(),
                remote_hash: "h3".into()
            }
        );
        // Re-receiving ancient ancestor h1 must be a NoOp, not a conflict.
        assert_eq!(
            cat.record_revision(AgentKind::ClaudeCode, "s1", "devB", 1, "h1", None, None, None)
                .unwrap(),
            RevisionOutcome::NoOp
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
