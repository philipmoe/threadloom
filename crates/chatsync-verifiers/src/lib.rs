use chatsync_core::{AgentKind, SchemaCheckResult};
use rusqlite::{Connection, OpenFlags};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Read-only Phase 0 schema verifier for OpenAI Codex (`~/.codex/`).
/// Opens SQLite strictly with `immutable=1&mode=ro` — zero writes, zero locks!
pub fn verify_codex_schema(root: Option<&Path>) -> SchemaCheckResult {
    let base = root.map(PathBuf::from).unwrap_or_else(|| {
        std::env::var("CODEX_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                dirs::home_dir()
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join(".codex")
            })
    });
    if !base.exists() {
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

    let state_db = base.join("state_5.sqlite");
    if state_db.exists() {
        match check_required_columns(
            &state_db,
            "threads",
            &["id", "rollout_path", "cwd", "updated_at_ms"],
        ) {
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

    let history_db = base.join("thread_history_1.sqlite");
    if history_db.exists() {
        match check_required_columns(
            &history_db,
            "thread_turns",
            &["thread_id", "turn_id", "status"],
        ) {
            Ok(info) => details.push(format!("thread_history_1.sqlite: OK ({info})")),
            Err(e) => {
                compatible = false;
                details.push(format!("thread_history_1.sqlite schema drift: {e}"));
            }
        }
    } else {
        details.push("thread_history_1.sqlite absent (older CLI-only install?)".into());
    }

    let codex_db = base.join("sqlite").join("codex.db");
    if codex_db.exists() {
        match check_required_columns(
            &codex_db,
            "local_thread_catalog",
            &["host_id", "thread_id", "cwd"],
        ) {
            Ok(info) => details.push(format!("sqlite/codex.db: OK ({info})")),
            Err(e) => details.push(format!("sqlite/codex.db warning: {e}")),
        }
    }

    let sessions_dir = base.join("sessions");
    let (zst_count, jsonl_count) = count_extensions(&sessions_dir, 6);
    details.push(format!(
        "sessions/: {zst_count} .jsonl.zst + {jsonl_count} .jsonl rollout files"
    ));
    details.push("Phase 1 safety: read-only schema monitor (Phase 2 adds row-level SQLite merge).".into());

    SchemaCheckResult {
        agent: AgentKind::Codex,
        detected: true,
        compatible,
        write_enabled: false,
        summary: if compatible {
            format!("Schema verified read-only · {zst_count} .zst + {jsonl_count} .jsonl (Phase 2 write adapter)")
        } else {
            "Schema mismatch detected — staying read-only safely".into()
        },
        details,
    }
}

/// Read-only Phase 0 schema verifier for Google Antigravity (`~/.gemini/antigravity/`).
pub fn verify_antigravity_schema(root: Option<&Path>) -> SchemaCheckResult {
    let base = root.map(PathBuf::from).unwrap_or_else(|| {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".gemini")
            .join("antigravity")
    });
    if !base.exists() {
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

    let sum_db = base.join("conversation_summaries.db");
    if sum_db.exists() {
        match check_required_columns(
            &sum_db,
            "conversation_summaries",
            &[
                "conversation_id",
                "title",
                "workspace_uris",
                "last_modified_time",
                "step_count",
            ],
        ) {
            Ok(info) => details.push(format!("conversation_summaries.db: OK ({info})")),
            Err(e) => {
                compatible = false;
                details.push(format!("conversation_summaries.db schema drift: {e}"));
            }
        }
    } else {
        compatible = false;
        details.push("conversation_summaries.db missing".into());
    }

    let conv_dir = base.join("conversations");
    let db_count = std::fs::read_dir(&conv_dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("db"))
                .count()
        })
        .unwrap_or(0);
    details.push(format!("conversations/: {db_count} per-conversation .db files"));
    if base.join("agyhub_summaries_proto.pb").exists() {
        details.push("agyhub_summaries_proto.pb: present".into());
    }
    details.push(
        "Phase 1 safety: read-only schema monitor (Phase 2 adds WAL-gated snapshot & merge).".into(),
    );

    SchemaCheckResult {
        agent: AgentKind::Antigravity,
        detected: true,
        compatible,
        write_enabled: false,
        summary: if compatible {
            format!("Schema verified read-only · {db_count} conversation DBs (Phase 2 write adapter)")
        } else {
            "Schema mismatch detected — staying read-only safely".into()
        },
        details,
    }
}

fn check_required_columns(db_path: &Path, table: &str, required: &[&str]) -> Result<String, String> {
    let encoded = db_path
        .to_string_lossy()
        .replace('\\', "/")
        .replace(' ', "%20");
    let uri = if cfg!(windows) {
        format!("file:///{encoded}?mode=ro&immutable=1")
    } else {
        format!("file://{encoded}?mode=ro&immutable=1")
    };
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("open failed: {e}"))?;

    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info(\"{table}\")"))
        .map_err(|e| format!("table_info failed: {e}"))?;
    let cols: HashSet<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .collect();
    if cols.is_empty() {
        return Err(format!("table '{table}' missing"));
    }
    let missing: Vec<&&str> = required.iter().filter(|c| !cols.contains(**c)).collect();
    if !missing.is_empty() {
        return Err(format!("missing columns {missing:?} in '{table}'"));
    }
    let count: i64 = conn
        .query_row(&format!("SELECT COUNT(*) FROM \"{table}\""), [], |r| r.get(0))
        .unwrap_or(-1);
    Ok(format!("{table}: {count} rows, {} cols", cols.len()))
}

fn count_extensions(dir: &Path, max_depth: usize) -> (usize, usize) {
    if max_depth == 0 || !dir.exists() {
        return (0, 0);
    }
    let mut zst = 0;
    let mut jsonl = 0;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for entry in rd.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let (z, j) = count_extensions(&path, max_depth - 1);
                zst += z;
                jsonl += j;
            } else {
                match path.extension().and_then(|e| e.to_str()) {
                    Some("zst") => zst += 1,
                    Some("jsonl") => jsonl += 1,
                    _ => {}
                }
            }
        }
    }
    (zst, jsonl)
}
