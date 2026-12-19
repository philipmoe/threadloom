use chatsync_core::adapter::{AgentAdapter, ImportOutcome};
use chatsync_core::catalog::Catalog;
use chatsync_core::chunk::PackEntry;
use chatsync_core::denylist::is_denylisted;
use chatsync_core::hidden_command;
use chatsync_core::rollback::RollbackStore;
use chatsync_core::types::{
    AgentKind, ConflictRecord, GitContext, RevisionOutcome, SchemaCheckResult,
};
use chrono::Utc;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub struct ClaudeCodeAdapter {
    root: PathBuf,
}

impl ClaudeCodeAdapter {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn default_root() -> PathBuf {
        if let Ok(custom) = std::env::var("CLAUDE_CONFIG_DIR") {
            return PathBuf::from(custom);
        }
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".claude")
    }

    /// Read `~/.claude/settings.json` to detect the default 30-day cleanup sweep risk.
    pub fn retention_days(&self) -> Option<u32> {
        let p = self.root.join("settings.json");
        let raw = std::fs::read_to_string(p).ok()?;
        let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
        val.get("cleanupPeriodDays")
            .and_then(|v| v.as_u64())
            .map(|d| d as u32)
    }

    /// Explicitly raise `cleanupPeriodDays` in `~/.claude/settings.json` (creates rollback backup first).
    pub fn raise_retention_days(&self, days: u32, rollback: &RollbackStore) -> Result<(), String> {
        let p = self.root.join("settings.json");
        let _ = rollback.snapshot_before_write(&p);
        let mut val: serde_json::Value = if p.exists() {
            let raw = std::fs::read_to_string(&p).map_err(|e| e.to_string())?;
            serde_json::from_str(&raw).map_err(|e| e.to_string())?
        } else {
            serde_json::json!({})
        };
        let obj = val
            .as_object_mut()
            .ok_or_else(|| "settings.json root is not an object".to_string())?;
        obj.insert(
            "cleanupPeriodDays".to_string(),
            serde_json::Value::Number(days.into()),
        );
        std::fs::create_dir_all(&self.root).map_err(|e| e.to_string())?;
        let tmp = self.root.join("settings.json.chatsync.tmp");
        let bytes = serde_json::to_vec_pretty(&val).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &p).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Encode an absolute path into Claude Code's hyphenated project folder slug.
    pub fn encode_project_slug(abs_path: &Path) -> String {
        let raw = abs_path.to_string_lossy();
        let slug: String = raw
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        if slug.len() > 180 {
            let hash = blake3::hash(raw.as_bytes()).to_hex();
            format!("{}-{}", &slug[..160], &hash[..19])
        } else {
            slug
        }
    }

    fn collect_jsonl_files(&self, out: &mut Vec<PathBuf>) {
        let projects = self.root.join("projects");
        if !projects.exists() {
            return;
        }
        walk_dir(&projects, out, 6);
    }

    fn extract_session_metadata(path: &Path) -> (Option<String>, Option<String>) {
        let Ok(file) = File::open(path) else {
            return (None, None);
        };
        let reader = BufReader::new(file);
        let mut cwd: Option<String> = None;
        let mut title: Option<String> = None;
        for line in reader.lines().take(60).flatten() {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&line) {
                if cwd.is_none() {
                    if let Some(c) = val
                        .get("relocatedCwd")
                        .or_else(|| val.get("cwd"))
                        .and_then(|v| v.as_str())
                    {
                        cwd = Some(c.to_string());
                    }
                }
                if val.get("type").and_then(|v| v.as_str()) == Some("custom-title") {
                    if let Some(t) = val.get("customTitle").and_then(|v| v.as_str()) {
                        title = Some(t.to_string());
                    }
                }
                if cwd.is_some() && title.is_some() {
                    break;
                }
            }
        }
        (cwd, title)
    }

    fn read_git_context(cwd: &Path) -> Option<GitContext> {
        if !cwd.exists() {
            return None;
        }
        let remote_url = git_output(cwd, &["config", "--get", "remote.origin.url"]);
        let branch = git_output(cwd, &["rev-parse", "--abbrev-ref", "HEAD"]);
        let head_sha = git_output(cwd, &["rev-parse", "--short", "HEAD"]);
        if remote_url.is_none() && branch.is_none() && head_sha.is_none() {
            return None;
        }
        let dirty_files = git_output(cwd, &["status", "--porcelain"])
            .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0);
        Some(GitContext {
            remote_url,
            branch,
            head_sha,
            dirty_files,
        })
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

    fn map_target_rel_path(entry: &PackEntry, catalog: &Catalog) -> String {
        let norm = entry.rel_path.replace('\\', "/");
        if let Some(pid) = &entry.project_id {
            if let Ok(mappings) = catalog.list_path_mappings() {
                if let Some(m) = mappings.iter().find(|m| &m.project_id == pid) {
                    let slug = Self::encode_project_slug(&m.local_path);
                    let sub_path = if let Some(rest) = norm.strip_prefix("projects/") {
                        if let Some((_, tail)) = rest.split_once('/') {
                            tail.to_string()
                        } else {
                            rest.to_string()
                        }
                    } else {
                        norm.rsplit('/').next().unwrap_or(&norm).to_string()
                    };
                    return format!("projects/{slug}/{sub_path}");
                }
            }
        }
        norm
    }

    fn resolve_local_repo(entry: &PackEntry, catalog: &Catalog) -> Option<PathBuf> {
        if let Some(pid) = &entry.project_id {
            if let Ok(mappings) = catalog.list_path_mappings() {
                if let Some(m) = mappings.iter().find(|m| &m.project_id == pid) {
                    return Some(m.local_path.clone());
                }
            }
        }
        entry
            .original_cwd
            .as_deref()
            .map(PathBuf::from)
            .filter(|p| p.exists())
    }

    /// Compare incoming session's Git metadata against the local mapped repo.
    /// Returns a human-readable warning string on branch/HEAD/dirty mismatch; never blocks import.
    pub fn check_git_mismatch(entry: &PackEntry, catalog: &Catalog) -> Option<String> {
        let remote_git = entry.git.as_ref()?;
        let local_repo = Self::resolve_local_repo(entry, catalog)?;
        let local_git = Self::read_git_context(&local_repo)?;

        let mut diffs = Vec::new();
        if let (Some(rb), Some(lb)) = (&remote_git.branch, &local_git.branch) {
            if rb != lb {
                diffs.push(format!("branch remote={rb} vs local={lb}"));
            }
        }
        if let (Some(rh), Some(lh)) = (&remote_git.head_sha, &local_git.head_sha) {
            if rh != lh {
                diffs.push(format!("HEAD remote={rh} vs local={lh}"));
            }
        }
        if remote_git.dirty_files > 0 {
            diffs.push(format!(
                "remote had {} uncommitted file(s)",
                remote_git.dirty_files
            ));
        }
        if local_git.dirty_files > 0 {
            diffs.push(format!(
                "local repo has {} uncommitted file(s)",
                local_git.dirty_files
            ));
        }

        if diffs.is_empty() {
            None
        } else {
            Some(format!(
                "Git mismatch for '{}' ({}): {}",
                entry.title.as_deref().unwrap_or(&entry.session_id),
                local_repo.display(),
                diffs.join("; ")
            ))
        }
    }

    fn record_git_notice(catalog: &Catalog, session_id: &str, notice: &str) {
        tracing::warn!("{notice}");
        let mut items: Vec<serde_json::Value> = catalog
            .get_kv("git_mismatch_notices")
            .ok()
            .flatten()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        items.retain(|v| v.get("session_id").and_then(|s| s.as_str()) != Some(session_id));
        items.push(serde_json::json!({
            "session_id": session_id,
            "agent": AgentKind::ClaudeCode.as_str(),
            "message": notice,
            "recorded_at": Utc::now().to_rfc3339(),
        }));
        if items.len() > 20 {
            let start = items.len() - 20;
            items = items.split_off(start);
        }
        if let Ok(json) = serde_json::to_string(&items) {
            let _ = catalog.set_kv("git_mismatch_notices", &json);
        }
    }
}

/// Opt-in read-only export of uncommitted tracked changes as a unified Git diff patch.
/// Returns empty bytes when the working tree has no tracked diffs.
pub fn export_git_wip_patch(cwd: &Path) -> Result<Vec<u8>, String> {
    if !cwd.exists() {
        return Err(format!("Repository path does not exist: {}", cwd.display()));
    }
    let has_head = hidden_command("git")
        .args(["rev-parse", "--verify", "HEAD"])
        .current_dir(cwd)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let args: &[&str] = if has_head {
        &["diff", "--binary", "HEAD"]
    } else {
        &["diff", "--binary"]
    };
    let out = hidden_command("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .map_err(|e| format!("Failed to invoke git diff: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("git diff failed: {stderr}"));
    }
    Ok(out.stdout)
}

/// Opt-in safe application of a WIP Git patch.
/// Refuses to run on a dirty working tree and validates with `git apply --check` before applying.
pub fn apply_git_wip_patch(cwd: &Path, patch_bytes: &[u8]) -> Result<(), String> {
    if !cwd.exists() {
        return Err(format!("Repository path does not exist: {}", cwd.display()));
    }
    if patch_bytes.is_empty() {
        return Err("WIP patch is empty — nothing to apply.".into());
    }
    let status_out = hidden_command("git")
        .args(["status", "--porcelain"])
        .current_dir(cwd)
        .output()
        .map_err(|e| format!("Failed to invoke git status: {e}"))?;
    if !status_out.status.success() {
        let stderr = String::from_utf8_lossy(&status_out.stderr).trim().to_string();
        return Err(format!("git status failed: {stderr}"));
    }
    let dirty_lines: Vec<&str> = std::str::from_utf8(&status_out.stdout)
        .unwrap_or("")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    if !dirty_lines.is_empty() {
        return Err(format!(
            "Refusing to apply WIP patch: {} uncommitted file(s) present in {}. Commit or stash first.",
            dirty_lines.len(),
            cwd.display()
        ));
    }

    let tmp_path = std::env::temp_dir().join(format!("chatsync-wip-{}.patch", Uuid::new_v4()));
    std::fs::write(&tmp_path, patch_bytes)
        .map_err(|e| format!("Failed to write temp patch file: {e}"))?;

    let tmp_str = tmp_path.to_string_lossy().to_string();
    let check_res = hidden_command("git")
        .args(["apply", "--check", &tmp_str])
        .current_dir(cwd)
        .output();
    match check_res {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let _ = std::fs::remove_file(&tmp_path);
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("git apply --check failed (no files modified): {stderr}"));
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("Failed to invoke git apply --check: {e}"));
        }
    }

    let apply_res = hidden_command("git")
        .args(["apply", &tmp_str])
        .current_dir(cwd)
        .output();
    let _ = std::fs::remove_file(&tmp_path);
    match apply_res {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(format!("git apply failed: {stderr}"))
        }
        Err(e) => Err(format!("Failed to invoke git apply: {e}")),
    }
}

impl AgentAdapter for ClaudeCodeAdapter {
    fn kind(&self) -> AgentKind {
        AgentKind::ClaudeCode
    }

    fn root_dir(&self) -> PathBuf {
        self.root.clone()
    }

    fn verify_schema(&self) -> SchemaCheckResult {
        let projects = self.root.join("projects");
        if !self.root.exists() {
            return SchemaCheckResult {
                agent: AgentKind::ClaudeCode,
                detected: false,
                compatible: false,
                write_enabled: false,
                summary: "Claude Code directory not found (~/.claude)".into(),
                details: vec!["Install or run Claude Code once to create ~/.claude/projects/.".into()],
            };
        }
        if !projects.exists() {
            return SchemaCheckResult {
                agent: AgentKind::ClaudeCode,
                detected: true,
                compatible: true,
                write_enabled: true,
                summary: "Claude Code detected (no projects yet)".into(),
                details: vec![format!("Ready at {}", projects.display())],
            };
        }
        let mut files = Vec::new();
        self.collect_jsonl_files(&mut files);
        let mut valid_sample = files.is_empty();
        let mut details = vec![format!("Found {} session .jsonl files", files.len())];
        if let Some(sample) = files.first() {
            if let Ok(f) = File::open(sample) {
                let mut first_line = String::new();
                let mut reader = BufReader::new(f);
                if reader.read_line(&mut first_line).is_ok() {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&first_line) {
                        valid_sample = val.is_object() && val.get("type").is_some();
                    }
                }
            }
        }
        match self.retention_days() {
            Some(d) => details.push(format!("cleanupPeriodDays = {d} days")),
            None => details.push(
                "Warning: default 30-day cleanup active (cleanupPeriodDays not set in settings.json)"
                    .into(),
            ),
        }
        SchemaCheckResult {
            agent: AgentKind::ClaudeCode,
            detected: true,
            compatible: valid_sample,
            write_enabled: valid_sample,
            summary: if valid_sample {
                format!("Compatible · {} JSONL sessions (fast-path tailing ready)", files.len())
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
                .args(["/FI", "IMAGENAME eq claude.exe", "/NH"])
                .output()
            {
                let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
                return text.contains("claude.exe");
            }
            false
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    fn export_deltas(&self, catalog: &Catalog) -> Result<Vec<PackEntry>, String> {
        const MAX_EXPORT_BYTES: usize = 16 * 1024 * 1024;
        const MAX_ENTRY_BYTES: u64 = 12 * 1024 * 1024;

        let mut files = Vec::new();
        self.collect_jsonl_files(&mut files);
        files.sort();
        let mut entries = Vec::new();
        let mut batch_bytes = 0usize;
        let mut git_cache: std::collections::HashMap<String, Option<GitContext>> =
            std::collections::HashMap::new();

        for path in files {
            if batch_bytes >= MAX_EXPORT_BYTES && !entries.is_empty() {
                break;
            }
            let Ok(rel) = path.strip_prefix(&self.root) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if is_denylisted(AgentKind::ClaudeCode, &rel_str) {
                continue;
            }
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            let size = meta.len();
            if size == 0 {
                continue;
            }
            let prev = catalog
                .get_file_offset(AgentKind::ClaudeCode, &rel_str)
                .map_err(|e| e.to_string())?;

            // Fast-path: skip completely unchanged files without reading a single byte!
            if let Some((prev_off, _, prev_size)) = &prev {
                if *prev_off == size && *prev_size == size {
                    continue;
                }
            }

            let session_id = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string();

            let (is_append, offset, payload, parent_hash) = match prev {
                Some((prev_off, prev_hash, prev_size)) if size > prev_off && size >= prev_size => {
                    // Bounded append-only tail read (<= 12 MB per chunk so RAM stays tiny!).
                    let to_read = (size - prev_off).min(MAX_ENTRY_BYTES);
                    let mut f = File::open(&path).map_err(|e| e.to_string())?;
                    f.seek(SeekFrom::Start(prev_off))
                        .map_err(|e| e.to_string())?;
                    let mut tail = Vec::with_capacity(to_read as usize);
                    f.take(to_read)
                        .read_to_end(&mut tail)
                        .map_err(|e| e.to_string())?;
                    (true, prev_off, tail, Some(prev_hash))
                }
                _ => {
                    // Bounded initial read (<= 12 MB); remaining bytes stream as append chunks.
                    let to_read = size.min(MAX_ENTRY_BYTES);
                    let f = File::open(&path).map_err(|e| e.to_string())?;
                    let mut full = Vec::with_capacity(to_read as usize);
                    f.take(to_read)
                        .read_to_end(&mut full)
                        .map_err(|e| e.to_string())?;
                    (false, 0, full, None)
                }
            };

            if payload.is_empty() {
                continue;
            }

            let end_offset = offset + payload.len() as u64;
            let full_blake3 = if is_append {
                hash_file_prefix(&path, end_offset).map_err(|e| e.to_string())?
            } else {
                blake3::hash(&payload).to_hex().to_string()
            };

            let (cwd, title) = Self::extract_session_metadata(&path);
            let git = cwd.as_deref().and_then(|c| {
                if let Some(cached) = git_cache.get(c) {
                    return cached.clone();
                }
                let ctx = Self::read_git_context(Path::new(c));
                git_cache.insert(c.to_string(), ctx.clone());
                ctx
            });
            let project_id = Self::normalize_project_id(
                git.as_ref().and_then(|g| g.remote_url.as_deref()),
                cwd.as_deref(),
            );

            batch_bytes += payload.len();
            entries.push(PackEntry {
                agent: AgentKind::ClaudeCode,
                session_id,
                rel_path: rel_str,
                is_append,
                offset,
                total_size: end_offset,
                full_blake3,
                parent_hash,
                project_id,
                original_cwd: cwd,
                title,
                git,
                payload,
            });
        }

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
        if is_denylisted(AgentKind::ClaudeCode, &entry.rel_path) {
            return Ok(ImportOutcome::SkippedNoOp);
        }
        if !allow_when_running && self.is_app_running() {
            return Ok(ImportOutcome::Queued {
                reason: "Claude Code is currently running — close it or click Apply.".into(),
            });
        }

        let mapped_rel = Self::map_target_rel_path(entry, catalog);
        let target_path = self.root.join(mapped_rel.replace('/', std::path::MAIN_SEPARATOR_STR));

        if let Some(notice) = Self::check_git_mismatch(entry, catalog) {
            Self::record_git_notice(catalog, &entry.session_id, &notice);
        }

        let outcome = catalog
            .record_revision(
                AgentKind::ClaudeCode,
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

                if entry.is_append && target_path.exists() {
                    let cur_len = std::fs::metadata(&target_path)
                        .map_err(|e| e.to_string())?
                        .len();
                    if cur_len == entry.offset {
                        let mut f = OpenOptions::new()
                            .append(true)
                            .open(&target_path)
                            .map_err(|e| e.to_string())?;
                        f.write_all(&entry.payload).map_err(|e| e.to_string())?;
                    } else if cur_len < entry.offset {
                        return Ok(ImportOutcome::Queued {
                            reason: "Missing earlier base chunk for append delta; waiting for full snapshot.".into(),
                        });
                    }
                } else {
                    let tmp = target_path.with_extension("chatsync.tmp");
                    std::fs::write(&tmp, &entry.payload).map_err(|e| e.to_string())?;
                    std::fs::rename(&tmp, &target_path).map_err(|e| e.to_string())?;
                }

                let new_size = std::fs::metadata(&target_path)
                    .map_err(|e| e.to_string())?
                    .len();
                let new_hash = hash_file(&target_path).map_err(|e| e.to_string())?;
                let _ = catalog.set_file_offset(
                    AgentKind::ClaudeCode,
                    &mapped_rel,
                    new_size,
                    &new_hash,
                    new_size,
                );
                Ok(ImportOutcome::Applied { target_path })
            }
            RevisionOutcome::Conflict { .. } => {
                // Zero data loss: preserve remote branch as a sibling forked session file!
                let short_dev: String = remote_device_id.chars().take(6).collect();
                let fork_session_id = format!("{}-fork-{short_dev}", entry.session_id);
                let fork_path = target_path.with_file_name(format!("{fork_session_id}.jsonl"));
                if let Some(parent) = fork_path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                if entry.is_append && target_path.exists() {
                    std::fs::copy(&target_path, &fork_path).map_err(|e| e.to_string())?;
                    let mut f = OpenOptions::new()
                        .append(true)
                        .open(&fork_path)
                        .map_err(|e| e.to_string())?;
                    f.write_all(&entry.payload).map_err(|e| e.to_string())?;
                } else {
                    std::fs::write(&fork_path, &entry.payload).map_err(|e| e.to_string())?;
                }
                let conflict = ConflictRecord {
                    id: Uuid::new_v4().to_string(),
                    agent: AgentKind::ClaudeCode,
                    session_id: entry.session_id.clone(),
                    fork_session_id: fork_session_id.clone(),
                    local_device_id: "local".into(),
                    remote_device_id: remote_device_id.to_string(),
                    created_at: Utc::now(),
                    resolved: false,
                    summary: format!(
                        "Both PCs edited '{}' offline. Saved remote edits as fork '{}' so zero turns were lost.",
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
}

fn walk_dir(dir: &Path, out: &mut Vec<PathBuf>, max_depth: usize) {
    if max_depth == 0 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_dir(&path, out, max_depth - 1);
        } else if path.extension().and_then(|e| e.to_str()) == Some("jsonl") {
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

fn hash_file_prefix(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut remaining = max_bytes;
    while remaining > 0 {
        let want = (buf.len() as u64).min(remaining) as usize;
        let n = f.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn git_output(cwd: &Path, args: &[&str]) -> Option<String> {
    let out = hidden_command("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn append_tail_export_and_conflict_forking_preserve_all_turns() {
        let root_a = std::env::temp_dir().join(format!("cs-claude-a-{}", Uuid::new_v4()));
        let root_b = std::env::temp_dir().join(format!("cs-claude-b-{}", Uuid::new_v4()));
        let home_a = std::env::temp_dir().join(format!("cs-home-a-{}", Uuid::new_v4()));
        let home_b = std::env::temp_dir().join(format!("cs-home-b-{}", Uuid::new_v4()));
        let proj_a = root_a.join("projects").join("C--dev-demo");
        std::fs::create_dir_all(&proj_a).unwrap();
        let file_a = proj_a.join("sess-1.jsonl");
        let line1 = "{\"type\":\"user\",\"cwd\":\"C:\\\\dev\\\\demo\",\"uuid\":\"1\"}\n";
        std::fs::write(&file_a, line1).unwrap();

        let adapter_a = ClaudeCodeAdapter::new(root_a.clone());
        let adapter_b = ClaudeCodeAdapter::new(root_b.clone());
        let cat_a = Catalog::open(&home_a).unwrap();
        let cat_b = Catalog::open(&home_b).unwrap();
        let rb_b = RollbackStore::new(&home_b, 10 * 1024 * 1024).unwrap();

        // Map C:\dev\demo -> D:\laptop\demo on machine B
        cat_b
            .upsert_path_mapping("C:\\dev\\demo", "demo", Path::new("D:\\laptop\\demo"))
            .unwrap();

        // Initial export & import
        let deltas1 = adapter_a.export_deltas(&cat_a).unwrap();
        assert_eq!(deltas1.len(), 1);
        assert!(!deltas1[0].is_append);
        cat_a
            .set_file_offset(
                AgentKind::ClaudeCode,
                &deltas1[0].rel_path,
                deltas1[0].total_size,
                &deltas1[0].full_blake3,
                deltas1[0].total_size,
            )
            .unwrap();
        let out1 = adapter_b
            .import_entry(&deltas1[0], "devA", &cat_b, &rb_b, true)
            .unwrap();
        match out1 {
            ImportOutcome::Applied { target_path } => {
                assert!(target_path.to_string_lossy().contains("D--laptop-demo"));
                assert_eq!(std::fs::read_to_string(&target_path).unwrap(), line1);
            }
            other => panic!("expected Applied, got {other:?}"),
        }

        // Append line 2 -> fast-path tail export only ships new bytes!
        let line2 = "{\"type\":\"user\",\"cwd\":\"C:\\\\dev\\\\demo\",\"uuid\":\"2\"}\n";
        let mut f = OpenOptions::new().append(true).open(&file_a).unwrap();
        f.write_all(line2.as_bytes()).unwrap();
        let deltas2 = adapter_a.export_deltas(&cat_a).unwrap();
        assert_eq!(deltas2.len(), 1);
        assert!(deltas2[0].is_append);
        assert_eq!(deltas2[0].payload, line2.as_bytes());
        let out2 = adapter_b
            .import_entry(&deltas2[0], "devA", &cat_b, &rb_b, true)
            .unwrap();
        assert!(matches!(out2, ImportOutcome::Applied { .. }));

        // Simulate offline divergent edit on B -> remote entry with stale parent triggers Fork!
        let mut bad = deltas2[0].clone();
        bad.parent_hash = Some("stale-ancestor".into());
        bad.full_blake3 = "divergent-hash".into();
        bad.payload = b"{\"type\":\"user\",\"uuid\":\"conflict\"}\n".to_vec();
        bad.is_append = false;
        let out3 = adapter_b
            .import_entry(&bad, "devC999", &cat_b, &rb_b, true)
            .unwrap();
        assert!(matches!(out3, ImportOutcome::Forked { .. }));
        assert_eq!(cat_b.list_unresolved_conflicts().unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&root_a);
        let _ = std::fs::remove_dir_all(&root_b);
        let _ = std::fs::remove_dir_all(&home_a);
        let _ = std::fs::remove_dir_all(&home_b);
    }

    #[test]
    fn nested_subagent_jsonl_synced_with_subpath_preserved() {
        let root_a = std::env::temp_dir().join(format!("cs-claude-sub-a-{}", Uuid::new_v4()));
        let root_b = std::env::temp_dir().join(format!("cs-claude-sub-b-{}", Uuid::new_v4()));
        let home_a = std::env::temp_dir().join(format!("cs-sub-home-a-{}", Uuid::new_v4()));
        let home_b = std::env::temp_dir().join(format!("cs-sub-home-b-{}", Uuid::new_v4()));

        // Depth 5 under projects/: slug / sess / subagents / nested / worker.jsonl
        let sub_dir = root_a
            .join("projects")
            .join("C--dev-demo")
            .join("sess-1")
            .join("subagents")
            .join("nested");
        std::fs::create_dir_all(&sub_dir).unwrap();
        let file_a = sub_dir.join("worker-1.jsonl");
        let content = "{\"type\":\"user\",\"cwd\":\"C:\\\\dev\\\\demo\",\"uuid\":\"sub-1\"}\n";
        std::fs::write(&file_a, content).unwrap();

        let adapter_a = ClaudeCodeAdapter::new(root_a.clone());
        let adapter_b = ClaudeCodeAdapter::new(root_b.clone());
        let cat_a = Catalog::open(&home_a).unwrap();
        let cat_b = Catalog::open(&home_b).unwrap();
        let rb_b = RollbackStore::new(&home_b, 10 * 1024 * 1024).unwrap();
        cat_b
            .upsert_path_mapping("C:\\dev\\demo", "demo", Path::new("D:\\laptop\\demo"))
            .unwrap();

        let deltas = adapter_a.export_deltas(&cat_a).unwrap();
        assert_eq!(deltas.len(), 1);
        let out = adapter_b
            .import_entry(&deltas[0], "devA", &cat_b, &rb_b, true)
            .unwrap();
        match out {
            ImportOutcome::Applied { target_path } => {
                let norm = target_path.to_string_lossy().replace('\\', "/");
                assert!(
                    norm.ends_with("projects/D--laptop-demo/sess-1/subagents/nested/worker-1.jsonl"),
                    "unexpected mapped target path: {norm}"
                );
            }
            other => panic!("expected Applied, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&root_a);
        let _ = std::fs::remove_dir_all(&root_b);
        let _ = std::fs::remove_dir_all(&home_a);
        let _ = std::fs::remove_dir_all(&home_b);
    }

    fn init_git_repo(dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        let run = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(dir)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };
        run(&["init", "-b", "main"]);
        run(&["config", "core.autocrlf", "false"]);
        run(&["config", "user.email", "test@example.com"]);
        run(&["config", "user.name", "Test User"]);
        std::fs::write(dir.join("hello.txt"), "line1\n").unwrap();
        run(&["add", "hello.txt"]);
        run(&["commit", "-m", "init"]);
    }

    #[test]
    fn git_mismatch_warns_without_blocking_and_wip_patch_is_safe() {
        let repo_a = std::env::temp_dir().join(format!("cs-git-a-{}", Uuid::new_v4()));
        let repo_b = std::env::temp_dir().join(format!("cs-git-b-{}", Uuid::new_v4()));
        let claude_b = std::env::temp_dir().join(format!("cs-git-cb-{}", Uuid::new_v4()));
        let home_b = std::env::temp_dir().join(format!("cs-git-hb-{}", Uuid::new_v4()));

        init_git_repo(&repo_a);
        init_git_repo(&repo_b);

        // Switch repo_b to a different branch to trigger mismatch warning.
        let status = Command::new("git")
            .args(["checkout", "-b", "feature/other"])
            .current_dir(&repo_b)
            .status()
            .unwrap();
        assert!(status.success());

        // Export WIP patch from repo_a.
        std::fs::write(repo_a.join("hello.txt"), "line1\nline2-wip\n").unwrap();
        let patch = export_git_wip_patch(&repo_a).unwrap();
        assert!(!patch.is_empty());

        // Import session with mismatched git branch -> warns in catalog notice, still applies!
        let adapter_b = ClaudeCodeAdapter::new(claude_b.clone());
        let cat_b = Catalog::open(&home_b).unwrap();
        let rb_b = RollbackStore::new(&home_b, 10 * 1024 * 1024).unwrap();
        cat_b
            .upsert_path_mapping("demo-proj", "demo", &repo_b)
            .unwrap();

        let entry = PackEntry {
            agent: AgentKind::ClaudeCode,
            session_id: "s-git".into(),
            rel_path: "projects/demo/s-git.jsonl".into(),
            is_append: false,
            offset: 0,
            total_size: 20,
            full_blake3: blake3::hash(b"{\"type\":\"user\"}\n").to_hex().to_string(),
            parent_hash: None,
            project_id: Some("demo-proj".into()),
            original_cwd: Some(repo_a.to_string_lossy().to_string()),
            title: Some("Git test".into()),
            git: Some(GitContext {
                remote_url: None,
                branch: Some("main".into()),
                head_sha: Some("deadbeef".into()),
                dirty_files: 1,
            }),
            payload: b"{\"type\":\"user\"}\n".to_vec(),
        };
        let out = adapter_b
            .import_entry(&entry, "devA", &cat_b, &rb_b, true)
            .unwrap();
        assert!(matches!(out, ImportOutcome::Applied { .. }));
        let notices_raw = cat_b.get_kv("git_mismatch_notices").unwrap().unwrap();
        assert!(notices_raw.contains("branch remote=main vs local=feature/other"));

        // Safe WIP apply succeeds on clean repo_b.
        apply_git_wip_patch(&repo_b, &patch).unwrap();
        assert_eq!(
            std::fs::read_to_string(repo_b.join("hello.txt"))
                .unwrap()
                .replace("\r\n", "\n"),
            "line1\nline2-wip\n"
        );

        // Safe WIP apply REFUSES when repo_b is dirty (never overwrites!).
        let err = apply_git_wip_patch(&repo_b, &patch).unwrap_err();
        assert!(err.contains("Refusing to apply WIP patch"));

        let _ = std::fs::remove_dir_all(&repo_a);
        let _ = std::fs::remove_dir_all(&repo_b);
        let _ = std::fs::remove_dir_all(&claude_b);
        let _ = std::fs::remove_dir_all(&home_b);
    }
}
