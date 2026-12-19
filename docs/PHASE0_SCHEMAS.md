# Phase 0 — Verified Local Schemas (December 2026)

Read-only metadata inspection captured from real December 2026 installations (no message contents, prompts, or credentials read).

## 1. Claude Code (`~/.claude/`)
- **Session transcripts:** `~/.claude/projects/<encoded-path-slug>/<session-uuid>.jsonl`
  - Windows slug pattern observed: `C--...` (drive colon and separators replaced by `-`, observed lengths up to 180 chars).
  - Observed JSONL record `type` values: `user`, `attachment`, `system`, `custom-title`, `agent-name`, `last-prompt`, `cost-state`, `queue-operation`, `relocated`.
  - Observed fields include `sessionId`, `uuid`, `parentUuid`, `timestamp`, `cwd`, `gitBranch`, `relocatedCwd`.
  - Observed CLI flags (`claude --help`): `-r, --resume [value]`, `-c, --continue`, `--fork-session`, `--session-id <uuid>`, `-n, --name <name>`.
- **Denylist:** `.credentials.json`, `.claude.json`, `backups/`, `cache/`, `downloads/`, `state/`, `telemetry/`, `spares/`, `.last-cleanup`, `.last-update-result.json`, `mcp-needs-auth-cache.json`.
- **Retention trap:** Default startup sweep deletes local transcripts older than 30 days unless `cleanupPeriodDays` is raised in `~/.claude/settings.json`.
- **Status:** Phase 2 adapter complete (`chatsync-adapter-claude`) with append-only byte-offset tailing (depth 6 for nested subagents), subpath-preserving slug remapping, non-blocking Git mismatch warnings, and opt-in safe WIP patch helpers (`export_git_wip_patch` / `apply_git_wip_patch`).

## 2. OpenAI Codex (`~/.codex/`)
- **Rollouts:** `~/.codex/sessions/YYYY/MM/DD/.../*.jsonl.zst` (375 Zstd-compressed files, ~214.5 MB observed; active sessions may be plain `.jsonl`).
- **Index JSONL:** `~/.codex/session_index.jsonl` with keys `id`, `thread_name`, `updated_at`.
- **SQLite databases:**
  - `state_5.sqlite` (~10.9 MB, `_sqlx_migrations` max version 64):
    - `threads` (PK `id`): `rollout_path`, `cwd`, `git_sha`, `git_branch`, `git_origin_url`, `updated_at_ms`, `recency_at_ms`, `project_id`, `history_mode`, `name`, `is_pinned`, `archived`, `creator_account_id`, etc.
    - `projects`, `project_roots`, `thread_attachments`, `thread_spawn_edges`, `thread_read_receipts`, `thread_sections`.
  - `thread_history_1.sqlite` (~251.5 MB, `_sqlx_migrations` max version 9):
    - `thread_turns` (PK `thread_id, turn_id`)
    - `thread_items` (PK `thread_id, turn_id, item_id`)
    - `thread_history_projection_state` (PK `thread_id`)
  - `sqlite/codex.db` & `sqlite/codex-dev.db` (active `-wal`/`-shm` ~4 MB each):
    - `local_thread_catalog` (PK `host_id, thread_id`), `local_thread_catalog_hosts`.
  - `memories_1.sqlite`, `goals_1.sqlite`, `queue_1.sqlite`, `.codex-global-state.sqlite` (`settings` table).
- **Denylist:** `auth.json` + locks, `.sandbox*`, `installation_id`, `logs_2.sqlite` (~68 MB), `tmp/`, `.tmp/`, `cache/`, `browser/`, `cap_sid`, `models_cache*.json`, `*.lock`, `*.guard`, `..codex-global-state.json.tmp-*`, `remote_control_enrollments`.
- **Status:** Phase 2 adapter complete (`chatsync-adapter-codex`) with `.jsonl` append tailing, `.jsonl.zst` hash-gated sync, LWW `session_index.jsonl` merge, WAL-gated per-thread logical SQLite row upsert (`state_5.sqlite`, `thread_history_1.sqlite`, `sqlite/codex.db`) with `cwd`/`rollout_path` remapping, conflict forking, and fail-closed schema verification. Sync toggle starts OFF by default until enabled in Dashboard.

## 3. Google Antigravity (`~/.gemini/antigravity/`)
- **Per-conversation DBs:** `conversations/<conversation-id>.db` (150 SQLite DBs, ~702 MB observed; active `-wal`/`-shm` pairs present):
  - `trajectory_meta` (PK `trajectory_id`: `cascade_id`, `trajectory_type`, `source`)
  - `trajectory_metadata_blob` (PK `id`: `data`)
  - `steps` (PK `idx`: `step_type`, `status`, `has_subtrajectory`, `metadata`, `error_details`, `permissions`, `task_details`, `render_info`, `step_payload`, `step_format`)
  - `gen_metadata`, `executor_metadata`, `parent_references`, `battle_mode_infos`.
- **Artifacts & logs:** `brain/<conversation-id>/` (~516.6 MB observed), `annotations/`, `antigravity_state.pbtxt`.
- **Shared index:** `conversation_summaries.db` (~4.3 MB + WAL/SHM):
  - `conversation_summaries` (PK `conversation_id`: `title`, `preview`, `step_count`, `last_modified_time`, `workspace_uris`, `status`, `source`, `project_id`, `agent_name`, `parent_conversation_id`, `app_data_dir`, `raw_summary`, `group_id`)
  - `conversation_parents` (PK `conversation_id`)
  - `conversations_fts` (FTS5 index — rebuildable!).
- **Protobuf index:** `agyhub_summaries_proto.pb` (~96 KB). *(Antigravity IDE forks also use `state.vscdb`.)*
- **Denylist:** `installation_id`, `mcp_oauth_tokens.json` + locks, `daemon/`, `crashes/`, `cache/`, `bin/`, `lib/`, `presence/`, `sidecar_data/`, `worktrees/`.
- **Status:** Phase 2 adapter complete (`chatsync-adapter-antigravity`) with WAL-gated per-conversation SQLite snapshots (`PRAGMA quick_check`), per-row `conversation_summaries.db` logical merge + cross-OS `workspace_uris` remapping (preserving `conversations_fts`), incremental `brain/` artifact sync, safe `agyhub_summaries_proto.pb` protection, conflict forking, and fail-closed schema verification. Sync toggle starts OFF by default until enabled in Dashboard.
