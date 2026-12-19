use crate::types::AgentKind;
use std::path::Path;

/// Strict allow/deny guard preventing auth tokens, locks, caches, or logs from ever being synced.
pub fn is_denylisted(agent: AgentKind, rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/").to_lowercase();
    let file_name = norm.rsplit('/').next().unwrap_or(&norm);

    // Global secret / transient filename denials across all tools.
    if file_name.ends_with(".lock")
        || file_name.ends_with(".guard")
        || file_name.ends_with(".tmp")
        || file_name.contains(".tmp-")
        || file_name.ends_with(".bak")
        || file_name == ".env"
        || file_name.ends_with(".env")
        || file_name.ends_with(".pem")
        || file_name.ends_with(".key")
        || file_name == "auth.json"
        || file_name == ".credentials.json"
        || file_name == "mcp_oauth_tokens.json"
        || file_name == "installation_id"
        || file_name.contains("oauth")
        || file_name.contains("credentials")
    {
        return true;
    }

    match agent {
        AgentKind::ClaudeCode => {
            if norm == ".claude.json"
                || norm.starts_with("backups/")
                || norm.starts_with("cache/")
                || norm.starts_with("downloads/")
                || norm.starts_with("state/")
                || norm.starts_with("telemetry/")
                || norm.starts_with("spares/")
                || norm.starts_with("shell-snapshots/")
                || norm == ".last-cleanup"
                || norm == ".last-update-result.json"
                || norm == "mcp-needs-auth-cache.json"
            {
                return true;
            }
            false
        }
        AgentKind::Codex => {
            if norm.starts_with(".sandbox")
                || norm.starts_with(".tmp/")
                || norm.starts_with("tmp/")
                || norm.starts_with("cache/")
                || norm.starts_with("browser/")
                || norm.starts_with("mcp-oauth-locks/")
                || norm.starts_with("thread-writer-locks/")
                || norm.starts_with("project-metadata-locks/")
                || norm.starts_with("logs_2.sqlite")
                || norm == "cap_sid"
                || file_name.starts_with("models_cache")
                || file_name.starts_with("..codex-global-state")
            {
                return true;
            }
            false
        }
        AgentKind::Antigravity => {
            if norm.starts_with("daemon/")
                || norm.starts_with("crashes/")
                || norm.starts_with("cache/")
                || norm.starts_with("bin/")
                || norm.starts_with("lib/")
                || norm.starts_with("presence/")
                || norm.starts_with("sidecar_data/")
                || norm.starts_with("worktrees/")
                || norm.starts_with("mcp/")
                || norm.starts_with("builtin/")
                || norm.starts_with("plugin_data/")
            {
                return true;
            }
            // Skip high-noise ephemeral subtrees inside brain/<conversation_id>/ (scratch profiles,
            // tool-output step dumps, background task logs, browser sandbox, verbose duplicate log).
            if let Some(rest) = norm.strip_prefix("brain/") {
                if let Some((_, sub)) = rest.split_once('/') {
                    if sub.starts_with("scratch/")
                        || sub.starts_with("browser_sandbox/")
                        || sub.starts_with(".system_generated/steps/")
                        || sub.starts_with(".system_generated/tasks/")
                        || sub == ".system_generated/logs/transcript_full.jsonl"
                    {
                        return true;
                    }
                }
            }
            false
        }
    }
}

pub fn looks_like_secret_path(path: &Path) -> bool {
    let s = path.to_string_lossy().to_lowercase();
    s.ends_with(".env")
        || s.ends_with(".pem")
        || s.ends_with(".key")
        || s.contains("credentials")
        || s.contains("oauth_token")
        || s.ends_with("auth.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denies_sensitive_and_transient_files() {
        assert!(is_denylisted(AgentKind::ClaudeCode, ".credentials.json"));
        assert!(is_denylisted(AgentKind::ClaudeCode, ".claude.json"));
        assert!(is_denylisted(AgentKind::ClaudeCode, "telemetry/event.json"));
        assert!(is_denylisted(AgentKind::ClaudeCode, "projects/x/secret.env"));
        assert!(!is_denylisted(
            AgentKind::ClaudeCode,
            "projects/C--dev-app/12345.jsonl"
        ));

        assert!(is_denylisted(AgentKind::Codex, "auth.json"));
        assert!(is_denylisted(AgentKind::Codex, "logs_2.sqlite-wal"));
        assert!(is_denylisted(AgentKind::Codex, "tmp/foo"));
        assert!(!is_denylisted(
            AgentKind::Codex,
            "sessions/2026/12/19/rollout.jsonl.zst"
        ));

        assert!(is_denylisted(AgentKind::Antigravity, "mcp_oauth_tokens.json"));
        assert!(is_denylisted(AgentKind::Antigravity, "daemon/state"));
        assert!(is_denylisted(
            AgentKind::Antigravity,
            "brain/abc/scratch/chrome-profile/model.tflite"
        ));
        assert!(is_denylisted(
            AgentKind::Antigravity,
            "brain/abc/browser_sandbox/page.html"
        ));
        assert!(is_denylisted(
            AgentKind::Antigravity,
            "brain/abc/.system_generated/steps/1/output.txt"
        ));
        assert!(is_denylisted(
            AgentKind::Antigravity,
            "brain/abc/.system_generated/tasks/task-1.log"
        ));
        assert!(is_denylisted(
            AgentKind::Antigravity,
            "brain/abc/.system_generated/logs/transcript_full.jsonl"
        ));
        assert!(!is_denylisted(
            AgentKind::Antigravity,
            "brain/abc/.system_generated/logs/transcript.jsonl"
        ));
        assert!(!is_denylisted(AgentKind::Antigravity, "brain/abc/plan.md"));
        assert!(!is_denylisted(
            AgentKind::Antigravity,
            "conversations/abc.db"
        ));
    }
}
