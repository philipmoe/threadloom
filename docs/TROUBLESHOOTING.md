# Troubleshooting & Workarounds

Every state shown in the `chatsync` system tray mirrors these fixes directly:

1. **Hotel / campus Wi-Fi blocks direct peer sync (AP isolation)**
   - *Symptom:* Both PCs are online on the same Wi-Fi, yet tray shows Cloud/R2 mode.
   - *Fix:* Switch Sync Mode in the tray to **`Cloud Only (BYO R2)`** until you are back on a private home network.

2. **Pending import (target agent app is open)**
   - *Symptom:* Amber tray badge: "1 chat waiting".
   - *Fix:* Close the agent app (or click **Apply Pending Imports…** in the tray after exiting) so live SQLite WAL files are never overwritten mid-write.

3. **Offline split-brain conflict**
   - *Symptom:* Both PCs edited the same chat while offline.
   - *Fix:* Zero turns are lost. `chatsync` keeps one branch under the original session ID and saves the other as `<id>-fork-<device>`. Inspect both in the Dashboard under **Conflicts & Pending**.

4. **Different repo path across machines**
   - *Symptom:* Chat appears under "Unmapped repo".
   - *Fix:* Open Dashboard → **Workspace Path Map** → locate your local clone of the repo. `chatsync` remaps Claude Code's folder slug automatically.

5. **Git commit / branch mismatch warning**
   - *Symptom:* Warning banner noting PC A was on a different branch/HEAD or had dirty files.
   - *Fix:* Run the displayed `git checkout` / `git pull` command before continuing the chat so the agent sees the expected code on disk.

6. **Claude Code 30-day transcript cleanup**
   - *Symptom:* Tray/Dashboard warns `cleanupPeriodDays` is still default (30 days).
   - *Fix:* Raise `"cleanupPeriodDays": 365` (or higher) in `~/.claude/settings.json`, or rely on `chatsync`'s encrypted archive.

7. **Upstream tool changed its DB schema**
   - *Symptom:* Adapter pauses itself safely; other agents keep syncing.
   - *Fix:* Do not force-write. Check for a `chatsync` update matching the new schema version.
