use std::path::{Path, PathBuf};

/// Dumb local folder mailbox (works for an always-on NAS, Raspberry Pi SMB share,
/// or `chatsync-daemon --mode hub` directory). Stores strictly encrypted blobs only!
#[derive(Clone)]
pub struct LocalHubMailbox {
    root: PathBuf,
}

impl LocalHubMailbox {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn put_pack(&self, pack_hash: &str, sealed_pack: &[u8]) -> std::io::Result<()> {
        let dir = self.root.join("packs");
        std::fs::create_dir_all(&dir)?;
        let target = dir.join(format!("{pack_hash}.enc"));
        if target.exists() {
            return Ok(());
        }
        let tmp = dir.join(format!("{pack_hash}.enc.tmp"));
        std::fs::write(&tmp, sealed_pack)?;
        std::fs::rename(&tmp, &target)?;
        Ok(())
    }

    pub fn get_pack(&self, pack_hash: &str) -> std::io::Result<Option<Vec<u8>>> {
        let target = self.root.join("packs").join(format!("{pack_hash}.enc"));
        if !target.exists() {
            return Ok(None);
        }
        Ok(Some(std::fs::read(target)?))
    }

    pub fn put_head(&self, device_id: &str, sealed_head: &[u8]) -> std::io::Result<()> {
        let dir = self.root.join("heads");
        std::fs::create_dir_all(&dir)?;
        let target = dir.join(format!("{device_id}.enc"));
        let tmp = dir.join(format!("{device_id}.enc.tmp"));
        std::fs::write(&tmp, sealed_head)?;
        std::fs::rename(&tmp, &target)?;
        Ok(())
    }

    pub fn list_other_heads(&self, self_device_id: &str) -> std::io::Result<Vec<(String, Vec<u8>)>> {
        let dir = self.root.join("heads");
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) == Some("enc") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    if stem != self_device_id {
                        if let Ok(bytes) = std::fs::read(&path) {
                            out.push((stem.to_string(), bytes));
                        }
                    }
                }
            }
        }
        Ok(out)
    }
}
