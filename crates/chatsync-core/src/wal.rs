use rusqlite::backup::Backup;
use rusqlite::{Connection, OpenFlags};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum WalError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Ultra-cheap fingerprint derived from DB file metadata + 32-byte WAL header
/// so we never run expensive SQLite backups when nothing changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalFingerprint {
    pub db_size: u64,
    pub wal_size: u64,
    pub wal_header_hex: String,
}

pub fn read_wal_fingerprint(db_path: &Path) -> Result<WalFingerprint, WalError> {
    let db_size = std::fs::metadata(db_path)?.len();
    let wal_path = db_path.with_extension(format!(
        "{}-wal",
        db_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("db")
    ));
    if !wal_path.exists() {
        return Ok(WalFingerprint {
            db_size,
            wal_size: 0,
            wal_header_hex: String::new(),
        });
    }
    let meta = std::fs::metadata(&wal_path)?;
    let wal_size = meta.len();
    let mut header = [0u8; 32];
    let mut f = File::open(&wal_path)?;
    let n = f.read(&mut header)?;
    Ok(WalFingerprint {
        db_size,
        wal_size,
        wal_header_hex: hex::encode(&header[..n]),
    })
}

/// Take a transactionally consistent snapshot of a live SQLite database (including WAL)
/// using SQLite's Online Backup API, and run `PRAGMA quick_check` on the snapshot.
pub fn safe_sqlite_snapshot(src_db: &Path, dst_db: &Path) -> Result<(), WalError> {
    if let Some(parent) = dst_db.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let src = Connection::open_with_flags(
        src_db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let mut dst = Connection::open(dst_db)?;
    {
        let backup = Backup::new(&src, &mut dst)?;
        backup.run_to_completion(64, Duration::from_millis(20), None)?;
    }
    let check: String = dst.query_row("PRAGMA quick_check;", [], |r| r.get(0))?;
    if check != "ok" {
        let _ = std::fs::remove_file(dst_db);
        return Err(WalError::Sqlite(rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            format!("snapshot integrity check failed: {check}").into(),
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_fingerprint_and_snapshot_work() {
        let dir = std::env::temp_dir().join(format!("chatsync-wal-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("test.db");
        let dst = dir.join("snap.db");
        {
            let conn = Connection::open(&src).unwrap();
            conn.pragma_update(None, "journal_mode", "WAL").unwrap();
            conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)", [])
                .unwrap();
            conn.execute("INSERT INTO t(v) VALUES('hello')", []).unwrap();
            let fp1 = read_wal_fingerprint(&src).unwrap();
            safe_sqlite_snapshot(&src, &dst).unwrap();
            conn.execute("INSERT INTO t(v) VALUES('world')", []).unwrap();
            let fp2 = read_wal_fingerprint(&src).unwrap();
            assert_ne!(fp1, fp2);
        }
        let check_conn = Connection::open(&dst).unwrap();
        let count: i64 = check_conn
            .query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
