use crate::config::AppConfig;
use crate::db::{now_ts, Database};
use crate::security::{compute_blake3, derive_app_key};
use crate::storage::StorageManager;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use chrono::Utc;
use rand::RngCore;
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

const BACKUP_MAGIC: &[u8; 5] = b"ACBK1";
const BACKUP_CTX: &str = "alpha-cloud:sqlite-backup:v1";

struct SnapshotStaging(PathBuf);

impl SnapshotStaging {
    fn new(parent: &Path) -> io::Result<Self> {
        let path = parent.join(format!(".snapshot-{}", Uuid::new_v4().simple()));
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let mut builder = builder;
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for SnapshotStaging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn publish_snapshot(staged: &Path, destination: &Path) -> io::Result<()> {
    OpenOptions::new().write(true).open(staged)?.sync_all()?;
    fs::rename(staged, destination)?;
    #[cfg(unix)]
    if let Some(parent) = destination.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn decrypt_snapshot(raw: &[u8], key_material: &str) -> Result<Vec<u8>, String> {
    if !raw.starts_with(BACKUP_MAGIC) || raw.len() < BACKUP_MAGIC.len() + 24 + 16 {
        return Err("Invalid encrypted snapshot".into());
    }
    let nonce = XNonce::from_slice(&raw[BACKUP_MAGIC.len()..BACKUP_MAGIC.len() + 24]);
    let key = derive_app_key(key_material, BACKUP_CTX);
    let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;
    let compressed = cipher.decrypt(nonce, Payload {
        msg: &raw[BACKUP_MAGIC.len() + 24..], aad: BACKUP_CTX.as_bytes(),
    }).map_err(|_| "Backup authentication failed".to_string())?;
    zstd::bulk::decompress(&compressed, 256 * 1024 * 1024).map_err(|e| e.to_string())
}

/// Restore an authenticated snapshot to a new path. Existing files are never replaced.
pub fn restore_snapshot(source: &Path, destination: &Path, key_material: &str) -> Result<(), String> {
    let raw = fs::read(source).map_err(|e| e.to_string())?;
    let plain = decrypt_snapshot(&raw, key_material)?;
    let parent = destination.parent().filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let staging = SnapshotStaging::new(parent).map_err(|e| e.to_string())?;
    let staged = staging.0.join("restore.db");
    {
        let mut file = create_private_file(&staged).map_err(|e| e.to_string())?;
        file.write_all(&plain).and_then(|_| file.sync_all()).map_err(|e| e.to_string())?;
    }
    {
        let db = rusqlite::Connection::open_with_flags(&staged, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| e.to_string())?;
        let check: String = db.query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        if check != "ok" {
            return Err(format!("SQLite integrity check failed: {check}"));
        }
    }
    publish_restore(&staged, destination).map_err(|e| format!("Cannot publish new restore: {e}"))?;
    #[cfg(unix)]
    File::open(parent).and_then(|f| f.sync_all()).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn publish_restore(staged: &Path, destination: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let source = CString::new(staged.as_os_str().as_bytes())?;
    let target = CString::new(destination.as_os_str().as_bytes())?;
    // RENAME_NOREPLACE publishes atomically and preserves an existing destination.
    let result = unsafe {
        libc::syscall(libc::SYS_renameat2, libc::AT_FDCWD, source.as_ptr(),
            libc::AT_FDCWD, target.as_ptr(), 1u32)
    };
    if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
fn publish_restore(staged: &Path, destination: &Path) -> io::Result<()> {
    fs::hard_link(staged, destination)
}

#[derive(Clone)]
pub struct BackupManager {
    db: Database,
    storage: StorageManager,
    cfg: Arc<AppConfig>,
    backups_dir: PathBuf,
    snapshot_lock: Arc<parking_lot::Mutex<()>>,
}

impl BackupManager {
    pub fn new(db: Database, storage: StorageManager, cfg: Arc<AppConfig>) -> Self {
        let backups_dir = cfg.paths.data.join("backups");
        let _ = fs::create_dir_all(&backups_dir);
        Self {
            db,
            storage,
            cfg,
            backups_dir,
            snapshot_lock: Arc::default(),
        }
    }

    /// Age in seconds of the newest backup snapshot (None if no backups exist yet).
    pub fn latest_backup_age_secs(&self) -> Option<i64> {
        let list = self.list_backups();
        let newest_ts = list.first()?.get("created_at")?.as_i64()?;
        Some((now_ts() - newest_ts).max(0))
    }

    /// Create a consistent online SQLite backup using `VACUUM INTO` (safe while WAL is live!),
    /// compressed with Zstandard (level 3) and encrypted with XChaCha20-Poly1305 before storing
    /// or mirroring to removable archive storage (e.g., microSD `_backups/`).
    pub fn create_snapshot(&self, keep: usize) -> Result<Value, String> {
        let _snapshot_guard = self.snapshot_lock.try_lock().ok_or("A backup is already running")?;
        fs::create_dir_all(&self.backups_dir).map_err(|e| e.to_string())?;
        let stamp = Utc::now().format("%Y%m%d_%H%M%S_%9f");
        let staging = SnapshotStaging::new(&self.backups_dir).map_err(|e| e.to_string())?;
        let raw_db = staging.0.join("snapshot.db");
        {
            let raw_path = raw_db.to_str().ok_or("Backup path must be valid UTF-8")?;
            create_private_file(&raw_db).map_err(|e| e.to_string())?;
            let conn = self.db.lock();
            conn.execute("VACUUM INTO ?1", [raw_path])
                .map_err(|e| format!("SQLite VACUUM INTO failed: {e}"))?;
        }
        let raw_size = fs::metadata(&raw_db).map_err(|e| e.to_string())?.len();

        let (fname, dst, encrypted, compressed) = if self.cfg.server.encrypt_backups {
            let plain_bytes = fs::read(&raw_db).map_err(|e| format!("Read snapshot failed: {e}"))?;
            fs::remove_file(&raw_db).map_err(|e| e.to_string())?;
            let zst_bytes = zstd::bulk::compress(&plain_bytes, 3)
                .map_err(|e| format!("Zstd compression failed: {e}"))?;
            let key = derive_app_key(&self.cfg.paths.session_key, BACKUP_CTX);
            let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;
            let mut nonce_bytes = [0u8; 24];
            rand::thread_rng().fill_bytes(&mut nonce_bytes);
            let nonce = XNonce::from_slice(&nonce_bytes);
            let ct = cipher
                .encrypt(nonce, Payload { msg: &zst_bytes, aad: BACKUP_CTX.as_bytes() })
                .map_err(|_| "Backup encryption failed".to_string())?;
            let name = format!("cloudhub_{stamp}.db.zst.acbk");
            let out_path = self.backups_dir.join(&name);
            let staged = staging.0.join("encrypted");
            {
                let mut out = create_private_file(&staged).map_err(|e| e.to_string())?;
                out.write_all(BACKUP_MAGIC)
                    .and_then(|_| out.write_all(&nonce_bytes))
                    .and_then(|_| out.write_all(&ct))
                    .map_err(|e| format!("Write encrypted backup failed: {e}"))?;
            }
            publish_snapshot(&staged, &out_path).map_err(|e| e.to_string())?;
            (name, out_path, true, true)
        } else {
            let name = format!("cloudhub_{stamp}.db");
            let out_path = self.backups_dir.join(&name);
            publish_snapshot(&raw_db, &out_path).map_err(|e| e.to_string())?;
            (name, out_path, false, false)
        };

        let size = fs::metadata(&dst).map(|m| m.len() as i64).unwrap_or(0);
        let blake3_hash = compute_blake3(&dst).ok();

        // Mirror to first online archive volume (e.g., microSD `_backups/`)
        let mut mirrored_to: Option<String> = None;
        for v in self.storage.refresh_volumes() {
            if v["online"].as_i64().unwrap_or(0) == 1
                && v["writable"].as_i64().unwrap_or(0) == 1
                && v["role"].as_str() == Some("archive")
            {
                if let Some(root) = v["path"].as_str() {
                    let mdir = Path::new(root).join("_backups");
                    let mirror = || -> io::Result<()> {
                        fs::create_dir_all(&mdir)?;
                        let staging = SnapshotStaging::new(&mdir)?;
                        let staged = staging.0.join("backup");
                        {
                            let mut source = File::open(&dst)?;
                            let mut target = create_private_file(&staged)?;
                            io::copy(&mut source, &mut target)?;
                        }
                        publish_snapshot(&staged, &mdir.join(&fname))
                    };
                    match mirror() {
                        Ok(()) => {
                            mirrored_to = v["id"].as_str().map(|s| s.to_string());
                            self.prune_dir(&mdir, keep);
                            break;
                        }
                        Err(err) => tracing::warn!(%err, volume = ?v["id"], "Backup mirror failed"),
                    }
                }
            }
        }

        self.prune_dir(&self.backups_dir, keep);
        Ok(json!({
            "name": fname,
            "raw_size_bytes": raw_size,
            "size_bytes": size,
            "blake3": blake3_hash,
            "encrypted": encrypted,
            "compressed": compressed,
            "mirrored_to": mirrored_to,
            "created_at": now_ts(),
        }))
    }

    /// Decrypt & decompress an `.db.zst.acbk` backup into a raw SQLite byte buffer (for verification/restore).
    #[allow(dead_code)]
    pub fn decrypt_backup_bytes(&self, name: &str) -> Result<Vec<u8>, String> {
        let p = self.resolve_backup(name).ok_or("Backup not found")?;
        let raw = fs::read(&p).map_err(|e| e.to_string())?;
        if !raw.starts_with(BACKUP_MAGIC) {
            if name.ends_with(".acbk") {
                return Err("Invalid encrypted backup header".into());
            }
            return Ok(raw);
        }
        if raw.len() < BACKUP_MAGIC.len() + 24 + 16 {
            return Err("Truncated encrypted backup".into());
        }
        let nonce = XNonce::from_slice(&raw[BACKUP_MAGIC.len()..BACKUP_MAGIC.len() + 24]);
        let ct = &raw[BACKUP_MAGIC.len() + 24..];
        let key = derive_app_key(&self.cfg.paths.session_key, BACKUP_CTX);
        let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;
        let zst_bytes = cipher
            .decrypt(nonce, Payload { msg: ct, aad: BACKUP_CTX.as_bytes() })
            .map_err(|_| "Backup decryption failed (wrong key or tampered file)".to_string())?;
        zstd::bulk::decompress(&zst_bytes, 256 * 1024 * 1024)
            .map_err(|e| format!("Zstd decompression failed: {e}"))
    }

    fn is_backup_filename(name: &str) -> bool {
        name.starts_with("cloudhub_")
            && (name.ends_with(".db") || name.ends_with(".db.zst.acbk"))
            && !name.ends_with(".tmp.db")
            && !name.contains('/')
            && !name.contains('\\')
            && !name.contains("..")
    }

    fn prune_dir(&self, dir: &Path, keep: usize) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        let mut dbs: Vec<(String, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                if Self::is_backup_filename(&n) { Some((n, e.path())) } else { None }
            })
            .collect();
        dbs.sort_by(|a, b| b.0.cmp(&a.0));
        for (name, path) in dbs.into_iter().skip(keep.max(1)) {
            let _ = fs::remove_file(path);
            let stem = name.trim_end_matches(".db.zst.acbk").trim_end_matches(".db");
            let _ = fs::remove_file(dir.join(format!("{stem}.config.json")));
        }
    }

    pub fn list_backups(&self) -> Vec<Value> {
        let Ok(rd) = fs::read_dir(&self.backups_dir) else { return vec![] };
        let mut out: Vec<Value> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                if !Self::is_backup_filename(&name) {
                    return None;
                }
                let meta = e.metadata().ok()?;
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                Some(json!({
                    "name": name,
                    "size_bytes": meta.len() as i64,
                    "encrypted": name.ends_with(".acbk"),
                    "compressed": name.contains(".zst."),
                    "created_at": mtime,
                }))
            })
            .collect();
        out.sort_by(|a, b| b["name"].as_str().cmp(&a["name"].as_str()));
        out
    }

    pub fn resolve_backup(&self, name: &str) -> Option<PathBuf> {
        if !Self::is_backup_filename(name) {
            return None;
        }
        let p = self.backups_dir.join(name);
        if p.is_file() { Some(p) } else { None }
    }

    pub fn delete_backup(&self, name: &str) -> bool {
        let Some(p) = self.resolve_backup(name) else { return false };
        let ok = fs::remove_file(&p).is_ok();
        let stem = name.trim_end_matches(".db.zst.acbk").trim_end_matches(".db");
        let _ = fs::remove_file(self.backups_dir.join(format!("{stem}.config.json")));
        ok
    }
}

fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::test_config;
    use rusqlite::Connection;
    use uuid::Uuid;

    #[test]
    fn encrypted_zstd_backup_creates_valid_sqlite_snapshot() {
        let td = std::env::temp_dir().join(format!("ac_bak_test_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&td).unwrap();
        let mut cfg = test_config(&td);
        cfg.storage.auto_discover_external = false;
        cfg.server.encrypt_backups = true;
        let db = Database::open(&cfg.paths.db).unwrap();
        let stor = StorageManager::new(db.clone(), cfg.clone());
        let bm = BackupManager::new(db, stor, Arc::new(cfg));

        let snap = bm.create_snapshot(3).unwrap();
        let name = snap["name"].as_str().unwrap();
        assert!(name.ends_with(".db.zst.acbk"));
        assert_eq!(snap["encrypted"], true);
        assert_eq!(snap["compressed"], true);
        assert!(snap["size_bytes"].as_i64().unwrap() < snap["raw_size_bytes"].as_i64().unwrap());

        let dec = bm.decrypt_backup_bytes(name).unwrap();
        let restored = td.join("restored.db");
        fs::write(&restored, dec).unwrap();
        let check = Connection::open(&restored)
            .unwrap()
            .query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
            .unwrap();
        assert_eq!(check, "ok");
        let second = bm.create_snapshot(3).unwrap();
        assert_ne!(snap["name"], second["name"]);
        let partial = "cloudhub_20260101_000000.tmp.db";
        fs::write(bm.backups_dir.join(partial), []).unwrap();
        assert!(bm.resolve_backup(partial).is_none());
        assert_eq!(bm.list_backups().len(), 2);
        assert!(bm.delete_backup(name));
        let _ = fs::remove_dir_all(&td);
    }
}
