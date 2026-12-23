use crate::config::AppConfig;
use crate::db::{now_ts, Database};
use crate::storage::{compute_sha256, StorageManager};
use chrono::Utc;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Clone)]
pub struct BackupManager {
    db: Database,
    storage: StorageManager,
    cfg: Arc<AppConfig>,
    backups_dir: PathBuf,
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
        }
    }

    /// Create a consistent online SQLite backup using `VACUUM INTO` (safe while WAL is live!).
    /// Mirrors snapshot to the first online archive volume (`_backups/`) if available.
    pub fn create_snapshot(&self, keep: usize) -> Result<Value, String> {
        fs::create_dir_all(&self.backups_dir).map_err(|e| e.to_string())?;
        let stamp = Utc::now().format("%Y%m%d_%H%M%S");
        let fname = format!("cloudhub_{stamp}.db");
        let dst = self.backups_dir.join(&fname);
        if dst.exists() {
            let _ = fs::remove_file(&dst);
        }
        let escaped = dst.to_string_lossy().replace('\'', "''");
        {
            let conn = self.db.lock();
            conn.execute(&format!("VACUUM INTO '{escaped}'"), [])
                .map_err(|e| format!("SQLite VACUUM INTO failed: {e}"))?;
        }
        let size = fs::metadata(&dst).map(|m| m.len() as i64).unwrap_or(0);
        let sha = compute_sha256(&dst).ok();

        // Copy config JSON alongside (non-secret metadata; session.key stays in secrets/)
        if self.cfg.paths.config.is_file() {
            let cfg_dst = self.backups_dir.join(format!("cloudhub_{stamp}.config.json"));
            let _ = fs::copy(&self.cfg.paths.config, &cfg_dst);
        }

        // Mirror to first online archive volume (e.g., microSD `_backups/`)
        let mut mirrored_to: Option<String> = None;
        for v in self.storage.refresh_volumes() {
            if v["online"].as_i64().unwrap_or(0) == 1
                && v["writable"].as_i64().unwrap_or(0) == 1
                && v["role"].as_str() == Some("archive")
            {
                if let Some(root) = v["path"].as_str() {
                    let mdir = Path::new(root).join("_backups");
                    if fs::create_dir_all(&mdir).is_ok() && fs::copy(&dst, mdir.join(&fname)).is_ok() {
                        mirrored_to = v["id"].as_str().map(|s| s.to_string());
                        self.prune_dir(&mdir, keep);
                        break;
                    }
                }
            }
        }

        self.prune_dir(&self.backups_dir, keep);
        Ok(json!({
            "name": fname,
            "size_bytes": size,
            "sha256": sha,
            "mirrored_to": mirrored_to,
            "created_at": now_ts(),
        }))
    }

    fn prune_dir(&self, dir: &Path, keep: usize) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        let mut dbs: Vec<(String, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                if n.starts_with("cloudhub_") && n.ends_with(".db") {
                    Some((n, e.path()))
                } else {
                    None
                }
            })
            .collect();
        dbs.sort_by(|a, b| b.0.cmp(&a.0));
        for (name, path) in dbs.into_iter().skip(keep.max(1)) {
            let _ = fs::remove_file(path);
            let cfg_companion = dir.join(name.replace(".db", ".config.json"));
            let _ = fs::remove_file(cfg_companion);
        }
    }

    pub fn list_backups(&self) -> Vec<Value> {
        let Ok(rd) = fs::read_dir(&self.backups_dir) else { return vec![] };
        let mut out: Vec<Value> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                if !name.starts_with("cloudhub_") || !name.ends_with(".db") {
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
                    "created_at": mtime,
                }))
            })
            .collect();
        out.sort_by(|a, b| b["name"].as_str().cmp(&a["name"].as_str()));
        out
    }

    pub fn resolve_backup(&self, name: &str) -> Option<PathBuf> {
        if !name.starts_with("cloudhub_") || !name.ends_with(".db") || name.contains('/') || name.contains('\\') || name.contains("..") {
            return None;
        }
        let p = self.backups_dir.join(name);
        if p.is_file() { Some(p) } else { None }
    }

    pub fn delete_backup(&self, name: &str) -> bool {
        let Some(p) = self.resolve_backup(name) else { return false };
        let ok = fs::remove_file(&p).is_ok();
        let cfg_p = self.backups_dir.join(name.replace(".db", ".config.json"));
        let _ = fs::remove_file(cfg_p);
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::load_config;
    use rusqlite::Connection;
    use uuid::Uuid;

    #[test]
    fn online_backup_creates_valid_sqlite_snapshot() {
        let td = std::env::temp_dir().join(format!("ac_bak_test_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&td).unwrap();
        std::env::set_var("ALPHA_CLOUD_HOME", &td);
        let mut cfg = load_config(None).unwrap();
        cfg.storage.auto_discover_external = false;
        let db = Database::open(&cfg.paths.db).unwrap();
        let stor = StorageManager::new(db.clone(), cfg.clone());
        let bm = BackupManager::new(db, stor, Arc::new(cfg));

        let snap = bm.create_snapshot(3).unwrap();
        let name = snap["name"].as_str().unwrap();
        let p = bm.resolve_backup(name).unwrap();
        let check = Connection::open(&p)
            .unwrap()
            .query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
            .unwrap();
        assert_eq!(check, "ok");
        assert!(bm.delete_backup(name));
        let _ = fs::remove_dir_all(&td);
    }
}
