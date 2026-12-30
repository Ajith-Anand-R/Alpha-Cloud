use crate::cache::TtlCache;
use crate::config::{AppConfig, StorageRootCfg};
use crate::db::{now_ts, Database};
use crate::security::{compute_blake3, compute_sha256_and_blake3, normalize_virtual_path, safe_join_root};
use parking_lot::RwLock;
use regex::Regex;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use uuid::Uuid;
use walkdir::WalkDir;

const VOL_CACHE_TTL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CheckFileEntry {
    pub rel_path: String,
    pub size: i64,
    #[serde(default)]
    pub mtime_ms: Option<i64>,
    #[serde(default)]
    pub blake3: Option<String>,
}

pub const VFAT_MAX_FILE_BYTES: i64 = 4_294_967_295;
const COMPRESSIBLE_EXTS: &[&str] = &[
    "txt", "md", "json", "log", "csv", "tsv", "xml", "yaml", "yml", "toml",
    "sql", "html", "css", "js", "ts", "rs", "py", "sh", "ini", "cfg", "svg",
];
const SYSTEM_SKIP_DIRS: &[&str] = &[
    "_replicas", "_versions", "_vault", "_backups", "_trash", ".alpha_uploads",
];
static VOL_PROBE_CACHE: OnceLock<TtlCache<String, bool>> = OnceLock::new();
static EXT_UUID_RE: OnceLock<Option<Regex>> = OnceLock::new();

fn is_compressible_name(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| COMPRESSIBLE_EXTS.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

/// Hardware-accelerated streaming SHA-256 (uses ARMv8 SHA2 instructions on Redmi A3x).
pub fn compute_sha256(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("Failed opening {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("Read error: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn detect_fs_type(path: &Path) -> String {
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return "local".into();
    };
    let target = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let target_s = target.to_string_lossy();
    // On Android 11-16, /storage/<UUID> is exposed as `fuse`, while /mnt/media_rw/<UUID> shows real fs (exfat/vfat)
    if let Some(rest) = target_s.strip_prefix("/storage/") {
        if let Some(uuid) = rest.split('/').next() {
            let rw_mnt = format!("/mnt/media_rw/{uuid}");
            for line in mounts.lines() {
                let mut it = line.split_whitespace();
                let (Some(_), Some(mnt), Some(fstype)) = (it.next(), it.next(), it.next()) else { continue };
                if mnt == rw_mnt && fstype != "fuse" {
                    return fstype.to_string();
                }
            }
        }
    }
    let mut best_mnt = "";
    let mut best_fs = "unknown";
    for line in mounts.lines() {
        let mut it = line.split_whitespace();
        let (Some(_), Some(mnt), Some(fstype)) = (it.next(), it.next(), it.next()) else { continue };
        let prefix = if mnt == "/" { "/".to_string() } else { format!("{}/", mnt.trim_end_matches('/')) };
        if (target_s.as_ref() == mnt || target_s.starts_with(&prefix)) && mnt.len() > best_mnt.len() {
            best_mnt = mnt;
            best_fs = fstype;
        }
    }
    best_fs.to_string()
}

#[cfg(unix)]
fn disk_usage(path: &Path) -> Option<(i64, i64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    let frsize = stat.f_frsize as i128;
    let total = (stat.f_blocks as i128 * frsize).max(0) as i64;
    let free = (stat.f_bavail as i128 * frsize).max(0) as i64;
    Some((total, free))
}

#[cfg(windows)]
fn disk_usage(path: &Path) -> Option<(i64, i64)> {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            directory: *const u16,
            available_to_caller: *mut u64,
            total_bytes: *mut u64,
            total_free_bytes: *mut u64,
        ) -> i32;
    }

    let path = path.canonicalize().ok()?;
    let mut directory: Vec<u16> = path.as_os_str().encode_wide().collect();
    let separator = u16::from(b'\\');
    if directory.starts_with(&[separator, separator]) && directory.last() != Some(&separator) {
        directory.push(separator);
    }
    directory.push(0);
    let (mut total, mut free) = (0, 0);
    // The directory is NUL terminated and both output pointers are live for the call.
    let success = unsafe {
        GetDiskFreeSpaceExW(directory.as_ptr(), &mut free, &mut total, std::ptr::null_mut())
    };
    if success == 0 {
        return None;
    }
    Some((i64::try_from(total).ok()?, i64::try_from(free).ok()?))
}

#[cfg(not(any(unix, windows)))]
fn disk_usage(_path: &Path) -> Option<(i64, i64)> {
    None
}

fn probe_writable(dir: &Path) -> bool {
    let cache = VOL_PROBE_CACHE.get_or_init(|| TtlCache::new(300, 32));
    let key = dir.to_string_lossy().to_string();
    if let Some(hit) = cache.get(&key) {
        if dir.exists() {
            return hit;
        }
        cache.remove(&key);
    }
    let ok = if fs::create_dir_all(dir).is_err() {
        false
    } else {
        let probe = dir.join(".alpha_cloud_probe");
        if fs::write(&probe, b"ok").is_ok() {
            let _ = fs::remove_file(&probe);
            true
        } else {
            false
        }
    };
    cache.insert(key, ok);
    ok
}

pub fn guess_mime(name: &str) -> String {
    mime_guess::from_path(name)
        .first_or_octet_stream()
        .essence_str()
        .to_string()
}

fn file_row_to_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_, String>(0)?,
        "virtual_path": r.get::<_, String>(1)?,
        "parent_path": r.get::<_, String>(2)?,
        "name": r.get::<_, String>(3)?,
        "is_dir": r.get::<_, i64>(4)?,
        "volume_id": r.get::<_, String>(5)?,
        "rel_path": r.get::<_, String>(6)?,
        "size_bytes": r.get::<_, i64>(7)?,
        "mime_type": r.get::<_, String>(8)?,
        "sha256": r.get::<_, Option<String>>(9)?,
        "is_favorite": r.get::<_, i64>(10)?,
        "is_trashed": r.get::<_, i64>(11)?,
        "trashed_at": r.get::<_, Option<i64>>(12)?,
        "replicated_to": r.get::<_, Option<String>>(13)?,
        "created_at": r.get::<_, i64>(14)?,
        "updated_at": r.get::<_, i64>(15)?,
        "owner_id": r.get::<_, Option<i64>>(16).unwrap_or(None),
        "visibility": r.get::<_, String>(17).unwrap_or_else(|_| "shared".into()),
        "version_num": r.get::<_, i64>(18).unwrap_or(1),
        "blake3": r.get::<_, Option<String>>(19).unwrap_or(None),
    }))
}

const FILE_COLS: &str = "id, virtual_path, parent_path, name, is_dir, volume_id, rel_path, size_bytes, mime_type, sha256, is_favorite, is_trashed, trashed_at, replicated_to, created_at, updated_at, owner_id, visibility, version_num, blake3";

#[derive(Clone)]
pub struct StorageManager {
    pub db: Database,
    cfg: AppConfig,
    pub uploads_tmp: PathBuf,
    vol_cache: Arc<RwLock<Option<(Instant, Vec<Value>)>>>,
    scan_running: Arc<AtomicBool>,
}

impl StorageManager {
    pub fn new(db: Database, cfg: AppConfig) -> Self {
        let uploads_tmp = cfg.paths.uploads_tmp.clone();
        let mgr = Self {
            db,
            cfg,
            uploads_tmp,
            vol_cache: Arc::new(RwLock::new(None)),
            scan_running: Arc::new(AtomicBool::new(false)),
        };
        let _ = mgr.refresh_volumes();
        mgr
    }

    pub fn is_scanning(&self) -> bool {
        self.scan_running.load(Ordering::Relaxed)
    }

    pub fn volumes_cached(&self) -> Vec<Value> {
        {
            let guard = self.vol_cache.read();
            if let Some((ts, ref list)) = *guard {
                if ts.elapsed() < VOL_CACHE_TTL {
                    return list.clone();
                }
            }
        }
        self.refresh_volumes()
    }

    #[allow(dead_code)]
    pub fn invalidate_volume_cache(&self) {
        *self.vol_cache.write() = None;
    }

    pub fn refresh_volumes(&self) -> Vec<Value> {
        let now = now_ts();
        let mut configured: Vec<StorageRootCfg> = self.cfg.storage.roots.clone();

        if self.cfg.storage.auto_discover_external && Path::new("/storage").is_dir() {
            if let Some(re) = EXT_UUID_RE.get_or_init(|| Regex::new(r"^[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}$").ok()) {
                if let Ok(entries) = fs::read_dir("/storage") {
                    for ent in entries.flatten() {
                        let name = ent.file_name().to_string_lossy().to_string();
                        if re.is_match(&name) {
                            let base = ent.path().to_string_lossy().to_string();
                            if !configured.iter().any(|r| r.path.starts_with(&base)) {
                                configured.push(StorageRootCfg {
                                    id: format!("ext_{}", name.to_lowercase()),
                                    label: format!("External Volume ({name})"),
                                    path: ent.path().join("CloudHub").to_string_lossy().to_string(),
                                    priority: 3,
                                    min_free_mb: 512,
                                    max_file_size_bytes: VFAT_MAX_FILE_BYTES,
                                    role: "external".into(),
                                });
                            }
                        }
                    }
                }
            }
        }

        type ProbedVolume = (StorageRootCfg, bool, bool, i64, i64, String, i64, String);
        let mut probed: Vec<ProbedVolume> = Vec::with_capacity(configured.len());
        for root in &configured {
            let raw_path = Path::new(&root.path);
            let parent_exists = raw_path.parent().map(|p| p.exists()).unwrap_or(raw_path.exists());
            let mut writable = false;
            let mut online = false;
            let mut total_b = 0i64;
            let mut free_b = 0i64;
            let mut fs_type = "unknown".to_string();

            if parent_exists || raw_path.exists() {
                writable = probe_writable(raw_path);
                if raw_path.exists() {
                    if let Some((t, f)) = disk_usage(raw_path) {
                        total_b = t;
                        free_b = f;
                        online = true;
                        fs_type = detect_fs_type(raw_path);
                    }
                }
            }

            let mut max_file = root.max_file_size_bytes;
            if (fs_type == "vfat" || fs_type == "msdos") && max_file == 0 {
                max_file = VFAT_MAX_FILE_BYTES;
            } else if matches!(fs_type.as_str(), "exfat" | "f2fs" | "ext4" | "ntfs") && max_file == VFAT_MAX_FILE_BYTES {
                // Remove stale FAT32 4 GiB limit automatically when an exFAT/f2fs/ext4 card is mounted
                max_file = 0;
            }
            let label = if root.label.is_empty() { root.id.clone() } else { root.label.clone() };
            probed.push((root.clone(), online, writable, total_b, free_b, fs_type, max_file, label));
        }

        let conn = self.db.lock();
        let _ = conn.execute("UPDATE storage_volumes SET online = 0", []);

        for (root, online, writable, total_b, free_b, fs_type, max_file, label) in probed {
            let _ = conn.execute(
                "INSERT INTO storage_volumes (id, label, path, fs_type, role, priority, min_free_mb, max_file_size, enabled, online, writable, total_bytes, free_bytes, last_seen_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?) \
                 ON CONFLICT(id) DO UPDATE SET label=excluded.label, path=excluded.path, fs_type=excluded.fs_type, role=excluded.role, \
                 priority=excluded.priority, min_free_mb=excluded.min_free_mb, max_file_size=excluded.max_file_size, \
                 online=excluded.online, writable=excluded.writable, total_bytes=excluded.total_bytes, free_bytes=excluded.free_bytes, last_seen_at=excluded.last_seen_at",
                params![
                    root.id, label, root.path, fs_type, root.role, root.priority, root.min_free_mb, max_file,
                    if online { 1 } else { 0 }, if writable { 1 } else { 0 }, total_b, free_b, now
                ],
            );
        }

        let mut stmt = match conn.prepare(
            "SELECT id, label, path, fs_type, role, priority, min_free_mb, max_file_size, enabled, online, writable, total_bytes, free_bytes, last_seen_at \
             FROM storage_volumes ORDER BY priority ASC, id ASC",
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let out: Vec<Value> = stmt.query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "label": r.get::<_, String>(1)?,
                "path": r.get::<_, String>(2)?,
                "fs_type": r.get::<_, String>(3)?,
                "role": r.get::<_, String>(4)?,
                "priority": r.get::<_, i64>(5)?,
                "min_free_mb": r.get::<_, i64>(6)?,
                "max_file_size": r.get::<_, i64>(7)?,
                "enabled": r.get::<_, i64>(8)?,
                "online": r.get::<_, i64>(9)?,
                "writable": r.get::<_, i64>(10)?,
                "total_bytes": r.get::<_, i64>(11)?,
                "free_bytes": r.get::<_, i64>(12)?,
                "last_seen_at": r.get::<_, i64>(13)?,
            }))
        })
        .map(|it| it.filter_map(Result::ok).collect())
        .unwrap_or_default();
        *self.vol_cache.write() = Some((Instant::now(), out.clone()));
        out
    }

    pub fn get_volume(&self, volume_id: &str) -> Option<Value> {
        let conn = self.db.read();
        conn.query_row(
            "SELECT id, label, path, fs_type, role, priority, min_free_mb, max_file_size, enabled, online, writable, total_bytes, free_bytes, last_seen_at \
             FROM storage_volumes WHERE id = ?",
            params![volume_id],
            |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "label": r.get::<_, String>(1)?,
                    "path": r.get::<_, String>(2)?,
                    "online": r.get::<_, i64>(9)?,
                    "writable": r.get::<_, i64>(10)?,
                    "free_bytes": r.get::<_, i64>(12)?,
                }))
            },
        )
        .optional()
        .unwrap_or(None)
    }

    pub fn select_volume(&self, size_bytes: i64, preferred: Option<&str>, vpath: &str) -> Result<Value, String> {
        let volumes = self.volumes_cached();
        let mut candidates: Vec<Value> = volumes
            .into_iter()
            .filter(|v| {
                v["enabled"].as_i64().unwrap_or(0) == 1
                    && v["online"].as_i64().unwrap_or(0) == 1
                    && v["writable"].as_i64().unwrap_or(0) == 1
                    && (v["free_bytes"].as_i64().unwrap_or(0) - size_bytes
                        >= v["min_free_mb"].as_i64().unwrap_or(512) * 1024 * 1024)
                    && {
                        let mf = v["max_file_size"].as_i64().unwrap_or(0);
                        mf == 0 || size_bytes <= mf
                    }
            })
            .collect();

        if let Some(pref) = preferred {
            if !pref.is_empty() && pref != "auto" {
                if let Some(found) = candidates.into_iter().find(|c| c["id"].as_str() == Some(pref)) {
                    return Ok(found);
                }
                return Err(format!("Requested storage volume '{pref}' is unavailable or has insufficient space"));
            }
        }
        if candidates.is_empty() {
            return Err("No online storage volume has sufficient free space or supports this file size".into());
        }

        if size_bytes >= 50 * 1024 * 1024 || vpath.starts_with("/Backups") || vpath.starts_with("/CCTV") {
            candidates.sort_by(|a, b| {
                b["free_bytes"].as_i64().cmp(&a["free_bytes"].as_i64())
                    .then_with(|| a["priority"].as_i64().cmp(&b["priority"].as_i64()))
            });
        } else {
            candidates.sort_by(|a, b| {
                a["priority"].as_i64().cmp(&b["priority"].as_i64())
                    .then_with(|| b["free_bytes"].as_i64().cmp(&a["free_bytes"].as_i64()))
            });
        }
        Ok(candidates.remove(0))
    }

    pub fn resolve_physical_path(&self, volume_id: &str, rel_path: &str) -> Result<PathBuf, String> {
        let vol = self
            .get_volume(volume_id)
            .ok_or_else(|| format!("Unknown storage volume: {volume_id}"))?;
        if vol["online"].as_i64().unwrap_or(0) != 1 {
            let lbl = vol["label"].as_str().unwrap_or(volume_id);
            return Err(format!("Storage volume '{lbl}' is currently disconnected/offline"));
        }
        safe_join_root(Path::new(vol["path"].as_str().unwrap_or("")), rel_path)
    }

    pub fn ensure_dir(&self, virtual_dir: &str, volume_id: &str) -> Result<Value, String> {
        let vpath = normalize_virtual_path(virtual_dir)?;
        if vpath == "/" {
            return Ok(json!({ "virtual_path": "/", "is_dir": 1 }));
        }
        let parts: Vec<&str> = vpath.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();
        let mut cur = String::new();
        let mut last_rec = json!({ "virtual_path": vpath, "is_dir": 1 });

        for part in parts {
            let parent = if cur.is_empty() { "/".to_string() } else { cur.clone() };
            cur = format!("{cur}/{part}");

            let existing = {
                let conn = self.db.read();
                conn.query_row(
                    &format!("SELECT {FILE_COLS} FROM files WHERE virtual_path = ?"),
                    params![cur],
                    file_row_to_json,
                )
                .optional()
                .unwrap_or(None)
            };

            if let Some(rec) = existing {
                if rec["is_dir"].as_i64().unwrap_or(0) != 1 {
                    return Err(format!("Path conflict: '{cur}' is a file"));
                }
                last_rec = rec;
                continue;
            }

            let pref = if volume_id == "auto" { None } else { Some(volume_id) };
            let vol = self.select_volume(0, pref, &cur)?;
            let rel = cur.trim_start_matches('/');
            let phys = safe_join_root(Path::new(vol["path"].as_str().unwrap_or("")), rel)?;
            fs::create_dir_all(&phys).map_err(|e| format!("mkdir failed: {e}"))?;
            let fid = Uuid::new_v4().simple().to_string();
            let now = now_ts();
            let vid = vol["id"].as_str().unwrap_or("").to_string();
            let conn = self.db.lock();
            let _ = conn.execute(
                "INSERT OR IGNORE INTO files (id, virtual_path, parent_path, name, is_dir, volume_id, rel_path, size_bytes, mime_type, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, 1, ?, ?, 0, 'inode/directory', ?, ?)",
                params![fid, cur, parent, part, vid, rel, now, now],
            );
            last_rec = conn
                .query_row(
                    &format!("SELECT {FILE_COLS} FROM files WHERE virtual_path = ?"),
                    params![cur],
                    file_row_to_json,
                )
                .unwrap_or(last_rec);
        }
        Ok(last_rec)
    }

    /// Create many directories (and all missing parent directories) in ONE SQLite transaction.
    pub fn ensure_dirs_batch(&self, paths: &[String], volume_id: &str) -> Result<Value, String> {
        let mut needed: BTreeSet<String> = BTreeSet::new();
        for raw in paths {
            let norm = normalize_virtual_path(raw)?;
            if norm == "/" {
                continue;
            }
            let mut cur = String::new();
            for part in norm.trim_matches('/').split('/').filter(|s| !s.is_empty()) {
                cur = format!("{cur}/{part}");
                needed.insert(cur.clone());
            }
        }
        if needed.is_empty() {
            return Ok(json!({ "created": 0, "existing": 0 }));
        }

        // Preload existing rows in a single read query (handles conflicts & skips already-indexed dirs)
        let existing_map: HashMap<String, i64> = {
            let conn = self.db.read();
            let mut map = HashMap::with_capacity(needed.len());
            if let Ok(mut stmt) = conn.prepare("SELECT is_dir FROM files WHERE virtual_path = ?") {
                for p in &needed {
                    if let Ok(is_dir) = stmt.query_row(params![p], |r| r.get::<_, i64>(0)) {
                        map.insert(p.clone(), is_dir);
                    }
                }
            }
            map
        };

        let mut to_create: Vec<String> = Vec::new();
        let mut existing_cnt = 0usize;
        for p in &needed {
            match existing_map.get(p) {
                Some(1) => existing_cnt += 1,
                Some(_) => return Err(format!("Path conflict: '{p}' is a file")),
                None => to_create.push(p.clone()),
            }
        }
        if to_create.is_empty() {
            return Ok(json!({ "created": 0, "existing": existing_cnt }));
        }

        // Sort shallowest-first
        to_create.sort_by_key(|p| (p.matches('/').count(), p.clone()));
        let pref = if volume_id == "auto" { None } else { Some(volume_id) };
        let vol_cache_local = self.volumes_cached();
        let pick_vol = |vp: &str| -> Result<(String, String), String> {
            let mut candidates: Vec<&Value> = vol_cache_local
                .iter()
                .filter(|v| {
                    v["enabled"].as_i64().unwrap_or(0) == 1
                        && v["online"].as_i64().unwrap_or(0) == 1
                        && v["writable"].as_i64().unwrap_or(0) == 1
                        && v["free_bytes"].as_i64().unwrap_or(0) >= v["min_free_mb"].as_i64().unwrap_or(512) * 1024 * 1024
                })
                .collect();
            if let Some(pf) = pref.filter(|s| !s.is_empty()) {
                if let Some(found) = candidates.into_iter().find(|c| c["id"].as_str() == Some(pf)) {
                    return Ok((found["id"].as_str().unwrap_or("").into(), found["path"].as_str().unwrap_or("").into()));
                }
                return Err(format!("Requested storage volume '{pf}' is unavailable"));
            }
            if candidates.is_empty() {
                return Err("No online writable storage volume available".into());
            }
            if vp.starts_with("/Backups") || vp.starts_with("/CCTV") {
                candidates.sort_by(|a, b| b["free_bytes"].as_i64().cmp(&a["free_bytes"].as_i64()));
            } else {
                candidates.sort_by(|a, b| a["priority"].as_i64().cmp(&b["priority"].as_i64()).then_with(|| b["free_bytes"].as_i64().cmp(&a["free_bytes"].as_i64())));
            }
            Ok((candidates[0]["id"].as_str().unwrap_or("").into(), candidates[0]["path"].as_str().unwrap_or("").into()))
        };

        let mut prepared: Vec<(String, String, String, String, String, String)> = Vec::with_capacity(to_create.len());
        for vp in to_create {
            let (vid, root_p) = pick_vol(&vp)?;
            let rel = vp.trim_start_matches('/').to_string();
            let phys = safe_join_root(Path::new(&root_p), &rel)?;
            fs::create_dir_all(&phys).map_err(|e| format!("mkdir failed for '{vp}': {e}"))?;
            let parent = vp.rsplit_once('/').map(|(p, _)| if p.is_empty() { "/" } else { p }).unwrap_or("/").to_string();
            let name = vp.rsplit('/').next().unwrap_or("").to_string();
            prepared.push((Uuid::new_v4().simple().to_string(), vp, parent, name, vid, rel));
        }

        let now = now_ts();
        let mut created = 0usize;
        {
            let mut conn = self.db.lock();
            let tx = conn.transaction().map_err(|e| e.to_string())?;
            {
                let mut ins = tx.prepare_cached(
                    "INSERT OR IGNORE INTO files (id, virtual_path, parent_path, name, is_dir, volume_id, rel_path, size_bytes, mime_type, created_at, updated_at) \
                     VALUES (?, ?, ?, ?, 1, ?, ?, 0, 'inode/directory', ?, ?)",
                ).map_err(|e| e.to_string())?;
                for (fid, vp, parent, name, vid, rel) in &prepared {
                    if ins.execute(params![fid, vp, parent, name, vid, rel, now, now]).unwrap_or(0) > 0 {
                        created += 1;
                    }
                }
            }
            tx.commit().map_err(|e| e.to_string())?;
        }
        Ok(json!({ "created": created, "existing": existing_cnt }))
    }

    /// Ultra-fast folder sync diff: checks thousands of relative paths against SQLite's B-Tree
    /// index (single range scan) + optional parallel disk existence check.
    /// Statuses: "missing" | "exists" | "changed" | "forbidden".
    pub fn check_existing_files(
        &self,
        base_path: &str,
        entries: &[CheckFileEntry],
        user_id: i64,
        is_admin: bool,
        verify_disk: bool,
    ) -> Result<Value, String> {
        let t0 = Instant::now();
        let base = normalize_virtual_path(base_path)?;
        if entries.is_empty() {
            return Ok(json!({
                "base_path": base,
                "total": 0,
                "missing_count": 0,
                "exists_count": 0,
                "changed_count": 0,
                "forbidden_count": 0,
                "skip_bytes": 0,
                "upload_bytes": 0,
                "missing_indices": [],
                "changed_indices": [],
                "forbidden_indices": [],
                "duration_ms": t0.elapsed().as_millis() as u64,
            }));
        }

        // Cache online volume roots for fast disk verification without locking DB
        let vols: HashMap<String, (bool, PathBuf)> = self
            .volumes_cached()
            .into_iter()
            .filter_map(|v| {
                let id = v["id"].as_str()?.to_string();
                let online = v["online"].as_i64().unwrap_or(0) == 1;
                let path = PathBuf::from(v["path"].as_str().unwrap_or(""));
                Some((id, (online, path)))
            })
            .collect();

        // Single B-Tree range scan on virtual_path via read-only connection
        struct DbRow {
            id: String,
            volume_id: String,
            rel_path: String,
            size_bytes: i64,
            owner_id: Option<i64>,
            visibility: String,
            blake3: Option<String>,
        }
        let (existing, user_perms): (HashMap<String, DbRow>, HashMap<String, String>) = {
            let conn = self.db.read();
            let mut map = HashMap::new();
            let load_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<(String, DbRow)> {
                Ok((
                    r.get::<_, String>(0)?,
                    DbRow {
                        id: r.get(1)?,
                        volume_id: r.get(2)?,
                        rel_path: r.get(3)?,
                        size_bytes: r.get(4)?,
                        owner_id: r.get(5).unwrap_or(None),
                        visibility: r.get::<_, String>(6).unwrap_or_else(|_| "shared".into()),
                        blake3: r.get(7).unwrap_or(None),
                    },
                ))
            };
            if base == "/" {
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT virtual_path, id, volume_id, rel_path, size_bytes, owner_id, visibility, blake3 \
                     FROM files WHERE is_dir = 0 AND is_trashed = 0",
                ) {
                    if let Ok(rows) = stmt.query_map([], load_row) {
                        for (vp, row) in rows.flatten() {
                            map.insert(vp, row);
                        }
                    }
                }
            } else {
                // ASCII '/' (47) + 1 = '0' (48) -> exact B-Tree prefix range scan!
                let lo = format!("{base}/");
                let hi = format!("{base}0");
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT virtual_path, id, volume_id, rel_path, size_bytes, owner_id, visibility, blake3 \
                     FROM files WHERE virtual_path >= ? AND virtual_path < ? AND is_dir = 0 AND is_trashed = 0",
                ) {
                    if let Ok(rows) = stmt.query_map(params![lo, hi], load_row) {
                        for (vp, row) in rows.flatten() {
                            map.insert(vp, row);
                        }
                    }
                }
            }
            let mut perms = HashMap::new();
            if !is_admin && !map.is_empty() {
                if let Ok(mut stmt) = conn.prepare("SELECT file_id, level FROM file_permissions WHERE user_id = ?") {
                    if let Ok(rows) = stmt.query_map(params![user_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                        for (fid, lvl) in rows.flatten() {
                            perms.insert(fid, lvl);
                        }
                    }
                }
            }
            (map, perms)
        };

        let can_write_row = |row: &DbRow| -> bool {
            if is_admin || row.owner_id == Some(user_id) {
                return true;
            }
            if let Some(lvl) = user_perms.get(&row.id) {
                return matches!(lvl.as_str(), "write" | "admin");
            }
            row.visibility == "shared"
        };

        // Classify entries; collect online size-matched candidates for parallel disk verification
        let mut statuses: Vec<u8> = vec![0; entries.len()]; // 0=missing, 1=exists, 2=changed, 3=forbidden
        let mut disk_checks: Vec<(usize, PathBuf, i64)> = Vec::new();
        let base_trim = base.trim_end_matches('/');

        for (i, entry) in entries.iter().enumerate() {
            let candidate = format!("{}/{}", base_trim, entry.rel_path.replace('\\', "/").trim_start_matches('/'));
            let Ok(vp) = normalize_virtual_path(&candidate) else {
                statuses[i] = 3;
                continue;
            };
            let Some(row) = existing.get(&vp) else {
                statuses[i] = 0; // missing
                continue;
            };
            if !can_write_row(row) {
                statuses[i] = 3; // forbidden (do not leak metadata)
                continue;
            }
            if let (Some(in_b3), Some(db_b3)) = (entry.blake3.as_deref().filter(|s| !s.is_empty()), row.blake3.as_deref().filter(|s| !s.is_empty())) {
                if !in_b3.eq_ignore_ascii_case(db_b3) {
                    statuses[i] = 2; // changed content
                    continue;
                }
            } else if row.size_bytes != entry.size {
                statuses[i] = 2; // changed size
                continue;
            }
            if verify_disk {
                if let Some((online, root)) = vols.get(&row.volume_id) {
                    if *online {
                        if let Ok(phys) = safe_join_root(root, &row.rel_path) {
                            disk_checks.push((i, phys, entry.size));
                            continue;
                        }
                    }
                }
            }
            statuses[i] = 1; // exists (volume offline or skip disk check)
        }

        if !disk_checks.is_empty() {
            let check_one = |item: &(usize, PathBuf, i64)| -> (usize, u8) {
                let (idx, ref phys, expected_sz) = *item;
                match fs::metadata(phys) {
                    Ok(m) if m.is_file() && m.len() as i64 == expected_sz => (idx, 1), // exists
                    Ok(m) if m.is_file() => (idx, 2), // changed on disk
                    _ => (idx, 0), // missing on disk -> re-upload!
                }
            };
            if disk_checks.len() > 32 {
                let n_threads = std::thread::available_parallelism()
                    .map(|n| n.get().clamp(2, 4))
                    .unwrap_or(2);
                let chunk_sz = (disk_checks.len() + n_threads - 1) / n_threads;
                let results: Vec<(usize, u8)> = std::thread::scope(|s| {
                    let handles: Vec<_> = disk_checks
                        .chunks(chunk_sz)
                        .map(|chunk| s.spawn(move || chunk.iter().map(check_one).collect::<Vec<_>>()))
                        .collect();
                    handles
                        .into_iter()
                        .flat_map(|h| h.join().unwrap_or_default())
                        .collect()
                });
                for (idx, st) in results {
                    statuses[idx] = st;
                }
            } else {
                for item in &disk_checks {
                    let (idx, st) = check_one(item);
                    statuses[idx] = st;
                }
            }
        }

        let mut missing_indices = Vec::new();
        let mut changed_indices = Vec::new();
        let mut forbidden_indices = Vec::new();
        let mut exists_count = 0usize;
        let mut skip_bytes = 0i64;
        let mut upload_bytes = 0i64;

        for (i, &st) in statuses.iter().enumerate() {
            let sz = entries[i].size.max(0);
            match st {
                1 => {
                    exists_count += 1;
                    skip_bytes += sz;
                }
                2 => {
                    changed_indices.push(i);
                    upload_bytes += sz;
                }
                3 => {
                    forbidden_indices.push(i);
                    skip_bytes += sz;
                }
                _ => {
                    missing_indices.push(i);
                    upload_bytes += sz;
                }
            }
        }

        Ok(json!({
            "base_path": base,
            "total": entries.len(),
            "missing_count": missing_indices.len(),
            "exists_count": exists_count,
            "changed_count": changed_indices.len(),
            "forbidden_count": forbidden_indices.len(),
            "skip_bytes": skip_bytes,
            "upload_bytes": upload_bytes,
            "missing_indices": missing_indices,
            "changed_indices": changed_indices,
            "forbidden_indices": forbidden_indices,
            "duration_ms": t0.elapsed().as_millis() as u64,
        }))
    }

    pub fn list_dir(&self, parent_vpath: &str, include_trashed: bool, search: Option<&str>, favorites_only: bool) -> Result<Vec<Value>, String> {
        let vols: HashMap<String, Value> = self
            .volumes_cached()
            .into_iter()
            .filter_map(|v| {
                let id = v["id"].as_str().map(|s| s.to_string())?;
                Some((id, v))
            })
            .collect();
        let parent = normalize_virtual_path(parent_vpath)?;
        let trashed_i = if include_trashed { 1 } else { 0 };
        let conn = self.db.read();

        let (sql, q_opt): (String, Option<String>) = if let Some(s) = search.filter(|x| !x.is_empty()) {
            (
                format!("SELECT {FILE_COLS} FROM files WHERE is_trashed = ? AND (name LIKE ? OR virtual_path LIKE ?) ORDER BY is_dir DESC, updated_at DESC LIMIT 2000"),
                Some(format!("%{s}%")),
            )
        } else if favorites_only {
            (
                format!("SELECT {FILE_COLS} FROM files WHERE is_trashed = ? AND is_favorite = 1 ORDER BY is_dir DESC, updated_at DESC LIMIT 2000"),
                None,
            )
        } else if !include_trashed {
            (
                format!("SELECT {FILE_COLS} FROM files WHERE is_trashed = ? AND parent_path = ? ORDER BY is_dir DESC, updated_at DESC LIMIT 2000"),
                Some(parent),
            )
        } else {
            (
                format!("SELECT {FILE_COLS} FROM files WHERE is_trashed = ? ORDER BY is_dir DESC, updated_at DESC LIMIT 2000"),
                None,
            )
        };

        let mut rows: Vec<Value> = if let Some(raw_q) = search.filter(|x| !x.is_empty()) {
            let trimmed = raw_q.trim();
            let like_any = format!("%{trimmed}%");
            let like_prefix = format!("{trimmed}%");
            // Sub-millisecond hybrid search: FTS5 prefix match + substring fallback,
            // with prefix name matches ranked FIRST so results appear immediately while typing.
            let fts_tokens: Vec<String> = trimmed
                .split_whitespace()
                .filter_map(|t| {
                    let clean: String = t.chars().filter(|c| c.is_alphanumeric()).collect();
                    if clean.is_empty() { None } else { Some(format!("\"{clean}\"*")) }
                })
                .collect();
            let mut found: Vec<Value> = Vec::new();
            let mut seen_ids: HashSet<String> = HashSet::new();

            if !fts_tokens.is_empty() {
                let match_expr = fts_tokens.join(" AND ");
                if let Ok(mut fts_stmt) = conn.prepare(&format!(
                    "SELECT f.id, f.virtual_path, f.parent_path, f.name, f.is_dir, f.volume_id, f.rel_path, f.size_bytes, f.mime_type, f.sha256, f.is_favorite, f.is_trashed, f.trashed_at, f.replicated_to, f.created_at, f.updated_at, f.owner_id, f.visibility, f.version_num, f.blake3 \
                     FROM search_fts s JOIN files f ON f.id = s.entity_id \
                     WHERE s.entity_type = 'file' AND s.search_fts MATCH ? AND f.is_trashed = ? \
                     ORDER BY (CASE WHEN lower(f.name) LIKE lower(?) THEN 0 WHEN lower(f.name) LIKE lower(?) THEN 1 ELSE 2 END), f.is_dir DESC, f.updated_at DESC \
                     LIMIT 200"
                )) {
                    if let Ok(iter) = fts_stmt.query_map(params![match_expr, trashed_i, like_prefix, like_any], file_row_to_json) {
                        for row in iter.flatten() {
                            if let Some(id) = row["id"].as_str() {
                                if seen_ids.insert(id.to_string()) {
                                    found.push(row);
                                }
                            }
                        }
                    }
                }
            }
            // Substring fallback handles punctuation, extensions (.pdf), mid-word hits
            if found.len() < 100 {
                if let Ok(mut sub_stmt) = conn.prepare(&format!(
                    "SELECT {FILE_COLS} FROM files WHERE is_trashed = ? AND (lower(name) LIKE lower(?) OR lower(virtual_path) LIKE lower(?)) \
                     ORDER BY (CASE WHEN lower(name) LIKE lower(?) THEN 0 WHEN lower(name) LIKE lower(?) THEN 1 ELSE 2 END), is_dir DESC, updated_at DESC \
                     LIMIT 200"
                )) {
                    if let Ok(iter) = sub_stmt.query_map(params![trashed_i, like_any, like_any, like_prefix, like_any], file_row_to_json) {
                        for row in iter.flatten() {
                            if let Some(id) = row["id"].as_str() {
                                if seen_ids.insert(id.to_string()) {
                                    found.push(row);
                                }
                            }
                        }
                    }
                }
            }
            found
        } else {
            let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
            let iter = if let Some(p) = q_opt {
                stmt.query_map(params![trashed_i, p], file_row_to_json)
            } else {
                stmt.query_map(params![trashed_i], file_row_to_json)
            }
            .map_err(|e| e.to_string())?;
            iter.filter_map(Result::ok).collect()
        };

        for item in &mut rows {
            let vid = item["volume_id"].as_str().unwrap_or("").to_string();
            let v = vols.get(&vid);
            let online = v.map(|x| x["online"].as_i64().unwrap_or(0) == 1).unwrap_or(false);
            let lbl = v.and_then(|x| x["label"].as_str()).unwrap_or(&vid).to_string();
            if let Some(m) = item.as_object_mut() {
                m.insert("volume_online".into(), json!(online));
                m.insert("volume_label".into(), json!(lbl));
            }
        }
        Ok(rows)
    }

    pub fn list_recent(&self, limit: i64) -> Vec<Value> {
        let vols: HashMap<String, Value> = self
            .volumes_cached()
            .into_iter()
            .filter_map(|v| {
                let id = v["id"].as_str().map(|s| s.to_string())?;
                Some((id, v))
            })
            .collect();
        let conn = self.db.read();
        let mut stmt = match conn.prepare(
            &format!("SELECT {FILE_COLS} FROM files WHERE is_dir = 0 AND is_trashed = 0 ORDER BY updated_at DESC LIMIT ?"),
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let mut out: Vec<Value> = stmt
            .query_map(params![limit], file_row_to_json)
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default();
        for item in &mut out {
            let vid = item["volume_id"].as_str().unwrap_or("").to_string();
            let online = vols.get(&vid).map(|x| x["online"].as_i64().unwrap_or(0) == 1).unwrap_or(false);
            if let Some(m) = item.as_object_mut() {
                m.insert("volume_online".into(), json!(online));
            }
        }
        out
    }

    fn should_replicate(&self, vpath: &str) -> bool {
        if !self.cfg.storage.replicate_critical {
            return false;
        }
        self.cfg
            .storage
            .critical_folders
            .iter()
            .any(|f| vpath.starts_with(&format!("/{}/", f.trim_matches('/'))))
    }

    fn replicate_file(&self, src_phys: &Path, rel: &str, primary_vid: &str, size_bytes: i64) -> Option<String> {
        for v in self.volumes_cached() {
            let vid = v["id"].as_str().unwrap_or("");
            if vid == primary_vid || v["online"].as_i64().unwrap_or(0) != 1 || v["writable"].as_i64().unwrap_or(0) != 1 {
                continue;
            }
            if v["free_bytes"].as_i64().unwrap_or(0) - size_bytes < v["min_free_mb"].as_i64().unwrap_or(512) * 1024 * 1024 {
                continue;
            }
            let mf = v["max_file_size"].as_i64().unwrap_or(0);
            if mf > 0 && size_bytes > mf {
                continue;
            }
            if let Ok(dst) = safe_join_root(Path::new(v["path"].as_str().unwrap_or("")), &format!("_replicas/{rel}")) {
                if let Some(parent) = dst.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if fs::copy(src_phys, &dst).is_ok() {
                    return Some(vid.to_string());
                }
            }
        }
        None
    }

    #[cfg(test)]
    pub fn save_uploaded_stream(
        &self,
        virtual_dest_dir: &str,
        filename: &str,
        src_path: &Path,
        volume_id: &str,
        expected_sha256: Option<&str>,
    ) -> Result<Value, String> {
        self.finalize_staged_file(
            virtual_dest_dir,
            filename,
            src_path,
            volume_id,
            None,
            "shared",
            expected_sha256,
            false,
        )
    }

    /// Finalize an uploaded/staged file into its destination path.
    /// When `fast_async_post` is true and no `expected_sha256` was provided, skips synchronous
    /// full-file SHA-256 re-read and critical-folder replication so HTTP 200 returns in <20ms
    /// (background worker fills `sha256` and runs replication immediately afterward).
    #[allow(clippy::too_many_arguments)]
    pub fn finalize_staged_file(
        &self,
        virtual_dest_dir: &str,
        filename: &str,
        src_path: &Path,
        volume_id: &str,
        owner_id: Option<i64>,
        visibility: &str,
        expected_sha256: Option<&str>,
        fast_async_post: bool,
    ) -> Result<Value, String> {
        let clean_name = Path::new(filename)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if clean_name.is_empty() || clean_name == "." || clean_name == ".." {
            return Err("Invalid filename".into());
        }
        let parent_vpath = normalize_virtual_path(virtual_dest_dir)?;
        self.ensure_dir(&parent_vpath, "auto")?;
        let target_vpath = normalize_virtual_path(&format!("{}/{}", parent_vpath.trim_end_matches('/'), clean_name))?;
        let size_bytes = fs::metadata(src_path).map_err(|e| format!("stat failed: {e}"))?.len() as i64;
        let vis = if visibility == "private" { "private" } else { "shared" };

        let actual_sha: Option<String> = if expected_sha256.is_some_and(|s| !s.is_empty()) || !fast_async_post {
            let h = compute_sha256(src_path)?;
            if let Some(exp) = expected_sha256.filter(|s| !s.is_empty()) {
                if !h.eq_ignore_ascii_case(exp) {
                    return Err("Checksum mismatch: upload corrupted".into());
                }
            }
            Some(h)
        } else {
            None
        };

        let pref = if volume_id == "auto" { None } else { Some(volume_id) };
        let vol = self.select_volume(size_bytes, pref, &target_vpath)?;
        let vid = vol["id"].as_str().unwrap_or("").to_string();
        let rel = target_vpath.trim_start_matches('/');
        let phys = safe_join_root(Path::new(vol["path"].as_str().unwrap_or("")), rel)?;
        if let Some(parent) = phys.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
        }

        let now = now_ts();
        // Look up existing record & archive its physical file BEFORE overwriting `phys`
        // (CRITICAL: never hold self.db.lock() during fs::copy or zstd compression!)
        type ExistingFileRow = (String, String, String, i64, Option<String>, i64, String);
        let existing: Option<ExistingFileRow> = self
            .db
            .lock()
            .query_row(
                "SELECT id, volume_id, rel_path, size_bytes, sha256, version_num, COALESCE(visibility,'shared') FROM files WHERE virtual_path = ?",
                params![target_vpath],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .optional()
            .unwrap_or(None);

        let should_archive = match (&existing, &actual_sha) {
            (Some((_, _, _, old_size, old_sha, _, _)), Some(new_sha)) => {
                *old_size > 0 && old_sha.as_deref() != Some(new_sha.as_str())
            }
            (Some((_, _, _, old_size, _, _, _)), None) => *old_size > 0,
            _ => false,
        };

        type ArchivedVersionRow = (String, i64, String, String, i64, Option<String>, i64);
        let mut archived_ver: Option<ArchivedVersionRow> = None;
        if let Some((ref id, ref old_vid, ref old_rel, old_size, ref old_sha, old_ver, _)) = existing {
            if should_archive {
                let old_vol_opt: Option<String> = self
                    .db
                    .read()
                    .query_row("SELECT path FROM storage_volumes WHERE id = ? AND online = 1", params![old_vid], |r| r.get(0))
                    .optional()
                    .unwrap_or(None);
                if let Some(old_vol) = old_vol_opt {
                    let compress_it = is_compressible_name(&clean_name) && old_size <= 8 * 1024 * 1024;
                    let ver_rel = if compress_it {
                        format!("_versions/{id}/v{old_ver}.zst")
                    } else {
                        format!("_versions/{id}/v{old_ver}")
                    };
                    if let (Ok(old_p), Ok(ver_p)) = (safe_join_root(Path::new(&old_vol), old_rel), safe_join_root(Path::new(&old_vol), &ver_rel)) {
                        if let Some(vp) = ver_p.parent() {
                            let _ = fs::create_dir_all(vp);
                        }
                        if old_p.is_file() {
                            let saved_ok = if compress_it {
                                fs::read(&old_p)
                                    .ok()
                                    .and_then(|raw| zstd::bulk::compress(&raw, 3).ok())
                                    .map(|z| fs::write(&ver_p, z).is_ok())
                                    .unwrap_or(false)
                            } else {
                                fs::copy(&old_p, &ver_p).is_ok()
                            };
                            if saved_ok {
                                let ver_sz = fs::metadata(&ver_p).map(|m| m.len() as i64).unwrap_or(old_size);
                                archived_ver = Some((id.clone(), old_ver, old_vid.clone(), ver_rel, ver_sz, old_sha.clone(), if compress_it { 1 } else { 0 }));
                            }
                        }
                    }
                }
            }
        }
        if let Some((id, old_ver, old_vid, ver_rel, ver_sz, old_sha, is_zst)) = archived_ver {
            let excess_paths: Vec<(String, String, String)> = {
                let conn = self.db.lock();
                let _ = conn.execute(
                    "INSERT INTO file_versions (id, file_id, version_num, volume_id, rel_path, size_bytes, sha256, created_by, created_at, compressed) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    params![Uuid::new_v4().simple().to_string(), id, old_ver, old_vid, ver_rel, ver_sz, old_sha, owner_id, now, is_zst],
                );
                // Keep latest 5 versions to preserve Android SD/internal space
                conn.prepare("SELECT id, volume_id, rel_path FROM file_versions WHERE file_id = ? ORDER BY version_num DESC LIMIT -1 OFFSET 5")
                    .and_then(|mut st| {
                        let rs = st.query_map(params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                        Ok(rs.filter_map(Result::ok).collect())
                    })
                    .unwrap_or_default()
            };
            for (ev_id, ev_vid, ev_rel) in excess_paths {
                let ev_root: Option<String> = self
                    .db
                    .read()
                    .query_row("SELECT path FROM storage_volumes WHERE id = ?", params![ev_vid], |r| r.get(0))
                    .optional()
                    .unwrap_or(None);
                if let Some(root) = ev_root {
                    if let Ok(ep) = safe_join_root(Path::new(&root), &ev_rel) {
                        let _ = fs::remove_file(ep);
                    }
                }
                let _ = self.db.lock().execute("DELETE FROM file_versions WHERE id = ?", params![ev_id]);
            }
        }

        // O(1) instant atomic rename when staged on the same volume! Falls back to copy if cross-device.
        if fs::rename(src_path, &phys).is_err() {
            fs::copy(src_path, &phys).map_err(|e| format!("move failed: {e}"))?;
            let _ = fs::remove_file(src_path);
        }

        let mime = guess_mime(&clean_name);
        let replicated_to = if !fast_async_post && self.should_replicate(&target_vpath) {
            self.replicate_file(&phys, rel, &vid, size_bytes)
        } else {
            None
        };

        let conn = self.db.lock();
        let fid = if let Some((id, _, _, _, _, old_ver, existing_vis)) = existing {
            let next_ver = if should_archive { old_ver + 1 } else { old_ver };
            // Preserve existing private visibility unless explicitly set private
            let keep_vis = if existing_vis == "private" { "private" } else { vis };
            let _ = conn.execute(
                "UPDATE files SET volume_id=?, rel_path=?, size_bytes=?, mime_type=?, sha256=?, is_trashed=0, trashed_at=NULL, replicated_to=?, owner_id=COALESCE(?, owner_id), visibility=?, version_num=?, updated_at=? WHERE id=?",
                params![vid, rel, size_bytes, mime, actual_sha, replicated_to, owner_id, keep_vis, next_ver, now, id],
            );
            let _ = conn.execute("DELETE FROM search_fts WHERE entity_type='file' AND entity_id=?", params![id]);
            let _ = conn.execute("INSERT INTO search_fts (entity_type, entity_id, title, subtitle) VALUES ('file', ?, ?, ?)", params![id, clean_name, target_vpath]);
            id
        } else {
            let id = Uuid::new_v4().simple().to_string();
            let _ = conn.execute(
                "INSERT INTO files (id, virtual_path, parent_path, name, is_dir, volume_id, rel_path, size_bytes, mime_type, sha256, replicated_to, owner_id, visibility, version_num, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
                params![id, target_vpath, parent_vpath, clean_name, vid, rel, size_bytes, mime, actual_sha, replicated_to, owner_id, vis, now, now],
            );
            let _ = conn.execute("INSERT INTO search_fts (entity_type, entity_id, title, subtitle) VALUES ('file', ?, ?, ?)", params![id, clean_name, target_vpath]);
            id
        };
        conn.query_row(
            &format!("SELECT {FILE_COLS} FROM files WHERE id = ?"),
            params![fid],
            file_row_to_json,
        )
        .map_err(|e| e.to_string())
    }

    /// Background helper: computes SHA-256 and replicates critical-folder files after fast upload ACK.
    pub fn post_process_file(&self, file_id: &str) -> Result<Option<String>, String> {
        let rec = self.get_file(file_id).ok_or("File not found")?;
        let vid = rec["volume_id"].as_str().unwrap_or("").to_string();
        let rel = rec["rel_path"].as_str().unwrap_or("").to_string();
        let vpath = rec["virtual_path"].as_str().unwrap_or("").to_string();
        let sz = rec["size_bytes"].as_i64().unwrap_or(0);
        let phys = self.resolve_physical_path(&vid, &rel)?;
        if !phys.is_file() {
            return Err("File missing on disk".into());
        }
        let need_sha = rec["sha256"].as_str().is_none_or(|s| s.is_empty());
        let need_b3 = rec["blake3"].as_str().is_none_or(|s| s.is_empty());
        let sha = if need_sha && need_b3 {
            // Single-pass dual hash: reads file from disk ONCE instead of TWICE.
            let (s_hex, b_hex) = compute_sha256_and_blake3(&phys)?;
            let _ = self.db.lock().execute(
                "UPDATE files SET sha256=?, blake3=? WHERE id=?",
                params![s_hex, b_hex, file_id],
            );
            Some(s_hex)
        } else if need_sha {
            let h = compute_sha256(&phys)?;
            let _ = self.db.lock().execute("UPDATE files SET sha256=? WHERE id=?", params![h, file_id]);
            Some(h)
        } else {
            if need_b3 {
                if let Ok(b3) = compute_blake3(&phys) {
                    let _ = self.db.lock().execute("UPDATE files SET blake3=? WHERE id=?", params![b3, file_id]);
                }
            }
            rec["sha256"].as_str().map(|s| s.to_string())
        };
        if self.should_replicate(&vpath) && rec["replicated_to"].as_str().is_none() {
            if let Some(rep_vid) = self.replicate_file(&phys, &rel, &vid, sz) {
                let _ = self.db.lock().execute("UPDATE files SET replicated_to=? WHERE id=?", params![rep_vid, file_id]);
            }
        }
        Ok(sha)
    }

    /// Safe staging dir on the chosen target volume so finalize is an O(1) atomic rename.
    pub fn staging_dir_for_volume(&self, volume_id: &str, use_target: bool) -> PathBuf {
        if use_target {
            let path_opt: Option<String> = self
                .db
                .lock()
                .query_row("SELECT path FROM storage_volumes WHERE id = ? AND online = 1 AND writable = 1", params![volume_id], |r| r.get(0))
                .optional()
                .unwrap_or(None);
            if let Some(root) = path_opt {
                let p = PathBuf::from(root).join(".alpha_uploads");
                if fs::create_dir_all(&p).is_ok() {
                    return p;
                }
            }
        }
        let _ = fs::create_dir_all(&self.uploads_tmp);
        self.uploads_tmp.clone()
    }

    /// Find an accessible non-trashed file matching SHA-256 (never leaks another user's private file).
    pub fn find_accessible_by_sha256(&self, sha256: &str, user_id: i64, is_admin: bool) -> Option<Value> {
        if sha256.len() != 64 {
            return None;
        }
        let lower = sha256.to_ascii_lowercase();
        let candidates: Vec<String> = self
            .db
            .read()
            .prepare("SELECT id FROM files WHERE lower(sha256) = ? AND is_dir = 0 AND is_trashed = 0 LIMIT 10")
            .and_then(|mut s| {
                let rs = s.query_map(params![lower], |r| r.get(0))?;
                Ok(rs.filter_map(Result::ok).collect())
            })
            .unwrap_or_default();
        for id in candidates {
            if self.can_access(&id, user_id, is_admin, false) {
                return self.get_file(&id);
            }
        }
        None
    }

    pub fn user_used_bytes(&self, user_id: i64) -> i64 {
        let conn = self.db.read();
        let files_b: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(size_bytes), 0) FROM files WHERE owner_id = ? AND is_dir = 0 AND is_trashed = 0",
                params![user_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let pending_b: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(total_size), 0) FROM upload_sessions WHERE user_id = ? AND state = 'uploading' AND expires_at > ?",
                params![user_id, now_ts()],
                |r| r.get(0),
            )
            .unwrap_or(0);
        files_b + pending_b
    }

    pub fn user_quota_bytes(&self, user_id: i64) -> i64 {
        self.db
            .read()
            .query_row("SELECT COALESCE(quota_bytes, 0) FROM users WHERE id = ?", params![user_id], |r| r.get(0))
            .unwrap_or(0)
    }

    pub fn check_user_quota(&self, user_id: i64, is_admin: bool, incoming_bytes: i64) -> Result<(), String> {
        if is_admin {
            return Ok(());
        }
        let quota = self.user_quota_bytes(user_id);
        if quota <= 0 {
            return Ok(());
        }
        let used = self.user_used_bytes(user_id);
        if used + incoming_bytes > quota {
            return Err(format!(
                "Storage quota exceeded ({:.1} / {:.1} GiB used)",
                used as f64 / 1_073_741_824.0,
                quota as f64 / 1_073_741_824.0
            ));
        }
        Ok(())
    }

    /// If `target_vid` is a slower `archive` volume (e.g. microSD), pick a fast `hot` volume
    /// (e.g. internal f2fs at 150 MB/s) when it has room, so uploads finish fast and move asynchronously.
    pub fn hot_stage_volume_for(&self, target_vid: &str, size_bytes: i64) -> Option<String> {
        let vols = self.volumes_cached();
        let target = vols.iter().find(|v| v["id"].as_str() == Some(target_vid))?;
        if target["role"].as_str() != Some("archive") {
            return None;
        }
        for v in &vols {
            let vid = v["id"].as_str().unwrap_or("");
            if vid == target_vid || v["online"].as_i64().unwrap_or(0) != 1 || v["writable"].as_i64().unwrap_or(0) != 1 {
                continue;
            }
            if v["role"].as_str() == Some("hot") {
                let free = v["free_bytes"].as_i64().unwrap_or(0);
                let min_f = v["min_free_mb"].as_i64().unwrap_or(512) * 1024 * 1024;
                if free - size_bytes > min_f {
                    return Some(vid.to_string());
                }
            }
        }
        None
    }

    /// Background move from fast-staged `hot` volume to `archive` volume (e.g. internal -> microSD).
    pub fn move_file_to_volume(&self, file_id: &str, target_vid: &str) -> Result<bool, String> {
        let Some(rec) = self.get_file(file_id) else { return Ok(false); };
        let src_vid = rec["volume_id"].as_str().unwrap_or("").to_string();
        if src_vid == target_vid || rec["is_dir"].as_i64().unwrap_or(0) == 1 {
            return Ok(false);
        }
        let rel = rec["rel_path"].as_str().unwrap_or("").to_string();
        let sz = rec["size_bytes"].as_i64().unwrap_or(0);
        let vols = self.volumes_cached();
        let Some(dst_vol) = vols.iter().find(|v| v["id"].as_str() == Some(target_vid) && v["online"].as_i64() == Some(1) && v["writable"].as_i64() == Some(1)) else {
            return Ok(false);
        };
        let free = dst_vol["free_bytes"].as_i64().unwrap_or(0);
        let min_f = dst_vol["min_free_mb"].as_i64().unwrap_or(512) * 1024 * 1024;
        if free - sz < min_f {
            return Ok(false);
        }
        let src_p = self.resolve_physical_path(&src_vid, &rel)?;
        let dst_p = safe_join_root(Path::new(dst_vol["path"].as_str().unwrap_or("")), &rel)?;
        if !src_p.is_file() {
            return Ok(false);
        }
        if let Some(par) = dst_p.parent() {
            let _ = fs::create_dir_all(par);
        }
        let src_updated = rec["updated_at"].as_i64().unwrap_or(0);
        let tmp_dst = {
            let fname = dst_p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "file".into());
            dst_p.with_file_name(format!(".{fname}.{}.ac_moving", Uuid::new_v4().simple()))
        };
        fs::copy(&src_p, &tmp_dst).map_err(|e| format!("Archive copy failed: {e}"))?;
        let copied_sz = fs::metadata(&tmp_dst).map(|m| m.len() as i64).unwrap_or(-1);
        if copied_sz != sz {
            let _ = fs::remove_file(&tmp_dst);
            return Err("Archive move size mismatch".into());
        }
        // Guard against file modified/trashed/deleted while copy was running
        let changed = self
            .db
            .lock()
            .execute(
                "UPDATE files SET volume_id=? WHERE id=? AND volume_id=? AND updated_at=? AND is_trashed=0",
                params![target_vid, file_id, src_vid, src_updated],
            )
            .unwrap_or(0);
        if changed == 0 {
            let _ = fs::remove_file(&tmp_dst);
            return Ok(false);
        }
        if fs::rename(&tmp_dst, &dst_p).is_err() {
            let _ = self.db.lock().execute("UPDATE files SET volume_id=? WHERE id=?", params![src_vid, file_id]);
            let _ = fs::remove_file(&tmp_dst);
            return Err("Archive rename failed".into());
        }
        let _ = fs::remove_file(&src_p);
        Ok(true)
    }

    pub fn get_file(&self, file_id: &str) -> Option<Value> {
        let conn = self.db.read();
        conn.query_row(
            &format!("SELECT {FILE_COLS} FROM files WHERE id = ?"),
            params![file_id],
            file_row_to_json,
        )
        .optional()
        .unwrap_or(None)
    }

    /// Check per-user file ACL. Admin always allowed; existing 'shared' files readable by all users.
    pub fn can_access(&self, file_id: &str, user_id: i64, is_admin: bool, need_write: bool) -> bool {
        if is_admin {
            return true;
        }
        let conn = self.db.read();
        let row: Option<(Option<i64>, String)> = conn
            .query_row("SELECT owner_id, visibility FROM files WHERE id = ?", params![file_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .unwrap_or(None);
        let Some((owner_id, visibility)) = row else { return false };
        if owner_id == Some(user_id) {
            return true;
        }
        let explicit: Option<String> = conn
            .query_row(
                "SELECT level FROM file_permissions WHERE file_id = ? AND user_id = ?",
                params![file_id, user_id],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        if let Some(lvl) = explicit {
            return if need_write { matches!(lvl.as_str(), "write" | "admin") } else { true };
        }
        visibility == "shared"
    }

    pub fn set_owner_and_visibility(&self, file_id: &str, owner_id: Option<i64>, visibility: &str) -> Result<(), String> {
        let vis = if visibility == "private" { "private" } else { "shared" };
        self.db
            .lock()
            .execute(
                "UPDATE files SET owner_id = COALESCE(?, owner_id), visibility = ?, updated_at = ? WHERE id = ?",
                params![owner_id, vis, now_ts(), file_id],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_permissions(&self, file_id: &str) -> Vec<Value> {
        let conn = self.db.read();
        conn.prepare(
            "SELECT fp.user_id, u.username, fp.level, fp.granted_at \
             FROM file_permissions fp JOIN users u ON u.id = fp.user_id WHERE fp.file_id = ? ORDER BY u.username ASC",
        )
        .and_then(|mut st| {
            let rs = st.query_map(params![file_id], |r| {
                Ok(json!({
                    "user_id": r.get::<_, i64>(0)?,
                    "username": r.get::<_, String>(1)?,
                    "level": r.get::<_, String>(2)?,
                    "granted_at": r.get::<_, i64>(3)?,
                }))
            })?;
            Ok(rs.filter_map(Result::ok).collect())
        })
        .unwrap_or_default()
    }

    pub fn grant_permission(&self, file_id: &str, user_id: i64, level: &str) -> Result<(), String> {
        if !matches!(level, "read" | "write" | "admin") {
            return Err("Invalid permission level".into());
        }
        self.db
            .lock()
            .execute(
                "INSERT INTO file_permissions (file_id, user_id, level, granted_at) VALUES (?, ?, ?, ?) \
                 ON CONFLICT(file_id, user_id) DO UPDATE SET level = excluded.level, granted_at = excluded.granted_at",
                params![file_id, user_id, level, now_ts()],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn revoke_permission(&self, file_id: &str, user_id: i64) -> Result<(), String> {
        self.db
            .lock()
            .execute("DELETE FROM file_permissions WHERE file_id = ? AND user_id = ?", params![file_id, user_id])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_versions(&self, file_id: &str) -> Vec<Value> {
        let conn = self.db.read();
        conn.prepare(
            "SELECT id, version_num, volume_id, rel_path, size_bytes, sha256, created_at \
             FROM file_versions WHERE file_id = ? ORDER BY version_num DESC",
        )
        .and_then(|mut st| {
            let rs = st.query_map(params![file_id], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "version_num": r.get::<_, i64>(1)?,
                    "volume_id": r.get::<_, String>(2)?,
                    "rel_path": r.get::<_, String>(3)?,
                    "size_bytes": r.get::<_, i64>(4)?,
                    "sha256": r.get::<_, Option<String>>(5)?,
                    "created_at": r.get::<_, i64>(6)?,
                }))
            })?;
            Ok(rs.filter_map(Result::ok).collect())
        })
        .unwrap_or_default()
    }

    pub fn restore_version(&self, file_id: &str, version_id: &str) -> Result<Value, String> {
        let ver: (String, String, i64, i64) = self
            .db
            .lock()
            .query_row(
                "SELECT volume_id, rel_path, size_bytes, COALESCE(compressed, 0) FROM file_versions WHERE id = ? AND file_id = ?",
                params![version_id, file_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .map_err(|_| "Version not found")?;
        let ver_phys = self.resolve_physical_path(&ver.0, &ver.1)?;
        if !ver_phys.is_file() {
            return Err("Version file missing on storage".into());
        }
        let rec = self.get_file(file_id).ok_or("File not found")?;
        let tmp = self.uploads_tmp.join(format!("restore_{}.tmp", Uuid::new_v4().simple()));
        if ver.3 == 1 {
            let zst_raw = fs::read(&ver_phys).map_err(|e| format!("Read error: {e}"))?;
            let plain = zstd::bulk::decompress(&zst_raw, 64 * 1024 * 1024).map_err(|e| format!("Zstd decompress error: {e}"))?;
            fs::write(&tmp, plain).map_err(|e| format!("Write error: {e}"))?;
        } else {
            fs::copy(&ver_phys, &tmp).map_err(|e| format!("Copy error: {e}"))?;
        }
        let parent = rec["parent_path"].as_str().unwrap_or("/");
        let name = rec["name"].as_str().unwrap_or("file");
        let vid = rec["volume_id"].as_str().unwrap_or("auto");
        let owner = rec["owner_id"].as_i64();
        let vis = rec["visibility"].as_str().unwrap_or("shared");
        let res = self.finalize_staged_file(parent, name, &tmp, vid, owner, vis, None, false);
        if res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        res
    }

    pub fn delete_version(&self, file_id: &str, version_id: &str) -> Result<bool, String> {
        let ver_opt: Option<(String, String)> = self
            .db
            .lock()
            .query_row(
                "SELECT volume_id, rel_path FROM file_versions WHERE id = ? AND file_id = ?",
                params![version_id, file_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((vid, rel)) = ver_opt else { return Ok(false) };
        if let Ok(p) = self.resolve_physical_path(&vid, &rel) {
            let _ = fs::remove_file(p);
        }
        self.db.lock().execute("DELETE FROM file_versions WHERE id = ?", params![version_id]).map_err(|e| e.to_string())?;
        Ok(true)
    }

    /// Sub-millisecond SQLite FTS5 prefix search across files & media.
    pub fn fts_search(&self, query: &str, limit: i64) -> Vec<Value> {
        let tokens: Vec<String> = query
            .split_whitespace()
            .filter_map(|t| {
                let clean: String = t.chars().filter(|c| c.is_alphanumeric()).collect();
                if clean.is_empty() { None } else { Some(format!("\"{clean}\"*")) }
            })
            .collect();
        if tokens.is_empty() {
            return vec![];
        }
        let match_expr = tokens.join(" AND ");
        let conn = self.db.read();
        conn.prepare(
            "SELECT entity_type, entity_id, title, subtitle FROM search_fts WHERE search_fts MATCH ? ORDER BY rank LIMIT ?",
        )
        .and_then(|mut st| {
            let rs = st.query_map(params![match_expr, limit.clamp(1, 100)], |r| {
                Ok(json!({
                    "type": r.get::<_, String>(0)?,
                    "id": r.get::<_, String>(1)?,
                    "title": r.get::<_, String>(2)?,
                    "subtitle": r.get::<_, String>(3)?,
                }))
            })?;
            Ok(rs.filter_map(Result::ok).collect())
        })
        .unwrap_or_default()
    }

    pub fn rename_or_move(&self, file_id: &str, new_name: Option<&str>, new_parent: Option<&str>) -> Result<Value, String> {
        let rec = self.get_file(file_id).ok_or("File not found")?;
        if rec["is_dir"].as_i64().unwrap_or(0) == 1 {
            return Err("Directory rename/move not supported when non-empty".into());
        }
        let target_name = new_name
            .and_then(|n| Path::new(n).file_name().map(|x| x.to_string_lossy().to_string()))
            .unwrap_or_else(|| rec["name"].as_str().unwrap_or("").to_string());
        let target_parent = match new_parent {
            Some(p) => normalize_virtual_path(p)?,
            None => rec["parent_path"].as_str().unwrap_or("/").to_string(),
        };
        self.ensure_dir(&target_parent, "auto")?;
        let new_vpath = normalize_virtual_path(&format!("{}/{}", target_parent.trim_end_matches('/'), target_name))?;
        let old_vpath = rec["virtual_path"].as_str().unwrap_or("");
        if new_vpath == old_vpath {
            return Ok(rec);
        }
        let exists_row: Option<String> = self
            .db
            .read()
            .query_row("SELECT id FROM files WHERE virtual_path = ?", params![new_vpath], |r| r.get(0))
            .optional()
            .unwrap_or(None);
        if exists_row.is_some() {
            return Err("A file or folder already exists at the destination path".into());
        }
        let new_rel = new_vpath.trim_start_matches('/');
        let old_rel = rec["rel_path"].as_str().unwrap_or("");

        let vid = rec["volume_id"].as_str().unwrap_or("");
        let old_phys = self.resolve_physical_path(vid, old_rel)?;
        let new_phys = self.resolve_physical_path(vid, new_rel)?;
        if new_phys.exists() {
            return Err("Destination file already exists on storage".into());
        }
        if let Some(p) = new_phys.parent() {
            let _ = fs::create_dir_all(p);
        }
        if fs::rename(&old_phys, &new_phys).is_err() {
            fs::copy(&old_phys, &new_phys).map_err(|e| format!("move failed: {e}"))?;
            let _ = fs::remove_file(&old_phys);
        }
        // Keep replica path aligned if present
        if let Some(rep_vid) = rec["replicated_to"].as_str().filter(|s| !s.is_empty()) {
            if let (Ok(old_rep), Ok(new_rep)) = (
                self.resolve_physical_path(rep_vid, &format!("_replicas/{old_rel}")),
                self.resolve_physical_path(rep_vid, &format!("_replicas/{new_rel}")),
            ) {
                if old_rep.is_file() {
                    if let Some(p) = new_rep.parent() { let _ = fs::create_dir_all(p); }
                    if fs::rename(&old_rep, &new_rep).is_err() {
                        let _ = fs::copy(&old_rep, &new_rep).and_then(|_| fs::remove_file(&old_rep));
                    }
                }
            }
        }
        let mime = guess_mime(&target_name);
        let conn = self.db.lock();
        if let Err(e) = conn.execute(
            "UPDATE files SET virtual_path=?, parent_path=?, name=?, rel_path=?, mime_type=?, updated_at=? WHERE id=?",
            params![new_vpath, target_parent, target_name, new_rel, mime, now_ts(), file_id],
        ) {
            drop(conn);
            let _ = fs::rename(&new_phys, &old_phys);
            return Err(format!("Failed updating file record: {e}"));
        }
        let _ = conn.execute("DELETE FROM search_fts WHERE entity_type='file' AND entity_id=?", params![file_id]);
        let _ = conn.execute("INSERT INTO search_fts (entity_type, entity_id, title, subtitle) VALUES ('file', ?, ?, ?)", params![file_id, target_name, new_vpath]);
        conn.query_row(
            &format!("SELECT {FILE_COLS} FROM files WHERE id = ?"),
            params![file_id],
            file_row_to_json,
        )
        .map_err(|e| e.to_string())
    }

    pub fn set_favorite(&self, file_id: &str, fav: bool) -> Result<Value, String> {
        let conn = self.db.lock();
        conn.execute("UPDATE files SET is_favorite=?, updated_at=? WHERE id=?", params![if fav { 1 } else { 0 }, now_ts(), file_id])
            .map_err(|e| e.to_string())?;
        conn.query_row(
            &format!("SELECT {FILE_COLS} FROM files WHERE id = ?"),
            params![file_id],
            file_row_to_json,
        )
        .map_err(|_| "File not found".into())
    }

    pub fn trash_or_restore(&self, file_id: &str, trashed: bool) -> Result<Value, String> {
        let now = now_ts();
        let conn = self.db.lock();
        conn.execute(
            "UPDATE files SET is_trashed=?, trashed_at=?, updated_at=? WHERE id=?",
            params![if trashed { 1 } else { 0 }, if trashed { Some(now) } else { None }, now, file_id],
        )
        .map_err(|e| e.to_string())?;
        if trashed {
            let _ = conn.execute("DELETE FROM search_fts WHERE entity_type='file' AND entity_id=?", params![file_id]);
        } else if let Ok((name, vp)) = conn.query_row("SELECT name, virtual_path FROM files WHERE id=?", params![file_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
            let _ = conn.execute("INSERT INTO search_fts (entity_type, entity_id, title, subtitle) VALUES ('file', ?, ?, ?)", params![file_id, name, vp]);
        }
        conn.query_row(
            &format!("SELECT {FILE_COLS} FROM files WHERE id = ?"),
            params![file_id],
            file_row_to_json,
        )
        .map_err(|_| "File not found".into())
    }

    pub fn purge_file(&self, file_id: &str) -> Result<(), String> {
        self.purge_file_opt(file_id, false)
    }

    pub fn purge_file_opt(&self, file_id: &str, recursive: bool) -> Result<(), String> {
        let rec = self.get_file(file_id).ok_or("File not found")?;
        if rec["is_dir"].as_i64().unwrap_or(0) == 1 {
            let vpath = rec["virtual_path"].as_str().unwrap_or("");
            let child_ids: Vec<String> = self
                .db
                .lock()
                .prepare("SELECT id FROM files WHERE parent_path = ?")
                .and_then(|mut st| {
                    let rs = st.query_map(params![vpath], |r| r.get::<_, String>(0))?;
                    Ok(rs.filter_map(Result::ok).collect())
                })
                .unwrap_or_default();
            if !child_ids.is_empty() {
                if !recursive {
                    return Err("Folder is not empty".into());
                }
                for cid in child_ids {
                    self.purge_file_opt(&cid, true)?;
                }
            }
            if let Ok(p) = self.resolve_physical_path(rec["volume_id"].as_str().unwrap_or(""), rec["rel_path"].as_str().unwrap_or("")) {
                let _ = fs::remove_dir(p);
            }
        } else {
            // Remove primary file
            if let Ok(p) = self.resolve_physical_path(rec["volume_id"].as_str().unwrap_or(""), rec["rel_path"].as_str().unwrap_or("")) {
                let _ = fs::remove_file(p);
            }
            // Clean up replica if present
            if let Some(rep_vid) = rec["replicated_to"].as_str().filter(|s| !s.is_empty()) {
                let rel = rec["rel_path"].as_str().unwrap_or("");
                if let Ok(rp) = self.resolve_physical_path(rep_vid, &format!("_replicas/{rel}")) {
                    let _ = fs::remove_file(rp);
                }
            }
            // Clean up archived versions on disk
            let vers: Vec<(String, String)> = self
                .db
                .read()
                .prepare("SELECT volume_id, rel_path FROM file_versions WHERE file_id = ?")
                .and_then(|mut s| Ok(s.query_map(params![file_id], |r| Ok((r.get(0)?, r.get(1)?)))?.filter_map(Result::ok).collect()))
                .unwrap_or_default();
            for (vvid, vrel) in vers {
                if let Ok(vp) = self.resolve_physical_path(&vvid, &vrel) {
                    let _ = fs::remove_file(vp);
                }
            }
            // Clean up generated photo thumbnail
            let thumb = self.cfg.paths.thumbs.join(format!("{file_id}.jpg"));
            if thumb.is_file() {
                let _ = fs::remove_file(thumb);
            }
            // Clean up derived media artifacts (posters, backdrops, subtitles, HLS, FTS)
            let media_ids: Vec<String> = self
                .db
                .read()
                .prepare("SELECT id FROM media_items WHERE file_id = ?")
                .and_then(|mut s| Ok(s.query_map(params![file_id], |r| r.get::<_, String>(0))?.filter_map(Result::ok).collect()))
                .unwrap_or_default();
            for mid in media_ids {
                for suffix in ["", "_backdrop"] {
                    let p = self.cfg.paths.posters.join(format!("{mid}{suffix}.jpg"));
                    if p.is_file() { let _ = fs::remove_file(p); }
                }
                let hls_dir = self.cfg.paths.hls.join(&mid);
                if hls_dir.is_dir() { let _ = fs::remove_dir_all(&hls_dir); }
                let sub_ids: Vec<String> = self
                    .db
                    .read()
                    .prepare("SELECT id FROM media_subtitles WHERE media_id = ?")
                    .and_then(|mut s| Ok(s.query_map(params![mid], |r| r.get::<_, String>(0))?.filter_map(Result::ok).collect()))
                    .unwrap_or_default();
                for sid in sub_ids {
                    let vp = self.cfg.paths.subs.join(format!("{sid}.vtt"));
                    if vp.is_file() { let _ = fs::remove_file(vp); }
                }
                let _ = self.db.lock().execute("DELETE FROM search_fts WHERE entity_type='media' AND entity_id=?", params![mid]);
            }
        }
        let conn = self.db.lock();
        let _ = conn.execute("DELETE FROM search_fts WHERE entity_type='file' AND entity_id=?", params![file_id]);
        conn.execute("DELETE FROM files WHERE id = ?", params![file_id])
            .map_err(|e| format!("Failed deleting record: {e}"))?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn empty_trash(&self) -> Result<usize, String> {
        let ids: Vec<String> = self
            .db
            .lock()
            .prepare("SELECT id FROM files WHERE is_trashed = 1 ORDER BY is_dir ASC")
            .and_then(|mut st| {
                let rs = st.query_map([], |r| r.get::<_, String>(0))?;
                Ok(rs.filter_map(Result::ok).collect())
            })
            .unwrap_or_default();
        let mut count = 0usize;
        for id in ids {
            if self.purge_file_opt(&id, true).is_ok() {
                count += 1;
            }
        }
        Ok(count)
    }

    pub fn find_duplicates(&self) -> Vec<Value> {
        let conn = self.db.read();
        let mut stmt = match conn.prepare(
            "SELECT sha256, COUNT(*) AS cnt, SUM(size_bytes) AS total_bytes FROM files \
             WHERE is_dir = 0 AND is_trashed = 0 AND sha256 IS NOT NULL \
             GROUP BY sha256 HAVING cnt > 1 ORDER BY total_bytes DESC",
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let groups: Vec<(String, i64, i64)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default();
        let mut out = Vec::new();
        for (sha, cnt, total) in groups {
            let files: Vec<Value> = conn
                .prepare("SELECT id, virtual_path, volume_id, size_bytes, updated_at FROM files WHERE sha256 = ? AND is_trashed = 0")
                .and_then(|mut st| {
                    let rows = st.query_map(params![sha], |r| {
                        Ok(json!({
                            "id": r.get::<_, String>(0)?,
                            "virtual_path": r.get::<_, String>(1)?,
                            "volume_id": r.get::<_, String>(2)?,
                            "size_bytes": r.get::<_, i64>(3)?,
                            "updated_at": r.get::<_, i64>(4)?,
                        }))
                    })?;
                    Ok(rows.filter_map(Result::ok).collect())
                })
                .unwrap_or_default();
            out.push(json!({ "sha256": sha, "count": cnt, "total_bytes": total, "files": files }));
        }
        out
    }

    pub fn verify_integrity(&self, file_id: &str) -> Result<Value, String> {
        let rec = self.get_file(file_id).ok_or("File not found")?;
        if rec["is_dir"].as_i64().unwrap_or(0) == 1 {
            return Err("File not found".into());
        }
        let phys = self.resolve_physical_path(rec["volume_id"].as_str().unwrap_or(""), rec["rel_path"].as_str().unwrap_or(""))?;
        if !phys.is_file() {
            return Ok(json!({ "file_id": file_id, "ok": false, "reason": "missing_on_disk" }));
        }
        let size = fs::metadata(&phys).map(|m| m.len() as i64).unwrap_or(0);
        // Prefer ultra-fast BLAKE3 when baseline exists; fall back cleanly to SHA-256
        if let Some(exp_b3) = rec["blake3"].as_str().filter(|s| !s.is_empty()) {
            let actual_b3 = compute_blake3(&phys)?;
            let ok = actual_b3 == exp_b3;
            return Ok(json!({
                "file_id": file_id,
                "algorithm": "blake3",
                "ok": ok,
                "expected_blake3": exp_b3,
                "actual_blake3": actual_b3,
                "expected_sha256": rec["sha256"],
                "actual_sha256": actual_b3,
                "size_bytes": size,
            }));
        }
        let actual = compute_sha256(&phys)?;
        let expected = rec["sha256"].as_str().map(|s| s.to_string());
        let ok = expected.as_ref().map(|e| e == &actual).unwrap_or(true);
        Ok(json!({
            "file_id": file_id,
            "algorithm": "sha256",
            "ok": ok,
            "expected_sha256": expected,
            "actual_sha256": actual,
            "size_bytes": size,
        }))
    }

    /// Peak-performance parallel incremental filesystem indexer:
    /// - Single read pass preloads all known DB entries into memory (zero N+1 SELECTs)
    /// - Skips untouched files (matching size + mtime + blake3) with zero disk read
    /// - Bounded parallel worker pool (up to 4 threads) computes single-pass SHA-256 + BLAKE3
    /// - Single batched SQLite transaction commits all directories, files & FTS5 rows
    pub fn scan_existing_files(&self) -> Value {
        if self.scan_running.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            return json!({
                "busy": true,
                "added": 0,
                "updated": 0,
                "skipped": 0,
                "dirs_added": 0,
                "duration_ms": 0,
            });
        }
        struct ResetFlag<'a>(&'a AtomicBool);
        impl Drop for ResetFlag<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let _guard = ResetFlag(&self.scan_running);
        let t0 = Instant::now();
        let volumes = self.refresh_volumes();

        struct ExistingEntry {
            id: String,
            is_dir: bool,
            size_bytes: i64,
            updated_at: i64,
            has_blake3: bool,
        }
        let mut existing: HashMap<String, ExistingEntry> = {
            let conn = self.db.read();
            let mut map = HashMap::new();
            if let Ok(mut stmt) = conn.prepare("SELECT virtual_path, id, is_dir, size_bytes, updated_at, blake3 FROM files") {
                if let Ok(rows) = stmt.query_map([], |r| {
                    let b3: Option<String> = r.get(5).unwrap_or(None);
                    Ok((
                        r.get::<_, String>(0)?,
                        ExistingEntry {
                            id: r.get(1)?,
                            is_dir: r.get::<_, i64>(2)? == 1,
                            size_bytes: r.get(3)?,
                            updated_at: r.get(4)?,
                            has_blake3: b3.is_some_and(|s| !s.is_empty()),
                        },
                    ))
                }) {
                    for (vp, e) in rows.flatten() {
                        map.insert(vp, e);
                    }
                }
            }
            map
        };

        struct DirInsert {
            id: String,
            virtual_path: String,
            parent_path: String,
            name: String,
            volume_id: String,
            rel_path: String,
        }
        struct FileWork {
            existing_id: Option<String>,
            virtual_path: String,
            parent_path: String,
            name: String,
            volume_id: String,
            rel_path: String,
            phys_path: PathBuf,
            size_bytes: i64,
            mtime: i64,
            mime_type: String,
        }

        let mut new_dirs: Vec<DirInsert> = Vec::new();
        let mut seen_dirs: HashSet<String> = HashSet::new();
        let mut work: Vec<FileWork> = Vec::new();
        let mut skipped = 0i64;

        for vol in volumes {
            if vol["online"].as_i64().unwrap_or(0) != 1 {
                continue;
            }
            let vid = vol["id"].as_str().unwrap_or("").to_string();
            let root = PathBuf::from(vol["path"].as_str().unwrap_or(""));
            if !root.is_dir() {
                continue;
            }
            for entry in WalkDir::new(&root)
                .into_iter()
                .filter_entry(|e| {
                    let name = e.file_name().to_string_lossy();
                    e.depth() == 0 || (!name.starts_with('.') && !SYSTEM_SKIP_DIRS.contains(&name.as_ref()))
                })
                .flatten()
            {
                let fpath = entry.path();
                if fpath == root {
                    continue;
                }
                let Ok(rel_os) = fpath.strip_prefix(&root) else { continue };
                let rel_str = rel_os.to_string_lossy().replace('\\', "/");
                let Ok(v_path) = normalize_virtual_path(&format!("/{rel_str}")) else { continue };

                if entry.file_type().is_dir() {
                    if !existing.contains_key(&v_path) && seen_dirs.insert(v_path.clone()) {
                        // Ensure all ancestor dirs exist in our batch too
                        let mut cur = String::new();
                        let parts: Vec<&str> = v_path.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();
                        for part in parts {
                            let parent = if cur.is_empty() { "/".to_string() } else { cur.clone() };
                            cur = format!("{cur}/{part}");
                            if !existing.contains_key(&cur) && (cur == v_path || seen_dirs.insert(cur.clone())) {
                                let rel_d = cur.trim_start_matches('/').to_string();
                                new_dirs.push(DirInsert {
                                    id: Uuid::new_v4().simple().to_string(),
                                    virtual_path: cur.clone(),
                                    parent_path: parent,
                                    name: part.to_string(),
                                    volume_id: vid.clone(),
                                    rel_path: rel_d,
                                });
                            }
                        }
                    }
                    continue;
                }

                let Ok(meta) = entry.metadata() else { continue };
                let sz = meta.len() as i64;
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or_else(now_ts);

                if let Some(ex) = existing.get(&v_path) {
                    if ex.is_dir {
                        continue;
                    }
                    if ex.size_bytes == sz && ex.updated_at == mtime && ex.has_blake3 {
                        skipped += 1;
                        continue;
                    }
                    let fname = entry.file_name().to_string_lossy().to_string();
                    let v_dir = v_path
                        .rsplit_once('/')
                        .map(|(p, _)| if p.is_empty() { "/" } else { p })
                        .unwrap_or("/")
                        .to_string();
                    work.push(FileWork {
                        existing_id: Some(ex.id.clone()),
                        virtual_path: v_path,
                        parent_path: v_dir,
                        name: fname.clone(),
                        volume_id: vid.clone(),
                        rel_path: rel_str,
                        phys_path: fpath.to_path_buf(),
                        size_bytes: sz,
                        mtime,
                        mime_type: guess_mime(&fname),
                    });
                } else {
                    let fname = entry.file_name().to_string_lossy().to_string();
                    let v_dir = v_path
                        .rsplit_once('/')
                        .map(|(p, _)| if p.is_empty() { "/" } else { p })
                        .unwrap_or("/")
                        .to_string();
                    // Queue missing parent directories in case WalkDir order differed
                    if v_dir != "/" && !existing.contains_key(&v_dir) && !seen_dirs.contains(&v_dir) {
                        let mut cur = String::new();
                        for part in v_dir.trim_matches('/').split('/').filter(|s| !s.is_empty()) {
                            let parent = if cur.is_empty() { "/".to_string() } else { cur.clone() };
                            cur = format!("{cur}/{part}");
                            if !existing.contains_key(&cur) && seen_dirs.insert(cur.clone()) {
                                let rel_d = cur.trim_start_matches('/').to_string();
                                new_dirs.push(DirInsert {
                                    id: Uuid::new_v4().simple().to_string(),
                                    virtual_path: cur.clone(),
                                    parent_path: parent,
                                    name: part.to_string(),
                                    volume_id: vid.clone(),
                                    rel_path: rel_d,
                                });
                            }
                        }
                    }
                    work.push(FileWork {
                        existing_id: None,
                        virtual_path: v_path,
                        parent_path: v_dir,
                        name: fname.clone(),
                        volume_id: vid.clone(),
                        rel_path: rel_str,
                        phys_path: fpath.to_path_buf(),
                        size_bytes: sz,
                        mtime,
                        mime_type: guess_mime(&fname),
                    });
                }
            }
        }

        // Parallel single-pass hashing phase (capped at 4 workers to avoid SD thrash/heat)
        struct HashedWork {
            item: FileWork,
            sha256: Option<String>,
            blake3: Option<String>,
        }
        let hash_one = |item: FileWork| -> HashedWork {
            let (sha256, blake3) = if item.size_bytes <= 256 * 1024 * 1024 {
                match compute_sha256_and_blake3(&item.phys_path) {
                    Ok((s, b)) => (Some(s), Some(b)),
                    Err(_) => (None, None),
                }
            } else if item.size_bytes <= 1024 * 1024 * 1024 {
                (None, compute_blake3(&item.phys_path).ok())
            } else {
                (None, None)
            };
            HashedWork { item, sha256, blake3 }
        };

        let hashed: Vec<HashedWork> = if work.len() > 8 {
            let n_threads = std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 4))
                .unwrap_or(2);
            let chunk_sz = (work.len() + n_threads - 1) / n_threads;
            let mut work_opt: Vec<Option<FileWork>> = work.into_iter().map(Some).collect();
            std::thread::scope(|s| {
                let handles: Vec<_> = work_opt
                    .chunks_mut(chunk_sz)
                    .map(|slice| {
                        s.spawn(move || {
                            let mut out = Vec::with_capacity(slice.len());
                            for slot in slice.iter_mut() {
                                if let Some(it) = slot.take() {
                                    out.push(hash_one(it));
                                }
                            }
                            out
                        })
                    })
                    .collect();
                handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
            })
        } else {
            work.into_iter().map(hash_one).collect()
        };

        // Single batched SQLite transaction for ALL inserts, updates & FTS5 entries
        let now = now_ts();
        let mut added = 0i64;
        let mut updated = 0i64;
        let mut dirs_added = 0i64;
        new_dirs.sort_by_key(|d| (d.virtual_path.matches('/').count(), d.virtual_path.clone()));

        if !new_dirs.is_empty() || !hashed.is_empty() {
            let mut conn = self.db.lock();
            if let Ok(tx) = conn.transaction() {
                if let Ok(mut ins_dir) = tx.prepare_cached(
                    "INSERT OR IGNORE INTO files (id, virtual_path, parent_path, name, is_dir, volume_id, rel_path, size_bytes, mime_type, created_at, updated_at) \
                     VALUES (?, ?, ?, ?, 1, ?, ?, 0, 'inode/directory', ?, ?)",
                ) {
                    for d in &new_dirs {
                        if ins_dir.execute(params![d.id, d.virtual_path, d.parent_path, d.name, d.volume_id, d.rel_path, now, now]).unwrap_or(0) > 0 {
                            dirs_added += 1;
                        }
                    }
                }
                if let (Ok(mut ins_file), Ok(mut upd_file), Ok(mut del_fts), Ok(mut ins_fts)) = (
                    tx.prepare_cached(
                        "INSERT OR IGNORE INTO files (id, virtual_path, parent_path, name, is_dir, volume_id, rel_path, size_bytes, mime_type, sha256, blake3, created_at, updated_at) \
                         VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?)",
                    ),
                    tx.prepare_cached(
                        "UPDATE files SET volume_id=?, rel_path=?, size_bytes=?, sha256=COALESCE(?, sha256), blake3=COALESCE(?, blake3), updated_at=? WHERE id=?",
                    ),
                    tx.prepare_cached("DELETE FROM search_fts WHERE entity_type='file' AND entity_id=?"),
                    tx.prepare_cached("INSERT INTO search_fts (entity_type, entity_id, title, subtitle) VALUES ('file', ?, ?, ?)"),
                ) {
                    for h in hashed {
                        if let Some(eid) = h.item.existing_id {
                            if upd_file.execute(params![
                                h.item.volume_id,
                                h.item.rel_path,
                                h.item.size_bytes,
                                h.sha256,
                                h.blake3,
                                h.item.mtime,
                                eid
                            ]).unwrap_or(0) > 0 {
                                updated += 1;
                            }
                        } else {
                            let fid = Uuid::new_v4().simple().to_string();
                            if ins_file.execute(params![
                                fid,
                                h.item.virtual_path,
                                h.item.parent_path,
                                h.item.name,
                                h.item.volume_id,
                                h.item.rel_path,
                                h.item.size_bytes,
                                h.item.mime_type,
                                h.sha256,
                                h.blake3,
                                h.item.mtime,
                                h.item.mtime
                            ]).unwrap_or(0) > 0 {
                                let _ = del_fts.execute(params![fid]);
                                let _ = ins_fts.execute(params![fid, h.item.name, h.item.virtual_path]);
                                added += 1;
                                existing.insert(h.item.virtual_path, ExistingEntry {
                                    id: fid,
                                    is_dir: false,
                                    size_bytes: h.item.size_bytes,
                                    updated_at: h.item.mtime,
                                    has_blake3: h.blake3.is_some(),
                                });
                            }
                        }
                    }
                }
                let _ = tx.commit();
            };
        }

        json!({
            "added": added,
            "updated": updated,
            "skipped": skipped,
            "dirs_added": dirs_added,
            "duration_ms": t0.elapsed().as_millis() as u64,
        })
    }
}
