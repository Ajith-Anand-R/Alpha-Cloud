use crate::config::AppConfig;
use crate::db::{now_ts, Database};
use crate::security::{constant_time_eq, normalize_virtual_path};
use crate::storage::StorageManager;
use crate::whatsapp::VaultManager;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const MAX_CACHED_FDS: usize = 16;
const CHUNK_LOCK_COUNT: usize = 64;
const WRITE_BUF_SIZE: usize = 1024 * 1024; // 1 MiB coalesced pwrite buffer
const MAX_UPLOAD_TOTAL_BYTES: i64 = 100 * 1024 * 1024 * 1024; // 100 GiB

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub enum UploadErr {
    BadRequest(String),
    Unauthorized(String),
    Forbidden(String),
    NotFound(String),
    PayloadTooLarge(String),
    Unprocessable(String),
    Internal(String),
}

impl UploadErr {
    pub fn message(&self) -> &str {
        match self {
            Self::BadRequest(s)
            | Self::Unauthorized(s)
            | Self::Forbidden(s)
            | Self::NotFound(s)
            | Self::PayloadTooLarge(s)
            | Self::Unprocessable(s)
            | Self::Internal(s) => s,
        }
    }
}

/// Per-file handle wrapper: lock-free `pwrite` on Unix/Android, mutexed seek+write on Windows.
struct StagedHandle {
    #[cfg(unix)]
    file: File,
    #[cfg(not(unix))]
    file: Mutex<File>,
    #[allow(dead_code)]
    path: PathBuf,
}

impl StagedHandle {
    fn open(path: &Path) -> Result<Self, String> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("Failed opening staged file {}: {e}", path.display()))?;
        Ok(Self {
            #[cfg(unix)]
            file,
            #[cfg(not(unix))]
            file: Mutex::new(file),
            path: path.to_path_buf(),
        })
    }

    fn write_all_at(&self, data: &[u8], offset: u64) -> Result<(), String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file
                .write_all_at(data, offset)
                .map_err(|e| format!("pwrite failed: {e}"))
        }
        #[cfg(not(unix))]
        {
            use std::io::{Seek, SeekFrom};
            let mut f = self.file.lock();
            f.seek(SeekFrom::Start(offset))
                .map_err(|e| format!("seek failed: {e}"))?;
            f.write_all(data).map_err(|e| format!("write failed: {e}"))
        }
    }

    fn sync_data(&self) -> std::io::Result<()> {
        #[cfg(unix)]
        return self.file.sync_data();
        #[cfg(not(unix))]
        return self.file.lock().sync_data();
    }
}

struct FdCache {
    map: HashMap<String, Arc<StagedHandle>>,
    order: VecDeque<String>,
    cap: usize,
}

impl FdCache {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            cap,
        }
    }

    fn get_or_open(&mut self, upload_id: &str, path: &Path) -> Result<Arc<StagedHandle>, String> {
        if let Some(h) = self.map.get(upload_id) {
            return Ok(h.clone());
        }
        let h = Arc::new(StagedHandle::open(path)?);
        if self.map.len() >= self.cap {
            if let Some(old_id) = self.order.pop_front() {
                self.map.remove(&old_id);
            }
        }
        self.map.insert(upload_id.to_string(), h.clone());
        self.order.push_back(upload_id.to_string());
        Ok(h)
    }

    fn remove(&mut self, upload_id: &str) -> Option<Arc<StagedHandle>> {
        self.order.retain(|k| k != upload_id);
        self.map.remove(upload_id)
    }
}

#[derive(Debug, Clone)]
pub struct InitUploadReq {
    pub dir_path: String,
    pub filename: String,
    pub total_size: i64,
    pub chunk_size: Option<i64>,
    pub volume_id: String,
    pub visibility: String,
    pub fingerprint: Option<String>,
    pub expected_sha256: Option<String>,
    pub target_kind: String,
    pub target_meta: Value,
}

#[derive(Debug, Clone)]
pub struct SessionRow {
    pub id: String,
    pub user_id: i64,
    pub owner_id: i64,
    pub virtual_path: String,
    pub volume_id: String,
    pub total_size: i64,
    pub chunk_size: i64,
    pub total_chunks: i64,
    pub received_bytes: i64,
    pub temp_path: String,
    pub expected_sha256: Option<String>,
    pub visibility: String,
    pub fingerprint: Option<String>,
    pub state: String,
    pub target_kind: String,
    pub target_meta_json: String,
    pub updated_at: i64,
    pub expires_at: i64,
    pub final_volume_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PostProcessJob {
    pub file_id: String,
    #[allow(dead_code)]
    pub virtual_path: String,
    pub filename: String,
    pub is_media_photo: bool,
    pub is_media_library: bool,
    pub move_to_volume_id: Option<String>,
    pub actor_username: String,
}

#[derive(Clone)]
pub struct UploadManager {
    pub db: Database,
    pub storage: StorageManager,
    pub cfg: Arc<AppConfig>,
    fd_cache: Arc<Mutex<FdCache>>,
    chunk_locks: Arc<[Arc<tokio::sync::Mutex<()>>; CHUNK_LOCK_COUNT]>,
    hmac_key: Arc<Vec<u8>>,
}

impl UploadManager {
    pub fn new(db: Database, storage: StorageManager, cfg: Arc<AppConfig>) -> Self {
        let key = cfg.paths.session_key.as_bytes().to_vec();
        Self {
            db,
            storage,
            cfg,
            fd_cache: Arc::new(Mutex::new(FdCache::new(MAX_CACHED_FDS))),
            chunk_locks: Arc::new(std::array::from_fn(|_| Arc::new(tokio::sync::Mutex::new(())))),
            hmac_key: Arc::new(key),
        }
    }

    pub fn max_chunk_bytes(&self) -> i64 {
        (self.cfg.upload.max_chunk_mb.max(1) as i64) * 1024 * 1024
    }

    pub fn default_chunk_bytes(&self) -> i64 {
        (self.cfg.upload.default_chunk_mb.max(1) as i64) * 1024 * 1024
    }

    /// Generate a short-lived HMAC-signed token scoped to `(user_id, upload_id)` so Chrome
    /// Background Fetch API can upload chunks same-origin with zero custom headers / CORS preflight.
    pub fn make_bg_token(&self, user_id: i64, upload_id: &str, ttl_secs: i64) -> String {
        let exp = now_ts() + ttl_secs;
        let payload = format!("{user_id}:{upload_id}:{exp}");
        let mut mac = HmacSha256::new_from_slice(&self.hmac_key).expect("hmac key");
        mac.update(payload.as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        format!("{}.{}", URL_SAFE_NO_PAD.encode(payload.as_bytes()), sig)
    }

    /// Verify a `bg_token` and return `user_id` if valid, unexpired, and bound to `upload_id`.
    pub fn verify_bg_token(&self, token: &str, upload_id: &str) -> Option<i64> {
        let (p_b64, sig_hex) = token.split_once('.')?;
        let payload_bytes = URL_SAFE_NO_PAD.decode(p_b64).ok()?;
        let payload = std::str::from_utf8(&payload_bytes).ok()?;
        let mut mac = HmacSha256::new_from_slice(&self.hmac_key).ok()?;
        mac.update(payload.as_bytes());
        let expected = hex::encode(mac.finalize().into_bytes());
        if !constant_time_eq(&expected, sig_hex) {
            return None;
        }
        let mut parts = payload.splitn(3, ':');
        let uid: i64 = parts.next()?.parse().ok()?;
        let tok_up_id = parts.next()?;
        let exp: i64 = parts.next()?.parse().ok()?;
        if tok_up_id != upload_id || exp < now_ts() {
            return None;
        }
        Some(uid)
    }

    fn load_session(&self, upload_id: &str) -> Option<SessionRow> {
        self.db
            .lock()
            .query_row(
                "SELECT id, user_id, COALESCE(owner_id, user_id), virtual_path, volume_id, total_size, \
                 chunk_size, COALESCE(total_chunks, 1), received_bytes, temp_path, expected_sha256, \
                 COALESCE(visibility, 'shared'), fingerprint, COALESCE(state, 'uploading'), \
                 COALESCE(target_kind, 'drive'), COALESCE(target_meta_json, '{}'), \
                 COALESCE(updated_at, created_at), expires_at, final_volume_id \
                 FROM upload_sessions WHERE id = ?",
                params![upload_id],
                |r| {
                    Ok(SessionRow {
                        id: r.get(0)?,
                        user_id: r.get(1)?,
                        owner_id: r.get(2)?,
                        virtual_path: r.get(3)?,
                        volume_id: r.get(4)?,
                        total_size: r.get(5)?,
                        chunk_size: r.get(6)?,
                        total_chunks: r.get(7)?,
                        received_bytes: r.get(8)?,
                        temp_path: r.get(9)?,
                        expected_sha256: r.get(10)?,
                        visibility: r.get(11)?,
                        fingerprint: r.get(12)?,
                        state: r.get(13)?,
                        target_kind: r.get(14)?,
                        target_meta_json: r.get(15)?,
                        updated_at: r.get(16)?,
                        expires_at: r.get(17)?,
                        final_volume_id: r.get(18)?,
                    })
                },
            )
            .optional()
            .unwrap_or(None)
    }

    fn received_chunk_indices(&self, upload_id: &str) -> Vec<i64> {
        self.db
            .lock()
            .prepare("SELECT chunk_index FROM upload_chunks WHERE upload_id = ? ORDER BY chunk_index ASC")
            .and_then(|mut s| {
                let rs = s.query_map(params![upload_id], |r| r.get(0))?;
                Ok(rs.filter_map(Result::ok).collect())
            })
            .unwrap_or_default()
    }

    fn session_to_json(&self, s: &SessionRow, resumed: bool) -> Value {
        let received_chunks = self.received_chunk_indices(&s.id);
        let filename = Path::new(&s.virtual_path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "file.bin".into());
        json!({
            "upload_id": s.id,
            "resumed": resumed,
            "filename": filename,
            "virtual_path": s.virtual_path,
            "volume_id": s.volume_id,
            "total_size": s.total_size,
            "chunk_size": s.chunk_size,
            "total_chunks": s.total_chunks,
            "received_bytes": s.received_bytes,
            "received_chunks": received_chunks,
            "visibility": s.visibility,
            "fingerprint": s.fingerprint,
            "state": s.state,
            "target_kind": s.target_kind,
            "updated_at": s.updated_at,
            "expires_at": s.expires_at,
            "bg_token": self.make_bg_token(s.user_id, &s.id, 24 * 3600),
        })
    }

    pub fn init_or_resume(&self, user_id: i64, is_admin: bool, req: InitUploadReq) -> Result<Value, UploadErr> {
        if req.total_size < 0 || req.total_size > MAX_UPLOAD_TOTAL_BYTES {
            return Err(UploadErr::BadRequest("Invalid total_size (0..100 GiB)".into()));
        }
        let target_kind = match req.target_kind.as_str() {
            "media" => "media",
            "whatsapp" => "whatsapp",
            _ => "drive",
        };
        let visibility = if req.visibility == "private" || target_kind == "whatsapp" {
            "private"
        } else {
            "shared"
        };
        let clean_name = Path::new(&req.filename)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if clean_name.is_empty() || clean_name == "." || clean_name == ".." {
            return Err(UploadErr::BadRequest("Invalid filename".into()));
        }
        let dir_raw = if target_kind == "whatsapp" {
            "/Backups/WhatsApp"
        } else {
            req.dir_path.as_str()
        };
        let vdir = normalize_virtual_path(dir_raw).map_err(UploadErr::BadRequest)?;
        let vpath = normalize_virtual_path(&format!("{}/{}", vdir.trim_end_matches('/'), clean_name))
            .map_err(UploadErr::BadRequest)?;

        let fp = req
            .fingerprint
            .as_deref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s.len() <= 256);
        let now = now_ts();

        // Instant auto-resume if an active session matches (user_id, fingerprint, virtual_path, total_size)
        if let Some(ref fp_val) = fp {
            let existing_id: Option<String> = self
                .db
                .lock()
                .query_row(
                    "SELECT id FROM upload_sessions \
                     WHERE user_id = ? AND fingerprint = ? AND virtual_path = ? AND total_size = ? \
                     AND state = 'uploading' AND target_kind = ? AND expires_at > ? \
                     ORDER BY updated_at DESC LIMIT 1",
                    params![user_id, fp_val, vpath, req.total_size, target_kind, now],
                    |r| r.get(0),
                )
                .optional()
                .unwrap_or(None);
            if let Some(eid) = existing_id {
                if let Some(mut s) = self.load_session(&eid) {
                    if Path::new(&s.temp_path).is_file() {
                        let new_exp = now + self.cfg.upload.session_ttl_hours.max(1) * 3600;
                        let _ = self.db.lock().execute(
                            "UPDATE upload_sessions SET updated_at = ?, expires_at = ? WHERE id = ?",
                            params![now, new_exp, s.id],
                        );
                        s.expires_at = new_exp;
                        return Ok(self.session_to_json(&s, true));
                    }
                }
            }
        }

        if target_kind != "whatsapp" {
            // ACL guard: prevent overwriting another user's private/read-only file!
            let existing_id: Option<String> = self
                .db
                .read()
                .query_row("SELECT id FROM files WHERE virtual_path = ?", params![vpath], |r| r.get(0))
                .optional()
                .unwrap_or(None);
            if let Some(ref eid) = existing_id {
                if !self.storage.can_access(eid, user_id, is_admin, true) {
                    return Err(UploadErr::Forbidden("Write permission denied on existing file".into()));
                }
            }
            self.storage.ensure_dir(&vdir, "auto").map_err(UploadErr::BadRequest)?;
        }

        let max_c = self.max_chunk_bytes();
        let def_c = self.default_chunk_bytes().min(max_c);
        let chunk_size = req.chunk_size.unwrap_or(def_c).clamp(256 * 1024, max_c);
        let total_chunks = if req.total_size == 0 {
            1
        } else {
            (req.total_size + chunk_size - 1) / chunk_size
        };

        // Per-user storage quota enforcement (admins unlimited; 0 = unlimited)
        if let Err(msg) = self.storage.check_user_quota(user_id, is_admin, req.total_size) {
            return Err(UploadErr::PayloadTooLarge(msg));
        }

        let pref = if req.volume_id == "auto" || req.volume_id.is_empty() {
            None
        } else {
            Some(req.volume_id.as_str())
        };
        let need_space = if target_kind == "whatsapp" {
            req.total_size + 1024 * 1024
        } else {
            req.total_size
        };
        let vol = self
            .storage
            .select_volume(need_space, pref, &vpath)
            .map_err(UploadErr::BadRequest)?;
        let selected_vid = vol["id"].as_str().unwrap_or("").to_string();
        // Fast-stage optimization: stage archive writes on fast hot volume (internal 150 MB/s),
        // then move asynchronously to archive (microSD 33.6 MB/s) after HTTP 200 ACK!
        let (vid, final_vid): (String, Option<String>) = if self.cfg.upload.fast_stage_hot && target_kind != "whatsapp" {
            if let Some(hot_vid) = self.storage.hot_stage_volume_for(&selected_vid, need_space) {
                (hot_vid, Some(selected_vid))
            } else {
                (selected_vid, None)
            }
        } else {
            (selected_vid, None)
        };

        let staging_dir = self
            .storage
            .staging_dir_for_volume(&vid, self.cfg.upload.staging_on_target_volume);
        let uid = Uuid::new_v4().simple().to_string();
        let tmp_file = staging_dir.join(format!("part_{uid}.bin"));
        {
            let f = File::create(&tmp_file)
                .map_err(|e| UploadErr::Internal(format!("Failed creating staged file: {e}")))?;
            if req.total_size > 0 {
                // Best-effort pre-allocation (ext4/f2fs instant sparse reservation; exFAT may ignore)
                let _ = f.set_len(req.total_size as u64);
            }
        }

        let ttl_hours = if target_kind == "whatsapp" {
            self.cfg.upload.session_ttl_hours.clamp(1, 2)
        } else {
            self.cfg.upload.session_ttl_hours.max(1)
        };
        let exp = now + ttl_hours * 3600;
        let meta_json = serde_json::to_string(&req.target_meta).unwrap_or_else(|_| "{}".into());
        self.db
            .lock()
            .execute(
                "INSERT INTO upload_sessions (id, user_id, owner_id, virtual_path, volume_id, final_volume_id, total_size, chunk_size, \
                 total_chunks, received_bytes, temp_path, expected_sha256, visibility, fingerprint, state, \
                 target_kind, target_meta_json, created_at, updated_at, expires_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, 'uploading', ?, ?, ?, ?, ?)",
                params![
                    uid,
                    user_id,
                    user_id,
                    vpath,
                    vid,
                    final_vid,
                    req.total_size,
                    chunk_size,
                    total_chunks,
                    tmp_file.to_string_lossy(),
                    req.expected_sha256,
                    visibility,
                    fp,
                    target_kind,
                    meta_json,
                    now,
                    now,
                    exp
                ],
            )
            .map_err(|e| UploadErr::Internal(e.to_string()))?;

        let s = self
            .load_session(&uid)
            .ok_or_else(|| UploadErr::Internal("Failed loading created upload session".into()))?;
        let mut resp = self.session_to_json(&s, false);
        if let Some(sha) = req.expected_sha256.as_deref().filter(|x| x.len() == 64) {
            if let Some(existing) = self.storage.find_accessible_by_sha256(sha, user_id, is_admin) {
                if let Some(m) = resp.as_object_mut() {
                    m.insert("dedup_match_id".into(), existing["id"].clone());
                }
            }
        }
        Ok(resp)
    }

    pub fn get_status(&self, upload_id: &str, user_id: i64, is_admin: bool) -> Result<Value, UploadErr> {
        let s = self
            .load_session(upload_id)
            .ok_or_else(|| UploadErr::NotFound("Upload session not found".into()))?;
        if s.user_id != user_id && !is_admin {
            return Err(UploadErr::Forbidden("Access denied to upload session".into()));
        }
        Ok(self.session_to_json(&s, false))
    }

    pub fn list_active(&self, user_id: i64) -> Vec<Value> {
        let now = now_ts();
        let ids: Vec<String> = self
            .db
            .lock()
            .prepare(
                "SELECT id FROM upload_sessions \
                 WHERE user_id = ? AND state = 'uploading' AND expires_at > ? \
                 ORDER BY updated_at DESC LIMIT 50",
            )
            .and_then(|mut st| {
                let rs = st.query_map(params![user_id, now], |r| r.get(0))?;
                Ok(rs.filter_map(Result::ok).collect())
            })
            .unwrap_or_default();
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(s) = self.load_session(&id) {
                if Path::new(&s.temp_path).is_file() {
                    out.push(self.session_to_json(&s, false));
                }
            }
        }
        out
    }

    /// Stream an individual chunk straight to disk using `pwrite` (`write_at`) + bounded 256 KiB
    /// buffer + streaming SHA-256 verification. Safe for parallel out-of-order concurrent chunks.
    pub async fn write_chunk_stream<S, E>(
        &self,
        upload_id: &str,
        user_id: i64,
        is_admin: bool,
        chunk_idx: i64,
        expected_chunk_sha: Option<String>,
        mut stream: S,
    ) -> Result<Value, UploadErr>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut hasher = DefaultHasher::new();
        (upload_id, chunk_idx).hash(&mut hasher);
        let lock = &self.chunk_locks[(hasher.finish() as usize) % CHUNK_LOCK_COUNT];
        let chunk_guard = Arc::new(lock.clone().lock_owned().await);
        let s = self
            .load_session(upload_id)
            .ok_or_else(|| UploadErr::NotFound("Upload session not found".into()))?;
        if s.user_id != user_id && !is_admin {
            return Err(UploadErr::Forbidden("Access denied".into()));
        }
        if s.state == "assembling" {
            return Err(UploadErr::BadRequest("Upload is finalizing and cannot be aborted".into()));
        }
        if s.state != "uploading" {
            return Err(UploadErr::BadRequest(format!("Upload is in state '{}'", s.state)));
        }
        if s.expires_at <= now_ts() {
            return Err(UploadErr::BadRequest("Upload session has expired".into()));
        }
        if chunk_idx < 0 || chunk_idx >= s.total_chunks {
            return Err(UploadErr::BadRequest(format!(
                "Invalid chunk index {chunk_idx} (expected 0..{})",
                s.total_chunks - 1
            )));
        }
        let start_offset = chunk_idx * s.chunk_size;
        let expected_len = if s.total_size == 0 {
            0
        } else {
            (s.total_size - start_offset).min(s.chunk_size)
        };
        let committed: Option<(i64, Option<String>, i64, i64)> = self.db.read().query_row(
            "SELECT c.size_bytes, c.sha256, s.received_bytes,
                    (SELECT COUNT(*) FROM upload_chunks WHERE upload_id = s.id)
             FROM upload_chunks c JOIN upload_sessions s ON s.id = c.upload_id
             WHERE c.upload_id = ? AND c.chunk_index = ?",
            params![s.id, chunk_idx],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        ).optional().map_err(|e| UploadErr::Internal(e.to_string()))?;
        if let Some((size, sha, received_bytes, received_count)) = committed {
            if let (Some(expected), Some(actual)) = (&expected_chunk_sha, &sha) {
                if !expected.is_empty() && !actual.eq_ignore_ascii_case(expected.trim()) {
                    return Err(UploadErr::Unprocessable("Chunk already committed with a different checksum".into()));
                }
            }
            return Ok(json!({
                "ok": true, "upload_id": s.id, "chunk_index": chunk_idx,
                "chunk_size": size, "chunk_sha256": sha, "received_bytes": received_bytes,
                "received_chunks_count": received_count, "total_chunks": s.total_chunks,
            }));
        }

        let handle = {
            let cache = self.fd_cache.clone();
            let id = s.id.clone();
            let tp = PathBuf::from(&s.temp_path);
            tokio::task::spawn_blocking(move || cache.lock().get_or_open(&id, &tp))
                .await
                .map_err(|e| UploadErr::Internal(e.to_string()))?
                .map_err(UploadErr::Internal)?
        };

        let need_hash = expected_chunk_sha.as_deref().is_some_and(|x| !x.is_empty());
        // Single dedicated blocking writer task per chunk overlaps network recv & disk pwrite
        // instead of spawning 16–32 separate spawn_blocking tasks per chunk!
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(Vec<u8>, u64)>(4);
        let h_writer = handle.clone();
        let writer_guard = chunk_guard.clone();
        let writer_task = tokio::task::spawn_blocking(move || -> Result<Option<String>, String> {
            // Keep retries serialized until queued disk writes finish after a disconnect.
            let _guard = writer_guard;
            let mut hasher = if need_hash { Some(Sha256::new()) } else { None };
            while let Some((buf, off)) = rx.blocking_recv() {
                if let Some(ref mut h) = hasher {
                    h.update(&buf);
                }
                h_writer.write_all_at(&buf, off)?;
            }
            Ok(hasher.map(|h| hex::encode(h.finalize())))
        });

        let mut pending = Vec::with_capacity(WRITE_BUF_SIZE);
        let mut written: i64 = 0;

        while let Some(item) = stream.next().await {
            let bytes = match item {
                Ok(b) => b,
                Err(e) => {
                    drop(tx);
                    let _ = writer_task.await;
                    return Err(UploadErr::BadRequest(format!("Stream read error: {e}")));
                }
            };
            if bytes.is_empty() {
                continue;
            }
            if written + (pending.len() as i64) + (bytes.len() as i64) > expected_len {
                drop(tx);
                let _ = writer_task.await;
                return Err(UploadErr::PayloadTooLarge("Chunk exceeds its declared length".into()));
            }
            pending.extend_from_slice(&bytes);
            if pending.len() >= WRITE_BUF_SIZE {
                let to_write = std::mem::replace(&mut pending, Vec::with_capacity(WRITE_BUF_SIZE));
                let w_off = (start_offset + written) as u64;
                written += to_write.len() as i64;
                if tx.send((to_write, w_off)).await.is_err() {
                    break;
                }
            }
        }
        if !pending.is_empty() {
            let w_off = (start_offset + written) as u64;
            written += pending.len() as i64;
            let _ = tx.send((pending, w_off)).await;
        }
        drop(tx);

        let actual_sha_opt = writer_task
            .await
            .map_err(|e| UploadErr::Internal(e.to_string()))?
            .map_err(UploadErr::Internal)?;

        if written != expected_len {
            return Err(UploadErr::BadRequest(format!(
                "Chunk {chunk_idx} size mismatch: got {written}, expected {expected_len}"
            )));
        }
        if let (Some(exp), Some(ref actual_sha)) = (expected_chunk_sha.as_deref().filter(|x| !x.is_empty()), &actual_sha_opt) {
            if !actual_sha.eq_ignore_ascii_case(exp.trim()) {
                return Err(UploadErr::Unprocessable(format!(
                    "Chunk {chunk_idx} SHA-256 mismatch"
                )));
            }
        }

        let now = now_ts();
        let (rx_bytes, rx_count) = {
            let mut conn = self.db.lock();
            let db_error = |e: rusqlite::Error| UploadErr::Internal(e.to_string());
            let tx = conn.transaction().map_err(db_error)?;
            tx
                .execute(
                    "INSERT INTO upload_chunks (upload_id, chunk_index, size_bytes, sha256, received_at) \
                     VALUES (?, ?, ?, ?, ?)",
                    params![s.id, chunk_idx, written, actual_sha_opt, now],
                )
                .map_err(db_error)?;
            tx.execute(
                "UPDATE upload_sessions SET received_bytes = received_bytes + ?, updated_at = ? WHERE id = ?",
                params![written, now, s.id],
            ).map_err(db_error)?;
            let cnt: i64 = tx
                .query_row("SELECT COUNT(*) FROM upload_chunks WHERE upload_id = ?", params![s.id], |r| r.get(0))
                .map_err(db_error)?;
            let sum_b: i64 = tx
                .query_row("SELECT received_bytes FROM upload_sessions WHERE id = ?", params![s.id], |r| r.get(0))
                .map_err(db_error)?;
            tx.commit().map_err(db_error)?;
            (sum_b, cnt)
        };

        Ok(json!({
            "ok": true,
            "upload_id": s.id,
            "chunk_index": chunk_idx,
            "chunk_size": written,
            "chunk_sha256": actual_sha_opt,
            "received_bytes": rx_bytes,
            "received_chunks_count": rx_count,
            "total_chunks": s.total_chunks,
        }))
    }

    /// Finalize upload with O(1) atomic rename on same mountpoint (drive/media)
    /// or streaming XChaCha20-Poly1305 encryption (WhatsApp Vault).
    pub async fn complete_upload(
        &self,
        upload_id: &str,
        user_id: i64,
        is_admin: bool,
        vault: VaultManager,
        wa_passphrase: Option<String>,
    ) -> Result<Value, UploadErr> {
        let s = self
            .load_session(upload_id)
            .ok_or_else(|| UploadErr::NotFound("Upload session not found".into()))?;
        if s.user_id != user_id && !is_admin {
            return Err(UploadErr::Forbidden("Access denied".into()));
        }
        if s.state == "assembling" {
            return Err(UploadErr::BadRequest("Upload is finalizing and cannot be aborted".into()));
        }
        if s.state == "done" {
            return Err(UploadErr::BadRequest("Upload already finalized".into()));
        }
        if s.expires_at <= now_ts() {
            return Err(UploadErr::BadRequest("Upload session has expired".into()));
        }
        let claimed = self
            .db
            .lock()
            .execute(
                "UPDATE upload_sessions SET state='assembling', updated_at=? WHERE id=? AND state='uploading' AND expires_at > ?",
                params![now_ts(), s.id, now_ts()],
            )
            .unwrap_or(0);
        if claimed == 0 {
            return Err(UploadErr::BadRequest("Upload is already being finalized or expired".into()));
        }

        let rx_count: i64 = self
            .db
            .lock()
            .query_row("SELECT COUNT(*) FROM upload_chunks WHERE upload_id = ?", params![s.id], |r| r.get(0))
            .unwrap_or(0);
        if rx_count < s.total_chunks {
            let _ = self.db.lock().execute("UPDATE upload_sessions SET state='uploading' WHERE id=?", params![s.id]);
            return Err(UploadErr::BadRequest(format!(
                "Incomplete upload: received {rx_count}/{} chunks",
                s.total_chunks
            )));
        }

        let tp = PathBuf::from(&s.temp_path);
        let actual_sz = fs::metadata(&tp).map(|m| m.len() as i64).unwrap_or(-1);
        if actual_sz != s.total_size {
            let _ = self.db.lock().execute("UPDATE upload_sessions SET state='uploading' WHERE id=?", params![s.id]);
            return Err(UploadErr::BadRequest(format!(
                "Staged file size mismatch: got {actual_sz}, expected {}",
                s.total_size
            )));
        }

        let removed_handle = self.fd_cache.lock().remove(&s.id);
        let sync_path = tp.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || match removed_handle {
            Some(handle) => handle.sync_data(),
            None => OpenOptions::new().write(true).open(sync_path)?.sync_data(),
        })
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| format!("Could not sync staged upload: {e}")))
        {
            let _ = self.db.lock().execute("UPDATE upload_sessions SET state='uploading' WHERE id=?", params![s.id]);
            return Err(UploadErr::Internal(e));
        }

        if s.target_kind == "whatsapp" {
            let pass = wa_passphrase.unwrap_or_default();
            if pass.len() < 8 {
                let _ = self.db.lock().execute("UPDATE upload_sessions SET state='uploading' WHERE id=?", params![s.id]);
                return Err(UploadErr::BadRequest("Vault passphrase must be at least 8 characters".into()));
            }
            let meta: Value = serde_json::from_str(&s.target_meta_json).unwrap_or_else(|_| json!({}));
            let wa_kind = meta.get("kind").and_then(|v| v.as_str()).unwrap_or("chat_export").to_string();
            let wa_title = meta.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let fname = Path::new(&s.virtual_path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "backup.bin".into());
            let vid = s.volume_id.clone();
            let owner = s.owner_id;
            let tp_c = tp.clone();
            let res = tokio::task::spawn_blocking(move || {
                vault.store_encrypted(owner, &wa_kind, &wa_title, &fname, &tp_c, &pass, &vid)
            })
            .await
            .map_err(|e| UploadErr::Internal(e.to_string()))?;
            match res {
                Ok(item) => {
                    let _ = self.db.lock().execute("DELETE FROM upload_sessions WHERE id=?", params![s.id]);
                    return Ok(json!({ "target_kind": "whatsapp", "item": item }));
                }
                Err(e) => {
                    let _ = self.db.lock().execute("UPDATE upload_sessions SET state='uploading' WHERE id=?", params![s.id]);
                    return Err(UploadErr::BadRequest(e));
                }
            }
        }

        // Re-verify write ACL before overwriting an existing file on complete
        let existing_id: Option<String> = self
            .db
            .read()
            .query_row("SELECT id FROM files WHERE virtual_path = ?", params![s.virtual_path], |r| r.get(0))
            .optional()
            .unwrap_or(None);
        if let Some(ref eid) = existing_id {
            if !self.storage.can_access(eid, user_id, is_admin, true) {
                let _ = self.db.lock().execute("UPDATE upload_sessions SET state='uploading' WHERE id=?", params![s.id]);
                return Err(UploadErr::Forbidden("Write permission denied on existing file".into()));
            }
        }

        let vp = Path::new(&s.virtual_path);
        let parent = vp
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|| "/".into());
        let parent_clean = if parent.is_empty() { "/".to_string() } else { parent };
        let fname = vp
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "file.bin".into());

        let storage = self.storage.clone();
        let vid = s.volume_id.clone();
        let owner = s.owner_id;
        let vis = s.visibility.clone();
        let exp_sha = s.expected_sha256.clone();
        let rec = tokio::task::spawn_blocking(move || {
            storage.finalize_staged_file(
                &parent_clean,
                &fname,
                &tp,
                &vid,
                Some(owner),
                &vis,
                exp_sha.as_deref(),
                true,
            )
        })
        .await
        .map_err(|e| UploadErr::Internal(e.to_string()))?
        .map_err(|e| {
            let _ = self.db.lock().execute("UPDATE upload_sessions SET state='uploading' WHERE id=?", params![s.id]);
            UploadErr::BadRequest(e)
        })?;

        let _ = self.db.lock().execute("DELETE FROM upload_sessions WHERE id=?", params![s.id]);
        Ok(json!({
            "target_kind": s.target_kind,
            "file": rec,
            "fast_ack": true,
            "move_to_volume_id": s.final_volume_id,
        }))
    }

    pub fn abort_upload(&self, upload_id: &str, user_id: i64, is_admin: bool) -> Result<bool, UploadErr> {
        let Some(s) = self.load_session(upload_id) else {
            return Ok(false);
        };
        if s.user_id != user_id && !is_admin {
            return Err(UploadErr::Forbidden("Access denied".into()));
        }
        if s.state == "assembling" {
            return Err(UploadErr::BadRequest("Upload is finalizing and cannot be aborted".into()));
        }
        self.fd_cache.lock().remove(&s.id);
        let _ = fs::remove_file(&s.temp_path);
        let _ = self.db.lock().execute("DELETE FROM upload_sessions WHERE id=?", params![s.id]);
        Ok(true)
    }

    /// Clean up expired upload sessions and orphaned partial files from `data/uploads_tmp`
    /// and every online storage volume's `.alpha_uploads/` directory.
    pub fn gc_expired_sessions(&self, orphan_max_age: Duration) -> (usize, u64) {
        let now = now_ts();
        let mut removed_files = 0usize;
        let mut freed_bytes = 0u64;

        // 1. Delete expired sessions from DB & disk
        let expired: Vec<(String, String)> = self
            .db
            .lock()
            .prepare("SELECT id, temp_path FROM upload_sessions WHERE expires_at < ?")
            .and_then(|mut st| {
                let rs = st.query_map(params![now], |r| Ok((r.get(0)?, r.get(1)?)))?;
                Ok(rs.filter_map(Result::ok).collect())
            })
            .unwrap_or_default();
        for (eid, tp) in expired {
            self.fd_cache.lock().remove(&eid);
            if let Ok(m) = fs::metadata(&tp) {
                freed_bytes += m.len();
            }
            if fs::remove_file(&tp).is_ok() {
                removed_files += 1;
            }
            let _ = self.db.lock().execute("DELETE FROM upload_sessions WHERE id=?", params![eid]);
        }

        // 2. Collect all currently active temp file paths so we never delete live uploads
        let active_paths: std::collections::HashSet<PathBuf> = self
            .db
            .lock()
            .prepare("SELECT temp_path FROM upload_sessions")
            .and_then(|mut st| {
                let rs = st.query_map([], |r| r.get::<_, String>(0))?;
                Ok(rs.filter_map(Result::ok).map(PathBuf::from).collect())
            })
            .unwrap_or_default();

        // 3. Scan data/uploads_tmp and every online volume's .alpha_uploads
        let mut scan_dirs = vec![self.storage.uploads_tmp.clone()];
        for v in self.storage.refresh_volumes() {
            if v["online"].as_i64().unwrap_or(0) == 1 {
                if let Some(p) = v["path"].as_str() {
                    scan_dirs.push(PathBuf::from(p).join(".alpha_uploads"));
                }
            }
        }
        let cutoff = SystemTime::now().checked_sub(orphan_max_age).unwrap_or(SystemTime::UNIX_EPOCH);
        for dir in scan_dirs {
            let Ok(entries) = fs::read_dir(&dir) else { continue };
            for ent in entries.flatten() {
                let p = ent.path();
                if !p.is_file() || active_paths.contains(&p) {
                    continue;
                }
                let Ok(meta) = ent.metadata() else { continue };
                let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                if modified <= cutoff {
                    freed_bytes += meta.len();
                    if fs::remove_file(&p).is_ok() {
                        removed_files += 1;
                    }
                }
            }
        }
        (removed_files, freed_bytes)
    }

    /// Streaming multipart single-file helper writing straight to a temp path with a 256 KiB BufWriter.
    pub fn buffered_create_tmp(dir: &Path, prefix: &str) -> Result<(PathBuf, std::io::BufWriter<File>), String> {
        let _ = fs::create_dir_all(dir);
        let p = dir.join(format!("{prefix}_{}.bin", Uuid::new_v4().simple()));
        let f = File::create(&p).map_err(|e| format!("Failed creating temp file: {e}"))?;
        Ok((p, std::io::BufWriter::with_capacity(WRITE_BUF_SIZE, f)))
    }
}

#[allow(dead_code)]
fn _flush_writer(w: &mut std::io::BufWriter<File>) {
    let _ = w.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{test_config, StorageRootCfg};
    use futures_util::stream;

    struct TmpDir(PathBuf);
    impl TmpDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("ac_up_test_{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path { &self.0 }
    }
    impl Drop for TmpDir {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    fn make_test_env() -> (TmpDir, UploadManager, VaultManager, i64, i64) {
        let td = TmpDir::new();
        let stor_dir = td.path().join("storage");
        fs::create_dir_all(&stor_dir).unwrap();
        let mut cfg = test_config(td.path());
        cfg.storage.auto_discover_external = false;
        cfg.storage.roots = vec![StorageRootCfg {
            id: "vol1".into(),
            label: "Vol1".into(),
            path: stor_dir.to_string_lossy().to_string(),
            priority: 1,
            min_free_mb: 1,
            max_file_size_bytes: 0,
            role: "general".into(),
        }];
        let db = Database::open(&cfg.paths.db).unwrap();
        db.lock()
            .execute("INSERT INTO users (username, password_hash, role, created_at) VALUES ('Alpha','h','admin',0)", [])
            .unwrap();
        db.lock()
            .execute("INSERT INTO users (username, password_hash, role, created_at) VALUES ('Ajith','h','user',0)", [])
            .unwrap();
        let storage = StorageManager::new(db.clone(), cfg.clone());
        let vault = VaultManager::new(db.clone(), storage.clone());
        let um = UploadManager::new(db, storage, Arc::new(cfg));
        (td, um, vault, 1, 2)
    }

    fn chunk_stream(data: Vec<u8>) -> impl Stream<Item = Result<Bytes, std::io::Error>> {
        let parts: Vec<Result<Bytes, std::io::Error>> = data
            .chunks(100_000)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();
        stream::iter(parts)
    }

    #[tokio::test]
    async fn parallel_out_of_order_resume_and_acl_work() {
        let (_td, um, vault, alpha_id, ajith_id) = make_test_env();
        let total = 700_000i64;
        let payload: Vec<u8> = (0..total as usize).map(|i| (i * 37 % 251) as u8).collect();
        let chunk_sz = 262_144i64; // 256 KiB -> 3 chunks

        // Init private upload with fingerprint
        let init = um
            .init_or_resume(
                alpha_id,
                true,
                InitUploadReq {
                    dir_path: "/".into(),
                    filename: "movie.bin".into(),
                    total_size: total,
                    chunk_size: Some(chunk_sz),
                    volume_id: "auto".into(),
                    visibility: "private".into(),
                    fingerprint: Some("fp-movie-123".into()),
                    expected_sha256: None,
                    target_kind: "drive".into(),
                    target_meta: json!({}),
                },
            )
            .unwrap();
        let up_id = init["upload_id"].as_str().unwrap().to_string();
        assert_eq!(init["total_chunks"], 3);
        assert_eq!(init["resumed"], false);

        // User B cannot access Alpha's session
        assert!(um.get_status(&up_id, ajith_id, false).is_err());

        // HMAC bg_token works for exact upload_id & rejects tampering/wrong id
        let tok = init["bg_token"].as_str().unwrap();
        assert_eq!(um.verify_bg_token(tok, &up_id), Some(alpha_id));
        assert_eq!(um.verify_bg_token(tok, "other-id"), None);
        assert_eq!(um.verify_bg_token(&format!("{tok}x"), &up_id), None);

        // Upload chunk 2 FIRST (out of order!)
        let c2 = payload[(2 * chunk_sz) as usize..].to_vec();
        let c2_sha = hex::encode(Sha256::digest(&c2));
        um.write_chunk_stream(&up_id, alpha_id, true, 2, Some(c2_sha.clone()), chunk_stream(c2.clone()))
            .await
            .unwrap();

        // Corrupt chunk 1 must fail with Unprocessable and NOT mark received
        let bad_c1 = vec![0u8; chunk_sz as usize];
        let err = um
            .write_chunk_stream(&up_id, alpha_id, true, 1, Some("deadbeef".repeat(8)), chunk_stream(bad_c1))
            .await
            .unwrap_err();
        assert!(matches!(err, UploadErr::Unprocessable(_)));

        // Re-init with same fingerprint resumes existing session & shows only chunk 2 received!
        let resumed = um
            .init_or_resume(
                alpha_id,
                true,
                InitUploadReq {
                    dir_path: "/".into(),
                    filename: "movie.bin".into(),
                    total_size: total,
                    chunk_size: Some(chunk_sz),
                    volume_id: "auto".into(),
                    visibility: "private".into(),
                    fingerprint: Some("fp-movie-123".into()),
                    expected_sha256: None,
                    target_kind: "drive".into(),
                    target_meta: json!({}),
                },
            )
            .unwrap();
        assert_eq!(resumed["resumed"], true);
        assert_eq!(resumed["upload_id"], up_id);
        assert_eq!(resumed["received_chunks"], json!([2]));

        // Upload chunk 0 and chunk 1 (plus idempotent re-upload of chunk 2)
        let c0 = payload[..chunk_sz as usize].to_vec();
        let c1 = payload[chunk_sz as usize..(2 * chunk_sz) as usize].to_vec();
        let mut oversized = c1.clone();
        oversized.push(42);
        assert!(matches!(um.write_chunk_stream(&up_id, alpha_id, true, 1, None, chunk_stream(oversized)).await,
            Err(UploadErr::PayloadTooLarge(_))));
        um.write_chunk_stream(&up_id, alpha_id, true, 0, None, chunk_stream(c0)).await.unwrap();
        um.write_chunk_stream(&up_id, alpha_id, true, 1, None, chunk_stream(c1)).await.unwrap();
        let retry = um.write_chunk_stream(&up_id, alpha_id, true, 2, Some(c2_sha), chunk_stream(vec![42; c2.len()])).await.unwrap();
        assert_eq!(retry["received_chunks_count"], 3);

        // Complete -> instant atomic rename + private visibility + owner preserved!
        let done = um.complete_upload(&up_id, alpha_id, true, vault, None).await.unwrap();
        let fid = done["file"]["id"].as_str().unwrap();
        assert_eq!(done["file"]["visibility"], "private");
        assert_eq!(done["file"]["owner_id"], alpha_id);
        assert!(!um.storage.can_access(fid, ajith_id, false, false));

        // Verify exact bytes on disk
        let phys = um
            .storage
            .resolve_physical_path(done["file"]["volume_id"].as_str().unwrap(), done["file"]["rel_path"].as_str().unwrap())
            .unwrap();
        let disk = fs::read(&phys).unwrap();
        assert_eq!(disk, payload);

        // Background post-process populates SHA-256
        let full_sha = um.storage.post_process_file(fid).unwrap().unwrap();
        assert_eq!(full_sha, hex::encode(Sha256::digest(&payload)));
    }

    #[test]
    fn gc_removes_orphans_and_preserves_active_sessions() {
        let (_td, um, _vault, alpha_id, _) = make_test_env();
        let init = um
            .init_or_resume(
                alpha_id,
                true,
                InitUploadReq {
                    dir_path: "/".into(),
                    filename: "active.bin".into(),
                    total_size: 1024,
                    chunk_size: Some(262_144),
                    volume_id: "auto".into(),
                    visibility: "shared".into(),
                    fingerprint: None,
                    expected_sha256: None,
                    target_kind: "drive".into(),
                    target_meta: json!({}),
                },
            )
            .unwrap();
        let active_id = init["upload_id"].as_str().unwrap();
        // Create an orphan in uploads_tmp
        let orphan = um.storage.uploads_tmp.join("part_orphan_leak.bin");
        fs::write(&orphan, vec![1u8; 4096]).unwrap();
        assert!(orphan.is_file());

        // With 0s max age, orphan is deleted while active session's staged file survives
        let (removed, freed) = um.gc_expired_sessions(Duration::from_secs(0));
        assert_eq!(removed, 1);
        assert_eq!(freed, 4096);
        assert!(!orphan.exists());
        assert!(um.get_status(active_id, alpha_id, true).is_ok());
    }
}
