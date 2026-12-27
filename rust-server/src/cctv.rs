use crate::config::{AppConfig, CctvConfig};
use crate::db::{now_ts, Database};
use crate::security::{decrypt_secret, encrypt_secret};
use crate::storage::StorageManager;
use futures_util::StreamExt;
use parking_lot::Mutex;
use reqwest::Client;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tracing::warn;
use uuid::Uuid;

const CLIPS_PER_BACKUP: usize = 10;

struct StagedRecording(PathBuf);

impl Drop for StagedRecording {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct CameraSource {
    base_url: String,
    username: String,
    password: String,
}

const CCTV_SEC_CTX: &str = "alpha-cloud:cctv-password:v1";

#[derive(Clone)]
pub struct CctvManager {
    db: Database,
    storage: StorageManager,
    master_key: String,
    clients: Arc<Mutex<HashMap<String, Client>>>,
    backup_lock: Arc<tokio::sync::Mutex<()>>,
    configured_sources: Arc<HashSet<String>>,
}

impl CctvManager {
    pub fn new(db: Database, storage: StorageManager, cfg: &AppConfig) -> Self {
        let mgr = Self {
            db,
            storage,
            master_key: cfg.paths.session_key.clone(),
            clients: Arc::new(Mutex::new(HashMap::new())),
            backup_lock: Arc::default(),
            configured_sources: Arc::new(
                cfg.cctv
                    .cameras
                    .iter()
                    .map(|camera| camera.id.clone())
                    .collect(),
            ),
        };
        for cam in &cfg.cctv.cameras {
            let pw = cam
                .password_env
                .as_deref()
                .and_then(|k| std::env::var(k).ok())
                .or_else(|| cam.password.clone())
                .unwrap_or_default();
            let pw_enc = if pw.is_empty() {
                String::new()
            } else {
                encrypt_secret(&mgr.master_key, CCTV_SEC_CTX, &pw).unwrap_or_default()
            };
            let _ = mgr.db.lock().execute(
                "INSERT INTO cctv_cameras (id, name, base_url, rtsp_url, username, password_enc, retention_days, auto_delete_expired) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(id) DO UPDATE SET name=excluded.name, base_url=excluded.base_url, rtsp_url=excluded.rtsp_url, \
                 username=excluded.username, password_enc=CASE WHEN excluded.password_enc != '' THEN excluded.password_enc ELSE cctv_cameras.password_enc END",
                params![
                    cam.id,
                    cam.name,
                    cam.base_url.trim_end_matches('/'),
                    cam.rtsp_url,
                    cam.username,
                    pw_enc,
                    cam.retention_days,
                    if cam.auto_delete_expired { 1 } else { 0 }
                ],
            );
        }
        // Auto-upgrade any legacy plaintext CCTV passwords at rest
        let legacy_rows: Vec<(String, String)> = mgr
            .db
            .lock()
            .prepare("SELECT id, password_enc FROM cctv_cameras WHERE password_enc IS NOT NULL AND password_enc != '' AND password_enc NOT LIKE 'acsec1:%'")
            .and_then(|mut s| Ok(s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.filter_map(Result::ok).collect()))
            .unwrap_or_default();
        for (cid, plain) in legacy_rows {
            if let Ok(enc) = encrypt_secret(&mgr.master_key, CCTV_SEC_CTX, &plain) {
                let _ = mgr.db.lock().execute(
                    "UPDATE cctv_cameras SET password_enc=? WHERE id=?",
                    params![enc, cid],
                );
            }
        }
        mgr
    }

    fn client_for(&self, cam_id: &str) -> Result<Client, String> {
        let mut map = self.clients.lock();
        if let Some(c) = map.get(cam_id) {
            return Ok(c.clone());
        }
        let c = Client::builder()
            .cookie_store(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| e.to_string())?;
        map.insert(cam_id.to_string(), c.clone());
        Ok(c)
    }

    fn get_camera(&self, cam_id: &str) -> Result<CameraSource, String> {
        let (base_url, username, stored_password): (String, String, String) = self
            .db
            .lock()
            .query_row(
                "SELECT base_url, username, COALESCE(password_enc,'') FROM cctv_cameras WHERE id=?",
                params![cam_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(|_| "Unknown backup source".to_string())?;
        let (password, _) = decrypt_secret(&self.master_key, CCTV_SEC_CTX, &stored_password)?;
        Ok(CameraSource {
            base_url,
            username,
            password,
        })
    }

    pub fn talk_ws_target(&self, cam_id: &str) -> Result<(String, Option<String>), String> {
        Self::validate_cam_id(cam_id)?;
        if !self.configured_sources.contains(cam_id) {
            return Err("Camera source is disabled in server configuration".into());
        }
        let source = self.get_camera(cam_id)?;
        let ws_base = if let Some(rest) = source.base_url.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = source.base_url.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            return Err("Unsupported camera URL scheme".into());
        };
        let auth_header = if !source.password.is_empty() {
            use base64::Engine;
            let raw = format!("{}:{}", source.username, source.password);
            Some(format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(raw.as_bytes())
            ))
        } else {
            None
        };
        Ok((format!("{}/ws/talk", ws_base.trim_end_matches('/')), auth_header))
    }

    pub fn validate_cam_id(cam_id: &str) -> Result<(), String> {
        if cam_id.is_empty()
            || !cam_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("Invalid camera ID".into());
        }
        Ok(())
    }

    pub fn is_valid_recording_path(file: &str) -> bool {
        let Some((folder, filename)) = file.rsplit_once('/') else {
            return false;
        };
        if folder.is_empty()
            || filename.is_empty()
            || folder.contains(['.', '\\', '/'])
            || filename.contains(['\\', '/'])
            || filename.starts_with('.')
            || !folder.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || !filename
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            || !filename.ends_with(".mp4")
        {
            return false;
        }
        true
    }

    pub fn is_valid_snapshot_name(name: &str) -> bool {
        !name.is_empty()
            && !name.contains(['/', '\\'])
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            && (name.ends_with(".jpg") || name.ends_with(".jpeg"))
    }

    pub fn list_cameras(&self) -> Vec<Value> {
        let conn = self.db.lock();
        conn.prepare(
            "SELECT id, name, base_url, rtsp_url, username, retention_days, auto_delete_expired, \
             last_status_json, last_seen_at, online, COALESCE(password_enc,'') != '' \
             FROM cctv_cameras ORDER BY name",
        )
        .and_then(|mut stmt| {
            let rows = stmt.query_map([], |row| {
                let id: String = row.get(0)?;
                let status_json: Option<String> = row.get(7)?;
                let status = status_json.and_then(|s| serde_json::from_str::<Value>(&s).ok());
                let online: i64 = row.get(9)?;
                Ok(json!({
                    "configured": self.configured_sources.contains(&id),
                    "id": id,
                    "name": row.get::<_, String>(1)?,
                    "base_url": row.get::<_, String>(2)?,
                    "rtsp_url": row.get::<_, Option<String>>(3)?,
                    "username": row.get::<_, String>(4)?,
                    "retention_days": row.get::<_, i64>(5)?,
                    "auto_delete_expired": row.get::<_, i64>(6)? == 1,
                    "status": status,
                    "last_seen_at": row.get::<_, Option<i64>>(8)?,
                    "online": online,
                    "has_credentials": row.get::<_, bool>(10)?,
                }))
            })?;
            Ok(rows.filter_map(Result::ok).collect())
        })
        .unwrap_or_default()
    }

    pub fn update_retention(&self, cam_id: &str, days: i64, auto_del: bool) -> Result<(), String> {
        Self::validate_cam_id(cam_id)?;
        if !self.configured_sources.contains(cam_id) {
            return Err("Camera source is disabled in server configuration".into());
        }
        let rows = self
            .db
            .lock()
            .execute(
                "UPDATE cctv_cameras SET retention_days=?, auto_delete_expired=? WHERE id=?",
                params![days.clamp(1, 3650), if auto_del { 1 } else { 0 }, cam_id],
            )
            .map_err(|e| e.to_string())?;
        if rows == 0 {
            return Err("Unknown camera source".into());
        }
        Ok(())
    }

    pub fn save_status(&self, cam_id: &str, status: &Value) {
        let now = now_ts();
        let _ = self.db.lock().execute(
            "UPDATE cctv_cameras SET online=1, last_seen_at=?, last_status_json=? WHERE id=?",
            params![now, status.to_string(), cam_id],
        );
    }

    fn set_offline(&self, cam_id: &str) {
        let _ = self
            .db
            .lock()
            .execute("UPDATE cctv_cameras SET online=0 WHERE id=?", params![cam_id]);
    }

    pub async fn request_camera(
        &self,
        cam_id: &str,
        path: &str,
        method: reqwest::Method,
        body: Option<Vec<u8>>,
        range: Option<&str>,
        timeout: Option<Duration>,
    ) -> Result<reqwest::Response, String> {
        Self::validate_cam_id(cam_id)?;
        if !self.configured_sources.contains(cam_id) {
            return Err("Camera source is disabled in server configuration".into());
        }
        let source = self.get_camera(cam_id)?;
        let client = self.client_for(cam_id)?;
        let url = format!("{}{path}", source.base_url);
        for attempt in 0..2 {
            let mut req = client.request(method.clone(), &url);
            if let Some(t) = timeout {
                req = req.timeout(t);
            }
            if let Some(r) = range {
                req = req.header(reqwest::header::RANGE, r);
            }
            if let Some(b) = &body {
                req = req
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(b.clone());
            }
            let resp = req
                .send()
                .await
                .map_err(|_| "Alpha Cam is unavailable".to_string())?;
            if resp.status() == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                if source.password.is_empty() {
                    return Err("Set the camera password in Alpha Cloud first".into());
                }
                let login = client
                    .post(format!("{}/api/login", source.base_url))
                    .json(&json!({ "username": source.username, "password": source.password }))
                    .timeout(Duration::from_secs(5))
                    .send()
                    .await
                    .map_err(|_| "Alpha Cam login failed".to_string())?;
                if login.status() != reqwest::StatusCode::OK {
                    return Err(format!("Alpha Cam login rejected ({})", login.status()));
                }
                continue;
            }
            return Ok(resp);
        }
        Err("Alpha Cam authentication loop failed".into())
    }

    pub async fn request_camera_json(
        &self,
        cam_id: &str,
        path: &str,
        method: reqwest::Method,
        body: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, String> {
        let bytes = body.map(|v| v.to_string().into_bytes());
        let resp = self
            .request_camera(cam_id, path, method, bytes, None, Some(timeout))
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            let msg = serde_json::from_str::<Value>(&err_text)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_owned))
                .unwrap_or_else(|| format!("Alpha Cam returned HTTP {status}"));
            return Err(msg);
        }
        let text = resp.text().await.unwrap_or_default();
        if text.trim().is_empty() {
            return Ok(json!({ "ok": true }));
        }
        serde_json::from_str(&text).map_err(|_| "Invalid JSON response from Alpha Cam".to_string())
    }

    pub async fn poll_status(&self, cam_id: &str) -> Value {
        match self
            .request_camera(
                cam_id,
                "/api/status",
                reqwest::Method::GET,
                None,
                None,
                Some(Duration::from_secs(4)),
            )
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(status) = resp.json::<Value>().await {
                    self.save_status(cam_id, &status);
                    return json!({ "online": true, "status": status });
                }
            }
            Ok(resp) => {
                self.set_offline(cam_id);
                return json!({ "online": false, "error": format!("Alpha Cam returned HTTP {}", resp.status()) });
            }
            Err(e) => {
                self.set_offline(cam_id);
                return json!({ "online": false, "error": e });
            }
        }
        self.set_offline(cam_id);
        json!({ "online": false })
    }

    pub fn set_credentials(
        &self,
        cam_id: &str,
        username: &str,
        password: &str,
    ) -> Result<(), String> {
        if !self.configured_sources.contains(cam_id) {
            return Err("Backup source is disabled in server configuration".into());
        }
        let encrypted = encrypt_secret(&self.master_key, CCTV_SEC_CTX, password)?;
        let rows = self
            .db
            .lock()
            .execute(
                "UPDATE cctv_cameras SET username=?, password_enc=? WHERE id=?",
                params![username, encrypted, cam_id],
            )
            .map_err(|e| e.to_string())?;
        if rows == 0 {
            return Err("Unknown backup source".into());
        }
        self.clients.lock().remove(cam_id);
        Ok(())
    }

    pub fn start_scheduled_backups(&self, cfg: &CctvConfig) {
        if cfg.backup_interval_seconds == 0 || cfg.cameras.is_empty() {
            return;
        }
        let base_interval = Duration::from_secs(cfg.backup_interval_seconds.max(60));
        let sources: Vec<_> = cfg.cameras.iter().map(|source| source.id.clone()).collect();
        let manager = self.clone();
        tokio::spawn(async move {
            let mut fail_streak: HashMap<String, u32> = HashMap::new();
            let mut next_attempt: HashMap<String, tokio::time::Instant> = HashMap::new();
            loop {
                tokio::time::sleep(base_interval).await;
                let now = tokio::time::Instant::now();
                for id in &sources {
                    if let Some(&due) = next_attempt.get(id) {
                        if now < due {
                            continue;
                        }
                    }
                    match manager.sync_recordings(id).await {
                        Ok(_) => {
                            if fail_streak.remove(id).unwrap_or(0) > 0 {
                                tracing::info!(camera_id = %id, "Alpha Cam backup recovered");
                            }
                            next_attempt.remove(id);
                        }
                        Err(error) => {
                            let streak = fail_streak.entry(id.clone()).or_insert(0);
                            *streak = streak.saturating_add(1);
                            // Exponential backoff up to 15 min so offline cameras don't spam logs/battery.
                            let mult = 1u64.checked_shl((*streak - 1).min(4)).unwrap_or(16);
                            let wait = (base_interval.saturating_mul(mult as u32)).min(Duration::from_secs(900));
                            next_attempt.insert(id.clone(), now + wait);
                            if *streak == 1 || *streak % 6 == 0 {
                                warn!(camera_id = %id, streak = *streak, next_retry_s = wait.as_secs(), %error, "Alpha Cam backup deferred");
                            }
                        }
                    }
                }
            }
        });
    }

    async fn get_from_camera(
        &self,
        client: &Client,
        source: &CameraSource,
        path: &str,
        timeout: Duration,
    ) -> Result<reqwest::Response, String> {
        let url = format!("{}{path}", source.base_url);
        let resp = client
            .get(&url)
            .timeout(timeout)
            .send()
            .await
            .map_err(|_| "Alpha Cam is unavailable".to_string())?;
        let resp = if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            let login = client
                .post(format!("{}/api/login", source.base_url))
                .json(&json!({ "username": source.username, "password": source.password }))
                .timeout(Duration::from_secs(5))
                .send()
                .await
                .map_err(|_| "Alpha Cam login failed".to_string())?;
            if login.status() != reqwest::StatusCode::OK {
                return Err(format!("Alpha Cam login rejected ({})", login.status()));
            }
            client
                .get(&url)
                .timeout(timeout)
                .send()
                .await
                .map_err(|_| "Alpha Cam is unavailable".to_string())?
        } else {
            resp
        };
        if resp.status() != reqwest::StatusCode::OK {
            return Err(format!("Alpha Cam returned HTTP {}", resp.status()));
        }
        Ok(resp)
    }

    pub async fn sync_recordings(&self, cam_id: &str) -> Result<Value, String> {
        // Owned so finalization remains serialized even if the HTTP caller disconnects.
        let mut lock = self
            .backup_lock
            .clone()
            .try_lock_owned()
            .map_err(|_| "A camera backup is already running".to_string())?;
        if cam_id.is_empty()
            || !cam_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("Invalid backup source ID".into());
        }
        if !self.configured_sources.contains(cam_id) {
            return Err("Backup source is disabled in server configuration".into());
        }
        let source = self.get_camera(cam_id)?;
        if source.password.is_empty() {
            return Err("Set the camera password before running a backup".into());
        }
        let client = self.client_for(cam_id)?;
        let response = self
            .get_from_camera(&client, &source, "/api/recordings", Duration::from_secs(10))
            .await?;
        let data: Value = response
            .json()
            .await
            .map_err(|_| "Invalid recording list from Alpha Cam".to_string())?;
        let recordings = data["recordings"]
            .as_array()
            .ok_or("Alpha Cam did not return a recording list")?;
        let mut synced = 0;
        for rec in recordings.iter().rev() {
            let Some(file) = rec["file"].as_str() else {
                continue;
            };
            let Some(size) = rec["sizeBytes"].as_u64().filter(|size| *size > 0) else {
                continue;
            };
            let Some((folder, filename)) = file.rsplit_once('/') else {
                continue;
            };
            if folder.is_empty()
                || !folder.bytes().all(|b| b.is_ascii_digit() || b == b'-')
                || !filename.starts_with("HomeCam_")
                || !filename.ends_with(".mp4")
                || filename.contains(['/', '\\'])
            {
                continue;
            }
            let already_backed_up = self.db.lock().query_row(
                "SELECT EXISTS(SELECT 1 FROM cctv_recordings WHERE camera_id=? AND remote_filename=?)",
                params![cam_id, file],
                |row| row.get::<_, bool>(0),
            ).map_err(|e| e.to_string())?;
            if already_backed_up {
                continue;
            }

            let path = format!(
                "/api/recordings/download?file={}",
                urlencoding::encode(file)
            );
            let response = self
                .get_from_camera(&client, &source, &path, Duration::from_secs(120))
                .await?;
            if response.content_length() != Some(size)
                || response
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    != Some("video/mp4")
            {
                return Err("Alpha Cam returned unexpected recording metadata".into());
            }

            let staged = StagedRecording(
                self.storage
                    .uploads_tmp
                    .join(format!("cctv_{}.mp4", Uuid::new_v4().simple())),
            );
            let mut output = tokio::fs::File::create(&staged.0)
                .await
                .map_err(|e| e.to_string())?;
            let mut stream = response.bytes_stream();
            let mut written = 0u64;
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|_| "Camera download interrupted".to_string())?;
                written += chunk.len() as u64;
                if written > size {
                    return Err("Camera recording grew during transfer".into());
                }
                output.write_all(&chunk).await.map_err(|e| e.to_string())?;
            }
            if written != size {
                return Err("Camera download incomplete".into());
            }
            output.sync_all().await.map_err(|e| e.to_string())?;
            drop(output);

            let storage = self.storage.clone();
            let db = self.db.clone();
            let directory = format!("/Backups/Alpha Cam/{cam_id}/{folder}");
            let filename = filename.to_owned();
            let cam_id = cam_id.to_owned();
            let file = file.to_owned();
            let recorded_at = rec["lastModifiedMs"]
                .as_i64()
                .map(|ts| ts / 1000)
                .unwrap_or_else(now_ts);
            lock = tokio::task::spawn_blocking(move || -> Result<_, String> {
                let stored = storage.finalize_staged_file(
                    &directory, &filename, &staged.0, "auto", None, "private", None, false,
                )?;
                let file_id = stored["id"].as_str().ok_or("Backup storage returned no file ID")?;
                db.lock().execute(
                    "INSERT INTO cctv_recordings (id, camera_id, remote_filename, local_file_id, size_bytes, recorded_at, synced_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    params![Uuid::new_v4().simple().to_string(), cam_id, file, file_id, written as i64, recorded_at, now_ts()],
                ).map_err(|e| e.to_string())?;
                Ok(lock)
            }).await.map_err(|e| e.to_string())??;
            synced += 1;
            if synced == CLIPS_PER_BACKUP {
                break;
            }
        }
        let mut purged = 0i64;
        let (retention_days, auto_del): (i64, i64) = self
            .db
            .lock()
            .query_row(
                "SELECT retention_days, auto_delete_expired FROM cctv_cameras WHERE id=?",
                params![cam_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap_or((7, 0));
        if auto_del == 1 && retention_days > 0 {
            let cutoff = now_ts() - retention_days * 86400;
            let expired: Vec<(String, Option<String>)> = self
                .db
                .lock()
                .prepare("SELECT id, local_file_id FROM cctv_recordings WHERE camera_id=? AND recorded_at < ? AND local_file_id IS NOT NULL")
                .and_then(|mut st| {
                    let rs = st.query_map(params![cam_id, cutoff], |r| Ok((r.get(0)?, r.get(1)?)))?;
                    Ok(rs.filter_map(Result::ok).collect())
                })
                .unwrap_or_default();
            for (rid, fid) in expired {
                let purge_ok = match fid {
                    Some(ref f) => self.storage.purge_file(f).is_ok(),
                    None => true,
                };
                if !purge_ok {
                    warn!(camera_id = %cam_id, recording_id = %rid, "Skipping expired recording unlink because storage purge failed");
                    continue;
                }
                let _ = self.db.lock().execute(
                    "UPDATE cctv_recordings SET local_file_id=NULL WHERE id=? AND camera_id=?",
                    params![rid, cam_id],
                );
                purged += 1;
            }
        }
        Ok(json!({ "synced": synced, "purged": purged, "remote_count": recordings.len() }))
    }

    pub fn delete_recording(&self, cam_id: &str, rec_id: &str) -> Result<bool, String> {
        let fid_opt: Option<Option<String>> = self
            .db
            .lock()
            .query_row(
                "SELECT local_file_id FROM cctv_recordings WHERE id = ? AND camera_id = ?",
                params![rec_id, cam_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some(Some(file_id)) = fid_opt else {
            return Ok(false);
        };
        self.storage.purge_file(&file_id)?;
        self.db
            .lock()
            .execute(
                "UPDATE cctv_recordings SET local_file_id=NULL WHERE id=? AND camera_id=?",
                params![rec_id, cam_id],
            )
            .map_err(|e| e.to_string())?;
        Ok(true)
    }

    pub fn list_archived_recordings(&self, cam_id: &str) -> Vec<Value> {
        let conn = self.db.lock();
        conn.prepare(
            "SELECT cr.id, cr.camera_id, cr.remote_filename, cr.local_file_id, cr.size_bytes, cr.recorded_at, cr.synced_at, f.virtual_path, f.volume_id \
             FROM cctv_recordings cr JOIN files f ON f.id = cr.local_file_id WHERE cr.camera_id = ? AND f.is_trashed=0 ORDER BY cr.recorded_at DESC",
        )
        .and_then(|mut st| {
            let rows = st.query_map(params![cam_id], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "camera_id": r.get::<_, String>(1)?,
                    "remote_filename": r.get::<_, String>(2)?,
                    "local_file_id": r.get::<_, Option<String>>(3)?,
                    "size_bytes": r.get::<_, i64>(4)?,
                    "recorded_at": r.get::<_, i64>(5)?,
                    "synced_at": r.get::<_, i64>(6)?,
                    "virtual_path": r.get::<_, Option<String>>(7)?,
                    "volume_id": r.get::<_, Option<String>>(8)?,
                }))
            })?;
            Ok(rows.filter_map(Result::ok).collect())
        })
        .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CameraCfg, RuntimePaths, StorageRootCfg};
    use axum::{
        extract::Query,
        http::{header, HeaderMap, StatusCode},
        response::IntoResponse,
        routing::{get, post},
        Json, Router,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn camera_backup_retries_failed_downloads_and_keeps_private_copies() {
        const FILE: &str = "2026-12-22/HomeCam_20261222_120000.mp4";
        const CLIP: &[u8] = b"recording bytes";

        let fail_download = Arc::new(AtomicBool::new(true));
        let fail_response = fail_download.clone();
        let camera = Router::new()
            .route("/api/login", post(|Json(credentials): Json<Value>| async move {
                assert_eq!(credentials["username"], "camera");
                assert_eq!(credentials["password"], "camera-test-password");
                ([(header::SET_COOKIE, "homecam_session=test-session; Path=/; HttpOnly")], "")
            }))
            .route("/api/recordings", get(|headers: HeaderMap| async move {
                if headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) != Some("homecam_session=test-session") {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                ([(header::CONNECTION, "close")], Json(json!({
                    "recordings": [{ "file": FILE, "sizeBytes": CLIP.len(), "lastModifiedMs": 1_798_000_000_000i64 }]
                }))).into_response()
            }))
            .route("/api/recordings/download", get(move |headers: HeaderMap, Query(q): Query<HashMap<String, String>>| {
                let fail = fail_response.load(Ordering::Relaxed);
                async move {
                    assert_eq!(q["file"], FILE);
                    assert_eq!(headers[header::COOKIE], "homecam_session=test-session");
                    let status = if fail { StatusCode::SERVICE_UNAVAILABLE } else { StatusCode::OK };
                    (status, [("content-type", "video/mp4")], CLIP)
                }
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, camera).await.unwrap() });

        let dir = std::env::temp_dir().join(format!("alpha-cam-backup-{}", Uuid::new_v4()));
        let volume = dir.join("volume");
        let uploads = dir.join("uploads");
        std::fs::create_dir_all(&volume).unwrap();
        std::fs::create_dir_all(&uploads).unwrap();
        let mut config = AppConfig {
            paths: RuntimePaths {
                session_key: "camera-backup-test-secret-0123456789".into(),
                data: dir.clone(),
                db: dir.join("cloud.db"),
                uploads_tmp: uploads.clone(),
                ..Default::default()
            },
            ..Default::default()
        };
        config.storage.auto_discover_external = false;
        config.storage.roots = vec![StorageRootCfg {
            id: "internal".into(),
            label: "Test".into(),
            path: volume.to_string_lossy().into_owned(),
            priority: 1,
            min_free_mb: 1,
            max_file_size_bytes: 0,
            role: "general".into(),
        }];
        config.cctv.cameras.push(CameraCfg {
            id: "camera".into(),
            name: "Test camera".into(),
            base_url: format!("http://{addr}"),
            rtsp_url: None,
            username: "camera".into(),
            password_env: None,
            password: Some("camera-test-password".into()),
            retention_days: 7,
            auto_delete_expired: false,
        });
        let db = Database::open(&config.paths.db).unwrap();
        let storage = StorageManager::new(db.clone(), config.clone());
        let manager = CctvManager::new(db.clone(), storage.clone(), &config);

        assert!(manager.sync_recordings("camera").await.is_err());
        assert!(manager.list_archived_recordings("camera").is_empty());
        assert_eq!(std::fs::read_dir(&uploads).unwrap().count(), 0);

        fail_download.store(false, Ordering::Relaxed);
        assert_eq!(
            manager.sync_recordings("camera").await.unwrap()["synced"],
            1
        );
        assert_eq!(
            manager.sync_recordings("camera").await.unwrap()["synced"],
            0
        );
        let records = manager.list_archived_recordings("camera");
        assert_eq!(records.len(), 1);
        let copy = records[0]["virtual_path"].as_str().unwrap();
        assert_eq!(copy, format!("/Backups/Alpha Cam/camera/{FILE}"));
        assert_eq!(
            std::fs::read(volume.join(copy.trim_start_matches('/'))).unwrap(),
            CLIP
        );
        assert!(!storage.can_access(
            records[0]["local_file_id"].as_str().unwrap(),
            42,
            false,
            false
        ));

        server.abort();
        let _ = server.await;
        assert!(manager.sync_recordings("camera").await.is_err());
        assert_eq!(manager.list_archived_recordings("camera").len(), 1);
        drop((manager, storage, db));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn validates_cctv_ids_and_paths() {
        assert!(CctvManager::validate_cam_id("m01-core_1").is_ok());
        assert!(CctvManager::validate_cam_id("../bad").is_err());
        assert!(CctvManager::validate_cam_id("").is_err());

        assert!(CctvManager::is_valid_recording_path("2026-12-22/HomeCam_20261222_120000.mp4"));
        assert!(!CctvManager::is_valid_recording_path("../secret.mp4"));
        assert!(!CctvManager::is_valid_recording_path("2026-12-22/../../evil.mp4"));
        assert!(!CctvManager::is_valid_recording_path("2026-12-22/clip.txt"));

        assert!(CctvManager::is_valid_snapshot_name("motion_12345.jpg"));
        assert!(CctvManager::is_valid_snapshot_name("ai-2026.jpeg"));
        assert!(!CctvManager::is_valid_snapshot_name("../motion.jpg"));
        assert!(!CctvManager::is_valid_snapshot_name("sub/motion.jpg"));
        assert!(!CctvManager::is_valid_snapshot_name(".hidden.jpg"));
    }

    #[test]
    fn builds_talk_ws_target_with_basic_auth() {
        let dir = std::env::temp_dir().join(format!("alpha-cam-talk-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = AppConfig {
            paths: RuntimePaths {
                session_key: "talk-test-secret-0123456789abcdef".into(),
                data: dir.clone(),
                db: dir.join("cloud.db"),
                uploads_tmp: dir.clone(),
                ..Default::default()
            },
            ..Default::default()
        };
        config.storage.auto_discover_external = false;
        config.cctv.cameras.push(CameraCfg {
            id: "m01".into(),
            name: "M01".into(),
            base_url: "http://192.168.29.121:8080/".into(),
            rtsp_url: None,
            username: "homecam".into(),
            password_env: None,
            password: Some("secret123".into()),
            retention_days: 7,
            auto_delete_expired: false,
        });
        let db = Database::open(&config.paths.db).unwrap();
        let storage = StorageManager::new(db.clone(), config.clone());
        let manager = CctvManager::new(db.clone(), storage.clone(), &config);

        let (ws_url, auth) = manager.talk_ws_target("m01").unwrap();
        assert_eq!(ws_url, "ws://192.168.29.121:8080/ws/talk");
        assert!(auth.as_deref().unwrap_or("").starts_with("Basic "));
        assert!(manager.talk_ws_target("unknown").is_err());

        drop((manager, storage, db));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
