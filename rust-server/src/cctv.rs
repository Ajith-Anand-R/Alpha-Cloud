use crate::config::{AppConfig, CctvConfig};
use crate::db::{now_ts, Database};
use crate::media::probe_ffmpeg_capabilities;
use crate::security::{decrypt_secret, encrypt_secret};
use crate::storage::StorageManager;
use futures_util::StreamExt;
use parking_lot::Mutex;
use rand::RngCore;
use reqwest::Client;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, ChildStdin, Command};
use tracing::{info, warn};
use uuid::Uuid;

const CLIPS_PER_BACKUP: usize = 20;
const MAX_INGEST_BYTES: u64 = 512 * 1024 * 1024;

struct StagedRecording(PathBuf);

impl Drop for StagedRecording {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct CameraSource {
    base_url: String,
    rtsp_url: Option<String>,
    username: String,
    password: String,
    #[allow(dead_code)]
    delivery_mode: String,
    enabled: bool,
}

struct LiveRecordSession {
    child: Child,
    stdin: Option<ChildStdin>,
    staging_path: PathBuf,
    started_at: i64,
    filename: String,
}

const CCTV_SEC_CTX: &str = "alpha-cloud:cctv-password:v1";

#[derive(Clone)]
pub struct CctvManager {
    db: Database,
    storage: StorageManager,
    master_key: String,
    clients: Arc<Mutex<HashMap<String, Client>>>,
    backup_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    live_sessions: Arc<tokio::sync::Mutex<HashMap<String, LiveRecordSession>>>,
    configured_sources: Arc<HashSet<String>>,
}

impl CctvManager {
    pub fn new(db: Database, storage: StorageManager, cfg: &AppConfig) -> Self {
        let mgr = Self {
            db,
            storage,
            master_key: cfg.paths.session_key.clone(),
            clients: Arc::new(Mutex::new(HashMap::new())),
            backup_locks: Arc::new(Mutex::new(HashMap::new())),
            live_sessions: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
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
            let rtsp_norm = cam.rtsp_url.as_deref().map(normalize_rtsp_url);
            let _ = mgr.db.lock().execute(
                "INSERT INTO cctv_cameras (id, name, base_url, rtsp_url, username, password_enc, retention_days, auto_delete_expired, enabled) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1) \
                 ON CONFLICT(id) DO UPDATE SET name=excluded.name, base_url=excluded.base_url, rtsp_url=excluded.rtsp_url, \
                 username=excluded.username, enabled=1, \
                 password_enc=CASE WHEN excluded.password_enc != '' THEN excluded.password_enc ELSE cctv_cameras.password_enc END",
                params![
                    cam.id,
                    cam.name,
                    cam.base_url.trim_end_matches('/'),
                    rtsp_norm,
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

    fn backup_lock_for(&self, cam_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.backup_locks.lock();
        map.entry(cam_id.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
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
        let (base_url, rtsp_url, username, stored_password, delivery_mode, enabled): (
            String,
            Option<String>,
            String,
            String,
            String,
            i64,
        ) = self
            .db
            .lock()
            .query_row(
                "SELECT base_url, rtsp_url, username, COALESCE(password_enc,''), \
                 COALESCE(delivery_mode,'save_and_upload'), COALESCE(enabled,1) \
                 FROM cctv_cameras WHERE id=?",
                params![cam_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .map_err(|_| "Unknown camera source".to_string())?;
        let (password, _) = decrypt_secret(&self.master_key, CCTV_SEC_CTX, &stored_password)?;
        let rtsp_norm = rtsp_url
            .map(|u| normalize_rtsp_url(&u))
            .or_else(|| derive_rtsp_from_http(&base_url));
        Ok(CameraSource {
            base_url: base_url.trim_end_matches('/').to_string(),
            rtsp_url: rtsp_norm,
            username,
            password,
            delivery_mode,
            enabled: enabled == 1,
        })
    }

    fn ensure_enabled(&self, cam_id: &str) -> Result<CameraSource, String> {
        Self::validate_cam_id(cam_id)?;
        let source = self.get_camera(cam_id)?;
        if !source.enabled {
            return Err("Camera source is disabled".into());
        }
        Ok(source)
    }

    pub fn upsert_camera(
        &self,
        cam_id: &str,
        name: &str,
        base_url: &str,
        rtsp_url: Option<&str>,
        username: &str,
        password: Option<&str>,
        delivery_mode: Option<&str>,
        retention_days: i64,
        auto_delete_expired: bool,
    ) -> Result<Value, String> {
        Self::validate_cam_id(cam_id)?;
        let clean_base = base_url.trim().trim_end_matches('/');
        if !clean_base.starts_with("http://") && !clean_base.starts_with("https://") {
            return Err("Camera URL must start with http:// or https://".into());
        }
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err("Camera name is required".into());
        }
        let rtsp_norm = rtsp_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_rtsp_url)
            .or_else(|| derive_rtsp_from_http(clean_base));
        let delivery = match delivery_mode.unwrap_or("save_and_upload") {
            "live_stream" => "live_stream",
            _ => "save_and_upload",
        };
        let pw_enc = match password.filter(|p| !p.is_empty()) {
            Some(p) => encrypt_secret(&self.master_key, CCTV_SEC_CTX, p)?,
            None => String::new(),
        };
        self.db
            .lock()
            .execute(
                "INSERT INTO cctv_cameras (id, name, base_url, rtsp_url, username, password_enc, retention_days, auto_delete_expired, delivery_mode, enabled) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1) \
                 ON CONFLICT(id) DO UPDATE SET name=excluded.name, base_url=excluded.base_url, rtsp_url=excluded.rtsp_url, \
                 username=excluded.username, delivery_mode=excluded.delivery_mode, retention_days=excluded.retention_days, \
                 auto_delete_expired=excluded.auto_delete_expired, enabled=1, \
                 password_enc=CASE WHEN excluded.password_enc != '' THEN excluded.password_enc ELSE cctv_cameras.password_enc END",
                params![
                    cam_id,
                    clean_name,
                    clean_base,
                    rtsp_norm,
                    username.trim().if_empty_then("homecam"),
                    pw_enc,
                    retention_days.clamp(1, 3650),
                    if auto_delete_expired { 1 } else { 0 },
                    delivery,
                ],
            )
            .map_err(|e| e.to_string())?;
        self.clients.lock().remove(cam_id);
        Ok(json!({ "ok": true, "id": cam_id, "rtsp_url": rtsp_norm, "delivery_mode": delivery }))
    }

    pub fn delete_camera(&self, cam_id: &str) -> Result<bool, String> {
        Self::validate_cam_id(cam_id)?;
        self.clients.lock().remove(cam_id);
        let rows = self
            .db
            .lock()
            .execute("DELETE FROM cctv_cameras WHERE id=?", params![cam_id])
            .map_err(|e| e.to_string())?;
        Ok(rows > 0)
    }

    pub fn set_delivery_mode(&self, cam_id: &str, mode: &str) -> Result<String, String> {
        self.ensure_enabled(cam_id)?;
        let norm = if mode == "live_stream" {
            "live_stream"
        } else {
            "save_and_upload"
        };
        self.db
            .lock()
            .execute(
                "UPDATE cctv_cameras SET delivery_mode=? WHERE id=?",
                params![norm, cam_id],
            )
            .map_err(|e| e.to_string())?;
        Ok(norm.to_string())
    }

    pub fn issue_ingest_token(&self, cam_id: &str) -> Result<String, String> {
        self.ensure_enabled(cam_id)?;
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        let token = hex::encode(raw);
        let hash = sha256_hex_bytes(token.as_bytes());
        self.db
            .lock()
            .execute(
                "UPDATE cctv_cameras SET ingest_token_hash=? WHERE id=?",
                params![hash, cam_id],
            )
            .map_err(|e| e.to_string())?;
        Ok(token)
    }

    pub fn verify_ingest_token(&self, cam_id: &str, bearer: &str) -> bool {
        if Self::validate_cam_id(cam_id).is_err() || bearer.is_empty() {
            return false;
        }
        let stored_hash: Option<String> = self
            .db
            .lock()
            .query_row(
                "SELECT ingest_token_hash FROM cctv_cameras WHERE id=? AND COALESCE(enabled,1)=1",
                params![cam_id],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None)
            .flatten();
        let Some(expected) = stored_hash.filter(|s| !s.is_empty()) else {
            return false;
        };
        let actual = sha256_hex_bytes(bearer.as_bytes());
        expected.as_bytes().ct_eq(actual.as_bytes()).into()
    }

    pub fn talk_ws_target(&self, cam_id: &str) -> Result<(String, Option<String>), String> {
        let source = self.ensure_enabled(cam_id)?;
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
            || !folder
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || !filename
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            || !filename.ends_with(".mp4")
        {
            return false;
        }
        true
    }

    pub fn is_valid_recording_filename(filename: &str) -> bool {
        !filename.is_empty()
            && !filename.starts_with('.')
            && !filename.contains(['/', '\\'])
            && filename.ends_with(".mp4")
            && filename
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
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

    pub async fn live_record_info(&self, cam_id: &str) -> Option<(i64, String)> {
        let map = self.live_sessions.lock().await;
        map.get(cam_id).map(|s| (s.started_at, s.filename.clone()))
    }

    pub fn list_cameras(&self) -> Vec<Value> {
        let active_live: HashMap<String, i64> = self
            .live_sessions
            .try_lock()
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.started_at)).collect())
            .unwrap_or_default();
        let conn = self.db.lock();
        conn.prepare(
            "SELECT id, name, base_url, rtsp_url, username, retention_days, auto_delete_expired, \
             last_status_json, last_seen_at, online, COALESCE(password_enc,'') != '', \
             COALESCE(delivery_mode,'save_and_upload'), COALESCE(enabled,1), \
             COALESCE(ingest_token_hash,'') != '', \
             COALESCE(compress_after_days,7), COALESCE(archive_after_days,30), \
             COALESCE(auto_delete_days,180), COALESCE(auto_compress_enabled,1), \
             COALESCE(auto_archive_enabled,1) \
             FROM cctv_cameras ORDER BY name",
        )
        .and_then(|mut stmt| {
            let rows = stmt.query_map([], |row| {
                let id: String = row.get(0)?;
                let status_json: Option<String> = row.get(7)?;
                let status = status_json.and_then(|s| serde_json::from_str::<Value>(&s).ok());
                let online: i64 = row.get(9)?;
                let rtsp_raw: Option<String> = row.get(3)?;
                let base_url: String = row.get(2)?;
                let rtsp_url = rtsp_raw
                    .map(|u| normalize_rtsp_url(&u))
                    .or_else(|| derive_rtsp_from_http(&base_url));
                let enabled = row.get::<_, i64>(12)? == 1;
                let live_started = active_live.get(&id).copied();
                Ok(json!({
                    "configured": enabled,
                    "from_file": self.configured_sources.contains(&id),
                    "id": id,
                    "name": row.get::<_, String>(1)?,
                    "base_url": base_url,
                    "rtsp_url": rtsp_url,
                    "username": row.get::<_, String>(4)?,
                    "retention_days": row.get::<_, i64>(5)?,
                    "auto_delete_expired": row.get::<_, i64>(6)? == 1,
                    "status": status,
                    "last_seen_at": row.get::<_, Option<i64>>(8)?,
                    "online": online,
                    "has_credentials": row.get::<_, bool>(10)?,
                    "delivery_mode": row.get::<_, String>(11)?,
                    "has_ingest_token": row.get::<_, bool>(13)?,
                    "compress_after_days": row.get::<_, i64>(14)?,
                    "archive_after_days": row.get::<_, i64>(15)?,
                    "auto_delete_days": row.get::<_, i64>(16)?,
                    "auto_compress_enabled": row.get::<_, i64>(17)? == 1,
                    "auto_archive_enabled": row.get::<_, i64>(18)? == 1,
                    "live_recording": live_started.is_some(),
                    "live_recording_started_at": live_started,
                }))
            })?;
            Ok(rows.filter_map(Result::ok).collect())
        })
        .unwrap_or_default()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_retention_policy(
        &self,
        cam_id: &str,
        retention_days: i64,
        auto_del: bool,
        compress_after_days: Option<i64>,
        archive_after_days: Option<i64>,
        auto_delete_days: Option<i64>,
        auto_compress_enabled: Option<bool>,
        auto_archive_enabled: Option<bool>,
    ) -> Result<(), String> {
        self.ensure_enabled(cam_id)?;
        let del_days = auto_delete_days.unwrap_or(retention_days).clamp(1, 3650);
        let comp_days = compress_after_days.unwrap_or(7).clamp(1, 3650);
        let arch_days = archive_after_days.unwrap_or(30).clamp(comp_days, 3650);
        let comp_en = if auto_compress_enabled.unwrap_or(true) { 1 } else { 0 };
        let arch_en = if auto_archive_enabled.unwrap_or(true) { 1 } else { 0 };
        let rows = self
            .db
            .lock()
            .execute(
                "UPDATE cctv_cameras SET retention_days=?, auto_delete_expired=?, \
                 compress_after_days=?, archive_after_days=?, auto_delete_days=?, \
                 auto_compress_enabled=?, auto_archive_enabled=? WHERE id=?",
                params![del_days, if auto_del { 1 } else { 0 }, comp_days, arch_days, del_days, comp_en, arch_en, cam_id],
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
        let source = self.ensure_enabled(cam_id)?;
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
        let live_rec = self.live_record_info(cam_id).await;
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
                if let Ok(mut status) = resp.json::<Value>().await {
                    if let Some((started_at, _)) = live_rec {
                        if let Some(obj) = status.as_object_mut() {
                            obj.insert("cloudLiveRecording".into(), json!(true));
                            obj.insert(
                                "cloudLiveDurationSec".into(),
                                json!((now_ts() - started_at).max(0)),
                            );
                        }
                    }
                    self.save_status(cam_id, &status);
                    return json!({ "online": true, "status": status, "live_recording": live_rec.is_some() });
                }
            }
            Ok(resp) => {
                self.set_offline(cam_id);
                return json!({ "online": false, "error": format!("Alpha Cam returned HTTP {}", resp.status()), "live_recording": live_rec.is_some() });
            }
            Err(e) => {
                self.set_offline(cam_id);
                return json!({ "online": false, "error": e, "live_recording": live_rec.is_some() });
            }
        }
        self.set_offline(cam_id);
        json!({ "online": false, "live_recording": live_rec.is_some() })
    }

    pub fn set_credentials(
        &self,
        cam_id: &str,
        username: &str,
        password: &str,
    ) -> Result<(), String> {
        self.ensure_enabled(cam_id)?;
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
            return Err("Unknown camera source".into());
        }
        self.clients.lock().remove(cam_id);
        Ok(())
    }

    pub async fn start_live_recording(&self, cam_id: &str) -> Result<Value, String> {
        let source = self.ensure_enabled(cam_id)?;
        let caps = probe_ffmpeg_capabilities();
        if caps["ffmpeg"].as_bool() != Some(true) {
            return Err("FFMPEG_UNAVAILABLE: ffmpeg is not installed on Alpha Cloud host".into());
        }
        {
            let map = self.live_sessions.lock().await;
            if let Some(existing) = map.get(cam_id) {
                return Ok(json!({
                    "ok": true,
                    "mode": "live_stream",
                    "already_recording": true,
                    "started_at": existing.started_at,
                    "filename": existing.filename,
                }));
            }
        }

        // Ensure phone camera encoder & RTSP server are running
        let status = self
            .request_camera_json(
                cam_id,
                "/api/status",
                reqwest::Method::GET,
                None,
                Duration::from_secs(4),
            )
            .await?;
        if status["streaming"].as_bool() != Some(true) {
            let _ = self
                .request_camera_json(
                    cam_id,
                    "/api/control",
                    reqwest::Method::POST,
                    Some(json!({ "action": "start" })),
                    Duration::from_secs(6),
                )
                .await?;
            tokio::time::sleep(Duration::from_millis(900)).await;
        }
        let _ = self
            .request_camera_json(
                cam_id,
                "/api/control",
                reqwest::Method::POST,
                Some(json!({ "action": "request_keyframe" })),
                Duration::from_secs(4),
            )
            .await;

        let rtsp_base = source
            .rtsp_url
            .ok_or("No RTSP URL configured for this camera")?;
        let rtsp_auth_url = inject_rtsp_auth(&rtsp_base, &source.username, &source.password);
        let stamp = chrono::Local::now().format("%Y%m%d_%H%M%S").to_string();
        let filename = format!("Manual_{stamp}.mp4");
        let staging_path = self
            .storage
            .uploads_tmp
            .join(format!("cctv_live_{}_{}.mp4", cam_id, Uuid::new_v4().simple()));

        let mut cmd = Command::new("ffmpeg");
        cmd.args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-rtsp_transport",
            "tcp",
            "-i",
            &rtsp_auth_url,
            "-c",
            "copy",
            "-movflags",
            "+frag_keyframe+empty_moov+default_base_moof",
            "-y",
            staging_path.to_string_lossy().as_ref(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("FFMPEG_UNAVAILABLE: failed to start ffmpeg: {e}"))?;
        let stdin = child.stdin.take();
        let started_at = now_ts();
        info!(camera_id = %cam_id, file = %filename, "Started live-stream FFmpeg recording");
        self.live_sessions.lock().await.insert(
            cam_id.to_string(),
            LiveRecordSession {
                child,
                stdin,
                staging_path,
                started_at,
                filename: filename.clone(),
            },
        );
        Ok(json!({
            "ok": true,
            "mode": "live_stream",
            "started_at": started_at,
            "filename": filename,
        }))
    }

    pub async fn stop_live_recording(&self, cam_id: &str) -> Result<Value, String> {
        let mut session = self
            .live_sessions
            .lock()
            .await
            .remove(cam_id)
            .ok_or_else(|| "No active live-stream recording for this camera".to_string())?;
        let staged = StagedRecording(session.staging_path.clone());

        if let Some(mut stdin) = session.stdin.take() {
            let _ = stdin.write_all(b"q\n").await;
            let _ = stdin.flush().await;
            drop(stdin);
        }
        let exited = tokio::time::timeout(Duration::from_secs(6), session.child.wait()).await;
        if exited.is_err() {
            let _ = session.child.start_kill();
            let _ = session.child.wait().await;
        }

        let meta = tokio::fs::metadata(&staged.0)
            .await
            .map_err(|_| "Live recording produced no file (check RTSP connectivity)".to_string())?;
        if meta.len() < 4096 {
            return Err("Live recording was too short or received no video frames".into());
        }

        let day_folder = chrono::Local::now().format("%Y-%m-%d").to_string();
        let remote_key = format!("{day_folder}/{}", session.filename);
        let stored = self
            .finalize_and_index(
                cam_id,
                &day_folder,
                &session.filename,
                &remote_key,
                &staged.0,
                session.started_at,
                "live_stream",
            )
            .await?;
        Ok(stored)
    }

    pub async fn ingest_recording(
        &self,
        cam_id: &str,
        filename: &str,
        recorded_at_ms: Option<i64>,
        expected_sha256: Option<&str>,
        mut body: axum::body::BodyDataStream,
    ) -> Result<Value, String> {
        self.ensure_enabled(cam_id)?;
        if !Self::is_valid_recording_filename(filename) {
            return Err("Invalid recording filename".into());
        }
        let staged = StagedRecording(
            self.storage
                .uploads_tmp
                .join(format!("cctv_ingest_{}.mp4", Uuid::new_v4().simple())),
        );
        let mut output = tokio::fs::File::create(&staged.0)
            .await
            .map_err(|e| e.to_string())?;
        let mut hasher = Sha256::new();
        let mut written = 0u64;
        while let Some(chunk) = body.next().await {
            let chunk = chunk.map_err(|_| "Upload stream interrupted".to_string())?;
            written += chunk.len() as u64;
            if written > MAX_INGEST_BYTES {
                return Err("Recording exceeds max upload size (512 MB)".into());
            }
            hasher.update(&chunk);
            output.write_all(&chunk).await.map_err(|e| e.to_string())?;
        }
        if written < 1024 {
            return Err("Uploaded recording is empty or truncated".into());
        }
        output.sync_all().await.map_err(|e| e.to_string())?;
        drop(output);

        if let Some(exp) = expected_sha256.filter(|s| !s.is_empty()) {
            let actual = hex::encode(hasher.finalize());
            if !actual.eq_ignore_ascii_case(exp) {
                return Err("Recording checksum mismatch".into());
            }
        }

        let recorded_at = recorded_at_ms
            .map(|ms| if ms > 10_000_000_000 { ms / 1000 } else { ms })
            .unwrap_or_else(now_ts);
        let day_folder = chrono::DateTime::from_timestamp(recorded_at, 0)
            .map(|dt| dt.with_timezone(&chrono::Local).format("%Y-%m-%d").to_string())
            .unwrap_or_else(|| chrono::Local::now().format("%Y-%m-%d").to_string());
        let remote_key = format!("{day_folder}/{filename}");

        self.finalize_and_index(
            cam_id,
            &day_folder,
            filename,
            &remote_key,
            &staged.0,
            recorded_at,
            "push",
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn finalize_and_index(
        &self,
        cam_id: &str,
        folder: &str,
        filename: &str,
        remote_key: &str,
        staged_path: &Path,
        recorded_at: i64,
        source_kind: &str,
    ) -> Result<Value, String> {
        // Optional faststart remux so browser playback starts without downloading whole file
        let faststart_candidate = self
            .storage
            .uploads_tmp
            .join(format!("cctv_fs_{}.mp4", Uuid::new_v4().simple()));
        let _fs_guard = StagedRecording(faststart_candidate.clone());
        let use_path = match maybe_remux_faststart(staged_path, &faststart_candidate).await {
            true => faststart_candidate.clone(),
            false => staged_path.to_path_buf(),
        };

        let (valid_video, codec_info) = validate_mp4_file(&use_path).await;
        let written = tokio::fs::metadata(&use_path)
            .await
            .map_err(|e| e.to_string())?
            .len() as i64;

        let storage = self.storage.clone();
        let db = self.db.clone();
        let directory = format!("/Backups/Alpha Cam/{cam_id}/{folder}");
        let fname = filename.to_owned();
        let cid = cam_id.to_owned();
        let rkey = remote_key.to_owned();
        let skind = source_kind.to_owned();
        let cinfo = codec_info.clone();

        let (rec_id, file_id) = tokio::task::spawn_blocking(move || -> Result<(String, String), String> {
            // Store camera recordings as "shared" so all authenticated Alpha Cloud users can play them.
            let stored = storage.finalize_staged_file(
                &directory, &fname, &use_path, "auto", None, "shared", None, false,
            )?;
            let fid = stored["id"]
                .as_str()
                .ok_or("Backup storage returned no file ID")?
                .to_string();
            let rid = Uuid::new_v4().simple().to_string();
            db.lock()
                .execute(
                    "INSERT INTO cctv_recordings (id, camera_id, remote_filename, local_file_id, size_bytes, recorded_at, synced_at, source_kind, codec_info, valid_video) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                     ON CONFLICT(camera_id, remote_filename) DO UPDATE SET \
                     local_file_id=excluded.local_file_id, size_bytes=excluded.size_bytes, \
                     recorded_at=excluded.recorded_at, synced_at=excluded.synced_at, \
                     source_kind=excluded.source_kind, codec_info=excluded.codec_info, \
                     valid_video=excluded.valid_video",
                    params![
                        rid,
                        cid,
                        rkey,
                        fid,
                        written,
                        recorded_at,
                        now_ts(),
                        skind,
                        cinfo,
                        if valid_video { 1 } else { 0 }
                    ],
                )
                .map_err(|e| e.to_string())?;
            Ok((rid, fid))
        })
        .await
        .map_err(|e| e.to_string())??;

        Ok(json!({
            "ok": true,
            "id": rec_id,
            "file_id": file_id,
            "remote_filename": remote_key,
            "size_bytes": written,
            "source_kind": source_kind,
            "valid_video": valid_video,
            "codec_info": codec_info,
        }))
    }

    pub fn start_scheduled_backups(&self, cfg: &CctvConfig) {
        // One-shot background audit to flag legacy broken MP4s missing SPS/PPS headers
        let audit_mgr = self.clone();
        tokio::task::spawn_blocking(move || {
            audit_mgr.audit_untagged_recordings();
        });
        // Hourly tiered lifecycle pass: compress unseen >7d, zip-archive unseen >30d, auto-delete >180d
        let lc_mgr = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                let ids: Vec<String> = lc_mgr
                    .list_cameras()
                    .into_iter()
                    .filter_map(|c| c["id"].as_str().map(str::to_owned))
                    .collect();
                for id in ids {
                    let _ = lc_mgr.run_lifecycle_pass(&id).await;
                }
            }
        });
        if cfg.backup_interval_seconds == 0 {
            return;
        }
        let base_interval = Duration::from_secs(cfg.backup_interval_seconds.max(60));
        let manager = self.clone();
        tokio::spawn(async move {
            let mut fail_streak: HashMap<String, u32> = HashMap::new();
            let mut next_attempt: HashMap<String, tokio::time::Instant> = HashMap::new();
            loop {
                tokio::time::sleep(base_interval).await;
                let now = tokio::time::Instant::now();
                let ids: Vec<String> = manager
                    .list_cameras()
                    .into_iter()
                    .filter(|c| c["configured"].as_bool() == Some(true) && c["has_credentials"].as_bool() == Some(true))
                    .filter_map(|c| c["id"].as_str().map(str::to_owned))
                    .collect();
                for id in &ids {
                    if let Some(&due) = next_attempt.get(id) {
                        if now < due {
                            continue;
                        }
                    }
                    match manager.sync_recordings(id).await {
                        Ok(_) => {
                            if fail_streak.remove(id).unwrap_or(0) > 0 {
                                info!(camera_id = %id, "Alpha Cam backup recovered");
                            }
                            next_attempt.remove(id);
                        }
                        Err(error) => {
                            let streak = fail_streak.entry(id.clone()).or_insert(0);
                            *streak = streak.saturating_add(1);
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
        let cam_lock = self.backup_lock_for(cam_id);
        let _guard = cam_lock
            .try_lock_owned()
            .map_err(|_| "A camera backup is already running for this camera".to_string())?;
        let source = self.ensure_enabled(cam_id)?;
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

        let mut synced = 0usize;
        let mut invalid_count = 0usize;
        // Iterate newest-first (Alpha Cam already sorts descending by lastModifiedMs)
        for rec in recordings.iter() {
            let Some(file) = rec["file"].as_str() else {
                continue;
            };
            let expected_size = rec["sizeBytes"].as_u64().filter(|size| *size > 0);
            if expected_size.is_none() || !Self::is_valid_recording_path(file) {
                continue;
            }
            let Some((folder, filename)) = file.rsplit_once('/') else {
                continue;
            };
            // Only skip if an active (non-deleted, non-expired) backup exists
            let already_backed_up = self
                .db
                .lock()
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM cctv_recordings WHERE camera_id=? AND remote_filename=? AND local_file_id IS NOT NULL)",
                    params![cam_id, file],
                    |row| row.get::<_, bool>(0),
                )
                .map_err(|e| e.to_string())?;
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
            let ct = response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !ct.starts_with("video/mp4") && !ct.starts_with("application/octet-stream") {
                return Err(format!("Alpha Cam returned unexpected content type: {ct}"));
            }
            if let (Some(cl), Some(exp)) = (response.content_length(), expected_size) {
                if cl != exp {
                    return Err("Alpha Cam returned unexpected recording size".into());
                }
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
                if written > MAX_INGEST_BYTES {
                    return Err("Camera recording exceeded maximum transfer size".into());
                }
                output.write_all(&chunk).await.map_err(|e| e.to_string())?;
            }
            if let Some(exp) = expected_size {
                if written != exp {
                    return Err("Camera download incomplete".into());
                }
            }
            output.sync_all().await.map_err(|e| e.to_string())?;
            drop(output);

            let recorded_at = rec["lastModifiedMs"]
                .as_i64()
                .map(|ts| ts / 1000)
                .unwrap_or_else(now_ts);
            let res = self
                .finalize_and_index(cam_id, folder, filename, file, &staged.0, recorded_at, "pull")
                .await?;
            if res["valid_video"].as_bool() == Some(false) {
                invalid_count += 1;
            }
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
        Ok(json!({
            "synced": synced,
            "invalid_clips": invalid_count,
            "purged": purged,
            "remote_count": recordings.len()
        }))
    }

    pub fn delete_recording(&self, cam_id: &str, rec_id: &str) -> Result<bool, String> {
        let row_opt: Option<(Option<String>, Option<String>, Option<String>)> = self
            .db
            .lock()
            .query_row(
                "SELECT local_file_id, archive_volume_id, archive_rel_path FROM cctv_recordings WHERE id = ? AND camera_id = ?",
                params![rec_id, cam_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((file_id_opt, _arch_vid, _arch_rel)) = row_opt else {
            return Ok(false);
        };
        if let Some(file_id) = file_id_opt {
            let _ = self.storage.purge_file(&file_id);
        }
        self.db
            .lock()
            .execute(
                "UPDATE cctv_recordings SET local_file_id=NULL, storage_tier='deleted', archive_rel_path=NULL, archive_volume_id=NULL, archive_entry=NULL WHERE id=? AND camera_id=?",
                params![rec_id, cam_id],
            )
            .map_err(|e| e.to_string())?;
        Ok(true)
    }

    pub fn batch_delete_recordings(&self, cam_id: &str, ids: &[String], all_broken: bool) -> Result<Value, String> {
        let target_ids: Vec<String> = if all_broken {
            self.db
                .lock()
                .prepare("SELECT id FROM cctv_recordings WHERE camera_id = ? AND valid_video = 0 AND (local_file_id IS NOT NULL OR storage_tier = 'archived')")
                .and_then(|mut st| {
                    let rs = st.query_map(params![cam_id], |r| r.get::<_, String>(0))?;
                    Ok(rs.filter_map(Result::ok).collect())
                })
                .map_err(|e| e.to_string())?
        } else {
            ids.to_vec()
        };
        let mut deleted = 0usize;
        for rid in target_ids {
            if self.delete_recording(cam_id, &rid).unwrap_or(false) {
                deleted += 1;
            }
        }
        Ok(json!({ "ok": true, "deleted": deleted }))
    }

    pub fn mark_recording_viewed(&self, cam_id: &str, rec_id: &str) {
        let _ = self.db.lock().execute(
            "UPDATE cctv_recordings SET last_viewed_at=? WHERE id=? AND camera_id=?",
            params![now_ts(), rec_id, cam_id],
        );
    }

    /// Resolves a recording (raw, compressed, OR extracted on-demand from a monthly `.zip` archive) to a playable local MP4 path.
    pub fn resolve_playable_recording(&self, cam_id: &str, rec_id: &str) -> Result<(PathBuf, String), String> {
        let row: (Option<String>, String, Option<String>, Option<String>, Option<String>, String) = self
            .db
            .lock()
            .query_row(
                "SELECT local_file_id, COALESCE(storage_tier,'raw'), archive_volume_id, archive_rel_path, archive_entry, remote_filename \
                 FROM cctv_recordings WHERE id=? AND camera_id=?",
                params![rec_id, cam_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .map_err(|_| "Recording not found".to_string())?;
        self.mark_recording_viewed(cam_id, rec_id);
        let (file_id_opt, tier, arch_vid, arch_rel, arch_entry, remote_filename) = row;
        let display_name = remote_filename.rsplit('/').next().unwrap_or("recording.mp4").to_string();

        if tier == "archived" {
            let (Some(vid), Some(rel), Some(entry)) = (arch_vid, arch_rel, arch_entry) else {
                return Err("Archive metadata missing".into());
            };
            let zip_path = self.storage.resolve_physical_path(&vid, &rel)?;
            let cache_dir = self.storage.uploads_tmp.join("cctv_zip_cache");
            let _ = std::fs::create_dir_all(&cache_dir);
            let out_path = cache_dir.join(format!("{rec_id}.mp4"));
            if !out_path.is_file() {
                let zfile = std::fs::File::open(&zip_path).map_err(|e| format!("Archive missing: {e}"))?;
                let mut archive = zip::ZipArchive::new(zfile).map_err(|e| format!("Invalid ZIP archive: {e}"))?;
                let mut entry_file = archive.by_name(&entry).map_err(|e| format!("Clip missing in archive: {e}"))?;
                let mut out = std::fs::File::create(&out_path).map_err(|e| e.to_string())?;
                std::io::copy(&mut entry_file, &mut out).map_err(|e| e.to_string())?;
            }
            return Ok((out_path, display_name));
        }

        let Some(file_id) = file_id_opt else {
            return Err("Recording file is unavailable".into());
        };
        let rec = self.storage.get_file(&file_id).ok_or("File record missing")?;
        let phys = self.storage.resolve_physical_path(
            rec["volume_id"].as_str().unwrap_or(""),
            rec["rel_path"].as_str().unwrap_or(""),
        )?;
        Ok((phys, display_name))
    }

    /// Runs tiered storage optimization for one camera:
    /// 1) Compress unseen > `compress_after_days` (default 7d) with H.264/AAC (keeps playable)
    /// 2) Group & deflate unseen > `archive_after_days` (default 30d) into monthly `.zip` archives
    /// 3) Auto-delete > `auto_delete_days` (default 180d) when `auto_delete_expired` is enabled
    pub async fn run_lifecycle_pass(&self, cam_id: &str) -> Result<Value, String> {
        let now = now_ts();
        let (comp_days, arch_days, del_days, comp_en, arch_en, del_en): (i64, i64, i64, i64, i64, i64) = self
            .db
            .lock()
            .query_row(
                "SELECT COALESCE(compress_after_days,7), COALESCE(archive_after_days,30), \
                 COALESCE(auto_delete_days,180), COALESCE(auto_compress_enabled,1), \
                 COALESCE(auto_archive_enabled,1), COALESCE(auto_delete_expired,0) \
                 FROM cctv_cameras WHERE id=?",
                params![cam_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .map_err(|_| "Camera not found".to_string())?;

        let mut compressed = 0usize;
        let mut archived = 0usize;
        let mut deleted = 0usize;

        // Tier 1: Compress unseen > comp_days (max 5 per pass to protect thermals)
        if comp_en == 1 && probe_ffmpeg_capabilities()["ffmpeg"].as_bool() == Some(true) {
            let cutoff = now - comp_days.max(1) * 86_400;
            let candidates: Vec<(String, String, i64)> = self
                .db
                .lock()
                .prepare(
                    "SELECT id, local_file_id, size_bytes FROM cctv_recordings \
                     WHERE camera_id=? AND local_file_id IS NOT NULL AND valid_video=1 \
                     AND COALESCE(storage_tier,'raw')='raw' \
                     AND COALESCE(last_viewed_at, recorded_at) < ? \
                     ORDER BY recorded_at ASC LIMIT 5",
                )
                .and_then(|mut st| {
                    let rs = st.query_map(params![cam_id, cutoff], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                    Ok(rs.filter_map(Result::ok).collect())
                })
                .unwrap_or_default();
            for (rid, fid, orig_sz) in candidates {
                let Some(frec) = self.storage.get_file(&fid) else { continue };
                let Ok(phys) = self.storage.resolve_physical_path(
                    frec["volume_id"].as_str().unwrap_or(""),
                    frec["rel_path"].as_str().unwrap_or(""),
                ) else { continue };
                if !phys.is_file() { continue; }
                let tmp_out = self.storage.uploads_tmp.join(format!("cctv_comp_{rid}.mp4"));
                let _g = StagedRecording(tmp_out.clone());
                let status = Command::new("ffmpeg")
                    .args([
                        "-hide_banner", "-loglevel", "error", "-y",
                        "-i", phys.to_string_lossy().as_ref(),
                        "-c:v", "libx264", "-preset", "veryfast", "-crf", "30",
                        "-c:a", "aac", "-b:a", "32k",
                        "-movflags", "+faststart",
                        tmp_out.to_string_lossy().as_ref(),
                    ])
                    .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
                    .status()
                    .await;
                if let Ok(st) = status {
                    if st.success() {
                        if let Ok(meta) = std::fs::metadata(&tmp_out) {
                            let new_sz = meta.len() as i64;
                            if new_sz > 4096 && new_sz < (orig_sz * 90) / 100 && check_file_avcc(&tmp_out) == Some(true) {
                                if std::fs::copy(&tmp_out, &phys).is_ok() {
                                    let _ = self.db.lock().execute(
                                        "UPDATE files SET size_bytes=?, updated_at=? WHERE id=?",
                                        params![new_sz, now, fid],
                                    );
                                    let _ = self.db.lock().execute(
                                        "UPDATE cctv_recordings SET size_bytes=?, storage_tier='compressed', compressed_at=? WHERE id=?",
                                        params![new_sz, now, rid],
                                    );
                                    compressed += 1;
                                }
                            } else {
                                // Already optimal; mark compressed so we don't re-encode forever
                                let _ = self.db.lock().execute(
                                    "UPDATE cctv_recordings SET storage_tier='compressed', compressed_at=? WHERE id=?",
                                    params![now, rid],
                                );
                            }
                        }
                    }
                }
            }
        }

        // Tier 2: Monthly ZIP bundle unseen > arch_days
        if arch_en == 1 {
            let cutoff = now - arch_days.max(1) * 86_400;
            let to_zip: Vec<(String, String, String, i64)> = self
                .db
                .lock()
                .prepare(
                    "SELECT id, local_file_id, remote_filename, recorded_at FROM cctv_recordings \
                     WHERE camera_id=? AND local_file_id IS NOT NULL AND valid_video=1 \
                     AND COALESCE(storage_tier,'raw') IN ('raw','compressed') \
                     AND COALESCE(last_viewed_at, recorded_at) < ? \
                     ORDER BY recorded_at ASC LIMIT 25",
                )
                .and_then(|mut st| {
                    let rs = st.query_map(params![cam_id, cutoff], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
                    Ok(rs.filter_map(Result::ok).collect())
                })
                .unwrap_or_default();
            if !to_zip.is_empty() {
                let mut by_month: HashMap<String, Vec<(String, String, String)>> = HashMap::new();
                for (rid, fid, rname, rec_at) in to_zip {
                    let ym = chrono::DateTime::from_timestamp(rec_at, 0)
                        .map(|dt| dt.with_timezone(&chrono::Local).format("%Y-%m").to_string())
                        .unwrap_or_else(|| chrono::Local::now().format("%Y-%m").to_string());
                    by_month.entry(ym).or_default().push((rid, fid, rname));
                }
                for (ym, items) in by_month {
                    let arch_vdir = format!("/Backups/Alpha Cam/{cam_id}/archives");
                    let _ = self.storage.ensure_dir(&arch_vdir, "auto");
                    let vol = match self.storage.select_volume(10 * 1024 * 1024, None, &arch_vdir) {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                    let vid = vol["id"].as_str().unwrap_or("").to_string();
                    let rel = format!("Backups/Alpha Cam/{cam_id}/archives/{ym}.zip");
                    let Ok(zip_phys) = self.storage.resolve_physical_path(&vid, &rel) else { continue };
                    if let Some(p) = zip_phys.parent() {
                        let _ = std::fs::create_dir_all(p);
                    }
                    let mut existing_entries: Vec<(String, Vec<u8>)> = Vec::new();
                    if zip_phys.is_file() {
                        if let Ok(zf) = std::fs::File::open(&zip_phys) {
                            if let Ok(mut zr) = zip::ZipArchive::new(zf) {
                                for i in 0..zr.len() {
                                    if let Ok(mut e) = zr.by_index(i) {
                                        let Ok(name) = e.name().map(|n| n.into_owned()) else { continue };
                                        let mut buf = Vec::new();
                                        if e.read_to_end(&mut buf).is_ok() {
                                            existing_entries.push((name, buf));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    let tmp_zip = zip_phys.with_extension("zip.tmp");
                    let mut added: Vec<(String, String, String)> = Vec::new();
                    if let Ok(out_f) = std::fs::File::create(&tmp_zip) {
                        let mut zw = zip::ZipWriter::new(out_f);
                        let opts = zip::write::SimpleFileOptions::default()
                            .compression_method(zip::CompressionMethod::Deflated);
                        for (name, data) in existing_entries {
                            if zw.start_file(&name, opts).is_ok() {
                                let _ = std::io::Write::write_all(&mut zw, &data);
                            }
                        }
                        for (rid, fid, rname) in items {
                            let Some(frec) = self.storage.get_file(&fid) else { continue };
                            let Ok(phys) = self.storage.resolve_physical_path(
                                frec["volume_id"].as_str().unwrap_or(""),
                                frec["rel_path"].as_str().unwrap_or(""),
                            ) else { continue };
                            let entry_name = rname.replace('/', "_");
                            if let Ok(bytes) = std::fs::read(&phys) {
                                if zw.start_file(&entry_name, opts).is_ok()
                                    && std::io::Write::write_all(&mut zw, &bytes).is_ok()
                                {
                                    added.push((rid, fid, entry_name));
                                }
                            }
                        }
                        if zw.finish().is_ok() && std::fs::rename(&tmp_zip, &zip_phys).is_ok() {
                            for (rid, fid, entry_name) in added {
                                let _ = self.storage.purge_file(&fid);
                                let _ = self.db.lock().execute(
                                    "UPDATE cctv_recordings SET local_file_id=NULL, storage_tier='archived', archive_volume_id=?, archive_rel_path=?, archive_entry=? WHERE id=?",
                                    params![vid, rel, entry_name, rid],
                                );
                                archived += 1;
                            }
                        } else {
                            let _ = std::fs::remove_file(&tmp_zip);
                        }
                    }
                }
            }
        }

        // Tier 3: Auto-delete older than del_days (default 180 days / 6 months)
        if del_en == 1 && del_days > 0 {
            let cutoff = now - del_days * 86_400;
            let expired: Vec<String> = self
                .db
                .lock()
                .prepare("SELECT id FROM cctv_recordings WHERE camera_id=? AND recorded_at < ? AND (local_file_id IS NOT NULL OR storage_tier='archived')")
                .and_then(|mut st| {
                    let rs = st.query_map(params![cam_id, cutoff], |r| r.get::<_, String>(0))?;
                    Ok(rs.filter_map(Result::ok).collect())
                })
                .unwrap_or_default();
            for rid in expired {
                if self.delete_recording(cam_id, &rid).unwrap_or(false) {
                    deleted += 1;
                }
            }
        }

        Ok(json!({ "ok": true, "compressed": compressed, "archived": archived, "deleted": deleted }))
    }

    /// Checks legacy `cctv_recordings` rows lacking `codec_info` and flags broken empty-`avcC` MP4s.
    pub fn audit_untagged_recordings(&self) {
        let rows: Vec<(String, String, String)> = self
            .db
            .lock()
            .prepare(
                "SELECT cr.id, f.volume_id, f.rel_path FROM cctv_recordings cr \
                 JOIN files f ON f.id = cr.local_file_id \
                 WHERE cr.local_file_id IS NOT NULL AND cr.codec_info IS NULL LIMIT 500",
            )
            .and_then(|mut st| {
                let rs = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                Ok(rs.filter_map(Result::ok).collect())
            })
            .unwrap_or_default();
        let mut flagged = 0usize;
        for (rid, vid, rel) in rows {
            let Ok(phys) = self.storage.resolve_physical_path(&vid, &rel) else {
                continue;
            };
            match check_file_avcc(&phys) {
                Some(false) => {
                    let _ = self.db.lock().execute(
                        "UPDATE cctv_recordings SET valid_video=0, codec_info='Broken legacy MP4 (missing SPS/PPS)' WHERE id=?",
                        params![rid],
                    );
                    flagged += 1;
                }
                Some(true) => {
                    let _ = self.db.lock().execute(
                        "UPDATE cctv_recordings SET valid_video=1, codec_info='h264 (avcC ok)' WHERE id=?",
                        params![rid],
                    );
                }
                None => {}
            }
        }
        if flagged > 0 {
            warn!(flagged, "Flagged broken legacy Alpha Cam recordings missing SPS/PPS");
        }
    }

    pub fn list_archived_recordings(&self, cam_id: &str) -> Vec<Value> {
        let conn = self.db.lock();
        conn.prepare(
            "SELECT cr.id, cr.camera_id, cr.remote_filename, cr.local_file_id, cr.size_bytes, cr.recorded_at, cr.synced_at, \
             f.virtual_path, f.volume_id, COALESCE(cr.source_kind,'pull'), cr.codec_info, COALESCE(cr.valid_video,1), \
             COALESCE(cr.storage_tier,'raw'), cr.last_viewed_at, cr.archive_rel_path \
             FROM cctv_recordings cr LEFT JOIN files f ON f.id = cr.local_file_id \
             WHERE cr.camera_id = ? AND ((f.id IS NOT NULL AND f.is_trashed=0) OR cr.storage_tier='archived') \
             ORDER BY cr.recorded_at DESC",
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
                    "source_kind": r.get::<_, String>(9)?,
                    "codec_info": r.get::<_, Option<String>>(10)?,
                    "valid_video": r.get::<_, i64>(11)? == 1,
                    "storage_tier": r.get::<_, String>(12)?,
                    "last_viewed_at": r.get::<_, Option<i64>>(13)?,
                    "archive_rel_path": r.get::<_, Option<String>>(14)?,
                }))
            })?;
            Ok(rows.filter_map(Result::ok).collect())
        })
        .unwrap_or_default()
    }
}

trait StrFallback {
    fn if_empty_then<'a>(&'a self, fallback: &'a str) -> &'a str;
}
impl StrFallback for str {
    fn if_empty_then<'a>(&'a self, fallback: &'a str) -> &'a str {
        if self.is_empty() {
            fallback
        } else {
            self
        }
    }
}

fn sha256_hex_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn normalize_rtsp_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("rtsp://") {
        if !rest.contains('/') {
            return format!("{trimmed}/stream");
        }
    }
    trimmed.to_string()
}

fn derive_rtsp_from_http(base_url: &str) -> Option<String> {
    let rest = base_url
        .strip_prefix("http://")
        .or_else(|| base_url.strip_prefix("https://"))?;
    let host_port = rest.split('/').next()?;
    let host = host_port.split(':').next()?;
    if host.is_empty() {
        return None;
    }
    Some(format!("rtsp://{host}:8554/stream"))
}

fn inject_rtsp_auth(rtsp_url: &str, username: &str, password: &str) -> String {
    if password.is_empty() || rtsp_url.contains('@') {
        return rtsp_url.to_string();
    }
    if let Some(rest) = rtsp_url.strip_prefix("rtsp://") {
        return format!(
            "rtsp://{}:{}@{rest}",
            urlencoding::encode(username),
            urlencoding::encode(password)
        );
    }
    rtsp_url.to_string()
}

/// Scans the head and tail of an MP4 for the `avcC` atom and validates SPS/PPS counts.
/// Returns `Some(true)` if valid SPS>=1 & PPS>=1, `Some(false)` if invalid/empty, `None` if no `avcC` found.
pub fn parse_avcc_sps_pps_valid(buf: &[u8]) -> Option<bool> {
    if buf.len() < 15 {
        return None;
    }
    for i in 4..=buf.len().saturating_sub(11) {
        if &buf[i..i + 4] == b"avcC" {
            let off = i + 4;
            if off + 7 > buf.len() {
                return Some(false);
            }
            let num_sps = (buf[off + 5] & 0x1F) as usize;
            if num_sps < 1 {
                return Some(false);
            }
            let mut cursor = off + 6;
            for _ in 0..num_sps {
                if cursor + 2 > buf.len() {
                    return Some(false);
                }
                let slen = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]) as usize;
                cursor += 2 + slen;
            }
            if cursor >= buf.len() {
                return Some(false);
            }
            let num_pps = buf[cursor] as usize;
            return Some(num_pps >= 1);
        }
    }
    None
}

fn check_file_avcc(path: &Path) -> Option<bool> {
    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    if len < 32 {
        return Some(false);
    }
    let head_len = len.min(65_536) as usize;
    let mut head = vec![0u8; head_len];
    f.read_exact(&mut head).ok()?;
    if let Some(res) = parse_avcc_sps_pps_valid(&head) {
        return Some(res);
    }
    if len > head_len as u64 {
        let tail_len = len.min(131_072) as usize;
        let mut tail = vec![0u8; tail_len];
        f.seek(SeekFrom::End(-(tail_len as i64))).ok()?;
        f.read_exact(&mut tail).ok()?;
        return parse_avcc_sps_pps_valid(&tail);
    }
    None
}

fn needs_faststart(path: &Path) -> bool {
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let read_len = len.min(65_536) as usize;
    if read_len < 32 {
        return false;
    }
    let mut buf = vec![0u8; read_len];
    if f.read_exact(&mut buf).is_err() {
        return false;
    }
    let moov_pos = buf.windows(4).position(|w| w == b"moov");
    let mdat_pos = buf.windows(4).position(|w| w == b"mdat");
    matches!((moov_pos, mdat_pos), (None, Some(_)))
        || matches!((moov_pos, mdat_pos), (Some(mo), Some(md)) if mo > md)
}

async fn maybe_remux_faststart(input: &Path, output: &Path) -> bool {
    if !needs_faststart(input) {
        return false;
    }
    if probe_ffmpeg_capabilities()["ffmpeg"].as_bool() != Some(true) {
        return false;
    }
    let status = Command::new("ffmpeg")
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-y",
            "-i",
            input.to_string_lossy().as_ref(),
            "-c",
            "copy",
            "-movflags",
            "+faststart",
            output.to_string_lossy().as_ref(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
    match status {
        Ok(s) if s.success() => std::fs::metadata(output).map(|m| m.len() > 1024).unwrap_or(false),
        _ => false,
    }
}

async fn validate_mp4_file(path: &Path) -> (bool, Option<String>) {
    let avcc_check = check_file_avcc(path);
    if avcc_check == Some(false) {
        return (false, Some("Missing H.264 SPS/PPS in avcC header".into()));
    }
    if probe_ffmpeg_capabilities()["ffprobe"].as_bool() == Some(true) {
        let out = Command::new("ffprobe")
            .args([
                "-v",
                "error",
                "-select_streams",
                "v:0",
                "-show_entries",
                "stream=codec_name,width,height,pix_fmt",
                "-of",
                "json",
                path.to_string_lossy().as_ref(),
            ])
            .output()
            .await;
        if let Ok(o) = out {
            if o.status.success() {
                if let Ok(val) = serde_json::from_slice::<Value>(&o.stdout) {
                    if let Some(s) = val["streams"].as_array().and_then(|a| a.first()) {
                        let codec = s["codec_name"].as_str().unwrap_or("?");
                        let w = s["width"].as_i64().unwrap_or(0);
                        let h = s["height"].as_i64().unwrap_or(0);
                        let pix = s["pix_fmt"].as_str().unwrap_or("unknown");
                        let info = format!("{codec} {w}x{h} {pix}");
                        let ok = pix != "unknown" && w > 0 && h > 0;
                        return (ok, Some(info));
                    }
                }
            }
        }
    }
    // Without ffprobe, accept clips that pass avcC (or non-avcC test fixtures)
    (avcc_check.unwrap_or(true), None)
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

    fn make_test_env(name: &str) -> (PathBuf, PathBuf, Database, StorageManager, AppConfig) {
        let dir = std::env::temp_dir().join(format!("alpha-cam-{name}-{}", Uuid::new_v4()));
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
        let db = Database::open(&config.paths.db).unwrap();
        let storage = StorageManager::new(db.clone(), config.clone());
        (dir, volume, db, storage, config)
    }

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
                    (status, [("content-type", "video/mp4; charset=binary")], CLIP)
                }
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, camera).await.unwrap() });

        let (dir, volume, db, storage, mut config) = make_test_env("backup");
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
        let manager = CctvManager::new(db.clone(), storage.clone(), &config);

        assert!(manager.sync_recordings("camera").await.is_err());
        assert!(manager.list_archived_recordings("camera").is_empty());
        assert_eq!(std::fs::read_dir(&config.paths.uploads_tmp).unwrap().count(), 0);

        fail_download.store(false, Ordering::Relaxed);
        assert_eq!(manager.sync_recordings("camera").await.unwrap()["synced"], 1);
        assert_eq!(manager.sync_recordings("camera").await.unwrap()["synced"], 0);
        let records = manager.list_archived_recordings("camera");
        assert_eq!(records.len(), 1);
        let rec_id = records[0]["id"].as_str().unwrap().to_string();
        let copy = records[0]["virtual_path"].as_str().unwrap();
        assert_eq!(copy, format!("/Backups/Alpha Cam/camera/{FILE}"));
        assert_eq!(
            std::fs::read(volume.join(copy.trim_start_matches('/'))).unwrap(),
            CLIP
        );
        // All authenticated household users can view shared camera recordings
        assert!(storage.can_access(
            records[0]["local_file_id"].as_str().unwrap(),
            42,
            false,
            false
        ));

        // Verify deleted backup re-syncs cleanly instead of being permanently skipped!
        assert!(manager.delete_recording("camera", &rec_id).unwrap());
        assert!(manager.list_archived_recordings("camera").is_empty());
        assert_eq!(manager.sync_recordings("camera").await.unwrap()["synced"], 1);
        assert_eq!(manager.list_archived_recordings("camera").len(), 1);

        server.abort();
        let _ = server.await;
        drop((manager, storage, db));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn avcc_validator_detects_empty_and_valid_headers() {
        // Real broken 15-byte avcC captured from HomeCam_20261217_210648.mp4
        let broken = [
            0x00, 0x00, 0x00, 0x0f, b'a', b'v', b'c', b'C',
            0x01, 0x64, 0x00, 0x0d, 0xff, 0xe0, 0x00,
        ];
        assert_eq!(parse_avcc_sps_pps_valid(&broken), Some(false));

        // Real valid 41-byte avcC captured from NVR_cam1_MOTION_20261217_220544.mp4
        let valid_hex = "000000296176634301420029ffe10012674200298d8d40501ed3505020207844237001000468ca43c8";
        let valid = hex::decode(valid_hex).unwrap();
        assert_eq!(parse_avcc_sps_pps_valid(&valid), Some(true));
    }

    #[test]
    fn normalizes_rtsp_url_missing_stream_path() {
        assert_eq!(
            normalize_rtsp_url("rtsp://192.168.29.121:8554"),
            "rtsp://192.168.29.121:8554/stream"
        );
        assert_eq!(
            normalize_rtsp_url("rtsp://192.168.29.121:8554/"),
            "rtsp://192.168.29.121:8554/stream"
        );
        assert_eq!(
            normalize_rtsp_url("rtsp://192.168.29.121:8554/live"),
            "rtsp://192.168.29.121:8554/live"
        );
    }

    #[test]
    fn db_managed_camera_and_ingest_token_work_without_json_config() {
        let (dir, _volume, db, storage, config) = make_test_env("dbcam");
        let manager = CctvManager::new(db.clone(), storage.clone(), &config);

        let res = manager
            .upsert_camera(
                "m01-core",
                "Galaxy M01 Core",
                "http://192.168.29.121:8080",
                Some("rtsp://192.168.29.121:8554"),
                "homecam",
                Some("pw123456"),
                Some("live_stream"),
                14,
                false,
            )
            .unwrap();
        assert_eq!(res["rtsp_url"], "rtsp://192.168.29.121:8554/stream");
        assert_eq!(res["delivery_mode"], "live_stream");

        let token = manager.issue_ingest_token("m01-core").unwrap();
        assert!(manager.verify_ingest_token("m01-core", &token));
        assert!(!manager.verify_ingest_token("m01-core", "wrong-token"));

        let cams = manager.list_cameras();
        assert_eq!(cams.len(), 1);
        assert_eq!(cams[0]["configured"], true);
        assert_eq!(cams[0]["has_ingest_token"], true);

        drop((manager, storage, db));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn validates_cctv_ids_and_paths() {
        assert!(CctvManager::validate_cam_id("m01-core_1").is_ok());
        assert!(CctvManager::validate_cam_id("../bad").is_err());
        assert!(CctvManager::validate_cam_id("").is_err());

        assert!(CctvManager::is_valid_recording_path("2026-12-22/HomeCam_20261222_120000.mp4"));
        assert!(CctvManager::is_valid_recording_path("2026-12-22/NVR_cam1_MOTION_20261222.mp4"));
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
        let (dir, _volume, db, storage, mut config) = make_test_env("talk");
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
        let manager = CctvManager::new(db.clone(), storage.clone(), &config);

        let (ws_url, auth) = manager.talk_ws_target("m01").unwrap();
        assert_eq!(ws_url, "ws://192.168.29.121:8080/ws/talk");
        assert!(auth.as_deref().unwrap_or("").starts_with("Basic "));
        assert!(manager.talk_ws_target("unknown").is_err());

        drop((manager, storage, db));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
