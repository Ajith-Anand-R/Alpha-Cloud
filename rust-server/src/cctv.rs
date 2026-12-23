use crate::config::AppConfig;
use crate::db::{now_ts, Database};
use crate::security::{decrypt_secret, encrypt_secret};
use crate::storage::StorageManager;
use futures_util::StreamExt;
use parking_lot::Mutex;
use reqwest::Client;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

const CCTV_SEC_CTX: &str = "alpha-cloud:cctv-password:v1";

#[derive(Clone)]
pub struct CctvManager {
    db: Database,
    storage: StorageManager,
    master_key: String,
    clients: Arc<Mutex<HashMap<String, Client>>>,
}

impl CctvManager {
    pub fn new(db: Database, storage: StorageManager, cfg: &AppConfig) -> Self {
        let mgr = Self {
            db,
            storage,
            master_key: cfg.paths.session_key.clone(),
            clients: Arc::new(Mutex::new(HashMap::new())),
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
                encrypt_secret(&mgr.master_key, CCTV_SEC_CTX, &pw).unwrap_or(pw)
            };
            let _ = mgr.db.lock().execute(
                "INSERT INTO cctv_cameras (id, name, base_url, rtsp_url, username, password_enc, retention_days, auto_delete_expired) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(id) DO UPDATE SET name=excluded.name, base_url=excluded.base_url, rtsp_url=excluded.rtsp_url, \
                 username=excluded.username, password_enc=CASE WHEN excluded.password_enc != '' THEN excluded.password_enc ELSE cctv_cameras.password_enc END, \
                 retention_days=excluded.retention_days",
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
                let _ = mgr.db.lock().execute("UPDATE cctv_cameras SET password_enc=? WHERE id=?", params![enc, cid]);
            }
        }
        mgr
    }

    fn client_for(&self, cam_id: &str) -> Client {
        let mut map = self.clients.lock();
        if let Some(c) = map.get(cam_id) {
            return c.clone();
        }
        let c = Client::builder()
            .cookie_store(true)
            .connect_timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| Client::new());
        map.insert(cam_id.to_string(), c.clone());
        c
    }

    fn get_camera(&self, cam_id: &str) -> Result<(String, String, String, i64, i64), String> {
        let (base_url, username, stored_pw, ret, auto_d): (String, String, String, i64, i64) = self
            .db
            .lock()
            .query_row(
                "SELECT base_url, username, COALESCE(password_enc,''), retention_days, auto_delete_expired FROM cctv_cameras WHERE id = ?",
                params![cam_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .unwrap_or(None)
            .ok_or_else(|| format!("Unknown camera '{cam_id}'"))?;
        let (pw, _was_legacy) = decrypt_secret(&self.master_key, CCTV_SEC_CTX, &stored_pw).unwrap_or((String::new(), false));
        Ok((base_url, username, pw, ret, auto_d))
    }

    pub fn list_cameras(&self) -> Vec<Value> {
        let conn = self.db.lock();
        conn.prepare(
            "SELECT id, name, base_url, rtsp_url, username, retention_days, auto_delete_expired, last_status_json, last_seen_at, online, \
             (CASE WHEN COALESCE(password_enc,'') != '' THEN 1 ELSE 0 END) FROM cctv_cameras",
        )
        .and_then(|mut st| {
            let rows = st.query_map([], |r| {
                let st_json: Option<String> = r.get(7)?;
                let status = st_json.and_then(|s| serde_json::from_str::<Value>(&s).ok());
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "base_url": r.get::<_, String>(2)?,
                    "rtsp_url": r.get::<_, Option<String>>(3)?,
                    "username": r.get::<_, String>(4)?,
                    "retention_days": r.get::<_, i64>(5)?,
                    "auto_delete_expired": r.get::<_, i64>(6)?,
                    "status": status,
                    "last_seen_at": r.get::<_, Option<i64>>(8)?,
                    "online": r.get::<_, i64>(9)?,
                    "has_credentials": r.get::<_, i64>(10)?,
                }))
            })?;
            Ok(rows.filter_map(Result::ok).collect())
        })
        .unwrap_or_default()
    }

    pub fn set_credentials(&self, cam_id: &str, username: &str, password: &str) {
        let enc = encrypt_secret(&self.master_key, CCTV_SEC_CTX, password).unwrap_or_default();
        let _ = self.db.lock().execute(
            "UPDATE cctv_cameras SET username=?, password_enc=? WHERE id=?",
            params![username, enc, cam_id],
        );
        self.clients.lock().remove(cam_id);
    }

    pub fn update_retention(&self, cam_id: &str, days: i64, auto_del: bool) {
        let _ = self.db.lock().execute(
            "UPDATE cctv_cameras SET retention_days=?, auto_delete_expired=? WHERE id=?",
            params![days.max(1), if auto_del { 1 } else { 0 }, cam_id],
        );
    }

    async fn login(&self, cam_id: &str, base_url: &str, username: &str, password: &str) -> Result<(), String> {
        if password.is_empty() {
            return Err("Camera password not configured in Alpha Cloud".into());
        }
        let client = self.client_for(cam_id);
        let resp = client
            .post(format!("{base_url}/api/login"))
            .json(&json!({ "username": username, "password": password }))
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if resp.status().as_u16() >= 400 {
            return Err(format!("Camera login rejected ({})", resp.status()));
        }
        Ok(())
    }

    pub async fn request_camera(&self, cam_id: &str, path: &str, method: reqwest::Method, body: Option<Vec<u8>>, timeout_s: u64) -> Result<reqwest::Response, String> {
        let (base_url, username, password, _, _) = self.get_camera(cam_id)?;
        let url = format!("{base_url}{path}");
        for attempt in 0..2 {
            let client = self.client_for(cam_id);
            let mut req = client.request(method.clone(), &url);
            // timeout_s == 0 disables total-body timeout for live MJPEG streams
            if timeout_s > 0 {
                req = req.timeout(Duration::from_secs(timeout_s));
            }
            if let Some(b) = &body {
                req = req.header("Content-Type", "application/json").body(b.clone());
            }
            let resp = req.send().await.map_err(|e| e.to_string())?;
            if resp.status().as_u16() == 401 && attempt == 0 {
                self.login(cam_id, &base_url, &username, &password).await?;
                continue;
            }
            return Ok(resp);
        }
        Err("Camera authentication loop failed".into())
    }

    pub async fn poll_status(&self, cam_id: &str) -> Value {
        let now = now_ts();
        match self.request_camera(cam_id, "/api/status", reqwest::Method::GET, None, 4).await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(status) = resp.json::<Value>().await {
                    let _ = self.db.lock().execute(
                        "UPDATE cctv_cameras SET online=1, last_seen_at=?, last_status_json=? WHERE id=?",
                        params![now, status.to_string(), cam_id],
                    );
                    return json!({ "online": true, "status": status });
                }
            }
            _ => {}
        }
        let _ = self.db.lock().execute("UPDATE cctv_cameras SET online=0 WHERE id=?", params![cam_id]);
        json!({ "online": false })
    }

    pub async fn sync_recordings(&self, cam_id: &str) -> Result<Value, String> {
        let (_, _, _, retention_days, auto_del) = self.get_camera(cam_id)?;
        let resp = self.request_camera(cam_id, "/api/recordings", reqwest::Method::GET, None, 6).await?;
        let data: Value = resp.json().await.map_err(|e| e.to_string())?;
        let recs = data["recordings"].as_array().cloned().unwrap_or_default();
        let mut synced = 0i64;
        for rec in &recs {
            let Some(fname) = rec["file"].as_str() else { continue };
            let exists: bool = self
                .db
                .lock()
                .query_row(
                    "SELECT COUNT(*) FROM cctv_recordings WHERE camera_id=? AND remote_filename=?",
                    params![cam_id, fname],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0)
                > 0;
            if exists {
                continue;
            }
            let safe_name = std::path::Path::new(fname)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if safe_name.is_empty() {
                continue;
            }
            let dl_path = format!("/api/recordings/download?file={}", urlencoding::encode(fname));
            let resp = self
                .request_camera(cam_id, &dl_path, reqwest::Method::GET, None, 120)
                .await?;
            let tmp_path = self.storage.uploads_tmp.join(format!("cctv_{}.mp4", Uuid::new_v4().simple()));
            let mut f = std::fs::File::create(&tmp_path).map_err(|e| e.to_string())?;
            let mut stream = resp.bytes_stream();
            let mut total_bytes = 0i64;
            while let Some(chunk) = stream.next().await {
                let bytes = match chunk {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = std::fs::remove_file(&tmp_path);
                        return Err(e.to_string());
                    }
                };
                total_bytes += bytes.len() as i64;
                if f.write_all(&bytes).is_err() {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err("CCTV disk write failed".into());
                }
            }
            let _ = f.flush();
            drop(f);
            let stored = self.storage.save_uploaded_stream(&format!("/CCTV/{cam_id}"), &safe_name, &tmp_path, "auto", None)?;
            let now = now_ts();
            let _ = self.db.lock().execute(
                "INSERT OR IGNORE INTO cctv_recordings (id, camera_id, remote_filename, local_file_id, size_bytes, recorded_at, synced_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                params![Uuid::new_v4().simple().to_string(), cam_id, fname, stored["id"].as_str(), total_bytes, now, now],
            );
            synced += 1;
        }
        let mut purged = 0i64;
        if auto_del == 1 {
            let cutoff = now_ts() - retention_days * 86400;
            let expired: Vec<(String, Option<String>)> = self
                .db
                .lock()
                .prepare("SELECT id, local_file_id FROM cctv_recordings WHERE camera_id=? AND recorded_at < ?")
                .and_then(|mut st| {
                    let rs = st.query_map(params![cam_id, cutoff], |r| Ok((r.get(0)?, r.get(1)?)))?;
                    Ok(rs.filter_map(Result::ok).collect())
                })
                .unwrap_or_default();
            for (rid, fid) in expired {
                if let Some(f) = fid {
                    let _ = self.storage.purge_file(&f);
                }
                let _ = self.db.lock().execute("DELETE FROM cctv_recordings WHERE id=?", params![rid]);
                purged += 1;
            }
        }
        Ok(json!({ "synced": synced, "purged": purged, "remote_count": recs.len() }))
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
        let Some(local_fid) = fid_opt else {
            return Ok(false);
        };
        if let Some(fid) = local_fid {
            let _ = self.storage.purge_file(&fid);
        }
        self.db
            .lock()
            .execute("DELETE FROM cctv_recordings WHERE id = ? AND camera_id = ?", params![rec_id, cam_id])
            .map_err(|e| e.to_string())?;
        Ok(true)
    }

    pub fn list_archived_recordings(&self, cam_id: &str) -> Vec<Value> {
        let conn = self.db.lock();
        conn.prepare(
            "SELECT cr.id, cr.camera_id, cr.remote_filename, cr.local_file_id, cr.size_bytes, cr.recorded_at, cr.synced_at, f.virtual_path, f.volume_id \
             FROM cctv_recordings cr LEFT JOIN files f ON f.id = cr.local_file_id WHERE cr.camera_id = ? ORDER BY cr.recorded_at DESC",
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
