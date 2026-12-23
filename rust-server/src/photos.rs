use crate::config::AppConfig;
use crate::db::{now_ts, Database};
use crate::security::safe_join_root;
use crate::storage::StorageManager;
use chrono::{DateTime, Local, NaiveDateTime, TimeZone};
use exif::{In, Tag};
use image::imageops::FilterType;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;

const IMAGE_EXTS: &[&str] = &["jpg", "jpeg", "png", "webp", "gif", "bmp", "heic", "heif"];
const VIDEO_EXTS: &[&str] = &["mp4", "mov", "mkv", "webm", "avi", "3gp"];

pub fn is_media_name(name: &str) -> bool {
    let ext = Path::new(name)
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    IMAGE_EXTS.contains(&ext.as_str()) || VIDEO_EXTS.contains(&ext.as_str())
}

fn is_video_name(name: &str) -> bool {
    let ext = Path::new(name)
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    VIDEO_EXTS.contains(&ext.as_str())
}

fn parse_exif_datetime(raw: &str) -> Option<i64> {
    let trimmed = raw.trim().trim_matches('"');
    for fmt in ["%Y:%m:%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y:%m:%d"] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Local.from_local_datetime(&naive).single().map(|d| d.timestamp()).or_else(|| Some(naive.and_utc().timestamp()));
        }
    }
    None
}

fn read_exif_meta(phys: &Path) -> (Option<String>, Option<String>, Option<i64>) {
    let Ok(file) = File::open(phys) else { return (None, None, None) };
    let mut reader = BufReader::new(file);
    let Ok(exif) = exif::Reader::new().read_from_container(&mut reader) else {
        return (None, None, None);
    };
    let get_str = |tag: Tag| -> Option<String> {
        exif.get_field(tag, In::PRIMARY)
            .map(|f| f.display_value().with_unit(&exif).to_string().trim().trim_matches('"').to_string())
            .filter(|s| !s.is_empty())
    };
    let make = get_str(Tag::Make);
    let model = get_str(Tag::Model);
    let dt = get_str(Tag::DateTimeOriginal)
        .or_else(|| get_str(Tag::DateTime))
        .and_then(|s| parse_exif_datetime(&s));
    (make, model, dt)
}

#[derive(Clone)]
pub struct PhotoManager {
    db: Database,
    storage: StorageManager,
    thumbs_dir: PathBuf,
}

impl PhotoManager {
    pub fn new(db: Database, storage: StorageManager, cfg: &AppConfig) -> Self {
        Self {
            db,
            storage,
            thumbs_dir: cfg.paths.thumbs.clone(),
        }
    }

    pub fn index_file(&self, file_rec: &Value, generate_thumb: bool) -> Option<Value> {
        if file_rec["is_dir"].as_i64().unwrap_or(0) == 1 {
            return None;
        }
        let name = file_rec["name"].as_str()?;
        if !is_media_name(name) {
            return None;
        }
        let fid = file_rec["id"].as_str()?;
        let mut taken_at = file_rec["updated_at"].as_i64().unwrap_or_else(now_ts);
        let mut camera_make: Option<String> = None;
        let mut camera_model: Option<String> = None;
        let mut width: Option<i64> = None;
        let mut height: Option<i64> = None;
        let mut thumb_rel: Option<String> = None;

        if let Ok(phys) = self.storage.resolve_physical_path(
            file_rec["volume_id"].as_str().unwrap_or(""),
            file_rec["rel_path"].as_str().unwrap_or(""),
        ) {
            if phys.is_file() {
                let thumb_file = self.thumbs_dir.join(format!("{fid}.jpg"));
                if !is_video_name(name) {
                    let (mk, md, dt) = read_exif_meta(&phys);
                    camera_make = mk;
                    camera_model = md;
                    if let Some(d) = dt {
                        taken_at = d;
                    }
                    if let Ok(img) = image::open(&phys) {
                        width = Some(img.width() as i64);
                        height = Some(img.height() as i64);
                        if generate_thumb {
                            if !thumb_file.is_file() {
                                let thumb = img.resize(360, 360, FilterType::Triangle);
                                let _ = thumb.to_rgb8().save(&thumb_file);
                            }
                            if thumb_file.is_file() {
                                thumb_rel = Some(format!("{fid}.jpg"));
                            }
                        }
                    }
                } else if generate_thumb {
                    if !thumb_file.is_file() {
                        let _ = Command::new("ffmpeg")
                            .args(["-y", "-ss", "00:00:01", "-i"])
                            .arg(&phys)
                            .args(["-vframes", "1", "-vf", "scale=360:-1"])
                            .arg(&thumb_file)
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status();
                    }
                    if thumb_file.is_file() {
                        thumb_rel = Some(format!("{fid}.jpg"));
                    }
                }
            }
        }

        let conn = self.db.lock();
        let _ = conn.execute(
            "INSERT INTO photos (file_id, taken_at, camera_make, camera_model, width, height, thumb_path) \
             VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(file_id) DO UPDATE SET \
                taken_at=excluded.taken_at, \
                camera_make=COALESCE(excluded.camera_make, photos.camera_make), \
                camera_model=COALESCE(excluded.camera_model, photos.camera_model), \
                width=COALESCE(excluded.width, photos.width), \
                height=COALESCE(excluded.height, photos.height), \
                thumb_path=COALESCE(excluded.thumb_path, photos.thumb_path)",
            params![fid, taken_at, camera_make, camera_model, width, height, thumb_rel],
        );
        Some(json!({ "file_id": fid, "taken_at": taken_at, "camera_make": camera_make, "camera_model": camera_model, "width": width, "height": height, "thumb_path": thumb_rel }))
    }

    pub fn sync_all_media(&self, generate_thumbs: bool) -> Value {
        let rows: Vec<Value> = {
            let conn = self.db.lock();
            conn.prepare("SELECT id, name, is_dir, volume_id, rel_path, updated_at FROM files WHERE is_dir = 0 AND is_trashed = 0")
                .and_then(|mut st| {
                    let rs = st.query_map([], |r| {
                        Ok(json!({
                            "id": r.get::<_, String>(0)?,
                            "name": r.get::<_, String>(1)?,
                            "is_dir": r.get::<_, i64>(2)?,
                            "volume_id": r.get::<_, String>(3)?,
                            "rel_path": r.get::<_, String>(4)?,
                            "updated_at": r.get::<_, i64>(5)?,
                        }))
                    })?;
                    Ok(rs.filter_map(Result::ok).collect())
                })
                .unwrap_or_default()
        };
        let mut indexed = 0i64;
        for rec in rows {
            if self.index_file(&rec, generate_thumbs).is_some() {
                indexed += 1;
            }
        }
        json!({ "indexed": indexed })
    }

    pub fn list_timeline(&self, search: Option<&str>, album_id: Option<&str>, limit: i64) -> Vec<Value> {
        let conn = self.db.lock();
        let mut sql = String::from(
            "SELECT f.id, f.virtual_path, f.parent_path, f.name, f.volume_id, f.rel_path, f.size_bytes, f.mime_type, f.sha256, f.is_favorite, f.updated_at, \
             p.taken_at, p.camera_make, p.camera_model, p.width, p.height, p.thumb_path \
             FROM photos p JOIN files f ON f.id = p.file_id ",
        );
        let mut binds: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(alb) = album_id.filter(|s| !s.is_empty()) {
            sql.push_str("JOIN album_items ai ON ai.file_id = f.id AND ai.album_id = ? ");
            binds.push(alb.to_string().into());
        }
        sql.push_str("WHERE f.is_trashed = 0 ");
        if let Some(s) = search.filter(|x| !x.is_empty()) {
            sql.push_str("AND (f.name LIKE ? OR f.virtual_path LIKE ? OR p.camera_model LIKE ? OR p.camera_make LIKE ?) ");
            let q = format!("%{s}%");
            for _ in 0..4 {
                binds.push(q.clone().into());
            }
        }
        sql.push_str("ORDER BY p.taken_at DESC LIMIT ?");
        binds.push(limit.into());

        let mut stmt = match conn.prepare(&sql) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map(rusqlite::params_from_iter(binds), |r| {
            let name: String = r.get(3)?;
            let taken_at: i64 = r.get(11)?;
            let day = DateTime::from_timestamp(taken_at, 0)
                .map(|d| d.with_timezone(&Local).format("%Y-%m-%d").to_string())
                .unwrap_or_else(|| "1970-01-01".into());
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "virtual_path": r.get::<_, String>(1)?,
                "parent_path": r.get::<_, String>(2)?,
                "name": name,
                "volume_id": r.get::<_, String>(4)?,
                "rel_path": r.get::<_, String>(5)?,
                "size_bytes": r.get::<_, i64>(6)?,
                "mime_type": r.get::<_, String>(7)?,
                "sha256": r.get::<_, Option<String>>(8)?,
                "is_favorite": r.get::<_, i64>(9)?,
                "updated_at": r.get::<_, i64>(10)?,
                "taken_at": taken_at,
                "camera_make": r.get::<_, Option<String>>(12)?,
                "camera_model": r.get::<_, Option<String>>(13)?,
                "width": r.get::<_, Option<i64>>(14)?,
                "height": r.get::<_, Option<i64>>(15)?,
                "thumb_path": r.get::<_, Option<String>>(16)?,
                "date_group": day,
                "is_video": is_video_name(&name),
            }))
        })
        .map(|it| it.filter_map(Result::ok).collect())
        .unwrap_or_default()
    }

    pub fn check_existing_hashes(&self, list: &[String]) -> Vec<String> {
        if list.is_empty() {
            return vec![];
        }
        let clean: Vec<String> = list.iter().take(500).map(|s| s.to_lowercase()).collect();
        let placeholders = vec!["?"; clean.len()].join(",");
        let sql = format!("SELECT DISTINCT sha256 FROM files WHERE is_trashed = 0 AND sha256 IN ({placeholders})");
        let conn = self.db.lock();
        let Ok(mut stmt) = conn.prepare(&sql) else { return vec![] };
        let params: Vec<rusqlite::types::Value> = clean.into_iter().map(Into::into).collect();
        let mut out: Vec<String> = stmt
            .query_map(rusqlite::params_from_iter(params), |r| r.get::<_, String>(0))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default();
        out.sort();
        out
    }

    pub fn list_albums(&self) -> Vec<Value> {
        let conn = self.db.lock();
        conn.prepare(
            "SELECT a.id, a.name, a.description, a.created_at, COUNT(ai.file_id) AS item_count \
             FROM albums a LEFT JOIN album_items ai ON ai.album_id = a.id GROUP BY a.id ORDER BY a.created_at DESC",
        )
        .and_then(|mut st| {
            let rows = st.query_map([], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "description": r.get::<_, String>(2)?,
                    "created_at": r.get::<_, i64>(3)?,
                    "item_count": r.get::<_, i64>(4)?,
                }))
            })?;
            Ok(rows.filter_map(Result::ok).collect())
        })
        .unwrap_or_default()
    }

    pub fn create_album(&self, name: &str, desc: &str) -> Result<Value, String> {
        let aid = Uuid::new_v4().simple().to_string()[..12].to_string();
        let now = now_ts();
        let conn = self.db.lock();
        conn.execute(
            "INSERT INTO albums (id, name, description, created_at) VALUES (?, ?, ?, ?)",
            params![aid, name.trim(), desc.trim(), now],
        )
        .map_err(|e| format!("Album creation failed: {e}"))?;
        Ok(json!({ "id": aid, "name": name.trim(), "description": desc.trim(), "created_at": now }))
    }

    pub fn add_to_album(&self, album_id: &str, file_id: &str) {
        let _ = self.db.lock().execute(
            "INSERT OR IGNORE INTO album_items (album_id, file_id, added_at) VALUES (?, ?, ?)",
            params![album_id, file_id, now_ts()],
        );
    }

    pub fn remove_from_album(&self, album_id: &str, file_id: &str) -> Result<bool, String> {
        let n = self
            .db
            .lock()
            .execute("DELETE FROM album_items WHERE album_id = ? AND file_id = ?", params![album_id, file_id])
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    pub fn delete_album(&self, album_id: &str) -> Result<bool, String> {
        let n = self
            .db
            .lock()
            .execute("DELETE FROM albums WHERE id = ?", params![album_id])
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    pub fn get_thumb_path(&self, file_id: &str) -> Option<PathBuf> {
        let rel: Option<String> = self
            .db
            .lock()
            .query_row("SELECT thumb_path FROM photos WHERE file_id = ?", params![file_id], |r| r.get(0))
            .optional()
            .unwrap_or(None);
        let rel = rel?;
        let p = safe_join_root(&self.thumbs_dir, &rel).ok()?;
        if p.is_file() { Some(p) } else { None }
    }

    /// Auto-organize photos/videos under `/Photos` or `/Camera` into `/Photos/YYYY/MM/` using EXIF `taken_at`.
    pub fn organize_by_date(&self) -> Value {
        let rows: Vec<(String, String, i64)> = self
            .db
            .lock()
            .prepare(
                "SELECT f.id, f.virtual_path, COALESCE(p.taken_at, f.updated_at) FROM files f \
                 LEFT JOIN photos p ON p.file_id = f.id \
                 WHERE f.is_dir=0 AND f.is_trashed=0 \
                 AND (f.virtual_path LIKE '/Photos/%' OR f.virtual_path LIKE '/Camera/%')",
            )
            .and_then(|mut s| {
                let rs = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                Ok(rs.filter_map(Result::ok).collect())
            })
            .unwrap_or_default();

        let mut moved = 0i64;
        let mut skipped = 0i64;
        for (fid, vpath, ts) in rows {
            if !is_media_name(&vpath) { continue; }
            let Some(dt) = chrono::DateTime::<chrono::Utc>::from_timestamp(ts, 0) else { skipped += 1; continue; };
            let target_dir = format!("/Photos/{}", dt.format("%Y/%m"));
            if vpath.starts_with(&format!("{target_dir}/")) { skipped += 1; continue; }
            if self.storage.ensure_dir(&target_dir, "auto").is_ok()
                && self.storage.rename_or_move(&fid, None, Some(&target_dir)).is_ok()
            {
                moved += 1;
            } else {
                skipped += 1;
            }
        }
        json!({ "ok": true, "moved": moved, "skipped": skipped })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exif_datetime_and_media_detection() {
        assert!(is_media_name("IMG_001.JPG"));
        assert!(is_media_name("clip.mp4"));
        assert!(!is_media_name("notes.txt"));
        assert!(parse_exif_datetime("2026:12:22 14:30:00").is_some());
        assert!(parse_exif_datetime("2026-12-22 14:30:00").is_some());
        assert!(parse_exif_datetime("not-a-date").is_none());
    }
}
