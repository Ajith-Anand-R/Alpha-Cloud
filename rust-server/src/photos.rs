use crate::config::AppConfig;
use crate::db::{now_ts, Database};
use crate::security::safe_join_root;
use crate::storage::StorageManager;
use chrono::{DateTime, Local, NaiveDateTime, TimeZone};
use exif::{In, Tag};
use image::imageops::FilterType;
use image::{DynamicImage, ImageReader};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashMap;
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
            return Local
                .from_local_datetime(&naive)
                .single()
                .map(|d| d.timestamp())
                .or_else(|| Some(naive.and_utc().timestamp()));
        }
    }
    None
}

fn parse_gps_coord(field: &exif::Field, ref_str: Option<&str>) -> Option<f64> {
    if let exif::Value::Rational(vals) = &field.value {
        if vals.len() >= 3 {
            let deg = vals[0].to_f64();
            let min = vals[1].to_f64();
            let sec = vals[2].to_f64();
            let mut coord = deg + min / 60.0 + sec / 3600.0;
            if let Some(r) = ref_str {
                if r.starts_with('S') || r.starts_with('W') {
                    coord = -coord;
                }
            }
            if coord.is_finite() {
                return Some((coord * 1_000_000.0).round() / 1_000_000.0);
            }
        }
    }
    None
}

type ExifMeta = (Option<String>, Option<String>, Option<i64>, u32, Option<f64>, Option<f64>);

fn read_exif_meta(phys: &Path) -> ExifMeta {
    let Ok(file) = File::open(phys) else { return (None, None, None, 1, None, None) };
    let mut reader = BufReader::new(file);
    let Ok(exif) = exif::Reader::new().read_from_container(&mut reader) else {
        return (None, None, None, 1, None, None);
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
    let orientation = exif
        .get_field(Tag::Orientation, In::PRIMARY)
        .and_then(|f| f.value.get_uint(0))
        .unwrap_or(1);
    let lat_ref = get_str(Tag::GPSLatitudeRef);
    let lon_ref = get_str(Tag::GPSLongitudeRef);
    let lat = exif.get_field(Tag::GPSLatitude, In::PRIMARY).and_then(|f| parse_gps_coord(f, lat_ref.as_deref()));
    let lon = exif.get_field(Tag::GPSLongitude, In::PRIMARY).and_then(|f| parse_gps_coord(f, lon_ref.as_deref()));
    (make, model, dt, orientation, lat, lon)
}

fn apply_orientation(img: DynamicImage, orientation: u32) -> DynamicImage {
    match orientation {
        2 => img.fliph(),
        3 => img.rotate180(),
        4 => img.flipv(),
        5 => img.rotate90().fliph(),
        6 => img.rotate90(),
        7 => img.rotate270().fliph(),
        8 => img.rotate270(),
        _ => img,
    }
}

/// Pure-Rust 64-bit perceptual difference hash (dHash) for detecting resized/recompressed duplicate photos
/// (zero AI model overhead — runs in <1ms on a thumbnail!).
pub fn compute_dhash(img: &DynamicImage) -> String {
    let gray = img.resize_exact(9, 8, FilterType::Triangle).to_luma8();
    let mut hash: u64 = 0;
    for y in 0..8u32 {
        for x in 0..8u32 {
            let left = gray.get_pixel(x, y)[0];
            let right = gray.get_pixel(x + 1, y)[0];
            if left > right {
                hash |= 1u64 << (y * 8 + x);
            }
        }
    }
    format!("{hash:016x}")
}

pub fn dhash_distance(a_hex: &str, b_hex: &str) -> u32 {
    let (Ok(a), Ok(b)) = (u64::from_str_radix(a_hex, 16), u64::from_str_radix(b_hex, 16)) else {
        return 64;
    };
    (a ^ b).count_ones()
}

fn run_ffmpeg_thumb(src: &Path, dst: &Path) {
    let Ok(mut child) = Command::new("ffmpeg")
        .args(["-v", "error", "-y", "-ss", "00:00:01", "-i"])
        .arg(src)
        .args(["-vframes", "1", "-vf", "scale=360:-1", "-q:v", "4"])
        .arg(dst)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return;
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(_) => break,
        }
    }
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
        let mut lat: Option<f64> = None;
        let mut lon: Option<f64> = None;
        let mut phash: Option<String> = None;
        let mut thumb_rel: Option<String> = None;

        if let Ok(phys) = self.storage.resolve_physical_path(
            file_rec["volume_id"].as_str().unwrap_or(""),
            file_rec["rel_path"].as_str().unwrap_or(""),
        ) {
            if phys.is_file() {
                let thumb_file = self.thumbs_dir.join(format!("{fid}.jpg"));
                if !is_video_name(name) {
                    let (mk, md, dt, orientation, ex_lat, ex_lon) = read_exif_meta(&phys);
                    camera_make = mk;
                    camera_model = md;
                    lat = ex_lat;
                    lon = ex_lon;
                    if let Some(d) = dt {
                        taken_at = d;
                    }
                    // Fast header-only dimensions read first (zero pixel allocation!)
                    if let Ok(dims) = ImageReader::open(&phys).and_then(|r| r.with_guessed_format()).map_err(|_| ()).and_then(|r| r.into_dimensions().map_err(|_| ())) {
                        if matches!(orientation, 5..=8) {
                            width = Some(dims.1 as i64);
                            height = Some(dims.0 as i64);
                        } else {
                            width = Some(dims.0 as i64);
                            height = Some(dims.1 as i64);
                        }
                        let too_huge = (dims.0 as u64) * (dims.1 as u64) > 80_000_000;
                        if !too_huge && (generate_thumb && !thumb_file.is_file()) {
                            if let Ok(img) = image::open(&phys) {
                                let oriented = apply_orientation(img, orientation);
                                let thumb = oriented.resize(360, 360, FilterType::Triangle);
                                phash = Some(compute_dhash(&thumb));
                                let _ = thumb.to_rgb8().save(&thumb_file);
                            }
                        } else if thumb_file.is_file() {
                            if let Ok(timg) = image::open(&thumb_file) {
                                phash = Some(compute_dhash(&timg));
                            }
                        }
                        if thumb_file.is_file() {
                            thumb_rel = Some(format!("{fid}.jpg"));
                        }
                    }
                } else if generate_thumb {
                    if !thumb_file.is_file() {
                        run_ffmpeg_thumb(&phys, &thumb_file);
                    }
                    if thumb_file.is_file() {
                        thumb_rel = Some(format!("{fid}.jpg"));
                    }
                }
            }
        }

        let conn = self.db.lock();
        let _ = conn.execute(
            "INSERT INTO photos (file_id, taken_at, camera_make, camera_model, width, height, thumb_path, lat, lon, phash) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(file_id) DO UPDATE SET \
                taken_at=excluded.taken_at, \
                camera_make=COALESCE(excluded.camera_make, photos.camera_make), \
                camera_model=COALESCE(excluded.camera_model, photos.camera_model), \
                width=COALESCE(excluded.width, photos.width), \
                height=COALESCE(excluded.height, photos.height), \
                thumb_path=COALESCE(excluded.thumb_path, photos.thumb_path), \
                lat=COALESCE(excluded.lat, photos.lat), \
                lon=COALESCE(excluded.lon, photos.lon), \
                phash=COALESCE(excluded.phash, photos.phash)",
            params![fid, taken_at, camera_make, camera_model, width, height, thumb_rel, lat, lon, phash],
        );
        Some(json!({
            "file_id": fid,
            "taken_at": taken_at,
            "camera_make": camera_make,
            "camera_model": camera_model,
            "width": width,
            "height": height,
            "lat": lat,
            "lon": lon,
            "phash": phash,
            "thumb_path": thumb_rel
        }))
    }

    pub fn sync_all_media(&self, generate_thumbs: bool) -> Value {
        let rows: Vec<Value> = {
            let conn = self.db.read();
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

    pub fn list_timeline(&self, search: Option<&str>, album_id: Option<&str>, limit: i64, user_id: i64, is_admin: bool) -> Vec<Value> {
        let rows: Vec<Value> = {
            let conn = self.db.read();
            let mut sql = String::from(
                "SELECT f.id, f.virtual_path, f.parent_path, f.name, f.volume_id, f.rel_path, f.size_bytes, f.mime_type, f.sha256, f.is_favorite, f.updated_at, \
                 p.taken_at, p.camera_make, p.camera_model, p.width, p.height, p.thumb_path, p.lat, p.lon \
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
            binds.push(limit.clamp(1, 500).into());

            let Ok(mut stmt) = conn.prepare(&sql) else { return vec![] };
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
                    "lat": r.get::<_, Option<f64>>(17)?,
                    "lon": r.get::<_, Option<f64>>(18)?,
                    "date_group": day,
                    "is_video": is_video_name(&name),
                }))
            })
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default()
        };
        if is_admin {
            return rows;
        }
        rows.into_iter()
            .filter(|r| self.storage.can_access(r["id"].as_str().unwrap_or(""), user_id, false, false))
            .collect()
    }

    /// Find visually similar / resized duplicate photos using 64-bit perceptual dHash Hamming distance.
    pub fn find_similar_photos(&self, user_id: i64, is_admin: bool, max_dist: u32) -> Vec<Value> {
        let rows: Vec<(String, String, String, i64, String)> = self
            .db
            .read()
            .prepare(
                "SELECT f.id, f.name, f.virtual_path, f.size_bytes, p.phash \
                 FROM photos p JOIN files f ON f.id = p.file_id \
                 WHERE f.is_trashed = 0 AND p.phash IS NOT NULL AND length(p.phash) = 16 \
                 ORDER BY p.taken_at DESC LIMIT 1000",
            )
            .and_then(|mut s| {
                let rs = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
                Ok(rs.filter_map(Result::ok).collect())
            })
            .unwrap_or_default();

        let filtered: Vec<_> = rows
            .into_iter()
            .filter(|(fid, _, _, _, _)| is_admin || self.storage.can_access(fid, user_id, false, false))
            .collect();

        let mut visited = vec![false; filtered.len()];
        let mut groups = Vec::new();
        let threshold = max_dist.clamp(0, 12);
        for i in 0..filtered.len() {
            if visited[i] {
                continue;
            }
            let mut cluster = vec![json!({
                "id": filtered[i].0,
                "name": filtered[i].1,
                "virtual_path": filtered[i].2,
                "size_bytes": filtered[i].3,
                "distance": 0,
            })];
            visited[i] = true;
            for j in (i + 1)..filtered.len() {
                if visited[j] {
                    continue;
                }
                let d = dhash_distance(&filtered[i].4, &filtered[j].4);
                if d <= threshold {
                    visited[j] = true;
                    cluster.push(json!({
                        "id": filtered[j].0,
                        "name": filtered[j].1,
                        "virtual_path": filtered[j].2,
                        "size_bytes": filtered[j].3,
                        "distance": d,
                    }));
                }
            }
            if cluster.len() > 1 {
                groups.push(json!({ "phash": filtered[i].4, "count": cluster.len(), "items": cluster }));
            }
        }
        groups
    }

    pub fn check_existing_hashes(&self, list: &[String], user_id: i64, is_admin: bool) -> Vec<String> {
        if list.is_empty() {
            return vec![];
        }
        let clean: Vec<String> = list.iter().take(500).map(|s| s.to_lowercase()).collect();
        let placeholders = vec!["?"; clean.len()].join(",");
        let sql = format!("SELECT id, lower(sha256) FROM files WHERE is_trashed = 0 AND sha256 IS NOT NULL AND lower(sha256) IN ({placeholders})");
        let rows: Vec<(String, String)> = {
            let conn = self.db.read();
            let Ok(mut stmt) = conn.prepare(&sql) else { return vec![] };
            let params: Vec<rusqlite::types::Value> = clean.into_iter().map(Into::into).collect();
            stmt.query_map(rusqlite::params_from_iter(params), |r| Ok((r.get(0)?, r.get(1)?)))
                .map(|it| it.filter_map(Result::ok).collect())
                .unwrap_or_default()
        };
        let mut seen: HashMap<String, bool> = HashMap::new();
        for (fid, sha) in rows {
            if is_admin || self.storage.can_access(&fid, user_id, false, false) {
                seen.insert(sha, true);
            }
        }
        let mut out: Vec<String> = seen.into_keys().collect();
        out.sort();
        out
    }

    pub fn list_albums(&self) -> Vec<Value> {
        let conn = self.db.read();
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
            .read()
            .query_row("SELECT thumb_path FROM photos WHERE file_id = ?", params![file_id], |r| r.get(0))
            .optional()
            .unwrap_or(None);
        let rel = rel?;
        let p = safe_join_root(&self.thumbs_dir, &rel).ok()?;
        if p.is_file() { Some(p) } else { None }
    }

    /// Auto-organize accessible photos/videos under `/Photos` or `/Camera` into `/Photos/YYYY/MM/`
    /// using EXIF `taken_at` in the server's **Local timezone** (fixes UTC month boundary bug!).
    pub fn organize_by_date(&self, user_id: i64, is_admin: bool) -> Value {
        let rows: Vec<(String, String, i64)> = self
            .db
            .read()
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
            if !is_media_name(&vpath) {
                continue;
            }
            if !is_admin && !self.storage.can_access(&fid, user_id, false, true) {
                skipped += 1;
                continue;
            }
            let Some(dt) = DateTime::from_timestamp(ts, 0).map(|d| d.with_timezone(&Local)) else {
                skipped += 1;
                continue;
            };
            let target_dir = format!("/Photos/{}", dt.format("%Y/%m"));
            if vpath.starts_with(&format!("{target_dir}/")) {
                skipped += 1;
                continue;
            }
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

    #[test]
    fn dhash_detects_identical_and_resized_images() {
        use image::{ImageBuffer, Rgb};
        let img1 = DynamicImage::ImageRgb8(ImageBuffer::from_fn(64, 64, |x, y| {
            Rgb([(x * 4) as u8, (y * 4) as u8, ((x + y) * 2) as u8])
        }));
        let img2 = img1.resize(32, 32, FilterType::Triangle);
        let h1 = compute_dhash(&img1);
        let h2 = compute_dhash(&img2);
        assert_eq!(h1.len(), 16);
        assert!(dhash_distance(&h1, &h2) <= 2);
    }
}
