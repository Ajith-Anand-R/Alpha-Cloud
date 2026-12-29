use crate::config::AppConfig;
use crate::db::{now_ts, Database};
use crate::jobs::JobManager;
use crate::security::safe_join_root;
use crate::storage::StorageManager;
use regex::Regex;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use uuid::Uuid;

static FFMPEG_CAPS: OnceLock<Value> = OnceLock::new();
static SRT_TS_RE: OnceLock<Regex> = OnceLock::new();
static TRACK_RE: OnceLock<Regex> = OnceLock::new();
static EP_RE: OnceLock<Regex> = OnceLock::new();
static ALT_EP_RE: OnceLock<Regex> = OnceLock::new();
static YEAR_RE: OnceLock<Regex> = OnceLock::new();

const VIDEO_EXTS: &[&str] = &["mp4", "mkv", "webm", "m4v", "mov", "avi", "ts"];
const AUDIO_EXTS: &[&str] = &["mp3", "flac", "m4a", "aac", "opus", "ogg", "wav"];
const SUB_EXTS: &[&str] = &["vtt", "srt"];

pub fn is_video_ext(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| VIDEO_EXTS.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

pub fn is_audio_ext(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| AUDIO_EXTS.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

/// Accurate MIME type derived from container extension so browsers never reject
/// direct-play videos/audio labelled as `application/octet-stream`.
pub fn media_mime_for_ext(ext: &str, fallback: &str) -> String {
    match ext.trim_start_matches('.').to_ascii_lowercase().as_str() {
        "mp4" | "m4v" => "video/mp4".into(),
        "webm" => "video/webm".into(),
        "mkv" => "video/x-matroska".into(),
        "mov" => "video/quicktime".into(),
        "avi" => "video/x-msvideo".into(),
        "ts" => "video/mp2t".into(),
        "mp3" => "audio/mpeg".into(),
        "m4a" | "aac" => "audio/mp4".into(),
        "flac" => "audio/flac".into(),
        "opus" | "ogg" => "audio/ogg".into(),
        "wav" => "audio/wav".into(),
        _ => fallback.to_string(),
    }
}

pub fn content_rating_rank(r: &str) -> Option<i32> {
    match r.trim().to_ascii_uppercase().as_str() {
        "G" | "TV-Y" | "TV-G" => Some(1),
        "PG" | "TV-Y7" | "TV-PG" => Some(2),
        "PG-13" | "TV-14" => Some(3),
        "R" | "TV-MA" | "NC-17" => Some(4),
        _ => None, // Unrated / NR
    }
}

pub fn infer_category(vpath: &str, kind: &str) -> String {
    let low = vpath.to_ascii_lowercase();
    if kind == "track" {
        return "music".into();
    }
    if low.contains("/anime/") {
        return "anime".into();
    }
    if low.contains("/documentar") || low.contains("/docs/") {
        return "documentary".into();
    }
    if low.contains("/personal/") || low.contains("/home video") || low.contains("/family/") || low.contains("/videos/") {
        return "personal".into();
    }
    if kind == "episode" || low.contains("/series/") || low.contains("/tv/") || low.contains("/shows/") {
        return "series".into();
    }
    "movie".into()
}

pub fn probe_ffmpeg_capabilities() -> Value {
    FFMPEG_CAPS
        .get_or_init(|| {
            let ffmpeg_ok = Command::new("ffmpeg")
                .arg("-version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            let ffprobe_ok = Command::new("ffprobe")
                .arg("-version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            let encoders_txt = if ffmpeg_ok {
                Command::new("ffmpeg")
                    .args(["-hide_banner", "-encoders"])
                    .output()
                    .ok()
                    .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                    .unwrap_or_default()
            } else {
                String::new()
            };
            json!({
                "ffmpeg": ffmpeg_ok,
                "ffprobe": ffprobe_ok,
                "h264_mediacodec": encoders_txt.contains("h264_mediacodec"),
                "hevc_mediacodec": encoders_txt.contains("hevc_mediacodec"),
                "libx264": encoders_txt.contains("libx264"),
                "aac": encoders_txt.contains(" aac "),
                "hw_note": if encoders_txt.contains("h264_mediacodec") {
                    "MediaCodec listed; verified only after output check with libx264 fallback"
                } else {
                    "Software encoding only (libx264 ultrafast)"
                },
            })
        })
        .clone()
}

/// Pure-Rust SRT -> WebVTT converter (handles UTF-8 BOM, CRLF, comma->dot timestamps).
pub fn srt_to_vtt(srt: &str) -> String {
    let clean = srt.strip_prefix('\u{feff}').unwrap_or(srt).replace("\r\n", "\n").replace('\r', "\n");
    let ts_re = SRT_TS_RE.get_or_init(|| {
        Regex::new(r"^(\d{2}:\d{2}:\d{2}),(\d{3})\s*-->\s*(\d{2}:\d{2}:\d{2}),(\d{3})(.*)$").unwrap()
    });
    let mut out = String::from("WEBVTT\n\n");
    for line in clean.lines() {
        if let Some(cap) = ts_re.captures(line.trim()) {
            out.push_str(&format!("{}.{} --> {}.{}{}\n", &cap[1], &cap[2], &cap[3], &cap[4], &cap[5]));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedMediaMeta {
    pub kind: String, // "movie" | "episode" | "track"
    pub title: String,
    pub year: Option<i64>,
    pub show_title: Option<String>,
    pub season_num: Option<i64>,
    pub episode_num: Option<i64>,
    pub artist: Option<String>,
    pub album: Option<String>,
    pub track_num: Option<i64>,
}

fn clean_title(raw: &str) -> String {
    let s = raw
        .replace(['.', '_'], " ")
        .replace("1080p", "")
        .replace("2160p", "")
        .replace("720p", "")
        .replace("480p", "")
        .replace("4K", "")
        .replace("BluRay", "")
        .replace("WEB-DL", "")
        .replace("WEBRip", "")
        .replace("HDRip", "")
        .replace("x264", "")
        .replace("x265", "")
        .replace("HEVC", "")
        .replace("AAC", "");
    s.split_whitespace().collect::<Vec<_>>().join(" ").trim_matches(['-', ' ']).to_string()
}

pub fn parse_media_path(vpath: &str, name: &str) -> ParsedMediaMeta {
    let lower_path = vpath.to_ascii_lowercase();
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name);

    // Music tracks
    if is_audio_ext(name) || lower_path.starts_with("/music/") {
        let parts: Vec<&str> = vpath.trim_matches('/').split('/').collect();
        let (artist, album) = if parts.len() >= 4 {
            (Some(parts[parts.len() - 3].to_string()), Some(parts[parts.len() - 2].to_string()))
        } else if parts.len() == 3 {
            (Some(parts[1].to_string()), None)
        } else {
            (None, None)
        };
        let track_re = TRACK_RE.get_or_init(|| Regex::new(r"^(\d{1,3})\s*[-._)]\s*(.+)$").unwrap());
        let (track_num, title) = if let Some(cap) = track_re.captures(stem) {
            (cap[1].parse::<i64>().ok(), cap[2].trim().to_string())
        } else {
            (None, clean_title(stem))
        };
        return ParsedMediaMeta {
            kind: "track".into(),
            title: if title.is_empty() { stem.to_string() } else { title },
            year: None,
            show_title: None,
            season_num: None,
            episode_num: None,
            artist,
            album,
            track_num,
        };
    }

    // Series episodes: S01E02 or 1x02
    let ep_re = EP_RE.get_or_init(|| Regex::new(r"(?i)^(.*?)[\s._\-]*S(\d{1,2})E(\d{1,3})(?:[\s._\-]+(.*))?$").unwrap());
    let alt_re = ALT_EP_RE.get_or_init(|| Regex::new(r"(?i)^(.*?)[\s._\-]*(\d{1,2})x(\d{1,3})(?:[\s._\-]+(.*))?$").unwrap());
    if let Some(cap) = ep_re.captures(stem).or_else(|| alt_re.captures(stem)) {
        let raw_show = clean_title(&cap[1]);
        let season = cap[2].parse::<i64>().ok();
        let episode = cap[3].parse::<i64>().ok();
        let ep_title = cap.get(4).map(|m| clean_title(m.as_str())).unwrap_or_default();
        let show_title = if !raw_show.is_empty() {
            raw_show
        } else {
            let parts: Vec<&str> = vpath.trim_matches('/').split('/').collect();
            let mut candidate = "Series".to_string();
            for p in parts.iter().rev().skip(1) {
                let pl = p.to_ascii_lowercase();
                if !pl.starts_with("season") && pl != "series" && pl != "tv" && pl != "anime" {
                    candidate = clean_title(p);
                    break;
                }
            }
            candidate
        };
        let title = if !ep_title.is_empty() {
            ep_title
        } else {
            format!("Episode {}", episode.unwrap_or(1))
        };
        return ParsedMediaMeta {
            kind: "episode".into(),
            title,
            year: None,
            show_title: Some(show_title),
            season_num: season,
            episode_num: episode,
            artist: None,
            album: None,
            track_num: None,
        };
    }

    // Movies: Title (Year) or Title.Year
    let yr_re = YEAR_RE.get_or_init(|| Regex::new(r"^(.*?)[\s._(\-]+((?:19|20)\d{2})[\s.)\]]*.*$").unwrap());
    if let Some(cap) = yr_re.captures(stem) {
        let t = clean_title(&cap[1]);
        let y = cap[2].parse::<i64>().ok();
        if !t.is_empty() {
            return ParsedMediaMeta {
                kind: "movie".into(),
                title: t,
                year: y,
                show_title: None,
                season_num: None,
                episode_num: None,
                artist: None,
                album: None,
                track_num: None,
            };
        }
    }

    let t = clean_title(stem);
    ParsedMediaMeta {
        kind: "movie".into(),
        title: if t.is_empty() { stem.to_string() } else { t },
        year: None,
        show_title: None,
        season_num: None,
        episode_num: None,
        artist: None,
        album: None,
        track_num: None,
    }
}

/// Conservative server-side direct-play assessment. Clients refine further using `canPlayType()`.
fn direct_play_compatible(container: &str, vcodec: Option<&str>, acodec: Option<&str>) -> bool {
    let ext_ok = matches!(container, "mp4" | "m4v" | "webm" | "mov" | "mp3" | "m4a" | "aac" | "opus" | "ogg" | "flac" | "wav");
    if !ext_ok {
        return false;
    }
    if let Some(vc) = vcodec {
        let v_ok = matches!(vc, "h264" | "vp8" | "vp9" | "av1");
        if !v_ok {
            return false;
        }
    }
    if let Some(ac) = acodec {
        let a_ok = matches!(ac, "aac" | "mp3" | "opus" | "vorbis" | "flac" | "pcm_s16le");
        if !a_ok {
            return false;
        }
    }
    true
}

fn can_remux_to_hls(vcodec: Option<&str>, acodec: Option<&str>) -> bool {
    let v_ok = matches!(vcodec, Some("h264"));
    let a_ok = matches!(acodec, None | Some("aac") | Some("mp3"));
    v_ok && a_ok
}

fn parse_json_array(s: &str) -> Vec<Value> {
    serde_json::from_str::<Vec<Value>>(s).unwrap_or_default()
}

fn parse_json_strings(s: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(s).unwrap_or_default()
}

#[derive(Clone)]
pub struct MediaManager {
    pub db: Database,
    pub storage: StorageManager,
    cfg: AppConfig,
    pub posters_dir: PathBuf,
    pub subs_dir: PathBuf,
    pub hls_dir: PathBuf,
    http: reqwest::Client,
}

impl MediaManager {
    pub fn new(db: Database, storage: StorageManager, cfg: &AppConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            db,
            storage,
            cfg: cfg.clone(),
            posters_dir: cfg.paths.posters.clone(),
            subs_dir: cfg.paths.subs.clone(),
            hls_dir: cfg.paths.hls.clone(),
            http,
        }
    }

    pub fn effective_tmdb_key(&self) -> Option<String> {
        if let Some(k) = self.db.get_setting("tmdb_api_key").filter(|s| !s.trim().is_empty()) {
            return Some(k.trim().to_string());
        }
        if let Some(k) = self.cfg.media.tmdb_api_key.as_ref().filter(|s| !s.trim().is_empty()) {
            return Some(k.trim().to_string());
        }
        if let Some(env_name) = self.cfg.media.tmdb_api_key_env.as_deref() {
            if let Ok(v) = std::env::var(env_name) {
                if !v.trim().is_empty() {
                    return Some(v.trim().to_string());
                }
            }
        }
        None
    }

    pub fn user_parental_limit(&self, user_id: i64) -> String {
        self.db
            .read()
            .query_row("SELECT COALESCE(max_content_rating, '') FROM users WHERE id = ?", params![user_id], |r| r.get::<_, String>(0))
            .unwrap_or_default()
    }

    pub fn set_user_parental_limit(&self, user_id: i64, max_rating: &str) -> Result<Value, String> {
        let norm = max_rating.trim().to_ascii_uppercase();
        if !norm.is_empty() && !matches!(norm.as_str(), "G" | "PG" | "PG-13" | "R" | "TV-G" | "TV-PG" | "TV-14" | "TV-MA") {
            return Err("Invalid content rating ceiling".into());
        }
        self.db
            .lock()
            .execute("UPDATE users SET max_content_rating = ? WHERE id = ?", params![norm, user_id])
            .map_err(|e| e.to_string())?;
        Ok(json!({ "ok": true, "max_content_rating": norm }))
    }

    fn allowed_by_parental(item_rating: &str, max_limit: &str) -> bool {
        if max_limit.is_empty() {
            return true;
        }
        let Some(cap) = content_rating_rank(max_limit) else { return true };
        match content_rating_rank(item_rating) {
            Some(rank) => rank <= cap,
            None => true, // Personal/unrated local videos stay visible unless explicitly rated higher
        }
    }

    fn run_ffprobe(&self, phys: &Path) -> Option<Value> {
        let out = Command::new("ffprobe")
            .args([
                "-v", "error",
                "-print_format", "json",
                "-show_format",
                "-show_streams",
                "-show_chapters",
            ])
            .arg(phys)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        serde_json::from_slice(&out.stdout).ok()
    }

    fn find_local_poster(&self, media_phys: &Path) -> Option<PathBuf> {
        let dir = media_phys.parent()?;
        let stem = media_phys.file_stem()?.to_string_lossy();
        for c in [
            format!("{stem}.jpg"),
            format!("{stem}.png"),
            format!("{stem}.webp"),
            "poster.jpg".into(),
            "poster.png".into(),
            "cover.jpg".into(),
            "cover.png".into(),
            "folder.jpg".into(),
        ] {
            let p = dir.join(c);
            if p.is_file() {
                return Some(p);
            }
        }
        None
    }

    fn find_local_backdrop(&self, media_phys: &Path) -> Option<PathBuf> {
        let dir = media_phys.parent()?;
        let stem = media_phys.file_stem()?.to_string_lossy();
        for c in [
            format!("{stem}-backdrop.jpg"),
            format!("{stem}-fanart.jpg"),
            "backdrop.jpg".into(),
            "backdrop.png".into(),
            "fanart.jpg".into(),
            "fanart.png".into(),
        ] {
            let p = dir.join(c);
            if p.is_file() {
                return Some(p);
            }
        }
        None
    }

    fn find_local_trailer(&self, media_phys: &Path) -> Option<PathBuf> {
        let dir = media_phys.parent()?;
        let stem = media_phys.file_stem()?.to_string_lossy();
        for c in [
            format!("{stem}-trailer.mp4"),
            format!("{stem}.trailer.mp4"),
            "trailer.mp4".into(),
            "trailer.webm".into(),
        ] {
            let p = dir.join(c);
            if p.is_file() && p != media_phys {
                return Some(p);
            }
        }
        None
    }

    fn extract_frame_poster(&self, media_id: &str, media_phys: &Path, duration_s: Option<f64>) -> Option<String> {
        let out_name = format!("{media_id}.jpg");
        let dst = self.posters_dir.join(&out_name);
        if dst.is_file() {
            return Some(out_name);
        }
        let seek_s = duration_s.map(|d| (d * 0.12).clamp(2.0, 90.0)).unwrap_or(5.0);
        let ok = Command::new("ffmpeg")
            .args(["-v", "error", "-y", "-ss", &format!("{seek_s:.1}"), "-i"])
            .arg(media_phys)
            .args(["-frames:v", "1", "-vf", "scale='min(640,iw)':-2", "-q:v", "4"])
            .arg(&dst)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok && dst.is_file() { Some(out_name) } else { None }
    }

    fn index_sidecar_subs(&self, media_id: &str, media_phys: &Path) {
        let Some(dir) = media_phys.parent() else { return };
        let Some(stem) = media_phys.file_stem().map(|s| s.to_string_lossy().to_string()) else { return };
        let stem_low = stem.to_ascii_lowercase();
        let Ok(entries) = fs::read_dir(dir) else { return };
        for ent in entries.flatten() {
            let p = ent.path();
            if !p.is_file() { continue; }
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
            if !SUB_EXTS.contains(&ext.as_str()) { continue; }
            let fname = ent.file_name().to_string_lossy().to_string();
            let f_low = fname.to_ascii_lowercase();
            if !f_low.starts_with(&stem_low) { continue; }
            let rest = f_low.strip_prefix(&stem_low).unwrap_or("").trim_start_matches('.');
            let lang = rest.split('.').next().filter(|s| s.len() == 2 || s.len() == 3).unwrap_or("en");
            let label = match lang {
                "en" => "English",
                "ta" => "Tamil",
                "hi" => "Hindi",
                "es" => "Spanish",
                "fr" => "French",
                "de" => "German",
                "ja" => "Japanese",
                other => other,
            };
            let sub_hash = crate::security::hash_token(&fname);
            let sub_id = format!("sc_{}_{}", media_id, &sub_hash[..12]);
            let _ = self.db.lock().execute(
                "INSERT OR IGNORE INTO media_subtitles (id, media_id, lang, label, source, stream_index, file_path, format, is_default) \
                 VALUES (?, ?, ?, ?, 'sidecar', NULL, ?, ?, ?)",
                params![sub_id, media_id, lang, label, p.to_string_lossy(), ext, if lang == "en" { 1 } else { 0 }],
            );
        }
    }

    pub fn scan_library(&self, extract_posters: bool) -> Value {
        let _ = self.storage.scan_existing_files();
        let folders = self.cfg.media.library_folders.clone();
        let candidates: Vec<(String, String, String, String, String)> = {
            let conn = self.db.lock();
            conn.prepare("SELECT id, virtual_path, name, volume_id, rel_path FROM files WHERE is_dir = 0 AND is_trashed = 0")
                .and_then(|mut st| {
                    let rs = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
                    Ok(rs.filter_map(Result::ok).collect())
                })
                .unwrap_or_default()
        };

        let mut added = 0i64;
        let mut updated = 0i64;
        for (fid, vpath, name, vid, rel) in candidates {
            let is_vid = is_video_ext(&name);
            let is_aud = is_audio_ext(&name);
            if !is_vid && !is_aud {
                continue;
            }
            let v_low = vpath.to_ascii_lowercase();
            // Skip sidecar trailer files so they aren't indexed as standalone movies
            if v_low.ends_with("-trailer.mp4") || v_low.ends_with(".trailer.mp4") || v_low.ends_with("/trailer.mp4") || v_low.ends_with("/trailer.webm") {
                continue;
            }
            // Keep CCTV, backups, and private system dirs separated from Cinema
            if v_low.starts_with("/cctv/") || v_low.starts_with("/backups/") || v_low.starts_with("/private/") {
                continue;
            }
            let in_lib_folder = folders.iter().any(|f| v_low.starts_with(&format!("{}/", f.trim_end_matches('/').to_ascii_lowercase())));
            if is_vid && !in_lib_folder && !v_low.starts_with("/videos/") && !v_low.starts_with("/anime/") && !v_low.starts_with("/documentar") && !v_low.starts_with("/personal/") {
                continue;
            }
            let Ok(phys) = self.storage.resolve_physical_path(&vid, &rel) else { continue };
            if !phys.is_file() { continue; }

            let parsed = parse_media_path(&vpath, &name);
            let category = infer_category(&vpath, &parsed.kind);
            let existing_id: Option<String> = self
                .db
                .lock()
                .query_row("SELECT id FROM media_items WHERE file_id = ?", params![fid], |r| r.get(0))
                .optional()
                .unwrap_or(None);
            let mid = existing_id.clone().unwrap_or_else(|| Uuid::new_v4().simple().to_string()[..16].to_string());

            let (mut duration_s, mut width, mut height, mut vcodec, mut acodec, mut bitrate_kbps) = (None, None, None, None, None, None);
            let mut hdr_format: Option<String> = None;
            let mut audio_tracks: Vec<Value> = Vec::new();
            let mut chapters: Vec<Value> = Vec::new();
            let mut embedded_subs: Vec<(i64, String, String)> = Vec::new();
            let ext = phys.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();

            if existing_id.is_none() {
                if let Some(probe) = self.run_ffprobe(&phys) {
                    duration_s = probe["format"]["duration"].as_str().and_then(|s| s.parse::<f64>().ok());
                    bitrate_kbps = probe["format"]["bit_rate"].as_str().and_then(|s| s.parse::<i64>().ok()).map(|b| b / 1000);
                    if let Some(streams) = probe["streams"].as_array() {
                        for st in streams {
                            match st["codec_type"].as_str() {
                                Some("video") if vcodec.is_none() => {
                                    vcodec = st["codec_name"].as_str().map(|s| s.to_string());
                                    width = st["width"].as_i64();
                                    height = st["height"].as_i64();
                                    let ct = st["color_transfer"].as_str().unwrap_or("").to_ascii_lowercase();
                                    if ct == "smpte2084" {
                                        hdr_format = Some("HDR10".into());
                                    } else if ct == "arib-std-b67" {
                                        hdr_format = Some("HLG".into());
                                    }
                                }
                                Some("audio") => {
                                    let cn = st["codec_name"].as_str().unwrap_or("unknown").to_string();
                                    let ch = st["channels"].as_i64().unwrap_or(2);
                                    let layout = st["channel_layout"].as_str().unwrap_or(if ch > 2 { "surround" } else { "stereo" });
                                    let lang = st["tags"]["language"].as_str().unwrap_or("und");
                                    let lbl = st["tags"]["title"].as_str().unwrap_or(lang);
                                    if acodec.is_none() {
                                        acodec = Some(cn.clone());
                                    }
                                    audio_tracks.push(json!({
                                        "index": st["index"].as_i64().unwrap_or(0),
                                        "codec": cn,
                                        "channels": ch,
                                        "layout": layout,
                                        "surround": ch > 2 || matches!(cn.as_str(), "ac3" | "eac3" | "dts" | "truehd"),
                                        "lang": lang,
                                        "label": lbl,
                                    }));
                                }
                                Some("subtitle") => {
                                    let cn = st["codec_name"].as_str().unwrap_or("");
                                    if matches!(cn, "subrip" | "ass" | "ssa" | "webvtt" | "mov_text" | "text") {
                                        let idx = st["index"].as_i64().unwrap_or(0);
                                        let lang = st["tags"]["language"].as_str().unwrap_or("und").to_string();
                                        let lbl = st["tags"]["title"].as_str().unwrap_or(&lang).to_string();
                                        embedded_subs.push((idx, lang, lbl));
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    if let Some(chs) = probe["chapters"].as_array() {
                        for c in chs {
                            let start_s = c["start_time"].as_str().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
                            let end_s = c["end_time"].as_str().and_then(|s| s.parse::<f64>().ok()).unwrap_or(start_s);
                            let title = c["tags"]["title"].as_str().unwrap_or("Chapter").to_string();
                            chapters.push(json!({ "title": title, "start_s": start_s, "end_s": end_s }));
                        }
                    }
                }
            }

            let poster_path = if let Some(lp) = self.find_local_poster(&phys) {
                let dst_name = format!("{mid}.jpg");
                let dst = self.posters_dir.join(&dst_name);
                if !dst.is_file() {
                    let _ = fs::copy(&lp, &dst);
                }
                if dst.is_file() { Some(dst_name) } else { None }
            } else if extract_posters && is_vid && existing_id.is_none() {
                self.extract_frame_poster(&mid, &phys, duration_s)
            } else {
                None
            };

            let backdrop_path = self.find_local_backdrop(&phys).and_then(|bp| {
                let dst_name = format!("{mid}_bd.jpg");
                let dst = self.posters_dir.join(&dst_name);
                if !dst.is_file() {
                    let _ = fs::copy(&bp, &dst);
                }
                if dst.is_file() { Some(dst_name) } else { None }
            });
            let trailer_rel = self.find_local_trailer(&phys).map(|p| p.to_string_lossy().to_string());

            let dp_ok = direct_play_compatible(&ext, vcodec.as_deref(), acodec.as_deref());
            let sort_title = parsed.title.to_ascii_lowercase();
            let now = now_ts();
            let conn = self.db.lock();
            if existing_id.is_some() {
                if let Some(pp) = poster_path {
                    let _ = conn.execute("UPDATE media_items SET poster_path = COALESCE(poster_path, ?) WHERE id = ?", params![pp, mid]);
                }
                if let Some(bp) = backdrop_path {
                    let _ = conn.execute("UPDATE media_items SET backdrop_path = COALESCE(backdrop_path, ?) WHERE id = ?", params![bp, mid]);
                }
                if let Some(tr) = trailer_rel {
                    let _ = conn.execute("UPDATE media_items SET trailer_rel_path = COALESCE(trailer_rel_path, ?) WHERE id = ?", params![tr, mid]);
                }
                updated += 1;
            } else {
                let audio_json = serde_json::to_string(&audio_tracks).unwrap_or_else(|_| "[]".into());
                let ch_json = serde_json::to_string(&chapters).unwrap_or_else(|_| "[]".into());
                let _ = conn.execute(
                    "INSERT INTO media_items (id, file_id, kind, title, sort_title, year, overview, show_title, season_num, episode_num, artist, album, track_num, duration_s, width, height, video_codec, audio_codec, container, bitrate_kbps, direct_play_ok, poster_path, backdrop_path, category, hdr_format, audio_tracks_json, chapters_json, trailer_rel_path, added_at) \
                     VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    params![
                        mid, fid, parsed.kind, parsed.title, sort_title, parsed.year,
                        parsed.show_title, parsed.season_num, parsed.episode_num,
                        parsed.artist, parsed.album, parsed.track_num,
                        duration_s, width, height, vcodec, acodec, ext, bitrate_kbps,
                        if dp_ok { 1 } else { 0 }, poster_path, backdrop_path,
                        category, hdr_format, audio_json, ch_json, trailer_rel, now
                    ],
                );
                let fts_sub = parsed
                    .show_title
                    .as_deref()
                    .or(parsed.artist.as_deref())
                    .unwrap_or(&category);
                let _ = conn.execute(
                    "INSERT INTO search_fts (entity_type, entity_id, title, subtitle) VALUES ('media', ?, ?, ?)",
                    params![mid, parsed.title, fts_sub],
                );
                for (sidx, lang, lbl) in embedded_subs {
                    let sid = format!("em_{mid}_{sidx}");
                    let _ = conn.execute(
                        "INSERT OR IGNORE INTO media_subtitles (id, media_id, lang, label, source, stream_index, file_path, format, is_default) \
                         VALUES (?, ?, ?, ?, 'embedded', ?, NULL, 'vtt', 0)",
                        params![sid, mid, lang, lbl, sidx],
                    );
                }
                added += 1;
            }
            drop(conn);
            if is_vid {
                self.index_sidecar_subs(&mid, &phys);
            }
        }
        json!({ "added": added, "updated": updated })
    }

    /// Optional TMDB enrichment (runs only when user explicitly configured a TMDB API key).
    pub async fn enrich_tmdb(&self, media_id: &str) -> Result<Value, String> {
        let Some(key) = self.effective_tmdb_key() else {
            return Err("TMDB API key is not configured (optional feature in Settings)".into());
        };
        let (kind, title, year): (String, String, Option<i64>) = self
            .db
            .lock()
            .query_row("SELECT kind, title, year FROM media_items WHERE id = ?", params![media_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(|_| "Media item not found")?;
        if kind == "track" {
            return Err("TMDB applies to movies and series only".into());
        }
        let endpoint = if kind == "episode" { "search/tv" } else { "search/movie" };
        let mut url = format!(
            "https://api.themoviedb.org/3/{endpoint}?api_key={}&query={}",
            urlencoding::encode(&key),
            urlencoding::encode(&title)
        );
        if let Some(y) = year {
            url.push_str(&format!("&year={y}"));
        }
        let resp: Value = self.http.get(&url).send().await.map_err(|e| e.to_string())?.json().await.map_err(|e| e.to_string())?;
        let first = resp["results"].as_array().and_then(|a| a.first()).ok_or("No match found on TMDB")?;
        let overview = first["overview"].as_str().unwrap_or("").to_string();
        let tmdb_id = first["id"].as_i64();
        let mut poster_file = None;
        let mut backdrop_file = None;
        if let Some(pp) = first["poster_path"].as_str() {
            let img_url = format!("https://image.tmdb.org/t/p/w500{pp}");
            if let Ok(resp_img) = self.http.get(&img_url).send().await {
                if let Ok(b) = resp_img.bytes().await {
                    let fname = format!("{media_id}.jpg");
                    if fs::write(self.posters_dir.join(&fname), &b).is_ok() {
                        poster_file = Some(fname);
                    }
                }
            }
        }
        if let Some(bp) = first["backdrop_path"].as_str() {
            let img_url = format!("https://image.tmdb.org/t/p/w780{bp}");
            if let Ok(resp_img) = self.http.get(&img_url).send().await {
                if let Ok(b) = resp_img.bytes().await {
                    let fname = format!("{media_id}_bd.jpg");
                    if fs::write(self.posters_dir.join(&fname), &b).is_ok() {
                        backdrop_file = Some(fname);
                    }
                }
            }
        }
        let _ = self.db.lock().execute(
            "UPDATE media_items SET overview=?, tmdb_id=?, poster_path=COALESCE(?, poster_path), backdrop_path=COALESCE(?, backdrop_path) WHERE id=?",
            params![overview, tmdb_id, poster_file, backdrop_file, media_id],
        );
        Ok(json!({ "ok": true, "tmdb_id": tmdb_id, "overview": overview, "poster_updated": poster_file.is_some(), "backdrop_updated": backdrop_file.is_some() }))
    }

    pub fn home_payload(&self, user_id: i64) -> Value {
        let parental_limit = self.user_parental_limit(user_id);
        let conn = self.db.lock();
        let fetch_item = |r: &rusqlite::Row<'_>| -> rusqlite::Result<Value> {
            let genres_raw: String = r.get(25).unwrap_or_else(|_| "[]".into());
            let cat: String = r.get(24).unwrap_or_else(|_| "general".into());
            let cr: String = r.get(26).unwrap_or_default();
            let vc: Option<String> = r.get(15)?;
            let ac: Option<String> = r.get(16)?;
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "file_id": r.get::<_, String>(1)?,
                "kind": r.get::<_, String>(2)?,
                "title": r.get::<_, String>(3)?,
                "year": r.get::<_, Option<i64>>(4)?,
                "overview": r.get::<_, String>(5)?,
                "show_title": r.get::<_, Option<String>>(6)?,
                "season_num": r.get::<_, Option<i64>>(7)?,
                "episode_num": r.get::<_, Option<i64>>(8)?,
                "artist": r.get::<_, Option<String>>(9)?,
                "album": r.get::<_, Option<String>>(10)?,
                "track_num": r.get::<_, Option<i64>>(11)?,
                "duration_s": r.get::<_, Option<f64>>(12)?,
                "width": r.get::<_, Option<i64>>(13)?,
                "height": r.get::<_, Option<i64>>(14)?,
                "video_codec": vc,
                "audio_codec": ac,
                "container": r.get::<_, Option<String>>(17)?,
                "direct_play_ok": r.get::<_, i64>(18)? == 1,
                "remux_ok": can_remux_to_hls(vc.as_deref(), ac.as_deref()),
                "has_poster": r.get::<_, Option<String>>(19)?.is_some(),
                "has_backdrop": r.get::<_, Option<String>>(28).unwrap_or(None).is_some(),
                "has_trailer": r.get::<_, Option<String>>(29).unwrap_or(None).is_some(),
                "position_s": r.get::<_, Option<f64>>(20)?.unwrap_or(0.0),
                "completed": r.get::<_, Option<i64>>(21)?.unwrap_or(0) == 1,
                "in_watchlist": r.get::<_, Option<i64>>(22)?.unwrap_or(0) == 1,
                "added_at": r.get::<_, i64>(23)?,
                "category": cat,
                "genres": parse_json_strings(&genres_raw),
                "content_rating": cr,
                "hdr_format": r.get::<_, Option<String>>(27).unwrap_or(None),
                "play_count": r.get::<_, i64>(30).unwrap_or(0),
                "user_rating": r.get::<_, Option<i64>>(31).unwrap_or(None),
            }))
        };
        let base_sql = "SELECT m.id, m.file_id, m.kind, m.title, m.year, m.overview, m.show_title, m.season_num, m.episode_num, \
                        m.artist, m.album, m.track_num, m.duration_s, m.width, m.height, m.video_codec, m.audio_codec, m.container, \
                        m.direct_play_ok, m.poster_path, wp.position_s, wp.completed, \
                        (CASE WHEN wl.media_id IS NOT NULL THEN 1 ELSE 0 END) AS in_wl, m.added_at, \
                        COALESCE(m.category,'general'), COALESCE(m.genres_json,'[]'), COALESCE(m.content_rating,''), \
                        m.hdr_format, m.backdrop_path, m.trailer_rel_path, COALESCE(m.play_count,0), mr.rating \
                        FROM media_items m \
                        JOIN files f ON f.id = m.file_id AND f.is_trashed = 0 \
                        LEFT JOIN watch_progress wp ON wp.media_id = m.id AND wp.user_id = ? \
                        LEFT JOIN watchlist wl ON wl.media_id = m.id AND wl.user_id = ? \
                        LEFT JOIN media_ratings mr ON mr.media_id = m.id AND mr.user_id = ? ";

        let q_vec = |suffix: &str| -> Vec<Value> {
            conn.prepare(&format!("{base_sql}{suffix}"))
                .and_then(|mut st| {
                    let rs = st.query_map(params![user_id, user_id, user_id], fetch_item)?;
                    Ok(rs
                        .filter_map(Result::ok)
                        .filter(|it| Self::allowed_by_parental(it["content_rating"].as_str().unwrap_or(""), &parental_limit))
                        .collect())
                })
                .unwrap_or_default()
        };

        let continue_watching = q_vec("WHERE wp.position_s > 5 AND COALESCE(wp.completed,0) = 0 ORDER BY wp.updated_at DESC LIMIT 16");
        let my_watchlist = q_vec("WHERE wl.media_id IS NOT NULL ORDER BY wl.created_at DESC LIMIT 24");
        let all_videos = q_vec("WHERE m.kind IN ('movie','episode') ORDER BY m.added_at DESC LIMIT 250");
        let trending = q_vec("WHERE m.kind IN ('movie','episode') AND COALESCE(m.play_count,0) > 0 ORDER BY m.play_count DESC, m.last_played_at DESC LIMIT 16");
        let tracks = q_vec("WHERE m.kind = 'track' ORDER BY COALESCE(m.artist,''), COALESCE(m.album,''), COALESCE(m.track_num,999), m.title ASC LIMIT 200");
        drop(conn);

        let movies: Vec<Value> = all_videos.iter().filter(|x| x["kind"] == "movie").cloned().collect();
        let episodes: Vec<Value> = all_videos.iter().filter(|x| x["kind"] == "episode").cloned().collect();
        let documentaries: Vec<Value> = all_videos.iter().filter(|x| x["category"] == "documentary").cloned().collect();
        let anime: Vec<Value> = all_videos.iter().filter(|x| x["category"] == "anime").cloned().collect();
        let personal: Vec<Value> = all_videos.iter().filter(|x| x["category"] == "personal").cloned().collect();
        let recently_added: Vec<Value> = all_videos.iter().take(20).cloned().collect();

        // Honest local recommendation scoring using watched/rated genres & categories
        let mut preferred_genres: HashMap<String, i64> = HashMap::new();
        let mut preferred_cats: HashMap<String, i64> = HashMap::new();
        let mut watched_ids: HashSet<String> = HashSet::new();
        for it in &all_videos {
            let pos = it["position_s"].as_f64().unwrap_or(0.0);
            let rating = it["user_rating"].as_i64().unwrap_or(0);
            let completed = it["completed"].as_bool().unwrap_or(false);
            if pos > 10.0 || completed || rating >= 4 {
                let w = if rating >= 4 { 3 } else if completed { 2 } else { 1 };
                for g in it["genres"].as_array().into_iter().flatten().filter_map(|v| v.as_str()) {
                    *preferred_genres.entry(g.to_ascii_lowercase()).or_insert(0) += w;
                }
                if let Some(c) = it["category"].as_str() {
                    *preferred_cats.entry(c.to_string()).or_insert(0) += w;
                }
            }
            if completed {
                if let Some(id) = it["id"].as_str() {
                    watched_ids.insert(id.to_string());
                }
            }
        }
        let mut rec_scored: Vec<(i64, Value)> = all_videos
            .iter()
            .filter(|it| {
                let id = it["id"].as_str().unwrap_or("");
                let pos = it["position_s"].as_f64().unwrap_or(0.0);
                !watched_ids.contains(id) && pos <= 5.0
            })
            .map(|it| {
                let mut score = 0i64;
                for g in it["genres"].as_array().into_iter().flatten().filter_map(|v| v.as_str()) {
                    score += preferred_genres.get(&g.to_ascii_lowercase()).copied().unwrap_or(0) * 3;
                }
                if let Some(c) = it["category"].as_str() {
                    score += preferred_cats.get(c).copied().unwrap_or(0) * 2;
                }
                if it["in_watchlist"].as_bool().unwrap_or(false) {
                    score += 2;
                }
                if it["direct_play_ok"].as_bool().unwrap_or(false) {
                    score += 1;
                }
                (score, it.clone())
            })
            .filter(|(s, _)| *s > 0)
            .collect();
        rec_scored.sort_by_key(|a| std::cmp::Reverse(a.0));
        let recommended: Vec<Value> = rec_scored.into_iter().take(12).map(|(_, v)| v).collect();

        // Group episodes into series cards
        let mut series_map: BTreeMap<String, BTreeMap<i64, Vec<Value>>> = BTreeMap::new();
        let mut series_meta: HashMap<String, (String, bool, bool, String, String)> = HashMap::new();
        for ep in &episodes {
            let show = ep["show_title"].as_str().unwrap_or("Series").to_string();
            let snum = ep["season_num"].as_i64().unwrap_or(1);
            series_map.entry(show.clone()).or_default().entry(snum).or_default().push(ep.clone());
            series_meta.entry(show).or_insert_with(|| {
                (
                    ep["id"].as_str().unwrap_or("").to_string(),
                    ep["has_poster"].as_bool().unwrap_or(false),
                    ep["has_backdrop"].as_bool().unwrap_or(false),
                    ep["overview"].as_str().unwrap_or("").to_string(),
                    ep["category"].as_str().unwrap_or("series").to_string(),
                )
            });
        }
        let series: Vec<Value> = series_map
            .into_iter()
            .map(|(show, mut seasons_map)| {
                let (rep_id, has_poster, has_backdrop, overview, category) = series_meta.remove(&show).unwrap_or_default();
                let total_eps: usize = seasons_map.values().map(|v| v.len()).sum();
                let seasons: Vec<Value> = seasons_map
                    .iter_mut()
                    .map(|(sn, eps)| {
                        eps.sort_by_key(|e| e["episode_num"].as_i64().unwrap_or(0));
                        json!({ "season_num": sn, "episodes": eps })
                    })
                    .collect();
                json!({
                    "show_title": show,
                    "rep_id": rep_id,
                    "has_poster": has_poster,
                    "has_backdrop": has_backdrop,
                    "overview": overview,
                    "category": category,
                    "season_count": seasons.len(),
                    "episode_count": total_eps,
                    "seasons": seasons,
                })
            })
            .collect();

        let spotlight = continue_watching.first().cloned().or_else(|| movies.first().cloned()).or_else(|| episodes.first().cloned());

        json!({
            "spotlight": spotlight,
            "continue_watching": continue_watching,
            "recently_added": recently_added,
            "trending": trending,
            "watchlist": my_watchlist,
            "recommended": recommended,
            "movies": movies,
            "series": series,
            "documentaries": documentaries,
            "anime": anime,
            "personal": personal,
            "music": tracks,
            "ffmpeg": probe_ffmpeg_capabilities(),
            "tmdb_configured": self.effective_tmdb_key().is_some(),
            "parental_max_rating": parental_limit,
        })
    }

    pub fn get_media_detail(&self, media_id: &str, user_id: i64) -> Option<Value> {
        let conn = self.db.lock();
        let mut item: Value = conn
            .query_row(
                "SELECT m.id, m.file_id, m.kind, m.title, m.year, m.overview, m.show_title, m.season_num, m.episode_num, \
                 m.artist, m.album, m.track_num, m.duration_s, m.width, m.height, m.video_codec, m.audio_codec, m.container, \
                 m.direct_play_ok, m.poster_path, wp.position_s, wp.completed, \
                 (CASE WHEN wl.media_id IS NOT NULL THEN 1 ELSE 0 END), m.added_at, f.name, f.size_bytes, f.volume_id, f.rel_path, f.mime_type, \
                 m.bitrate_kbps, m.backdrop_path, COALESCE(m.genres_json,'[]'), COALESCE(m.category,'general'), COALESCE(m.content_rating,''), \
                 m.hdr_format, COALESCE(m.audio_tracks_json,'[]'), COALESCE(m.chapters_json,'[]'), m.trailer_rel_path, \
                 m.intro_start_s, m.intro_end_s, m.credits_start_s, COALESCE(m.play_count,0), mr.rating \
                 FROM media_items m JOIN files f ON f.id = m.file_id \
                 LEFT JOIN watch_progress wp ON wp.media_id = m.id AND wp.user_id = ? \
                 LEFT JOIN watchlist wl ON wl.media_id = m.id AND wl.user_id = ? \
                 LEFT JOIN media_ratings mr ON mr.media_id = m.id AND mr.user_id = ? \
                 WHERE m.id = ?",
                params![user_id, user_id, user_id, media_id],
                |r| {
                    let vc: Option<String> = r.get(15)?;
                    let ac: Option<String> = r.get(16)?;
                    let audio_raw: String = r.get(35).unwrap_or_else(|_| "[]".into());
                    let chap_raw: String = r.get(36).unwrap_or_else(|_| "[]".into());
                    let genres_raw: String = r.get(31).unwrap_or_else(|_| "[]".into());
                    Ok(json!({
                        "id": r.get::<_, String>(0)?,
                        "file_id": r.get::<_, String>(1)?,
                        "kind": r.get::<_, String>(2)?,
                        "title": r.get::<_, String>(3)?,
                        "year": r.get::<_, Option<i64>>(4)?,
                        "overview": r.get::<_, String>(5)?,
                        "show_title": r.get::<_, Option<String>>(6)?,
                        "season_num": r.get::<_, Option<i64>>(7)?,
                        "episode_num": r.get::<_, Option<i64>>(8)?,
                        "artist": r.get::<_, Option<String>>(9)?,
                        "album": r.get::<_, Option<String>>(10)?,
                        "track_num": r.get::<_, Option<i64>>(11)?,
                        "duration_s": r.get::<_, Option<f64>>(12)?,
                        "width": r.get::<_, Option<i64>>(13)?,
                        "height": r.get::<_, Option<i64>>(14)?,
                        "video_codec": vc,
                        "audio_codec": ac,
                        "container": r.get::<_, Option<String>>(17)?,
                        "direct_play_ok": r.get::<_, i64>(18)? == 1,
                        "remux_ok": can_remux_to_hls(vc.as_deref(), ac.as_deref()),
                        "has_poster": r.get::<_, Option<String>>(19)?.is_some(),
                        "has_backdrop": r.get::<_, Option<String>>(30).unwrap_or(None).is_some(),
                        "has_trailer": r.get::<_, Option<String>>(37).unwrap_or(None).is_some(),
                        "position_s": r.get::<_, Option<f64>>(20)?.unwrap_or(0.0),
                        "completed": r.get::<_, Option<i64>>(21)?.unwrap_or(0) == 1,
                        "in_watchlist": r.get::<_, Option<i64>>(22)?.unwrap_or(0) == 1,
                        "added_at": r.get::<_, i64>(23)?,
                        "filename": r.get::<_, String>(24)?,
                        "size_bytes": r.get::<_, i64>(25)?,
                        "volume_id": r.get::<_, String>(26)?,
                        "rel_path": r.get::<_, String>(27)?,
                        "mime_type": r.get::<_, String>(28)?,
                        "bitrate_kbps": r.get::<_, Option<i64>>(29).unwrap_or(None),
                        "genres": parse_json_strings(&genres_raw),
                        "category": r.get::<_, String>(32).unwrap_or_else(|_| "general".into()),
                        "content_rating": r.get::<_, String>(33).unwrap_or_default(),
                        "hdr_format": r.get::<_, Option<String>>(34).unwrap_or(None),
                        "audio_tracks": parse_json_array(&audio_raw),
                        "chapters": parse_json_array(&chap_raw),
                        "intro_start_s": r.get::<_, Option<f64>>(38).unwrap_or(None),
                        "intro_end_s": r.get::<_, Option<f64>>(39).unwrap_or(None),
                        "credits_start_s": r.get::<_, Option<f64>>(40).unwrap_or(None),
                        "play_count": r.get::<_, i64>(41).unwrap_or(0),
                        "user_rating": r.get::<_, Option<i64>>(42).unwrap_or(None),
                    }))
                },
            )
            .optional()
            .unwrap_or(None)?;

        let subs: Vec<Value> = conn
            .prepare("SELECT id, lang, label, source, format, is_default FROM media_subtitles WHERE media_id = ? ORDER BY is_default DESC, lang ASC")
            .and_then(|mut st| {
                let rs = st.query_map(params![media_id], |r| {
                    Ok(json!({
                        "id": r.get::<_, String>(0)?,
                        "lang": r.get::<_, String>(1)?,
                        "label": r.get::<_, String>(2)?,
                        "source": r.get::<_, String>(3)?,
                        "format": r.get::<_, String>(4)?,
                        "is_default": r.get::<_, i64>(5)? == 1,
                    }))
                })?;
                Ok(rs.filter_map(Result::ok).collect())
            })
            .unwrap_or_default();

        let next_ep: Option<Value> = if item["kind"].as_str() == Some("episode") {
            let show = item["show_title"].as_str().unwrap_or("");
            let sn = item["season_num"].as_i64().unwrap_or(1);
            let en = item["episode_num"].as_i64().unwrap_or(1);
            conn.query_row(
                "SELECT id, title, season_num, episode_num FROM media_items \
                 WHERE kind='episode' AND show_title=? AND (season_num > ? OR (season_num = ? AND episode_num > ?)) \
                 ORDER BY season_num ASC, episode_num ASC LIMIT 1",
                params![show, sn, sn, en],
                |r| Ok(json!({ "id": r.get::<_, String>(0)?, "title": r.get::<_, String>(1)?, "season_num": r.get::<_, i64>(2)?, "episode_num": r.get::<_, i64>(3)? })),
            )
            .optional()
            .unwrap_or(None)
        } else {
            None
        };

        let hls_ready = self.hls_dir.join(media_id).join("master.m3u8").is_file();
        if let Some(m) = item.as_object_mut() {
            m.insert("subtitles".into(), json!(subs));
            m.insert("next_episode".into(), json!(next_ep));
            m.insert("hls_ready".into(), json!(hls_ready));
        }
        Some(item)
    }

    pub fn save_progress(&self, user_id: i64, media_id: &str, position_s: f64, duration_s: f64) -> Value {
        let dur = duration_s.max(0.0);
        let pos = position_s.max(0.0);
        let completed = dur > 0.0 && (pos / dur) >= 0.92;
        let now = now_ts();
        let conn = self.db.lock();
        let _ = conn.execute(
            "INSERT INTO watch_progress (user_id, media_id, position_s, duration_s, completed, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT(user_id, media_id) DO UPDATE SET position_s=excluded.position_s, duration_s=excluded.duration_s, completed=excluded.completed, updated_at=excluded.updated_at",
            params![user_id, media_id, pos, dur, if completed { 1 } else { 0 }, now],
        );
        // Count a real play once per 30-min session when user passes 10 seconds
        if pos >= 10.0 {
            let last: Option<i64> = conn
                .query_row("SELECT last_played_at FROM media_items WHERE id = ?", params![media_id], |r| r.get(0))
                .ok()
                .flatten();
            if last.map(|t| now - t > 1800).unwrap_or(true) {
                let _ = conn.execute(
                    "UPDATE media_items SET play_count = COALESCE(play_count,0) + 1, last_played_at = ? WHERE id = ?",
                    params![now, media_id],
                );
            }
        }
        json!({ "ok": true, "position_s": pos, "duration_s": dur, "completed": completed })
    }

    pub fn set_rating(&self, user_id: i64, media_id: &str, rating: i64) -> Result<Value, String> {
        let conn = self.db.lock();
        if rating == 0 {
            conn.execute("DELETE FROM media_ratings WHERE user_id = ? AND media_id = ?", params![user_id, media_id])
                .map_err(|e| e.to_string())?;
            return Ok(json!({ "ok": true, "rating": null }));
        }
        if !(1..=5).contains(&rating) {
            return Err("Rating must be 1..5 (or 0 to clear)".into());
        }
        conn.execute(
            "INSERT INTO media_ratings (user_id, media_id, rating, updated_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT(user_id, media_id) DO UPDATE SET rating=excluded.rating, updated_at=excluded.updated_at",
            params![user_id, media_id, rating, now_ts()],
        )
        .map_err(|e| e.to_string())?;
        Ok(json!({ "ok": true, "rating": rating }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_markers(
        &self,
        media_id: &str,
        category: Option<&str>,
        genres: Option<Vec<String>>,
        content_rating: Option<&str>,
        intro_start_s: Option<f64>,
        intro_end_s: Option<f64>,
        credits_start_s: Option<f64>,
    ) -> Result<Value, String> {
        let conn = self.db.lock();
        let exists: Option<(Option<f64>, Option<f64>, Option<f64>)> = conn
            .query_row(
                "SELECT intro_start_s, intro_end_s, credits_start_s FROM media_items WHERE id = ?",
                params![media_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((cur_is, cur_ie, cur_cs)) = exists else {
            return Err("Media item not found".into());
        };
        if let Some(c) = category.map(str::trim).filter(|s| !s.is_empty()) {
            let valid = matches!(c, "movie" | "series" | "documentary" | "anime" | "personal" | "general");
            if !valid {
                return Err("Invalid category".into());
            }
            conn.execute("UPDATE media_items SET category=? WHERE id=?", params![c, media_id]).map_err(|e| e.to_string())?;
        }
        if let Some(gs) = genres {
            let clean: Vec<String> = gs.into_iter().map(|g| g.trim().to_string()).filter(|g| !g.is_empty()).take(10).collect();
            let gj = serde_json::to_string(&clean).unwrap_or_else(|_| "[]".into());
            conn.execute("UPDATE media_items SET genres_json=? WHERE id=?", params![gj, media_id]).map_err(|e| e.to_string())?;
        }
        if let Some(cr) = content_rating {
            let norm = cr.trim().to_ascii_uppercase();
            if !norm.is_empty() && !matches!(norm.as_str(), "G" | "PG" | "PG-13" | "R" | "NC-17" | "TV-Y" | "TV-G" | "TV-PG" | "TV-14" | "TV-MA" | "U" | "U/A" | "A" | "UNRATED") {
                return Err("Invalid content rating".into());
            }
            conn.execute("UPDATE media_items SET content_rating=? WHERE id=?", params![norm, media_id]).map_err(|e| e.to_string())?;
        }
        if intro_start_s.is_some() || intro_end_s.is_some() || credits_start_s.is_some() {
            conn.execute(
                "UPDATE media_items SET intro_start_s=?, intro_end_s=?, credits_start_s=? WHERE id=?",
                params![intro_start_s.or(cur_is), intro_end_s.or(cur_ie), credits_start_s.or(cur_cs), media_id],
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(json!({ "ok": true, "id": media_id }))
    }

    pub fn toggle_watchlist(&self, user_id: i64, media_id: &str, add: bool) {
        let conn = self.db.lock();
        if add {
            let _ = conn.execute(
                "INSERT OR IGNORE INTO watchlist (user_id, media_id, created_at) VALUES (?, ?, ?)",
                params![user_id, media_id, now_ts()],
            );
        } else {
            let _ = conn.execute("DELETE FROM watchlist WHERE user_id = ? AND media_id = ?", params![user_id, media_id]);
        }
    }

    pub fn get_subtitle_vtt(&self, media_id: &str, sub_id: &str) -> Result<String, String> {
        let row: (String, Option<i64>, Option<String>, String) = self
            .db
            .lock()
            .query_row(
                "SELECT source, stream_index, file_path, format FROM media_subtitles WHERE id = ? AND media_id = ?",
                params![sub_id, media_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .map_err(|_| "Subtitle not found")?;

        let (source, sidx, fpath, fmt) = row;
        let cache_file = self.subs_dir.join(format!("{sub_id}.vtt"));
        if cache_file.is_file() {
            return fs::read_to_string(&cache_file).map_err(|e| e.to_string());
        }

        if source == "sidecar" {
            let raw_p = fpath.ok_or("Missing subtitle path")?;
            let direct = PathBuf::from(&raw_p);
            let p = if direct.is_absolute() { direct } else { self.subs_dir.join(raw_p) };
            let raw = fs::read_to_string(&p).map_err(|e| format!("Failed reading subtitle: {e}"))?;
            let vtt = if fmt == "srt" { srt_to_vtt(&raw) } else { raw };
            let _ = fs::write(&cache_file, &vtt);
            return Ok(vtt);
        }

        let (vid, rel): (String, String) = self
            .db
            .lock()
            .query_row(
                "SELECT f.volume_id, f.rel_path FROM media_items m JOIN files f ON f.id = m.file_id WHERE m.id = ?",
                params![media_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|_| "Media file not found")?;
        let phys = self.storage.resolve_physical_path(&vid, &rel)?;
        let idx = sidx.unwrap_or(0);
        let ok = Command::new("ffmpeg")
            .args(["-v", "error", "-y", "-i"])
            .arg(&phys)
            .args(["-map", &format!("0:{idx}"), "-f", "webvtt"])
            .arg(&cache_file)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok || !cache_file.is_file() {
            return Err("Failed extracting embedded subtitle track".into());
        }
        fs::read_to_string(&cache_file).map_err(|e| e.to_string())
    }

    pub fn get_poster_path(&self, media_id: &str) -> Option<PathBuf> {
        let p = self.posters_dir.join(format!("{media_id}.jpg"));
        if p.is_file() { Some(p) } else { None }
    }

    pub fn get_backdrop_path(&self, media_id: &str) -> Option<PathBuf> {
        let p = self.posters_dir.join(format!("{media_id}_bd.jpg"));
        if p.is_file() { Some(p) } else { self.get_poster_path(media_id) }
    }

    pub fn get_trailer_path(&self, media_id: &str) -> Option<PathBuf> {
        let tr: Option<String> = self
            .db
            .read()
            .query_row("SELECT trailer_rel_path FROM media_items WHERE id = ?", params![media_id], |r| r.get(0))
            .ok()
            .flatten();
        let p = PathBuf::from(tr?);
        if p.is_file() { Some(p) } else { None }
    }

    pub fn hls_file_path(&self, media_id: &str, filename: &str) -> Result<PathBuf, String> {
        safe_join_root(&self.hls_dir.join(media_id), filename)
    }

    pub fn get_diagnostics(&self, media_id: &str, user_id: i64, jobs: &JobManager) -> Option<Value> {
        let detail = self.get_media_detail(media_id, user_id)?;
        let vid = detail["volume_id"].as_str().unwrap_or("");
        let rel = detail["rel_path"].as_str().unwrap_or("");
        let phys_ok = self.storage.resolve_physical_path(vid, rel).map(|p| p.is_file()).unwrap_or(false);
        let (_, thermal_state, temp_c) = jobs.thermal_check();
        Some(json!({
            "id": media_id,
            "container": detail["container"],
            "video_codec": detail["video_codec"],
            "audio_codec": detail["audio_codec"],
            "resolution": if detail["width"].is_i64() { format!("{}x{}", detail["width"], detail["height"]) } else { "unknown".into() },
            "bitrate_kbps": detail["bitrate_kbps"],
            "hdr_format": detail["hdr_format"],
            "audio_tracks": detail["audio_tracks"],
            "chapters_count": detail["chapters"].as_array().map(|a| a.len()).unwrap_or(0),
            "direct_play_ok": detail["direct_play_ok"],
            "remux_ok": detail["remux_ok"],
            "hls_ready": detail["hls_ready"],
            "file_online": phys_ok,
            "size_bytes": detail["size_bytes"],
            "thermal_state": thermal_state,
            "battery_temp_c": temp_c,
            "ffmpeg": probe_ffmpeg_capabilities(),
        }))
    }

    /// Spawn a remux-first, thermal-gated, single-concurrency FFmpeg HLS job.
    pub fn queue_hls_job(&self, media_id: String, quality: String, jobs: JobManager) -> Result<String, String> {
        if !self.cfg.media.allow_transcode {
            return Err("HLS preparation / transcoding is disabled in server configuration".into());
        }
        let caps = probe_ffmpeg_capabilities();
        if !caps["ffmpeg"].as_bool().unwrap_or(false) {
            return Err("FFmpeg is not installed on the server".into());
        }
        let (safe, state, temp) = jobs.thermal_check();
        if !safe && quality != "remux" {
            return Err(format!("Thermal protection active ({state}, {:?}°C). Try Direct Play or Remux mode.", temp));
        }
        let (vid, rel, title, vcodec, acodec): (String, String, String, Option<String>, Option<String>) = self
            .db
            .lock()
            .query_row(
                "SELECT f.volume_id, f.rel_path, m.title, m.video_codec, m.audio_codec \
                 FROM media_items m JOIN files f ON f.id = m.file_id WHERE m.id = ?",
                params![media_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .map_err(|_| "Media item not found")?;
        let phys = self.storage.resolve_physical_path(&vid, &rel)?;
        let out_dir = self.hls_dir.join(&media_id);
        let q_norm = quality.trim().to_ascii_lowercase();
        let can_remux = can_remux_to_hls(vcodec.as_deref(), acodec.as_deref());
        let try_remux = q_norm == "remux" || (q_norm == "auto" && can_remux);
        let target_h = match q_norm.as_str() {
            "360p" => 360,
            "480p" => 480,
            _ => 720,
        };
        let label = if try_remux { "Remux (zero-loss)".to_string() } else { format!("HLS {target_h}p") };
        let existing_hls: i64 = self
            .db
            .lock()
            .query_row(
                "SELECT COUNT(*) FROM jobs WHERE kind='hls_transcode' AND target_id=? AND status IN ('queued','running','paused_thermal')",
                params![media_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if existing_hls > 0 {
            return Err("An HLS job is already queued or running for this video".into());
        }
        let jid = jobs.create_job("hls_transcode", Some(&media_id), &format!("Queued {label} for {title}"), json!({"media_id": media_id, "quality": q_norm}));
        let jid_c = jid.clone();
        let hls_root = self.hls_dir.clone();
        let cache_cap_bytes = self.cfg.media.hls_cache_mb * 1024 * 1024;
        let use_hw = caps["h264_mediacodec"].as_bool().unwrap_or(false);
        let db_check = self.db.clone();

        tokio::spawn(async move {
            let permit = jobs.ffmpeg_permit().acquire_owned().await;
            if permit.is_err() { return; }
            let _p = permit.unwrap();
            let cur_status: String = db_check
                .lock()
                .query_row("SELECT status FROM jobs WHERE id = ?", params![jid_c], |r| r.get(0))
                .unwrap_or_default();
            if cur_status == "cancelled" {
                return;
            }
            jobs.update_job(&jid_c, "running", 12, &format!("Preparing {label} for {title}"));
            let _ = fs::remove_dir_all(&out_dir);
            let _ = fs::create_dir_all(&out_dir);
            let master = out_dir.join("master.m3u8");
            let seg_pat = out_dir.join("seg_%04d.ts").to_string_lossy().to_string();
            let master_s = master.to_string_lossy().to_string();
            let phys_s = phys.to_string_lossy().to_string();
            let out_dir_c = out_dir.clone();

            let res = tokio::task::spawn_blocking(move || {
                // Fast zero-CPU stream-copy remux path (ideal for MKV H.264/AAC on Redmi A3x!)
                if try_remux {
                    let status = Command::new("ffmpeg")
                        .args([
                            "-v", "error", "-y", "-i", &phys_s,
                            "-c:v", "copy", "-c:a", "copy",
                            "-hls_time", "6", "-hls_list_size", "0",
                            "-hls_segment_filename", &seg_pat,
                            "-f", "hls", &master_s,
                        ])
                        .status();
                    let seg0 = out_dir_c.join("seg_0000.ts");
                    if status.map(|s| s.success()).unwrap_or(false)
                        && Path::new(&master_s).is_file()
                        && fs::metadata(&seg0).map(|m| m.len() > 1024).unwrap_or(false)
                    {
                        return Ok("remux (copy)".to_string());
                    }
                    if q_norm == "remux" {
                        return Err("Remux stream-copy failed (incompatible codec for HLS TS container)".into());
                    }
                }
                let attempts: Vec<(&str, &str)> = if use_hw {
                    vec![("h264_mediacodec", "1600k"), ("libx264", "1300k")]
                } else {
                    vec![("libx264", "1300k")]
                };
                let vf = format!("scale='min({},iw)':-2", if target_h <= 360 { 640 } else if target_h <= 480 { 854 } else { 1280 });
                let mut last_err = String::from("FFmpeg failed");
                for (enc, br) in attempts {
                    let mut cmd = Command::new("ffmpeg");
                    cmd.args(["-v", "error", "-y", "-i", &phys_s, "-vf", &vf, "-c:v", enc]);
                    if enc == "libx264" {
                        cmd.args(["-preset", "ultrafast", "-crf", "26", "-threads", "2"]);
                    } else {
                        cmd.args(["-b:v", br]);
                    }
                    cmd.args([
                        "-c:a", "aac", "-ac", "2", "-b:a", "128k",
                        "-hls_time", "6", "-hls_list_size", "0",
                        "-hls_segment_filename", &seg_pat,
                        "-f", "hls", &master_s,
                    ]);
                    let status = cmd.status();
                    let seg0 = out_dir_c.join("seg_0000.ts");
                    let has_seg = fs::metadata(&seg0).map(|m| m.len() > 1024).unwrap_or(false);
                    match status {
                        Ok(s) if s.success() && Path::new(&master_s).is_file() && has_seg => return Ok(enc.to_string()),
                        Ok(s) => last_err = format!("{enc} exited with {s} (empty output)"),
                        Err(e) => last_err = format!("{enc} error: {e}"),
                    }
                }
                Err(last_err)
            })
            .await
            .unwrap_or_else(|e| Err(e.to_string()));

            match res {
                Ok(enc) => {
                    prune_hls_cache(&hls_root, cache_cap_bytes);
                    jobs.update_job(&jid_c, "done", 100, &format!("HLS ready ({enc})"));
                }
                Err(e) => {
                    let _ = fs::remove_dir_all(&out_dir);
                    jobs.update_job(&jid_c, "failed", 0, &e);
                }
            }
        });
        Ok(jid)
    }

    pub fn update_meta(&self, media_id: &str, title: Option<&str>, year: Option<i64>, overview: Option<&str>) -> Result<Value, String> {
        let mut updated = false;
        let conn = self.db.lock();
        if let Some(t) = title.map(str::trim).filter(|s| !s.is_empty()) {
            let st = t.to_ascii_lowercase();
            conn.execute("UPDATE media_items SET title=?, sort_title=? WHERE id=?", params![t, st, media_id]).map_err(|e| e.to_string())?;
            let _ = conn.execute("UPDATE search_fts SET title=? WHERE entity_type='media' AND entity_id=?", params![t, media_id]);
            updated = true;
        }
        if let Some(y) = year {
            conn.execute("UPDATE media_items SET year=? WHERE id=?", params![y, media_id]).map_err(|e| e.to_string())?;
            updated = true;
        }
        if let Some(ov) = overview {
            conn.execute("UPDATE media_items SET overview=? WHERE id=?", params![ov.trim(), media_id]).map_err(|e| e.to_string())?;
            updated = true;
        }
        if !updated {
            return Err("No fields to update".into());
        }
        Ok(json!({ "ok": true, "id": media_id }))
    }

    pub fn save_custom_poster(&self, media_id: &str, bytes: &[u8]) -> Result<Value, String> {
        if bytes.is_empty() || bytes.len() > 8 * 1024 * 1024 {
            return Err("Poster must be 1 byte to 8 MiB".into());
        }
        let reader = image::ImageReader::new(std::io::Cursor::new(bytes))
            .with_guessed_format()
            .map_err(|e| format!("Invalid image format: {e}"))?;
        let (w, h) = reader.into_dimensions().map_err(|e| format!("Invalid image header: {e}"))?;
        if w == 0 || h == 0 || (w as u64) * (h as u64) > 36_000_000 {
            return Err("Poster dimensions exceed 36MP safety limit".into());
        }
        let img = image::load_from_memory(bytes).map_err(|e| format!("Invalid image: {e}"))?;
        let resized = img.thumbnail(600, 900);
        let dst_name = format!("{media_id}.jpg");
        let dst = self.posters_dir.join(&dst_name);
        resized.to_rgb8().save(&dst).map_err(|e| format!("Failed saving poster: {e}"))?;
        self.db.lock().execute("UPDATE media_items SET poster_path=? WHERE id=?", params![dst_name, media_id]).map_err(|e| e.to_string())?;
        Ok(json!({ "ok": true, "poster": dst_name }))
    }

    pub fn add_uploaded_subtitle(&self, media_id: &str, lang: &str, label: &str, filename: &str, raw_text: &str) -> Result<Value, String> {
        let vtt = if filename.to_ascii_lowercase().ends_with(".vtt") || raw_text.trim_start().starts_with("WEBVTT") {
            raw_text.to_string()
        } else {
            srt_to_vtt(raw_text)
        };
        let sub_id = format!("up_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let dst_name = format!("{sub_id}.vtt");
        let dst = self.subs_dir.join(&dst_name);
        fs::write(&dst, vtt.as_bytes()).map_err(|e| format!("Failed saving subtitle: {e}"))?;
        let clean_lang = if lang.trim().is_empty() { "en" } else { lang.trim() };
        let clean_lbl = if label.trim().is_empty() { clean_lang } else { label.trim() };
        self.db
            .lock()
            .execute(
                "INSERT INTO media_subtitles (id, media_id, lang, label, source, stream_index, file_path, format, is_default) \
                 VALUES (?, ?, ?, ?, 'sidecar', NULL, ?, 'vtt', 0)",
                params![sub_id, media_id, clean_lang, clean_lbl, dst_name],
            )
            .map_err(|e| e.to_string())?;
        Ok(json!({ "ok": true, "id": sub_id, "lang": clean_lang, "label": clean_lbl }))
    }

    pub fn list_playlists(&self, user_id: i64) -> Vec<Value> {
        let conn = self.db.lock();
        let pls: Vec<(String, String, i64)> = conn
            .prepare("SELECT id, name, created_at FROM playlists WHERE user_id=? ORDER BY created_at DESC")
            .and_then(|mut s| {
                let rs = s.query_map(params![user_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                Ok(rs.filter_map(Result::ok).collect())
            })
            .unwrap_or_default();
        pls.into_iter()
            .map(|(pid, name, cat)| {
                let tracks: Vec<Value> = conn
                    .prepare(
                        "SELECT m.id, m.title, m.artist, m.album, m.duration_s FROM playlist_items pi \
                         JOIN media_items m ON m.id = pi.media_id \
                         WHERE pi.playlist_id=? ORDER BY pi.position ASC, pi.added_at ASC",
                    )
                    .and_then(|mut s| {
                        let rs = s.query_map(params![pid], |r| {
                            Ok(json!({
                                "id": r.get::<_, String>(0)?,
                                "title": r.get::<_, String>(1)?,
                                "artist": r.get::<_, Option<String>>(2)?,
                                "album": r.get::<_, Option<String>>(3)?,
                                "duration_s": r.get::<_, Option<f64>>(4)?,
                            }))
                        })?;
                        Ok(rs.filter_map(Result::ok).collect())
                    })
                    .unwrap_or_default();
                json!({ "id": pid, "name": name, "created_at": cat, "count": tracks.len(), "tracks": tracks })
            })
            .collect()
    }

    pub fn create_playlist(&self, user_id: i64, name: &str) -> Result<Value, String> {
        let clean = name.trim();
        if clean.is_empty() || clean.len() > 100 {
            return Err("Playlist name must be 1..100 characters".into());
        }
        let pid = Uuid::new_v4().simple().to_string()[..16].to_string();
        let now = now_ts();
        self.db
            .lock()
            .execute("INSERT INTO playlists (id, user_id, name, created_at) VALUES (?, ?, ?, ?)", params![pid, user_id, clean, now])
            .map_err(|e| e.to_string())?;
        Ok(json!({ "id": pid, "name": clean, "created_at": now, "count": 0, "tracks": [] }))
    }

    pub fn delete_playlist(&self, user_id: i64, playlist_id: &str) -> Result<bool, String> {
        let n = self
            .db
            .lock()
            .execute("DELETE FROM playlists WHERE id=? AND user_id=?", params![playlist_id, user_id])
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    pub fn add_to_playlist(&self, user_id: i64, playlist_id: &str, media_id: &str) -> Result<Value, String> {
        let owns: bool = self
            .db
            .lock()
            .query_row("SELECT 1 FROM playlists WHERE id=? AND user_id=?", params![playlist_id, user_id], |r| r.get::<_, i64>(0))
            .optional()
            .unwrap_or(None)
            .is_some();
        if !owns {
            return Err("Playlist not found".into());
        }
        let next_pos: i64 = self
            .db
            .lock()
            .query_row("SELECT COALESCE(MAX(position), -1) + 1 FROM playlist_items WHERE playlist_id=?", params![playlist_id], |r| r.get(0))
            .unwrap_or(0);
        self.db
            .lock()
            .execute(
                "INSERT OR IGNORE INTO playlist_items (playlist_id, media_id, position, added_at) VALUES (?, ?, ?, ?)",
                params![playlist_id, media_id, next_pos, now_ts()],
            )
            .map_err(|e| e.to_string())?;
        Ok(json!({ "ok": true }))
    }

    pub fn remove_from_playlist(&self, user_id: i64, playlist_id: &str, media_id: &str) -> Result<bool, String> {
        let owns: bool = self
            .db
            .lock()
            .query_row("SELECT 1 FROM playlists WHERE id=? AND user_id=?", params![playlist_id, user_id], |r| r.get::<_, i64>(0))
            .optional()
            .unwrap_or(None)
            .is_some();
        if !owns {
            return Err("Playlist not found".into());
        }
        let n = self
            .db
            .lock()
            .execute("DELETE FROM playlist_items WHERE playlist_id=? AND media_id=?", params![playlist_id, media_id])
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }
}

fn prune_hls_cache(root: &Path, max_bytes: u64) {
    let Ok(entries) = fs::read_dir(root) else { return };
    let mut dirs: Vec<(std::time::SystemTime, u64, PathBuf)> = Vec::new();
    let mut total = 0u64;
    for ent in entries.flatten() {
        let p = ent.path();
        if !p.is_dir() { continue; }
        let mtime = fs::metadata(&p).and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH);
        let sz: u64 = fs::read_dir(&p)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.metadata().ok().map(|m| m.len()))
            .sum();
        total += sz;
        dirs.push((mtime, sz, p));
    }
    if total <= max_bytes { return; }
    dirs.sort_by_key(|d| d.0);
    for (_, sz, p) in dirs {
        if total <= max_bytes { break; }
        if fs::remove_dir_all(&p).is_ok() {
            total = total.saturating_sub(sz);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srt_converts_cleanly_to_webvtt() {
        let srt = "\u{feff}1\r\n00:00:01,500 --> 00:00:04,200\r\nHello world\r\n\r\n2\r\n00:00:05,000 --> 00:00:07,050\r\nSecond line";
        let vtt = srt_to_vtt(srt);
        assert!(vtt.starts_with("WEBVTT\n\n"));
        assert!(vtt.contains("00:00:01.500 --> 00:00:04.200"));
        assert!(vtt.contains("Hello world"));
        assert!(!vtt.contains(','));
    }

    #[test]
    fn media_path_parser_handles_movie_series_music() {
        let m = parse_media_path("/Movies/Inception.2010.1080p.BluRay.mkv", "Inception.2010.1080p.BluRay.mkv");
        assert_eq!(m.kind, "movie");
        assert_eq!(m.title, "Inception");
        assert_eq!(m.year, Some(2010));

        let ep = parse_media_path("/Series/Dark/Season 01/Dark.S01E03.Past.and.Present.mp4", "Dark.S01E03.Past.and.Present.mp4");
        assert_eq!(ep.kind, "episode");
        assert_eq!(ep.show_title.as_deref(), Some("Dark"));
        assert_eq!(ep.season_num, Some(1));
        assert_eq!(ep.episode_num, Some(3));

        let tr = parse_media_path("/Music/Daft Punk/Discovery/01 - One More Time.flac", "01 - One More Time.flac");
        assert_eq!(tr.kind, "track");
        assert_eq!(tr.artist.as_deref(), Some("Daft Punk"));
        assert_eq!(tr.album.as_deref(), Some("Discovery"));
        assert_eq!(tr.track_num, Some(1));
        assert_eq!(tr.title, "One More Time");
    }

    #[test]
    fn category_mime_and_parental_helpers_work() {
        assert_eq!(infer_category("/Anime/Frieren/S01E01.mkv", "episode"), "anime");
        assert_eq!(infer_category("/Documentaries/Planet.Earth.2006.mp4", "movie"), "documentary");
        assert_eq!(infer_category("/Personal/FamilyTrip.mp4", "movie"), "personal");
        assert_eq!(media_mime_for_ext("m4v", "application/octet-stream"), "video/mp4");
        assert_eq!(media_mime_for_ext("flac", "application/octet-stream"), "audio/flac");
        assert_eq!(content_rating_rank("PG-13"), Some(3));
        assert!(MediaManager::allowed_by_parental("PG", "PG-13"));
        assert!(!MediaManager::allowed_by_parental("R", "PG-13"));
    }
}
