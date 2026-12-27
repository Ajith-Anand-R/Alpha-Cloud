use crate::cache::{make_weak_etag, parse_byte_range, TtlCache};
use crate::db::{now_ts, Database};
use crate::security::{normalize_virtual_path, verify_password, SlidingRateLimiter};
use crate::storage::StorageManager;
use crate::upload::UploadManager;
use axum::body::Body;
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use futures_util::StreamExt;
use rusqlite::{params, OptionalExtension};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;
use tokio_util::io::ReaderStream;

#[derive(Clone)]
pub struct WebDavHandler {
    db: Database,
    storage: StorageManager,
    auth_cache: TtlCache<String, (i64, String, bool)>,
    limiter: Arc<SlidingRateLimiter>,
}

fn xml_esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn dav_href(vpath: &str, is_dir: bool) -> String {
    let trimmed = vpath.trim_matches('/');
    if trimmed.is_empty() {
        return "/dav/".to_string();
    }
    let enc = trimmed
        .split('/')
        .map(|seg| urlencoding::encode(seg).into_owned())
        .collect::<Vec<_>>()
        .join("/");
    if is_dir {
        format!("/dav/{enc}/")
    } else {
        format!("/dav/{enc}")
    }
}

fn rfc1123(unix_ts: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(unix_ts, 0)
        .map(|dt| dt.format("%a, %d %b %Y %H:%M:%S GMT").to_string())
        .unwrap_or_else(|| "Thu, 01 Jan 1970 00:00:00 GMT".into())
}

fn unauth_challenge() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Basic realm=\"Alpha Cloud WebDAV\"")],
        "Authentication required",
    )
        .into_response()
}

impl WebDavHandler {
    pub fn new(db: Database, storage: StorageManager) -> Self {
        Self {
            db,
            storage,
            auth_cache: TtlCache::new(60, 64),
            limiter: Arc::new(SlidingRateLimiter::new(20, 60)),
        }
    }

    pub fn invalidate_auth_cache(&self) {
        self.auth_cache.clear();
    }

    fn auth_basic_sync(&self, auth_header: &str, client_key: &str) -> Result<(i64, String, bool), StatusCode> {
        let Some(b64) = auth_header.strip_prefix("Basic ") else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        let Ok(raw) = STANDARD.decode(b64.trim()) else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        let Ok(cred) = std::str::from_utf8(&raw) else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        let Some((username, password)) = cred.split_once(':') else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        if username.is_empty() || password.is_empty() {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let cache_key = hex::encode(Sha256::digest(cred.as_bytes()));
        if let Some(hit) = self.auth_cache.get(&cache_key) {
            return Ok(hit);
        }
        if !self.limiter.allow(client_key) {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let row: Option<(i64, String, String, String, i64, i64)> = self
            .db
            .read()
            .query_row(
                "SELECT id, username, password_hash, role, disabled, COALESCE(totp_enabled, 0) FROM users WHERE username = ?",
                params![username],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()
            .unwrap_or(None);
        let Some((uid, uname, pw_hash, role, disabled, totp_enabled)) = row else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        if disabled != 0 {
            return Err(StatusCode::UNAUTHORIZED);
        }
        // 1. Check per-device App Passwords (ALWAYS allowed, even when TOTP 2FA is enabled!)
        let app_pw_hash = hex::encode(Sha256::digest(password.as_bytes()));
        let app_pw_id: Option<String> = self
            .db
            .read()
            .query_row(
                "SELECT id FROM app_passwords WHERE user_id = ? AND token_hash = ? AND scope = 'webdav'",
                params![uid, app_pw_hash],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        if let Some(apid) = app_pw_id {
            let _ = self.db.lock().execute("UPDATE app_passwords SET last_used_at=? WHERE id=?", params![now_ts(), apid]);
            self.limiter.reset(client_key);
            let val = (uid, uname, role == "admin");
            self.auth_cache.insert(cache_key, val.clone());
            return Ok(val);
        }
        // 2. If TOTP 2FA is enabled, block raw account password over WebDAV Basic Auth
        if totp_enabled != 0 {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if !verify_password(password, &pw_hash) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        self.limiter.reset(client_key);
        let val = (uid, uname, role == "admin");
        self.auth_cache.insert(cache_key, val.clone());
        Ok(val)
    }

    pub async fn handle(&self, method: Method, headers: HeaderMap, raw_subpath: &str, client_ip: &str, body: Body) -> Response {
        if method == Method::OPTIONS {
            return (
                StatusCode::OK,
                [
                    (header::ALLOW, "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, MOVE, COPY, LOCK, UNLOCK, PROPFIND"),
                    (header::HeaderName::from_static("dav"), "1"),
                    (header::HeaderName::from_static("ms-author-via"), "DAV"),
                ],
                "",
            )
                .into_response();
        }

        let auth_hdr = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if auth_hdr.is_empty() {
            return unauth_challenge();
        }
        let me = self.clone();
        let ck = format!("dav:{client_ip}");
        let auth_res = tokio::task::spawn_blocking(move || me.auth_basic_sync(&auth_hdr, &ck))
            .await
            .unwrap_or(Err(StatusCode::INTERNAL_SERVER_ERROR));
        let (uid, uname, is_admin) = match auth_res {
            Ok(v) => v,
            Err(StatusCode::TOO_MANY_REQUESTS) => return (StatusCode::TOO_MANY_REQUESTS, "Too many WebDAV auth attempts").into_response(),
            Err(_) => return unauth_challenge(),
        };

        let decoded = urlencoding::decode(raw_subpath)
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| raw_subpath.to_string());
        let vpath = match normalize_virtual_path(&format!("/{}", decoded.trim_start_matches('/'))) {
            Ok(p) => p,
            Err(_) => return (StatusCode::BAD_REQUEST, "Invalid path").into_response(),
        };

        match method.as_str() {
            "PROPFIND" => self.propfind(&vpath, &headers, uid, is_admin),
            "GET" | "HEAD" => self.get_file(&vpath, &headers, method == Method::HEAD, uid, is_admin).await,
            "PUT" => self.put_file(&vpath, body, uid, is_admin, &uname).await,
            "MKCOL" => self.mkcol(&vpath),
            "DELETE" => self.delete_item(&vpath, uid, is_admin),
            "MOVE" => self.move_item(&vpath, &headers, uid, is_admin),
            "COPY" => self.copy_item(&vpath, &headers, uid, is_admin).await,
            "LOCK" => (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/xml; charset=utf-8"),
                    (header::HeaderName::from_static("lock-token"), "<opaquelocktoken:alpha-cloud-lock>"),
                ],
                "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope><D:depth>0</D:depth><D:timeout>Second-300</D:timeout><D:locktoken><D:href>opaquelocktoken:alpha-cloud-lock</D:href></D:locktoken></D:activelock></D:lockdiscovery></D:prop>",
            )
                .into_response(),
            "UNLOCK" => StatusCode::NO_CONTENT.into_response(),
            _ => (StatusCode::METHOD_NOT_ALLOWED, "Method not allowed").into_response(),
        }
    }

    fn propfind(&self, vpath: &str, headers: &HeaderMap, uid: i64, is_admin: bool) -> Response {
        let depth = headers
            .get("depth")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("1");
        let is_root = vpath == "/";
        let target_rec = if is_root {
            None
        } else {
            let tid: Option<String> = self
                .db
                .lock()
                .query_row(
                    "SELECT id FROM files WHERE virtual_path = ? AND is_trashed = 0",
                    params![vpath],
                    |r| r.get(0),
                )
                .optional()
                .unwrap_or(None);
            tid.and_then(|id| self.storage.get_file(&id))
        };

        if !is_root && target_rec.is_none() {
            return (StatusCode::NOT_FOUND, "Not found").into_response();
        }
        if let Some(ref rec) = target_rec {
            let fid = rec["id"].as_str().unwrap_or("");
            if !self.storage.can_access(fid, uid, is_admin, false) {
                return (StatusCode::FORBIDDEN, "Forbidden").into_response();
            }
        }

        let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">");
        let append_entry = |buf: &mut String, path: &str, is_dir: bool, size: i64, mime: &str, mtime: i64, name: &str| {
            let href = dav_href(path, is_dir);
            let etag = make_weak_etag(name, size.max(0) as u64, mtime);
            buf.push_str("<D:response><D:href>");
            buf.push_str(&xml_esc(&href));
            buf.push_str("</D:href><D:propstat><D:prop>");
            buf.push_str("<D:displayname>");
            buf.push_str(&xml_esc(name));
            buf.push_str("</D:displayname>");
            if is_dir {
                buf.push_str("<D:resourcetype><D:collection/></D:resourcetype>");
            } else {
                buf.push_str("<D:resourcetype/>");
                buf.push_str(&format!("<D:getcontentlength>{size}</D:getcontentlength>"));
                buf.push_str("<D:getcontenttype>");
                buf.push_str(&xml_esc(mime));
                buf.push_str("</D:getcontenttype>");
            }
            buf.push_str(&format!("<D:getlastmodified>{}</D:getlastmodified>", rfc1123(mtime)));
            buf.push_str("<D:getetag>");
            buf.push_str(&xml_esc(&etag));
            buf.push_str("</D:getetag></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>");
        };

        let target_is_dir = is_root || target_rec.as_ref().is_some_and(|r| r["is_dir"].as_i64() == Some(1));
        if is_root {
            append_entry(&mut xml, "/", true, 0, "httpd/unix-directory", now_ts(), "Alpha Cloud");
        } else if let Some(ref r) = target_rec {
            append_entry(
                &mut xml,
                r["virtual_path"].as_str().unwrap_or(vpath),
                target_is_dir,
                r["size_bytes"].as_i64().unwrap_or(0),
                r["mime_type"].as_str().unwrap_or("application/octet-stream"),
                r["updated_at"].as_i64().unwrap_or_else(now_ts),
                r["name"].as_str().unwrap_or(""),
            );
        }

        if target_is_dir && depth != "0" {
            for item in self.storage.list_dir(vpath, false, None, false).unwrap_or_default() {
                let fid = item["id"].as_str().unwrap_or("");
                if !self.storage.can_access(fid, uid, is_admin, false) {
                    continue;
                }
                append_entry(
                    &mut xml,
                    item["virtual_path"].as_str().unwrap_or(""),
                    item["is_dir"].as_i64() == Some(1),
                    item["size_bytes"].as_i64().unwrap_or(0),
                    item["mime_type"].as_str().unwrap_or("application/octet-stream"),
                    item["updated_at"].as_i64().unwrap_or_else(now_ts),
                    item["name"].as_str().unwrap_or(""),
                );
            }
        }
        xml.push_str("</D:multistatus>");
        (
            StatusCode::MULTI_STATUS,
            [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
            xml,
        )
            .into_response()
    }

    async fn get_file(&self, vpath: &str, headers: &HeaderMap, head_only: bool, uid: i64, is_admin: bool) -> Response {
        let fid_opt: Option<String> = self
            .db
            .lock()
            .query_row(
                "SELECT id FROM files WHERE virtual_path = ? AND is_dir = 0 AND is_trashed = 0",
                params![vpath],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        let Some(fid) = fid_opt else { return (StatusCode::NOT_FOUND, "File not found").into_response() };
        if !self.storage.can_access(&fid, uid, is_admin, false) {
            return (StatusCode::FORBIDDEN, "Forbidden").into_response();
        }
        let Some(rec) = self.storage.get_file(&fid) else { return (StatusCode::NOT_FOUND, "File not found").into_response() };
        let vid = rec["volume_id"].as_str().unwrap_or("");
        let rel = rec["rel_path"].as_str().unwrap_or("");
        let Ok(phys) = self.storage.resolve_physical_path(vid, rel) else {
            return (StatusCode::SERVICE_UNAVAILABLE, "Storage volume offline").into_response();
        };
        let Ok(meta) = fs::metadata(&phys) else { return (StatusCode::NOT_FOUND, "Missing on disk").into_response() };
        let size = meta.len();
        let mtime = rec["updated_at"].as_i64().unwrap_or(0);
        let mime = rec["mime_type"].as_str().unwrap_or("application/octet-stream");
        let name = rec["name"].as_str().unwrap_or("file.bin");
        let etag = make_weak_etag(name, size, mtime);

        if head_only {
            return (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, mime.to_string()),
                    (header::CONTENT_LENGTH, size.to_string()),
                    (header::ACCEPT_RANGES, "bytes".into()),
                    (header::ETAG, etag),
                ],
                Body::empty(),
            )
                .into_response();
        }
        if let Some(range_hdr) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
            if let Some(parsed) = parse_byte_range(range_hdr, size) {
                let Ok((start, end)) = parsed else {
                    return (StatusCode::RANGE_NOT_SATISFIABLE, [(header::CONTENT_RANGE, format!("bytes */{size}"))]).into_response();
                };
                let len = end - start + 1;
                let Ok(mut f) = File::open(&phys) else { return StatusCode::INTERNAL_SERVER_ERROR.into_response() };
                if f.seek(SeekFrom::Start(start)).is_err() {
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                if len <= 2 * 1024 * 1024 {
                    let mut buf = Vec::with_capacity(len as usize);
                    let _ = f.take(len).read_to_end(&mut buf);
                    return (
                        StatusCode::PARTIAL_CONTENT,
                        [
                            (header::CONTENT_TYPE, mime.to_string()),
                            (header::CONTENT_RANGE, format!("bytes {start}-{end}/{size}")),
                            (header::ACCEPT_RANGES, "bytes".into()),
                            (header::CONTENT_LENGTH, len.to_string()),
                            (header::ETAG, etag),
                        ],
                        buf,
                    )
                        .into_response();
                }
                let tf = tokio::fs::File::from_std(f);
                let lim = tokio::io::AsyncReadExt::take(tf, len);
                return (
                    StatusCode::PARTIAL_CONTENT,
                    [
                        (header::CONTENT_TYPE, mime.to_string()),
                        (header::CONTENT_RANGE, format!("bytes {start}-{end}/{size}")),
                        (header::ACCEPT_RANGES, "bytes".into()),
                        (header::CONTENT_LENGTH, len.to_string()),
                        (header::ETAG, etag),
                    ],
                    Body::from_stream(ReaderStream::with_capacity(lim, 512 * 1024)),
                )
                    .into_response();
            }
        }
        match tokio::fs::File::open(&phys).await {
            Ok(f) => (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, mime.to_string()),
                    (header::CONTENT_LENGTH, size.to_string()),
                    (header::ACCEPT_RANGES, "bytes".into()),
                    (header::ETAG, etag),
                ],
                Body::from_stream(ReaderStream::with_capacity(f, 512 * 1024)),
            )
                .into_response(),
            Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Read error").into_response(),
        }
    }

    async fn put_file(&self, vpath: &str, body: Body, uid: i64, is_admin: bool, _uname: &str) -> Response {
        let vp = Path::new(vpath);
        let parent = vp.parent().map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_else(|| "/".into());
        let parent_clean = if parent.is_empty() { "/".to_string() } else { parent };
        let Some(fname) = vp.file_name().map(|n| n.to_string_lossy().to_string()) else {
            return (StatusCode::BAD_REQUEST, "Invalid file path").into_response();
        };
        let existing_id: Option<String> = self
            .db
            .lock()
            .query_row("SELECT id FROM files WHERE virtual_path = ?", params![vpath], |r| r.get(0))
            .optional()
            .unwrap_or(None);
        if let Some(ref eid) = existing_id {
            if !self.storage.can_access(eid, uid, is_admin, true) {
                return (StatusCode::FORBIDDEN, "Write denied").into_response();
            }
        }

        let Ok((tmp_path, mut writer)) = UploadManager::buffered_create_tmp(&self.storage.uploads_tmp, "dav") else {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Failed creating temp file").into_response();
        };
        let mut stream = body.into_data_stream();
        let mut total = 0i64;
        while let Some(chunk) = stream.next().await {
            let Ok(bytes) = chunk else {
                let _ = fs::remove_file(&tmp_path);
                return (StatusCode::BAD_REQUEST, "Stream error").into_response();
            };
            total += bytes.len() as i64;
            if let Err(msg) = self.storage.check_user_quota(uid, is_admin, total) {
                let _ = fs::remove_file(&tmp_path);
                return (StatusCode::INSUFFICIENT_STORAGE, msg).into_response();
            }
            if writer.write_all(&bytes).is_err() {
                let _ = fs::remove_file(&tmp_path);
                return (StatusCode::INTERNAL_SERVER_ERROR, "Disk write error").into_response();
            }
        }
        let _ = writer.flush();
        drop(writer);

        let vis = if let Some(ref eid) = existing_id {
            self.storage.get_file(eid).and_then(|r| r["visibility"].as_str().map(|s| s.to_string())).unwrap_or_else(|| "shared".into())
        } else {
            "private".into()
        };
        let stor = self.storage.clone();
        let res = tokio::task::spawn_blocking(move || {
            stor.finalize_staged_file(&parent_clean, &fname, &tmp_path, "auto", Some(uid), &vis, None, true)
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        match res {
            Ok(_) => {
                if existing_id.is_some() {
                    StatusCode::NO_CONTENT.into_response()
                } else {
                    StatusCode::CREATED.into_response()
                }
            }
            Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
        }
    }

    fn mkcol(&self, vpath: &str) -> Response {
        match self.storage.ensure_dir(vpath, "auto") {
            Ok(_) => StatusCode::CREATED.into_response(),
            Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
        }
    }

    fn delete_item(&self, vpath: &str, uid: i64, is_admin: bool) -> Response {
        let fid_opt: Option<String> = self
            .db
            .lock()
            .query_row("SELECT id FROM files WHERE virtual_path = ? AND is_trashed = 0", params![vpath], |r| r.get(0))
            .optional()
            .unwrap_or(None);
        let Some(fid) = fid_opt else { return StatusCode::NOT_FOUND.into_response() };
        if !self.storage.can_access(&fid, uid, is_admin, true) {
            return StatusCode::FORBIDDEN.into_response();
        }
        match self.storage.trash_or_restore(&fid, true) {
            Ok(_) => StatusCode::NO_CONTENT.into_response(),
            Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
        }
    }

    fn move_item(&self, vpath: &str, headers: &HeaderMap, uid: i64, is_admin: bool) -> Response {
        let Some(dest_hdr) = headers.get("destination").and_then(|v| v.to_str().ok()) else {
            return (StatusCode::BAD_REQUEST, "Missing Destination header").into_response();
        };
        let dest_raw = if let Some(idx) = dest_hdr.find("/dav/") {
            &dest_hdr[idx + 5..]
        } else {
            dest_hdr.trim_start_matches('/')
        };
        let decoded = urlencoding::decode(dest_raw).map(|c| c.into_owned()).unwrap_or_else(|_| dest_raw.to_string());
        let Ok(dest_vp) = normalize_virtual_path(&format!("/{}", decoded.trim_start_matches('/'))) else {
            return (StatusCode::BAD_REQUEST, "Invalid Destination").into_response();
        };
        let fid_opt: Option<String> = self
            .db
            .lock()
            .query_row("SELECT id FROM files WHERE virtual_path = ? AND is_trashed = 0", params![vpath], |r| r.get(0))
            .optional()
            .unwrap_or(None);
        let Some(fid) = fid_opt else { return StatusCode::NOT_FOUND.into_response() };
        if !self.storage.can_access(&fid, uid, is_admin, true) {
            return StatusCode::FORBIDDEN.into_response();
        }
        let dest_existing: Option<String> = self
            .db
            .lock()
            .query_row("SELECT id FROM files WHERE virtual_path = ?", params![dest_vp], |r| r.get(0))
            .optional()
            .unwrap_or(None);
        if let Some(ref did) = dest_existing {
            if did != &fid {
                if !self.storage.can_access(did, uid, is_admin, true) {
                    return (StatusCode::FORBIDDEN, "Write denied on destination").into_response();
                }
                return (StatusCode::CONFLICT, "Destination already exists").into_response();
            }
        }
        let dp = Path::new(&dest_vp);
        let new_parent = dp.parent().map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_else(|| "/".into());
        let new_name = dp.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        match self.storage.rename_or_move(&fid, Some(&new_name), Some(&new_parent)) {
            Ok(_) => StatusCode::CREATED.into_response(),
            Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
        }
    }

    async fn copy_item(&self, vpath: &str, headers: &HeaderMap, uid: i64, is_admin: bool) -> Response {
        let Some(dest_hdr) = headers.get("destination").and_then(|v| v.to_str().ok()) else {
            return (StatusCode::BAD_REQUEST, "Missing Destination header").into_response();
        };
        let dest_raw = if let Some(idx) = dest_hdr.find("/dav/") {
            &dest_hdr[idx + 5..]
        } else {
            dest_hdr.trim_start_matches('/')
        };
        let decoded = urlencoding::decode(dest_raw).map(|c| c.into_owned()).unwrap_or_else(|_| dest_raw.to_string());
        let Ok(dest_vp) = normalize_virtual_path(&format!("/{}", decoded.trim_start_matches('/'))) else {
            return (StatusCode::BAD_REQUEST, "Invalid Destination").into_response();
        };
        let fid_opt: Option<String> = self
            .db
            .read()
            .query_row("SELECT id FROM files WHERE virtual_path = ? AND is_dir = 0 AND is_trashed = 0", params![vpath], |r| r.get(0))
            .optional()
            .unwrap_or(None);
        let Some(fid) = fid_opt else { return StatusCode::NOT_FOUND.into_response() };
        if !self.storage.can_access(&fid, uid, is_admin, false) {
            return (StatusCode::FORBIDDEN, "Forbidden").into_response();
        }
        let dest_existing: Option<String> = self
            .db
            .lock()
            .query_row("SELECT id FROM files WHERE virtual_path = ?", params![dest_vp], |r| r.get(0))
            .optional()
            .unwrap_or(None);
        if let Some(ref did) = dest_existing {
            if !self.storage.can_access(did, uid, is_admin, true) {
                return (StatusCode::FORBIDDEN, "Write denied on destination").into_response();
            }
        }
        let Some(rec) = self.storage.get_file(&fid) else { return StatusCode::NOT_FOUND.into_response() };
        let sz = rec["size_bytes"].as_i64().unwrap_or(0);
        if let Err(msg) = self.storage.check_user_quota(uid, is_admin, sz) {
            return (StatusCode::INSUFFICIENT_STORAGE, msg).into_response();
        }
        let stor = self.storage.clone();
        let vid = rec["volume_id"].as_str().unwrap_or("").to_string();
        let rel = rec["rel_path"].as_str().unwrap_or("").to_string();
        let vis = rec["visibility"].as_str().unwrap_or("shared").to_string();
        let res = tokio::task::spawn_blocking(move || -> Result<(), String> {
            let src = stor.resolve_physical_path(&vid, &rel)?;
            let tmp = stor.uploads_tmp.join(format!("davcp_{}.bin", uuid::Uuid::new_v4().simple()));
            if let Err(e) = fs::copy(&src, &tmp) {
                let _ = fs::remove_file(&tmp);
                return Err(e.to_string());
            }
            let dp = Path::new(&dest_vp);
            let new_parent = dp.parent().map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_else(|| "/".into());
            let new_name = dp.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            if let Err(e) = stor.finalize_staged_file(&new_parent, &new_name, &tmp, "auto", Some(uid), &vis, None, true) {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
            Ok(())
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        match res {
            Ok(()) => StatusCode::CREATED.into_response(),
            Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
        }
    }
}
