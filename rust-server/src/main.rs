#![recursion_limit = "256"]

mod apps;
mod backup;
mod cache;
mod cast;
mod cctv;
mod config;
mod db;
mod jobs;
mod media;
mod oauth;
mod photos;
mod security;
mod storage;
#[cfg(test)]
mod storage_v4_tests;

mod sync;
mod telemetry;
mod totp;
mod upload;
mod webdav;
mod whatsapp;

use apps::AppManager;
use backup::BackupManager;
use cache::{parse_byte_range, TtlCache};
use jobs::JobManager;
use media::MediaManager;
use oauth::{
    append_query_params, filter_requested_scopes, render_authorize_page, render_error_page,
    OAuthManager, OAUTH_CSRF_COOKIE,
};
use upload::{InitUploadReq, PostProcessJob, UploadErr, UploadManager};
use webdav::WebDavHandler;
use whatsapp::VaultManager;
use axum::body::{Body, Bytes};
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Multipart, Path as AxPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post, put};
use axum::{Json, Router};
use cctv::CctvManager;
use config::{load_config, AppConfig};
use db::{now_ts, Database};
use futures_util::stream::{self};
use futures_util::{SinkExt, StreamExt};
use photos::{is_media_name, PhotoManager};
use storage::CheckFileEntry;
use rusqlite::{params, OptionalExtension};
use rust_embed::RustEmbed;
use security::{
    constant_time_eq, decrypt_secret, encrypt_secret, hash_password, hash_token,
    is_trusted_proxy, needs_rehash, new_csrf_token, normalize_virtual_path,
    random_token_urlsafe, verify_password, SlidingRateLimiter,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use storage::StorageManager;
use sync::{SyncEvent, SyncHub};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::io::ReaderStream;
use tower_http::compression::predicate::{NotForContentType, Predicate, SizeAbove};
use tower_http::compression::CompressionLayer;
use uuid::Uuid;

const SESSION_COOKIE: &str = "cloudhub_session";
const TOTP_SEC_CTX: &str = "alpha-cloud:totp-secret:v1";

#[derive(RustEmbed)]
#[folder = "../frontend"]
struct FrontendAssets;

#[derive(Clone)]
struct AppState {
    cfg: Arc<AppConfig>,
    db: Database,
    storage: StorageManager,
    photos: PhotoManager,
    media: MediaManager,
    jobs: JobManager,
    vault: VaultManager,
    upload: UploadManager,
    backup: BackupManager,
    webdav: WebDavHandler,
    oauth: OAuthManager,
    post_tx: tokio::sync::mpsc::Sender<PostProcessJob>,
    cctv: CctvManager,
    apps: AppManager,
    sync: SyncHub,
    login_limiter: Arc<SlidingRateLimiter>,
    share_limiter: Arc<SlidingRateLimiter>,
    totp_limiter: Arc<SlidingRateLimiter>,
    overview_cache: TtlCache<String, Value>,
    zip_tokens: TtlCache<String, PathBuf>,
    http_client: reqwest::Client,
}

#[derive(Clone)]
struct AuthUser {
    id: i64,
    username: String,
    role: String,
    token_hash: String,
    csrf_token: String,
}

fn api_err(status: StatusCode, detail: impl Into<String>) -> Response {
    (status, Json(json!({ "detail": detail.into() }))).into_response()
}

fn client_ip(headers: &HeaderMap, req_addr: Option<SocketAddr>) -> String {
    let trusted = ["127.0.0.1".to_string(), "::1".to_string()];
    client_ip_trusted(headers, req_addr, &trusted)
}

fn client_ip_trusted(headers: &HeaderMap, req_addr: Option<SocketAddr>, trusted_proxies: &[String]) -> String {
    let peer_ip = req_addr.map(|a| a.ip());
    if is_trusted_proxy(peer_ip, trusted_proxies) {
        if let Some(cf_ip) = headers.get("cf-connecting-ip").and_then(|v| v.to_str().ok()) {
            let ip = cf_ip.trim();
            if !ip.is_empty() && ip.parse::<std::net::IpAddr>().is_ok() {
                return ip.to_string();
            }
        }
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = xff.split(',').next() {
                let ip = first.trim();
                if !ip.is_empty() {
                    return ip.to_string();
                }
            }
        }
    }
    peer_ip.map(|i| i.to_string()).unwrap_or_else(|| "unknown".into())
}

fn is_https_req(headers: &HeaderMap, peer: Option<SocketAddr>, trusted_proxies: &[String]) -> bool {
    if !is_trusted_proxy(peer.map(|addr| addr.ip()), trusted_proxies) {
        return false;
    }
    if headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"))
    {
        return true;
    }
    headers
        .get("cf-visitor")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("\"scheme\":\"https\""))
}

fn parse_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let p = part.trim();
        if let Some((k, v)) = p.split_once('=') {
            if k.trim() == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn dev_id(headers: &HeaderMap, query: Option<&HashMap<String, String>>) -> Option<String> {
    if let Some(h) = headers.get("x-device-id").and_then(|v| v.to_str().ok()) {
        let t = h.trim();
        if !t.is_empty() {
            return Some(t.chars().take(80).collect());
        }
    }
    query
        .and_then(|q| q.get("device_id"))
        .map(|s| s.trim().chars().take(80).collect())
        .filter(|s: &String| !s.is_empty())
}

fn extract_token(headers: &HeaderMap, method: &Method, query: Option<&HashMap<String, String>>) -> (Option<String>, bool) {
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if auth.len() > 7 && auth[..7].eq_ignore_ascii_case("bearer ") {
            return (Some(auth[7..].trim().to_string()), false);
        }
    }
    if let Some(c) = parse_cookie(headers, SESSION_COOKIE) {
        if !c.is_empty() {
            return (Some(c), true);
        }
    }
    if *method == Method::GET {
        if let Some(t) = query.and_then(|q| q.get("token")).filter(|s| !s.is_empty()) {
            return (Some(t.clone()), true);
        }
    }
    (None, false)
}

fn user_can_access_media(st: &AppState, media_id: &str, user_id: i64, is_admin: bool, need_write: bool) -> bool {
    if is_admin {
        return true;
    }
    let fid_opt: Option<String> = st
        .db
        .read()
        .query_row("SELECT file_id FROM media_items WHERE id = ?", params![media_id], |r| r.get(0))
        .optional()
        .unwrap_or(None);
    let Some(fid) = fid_opt else { return false };
    st.storage.can_access(&fid, user_id, false, need_write)
}

fn auth_user(
    state: &AppState,
    headers: &HeaderMap,
    method: &Method,
    query: Option<&HashMap<String, String>>,
    admin_only: bool,
) -> Result<AuthUser, Response> {
    let (tok_opt, using_cookie) = extract_token(headers, method, query);
    let Some(tok) = tok_opt else {
        return Err(api_err(StatusCode::UNAUTHORIZED, "Authentication required"));
    };
    let th = hash_token(&tok);
    let row: Option<(String, i64, i64, String, String, i64)> = state
        .db
        .read()
        .query_row(
            "SELECT s.csrf_token, s.expires_at, u.id, u.username, u.role, u.disabled
             FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
            params![th],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()
        .map_err(|err| {
            tracing::error!(%err, "Session lookup failed");
            api_err(StatusCode::SERVICE_UNAVAILABLE, "Unable to verify session")
        })?;
    let Some((csrf_token, exp, id, username, role, disabled)) = row else {
        return Err(api_err(StatusCode::UNAUTHORIZED, "Session expired or invalid"));
    };
    if exp <= now_ts() || disabled != 0 {
        return Err(api_err(StatusCode::UNAUTHORIZED, "Session expired or invalid"));
    }
    let auth_u = AuthUser { id, username, role, token_hash: th, csrf_token };
    if using_cookie && matches!(*method, Method::POST | Method::PUT | Method::PATCH | Method::DELETE) {
        let hdr_csrf = headers.get("x-csrf-token").and_then(|v| v.to_str().ok()).unwrap_or("");
        if hdr_csrf.is_empty() || !constant_time_eq(hdr_csrf, &auth_u.csrf_token) {
            return Err(api_err(StatusCode::FORBIDDEN, "Invalid or missing CSRF token"));
        }
    }
    if admin_only && auth_u.role != "admin" {
        return Err(api_err(StatusCode::FORBIDDEN, "Administrator role required"));
    }
    Ok(auth_u)
}

fn needs_setup(state: &AppState) -> bool {
    let cnt: i64 = state
        .db
        .lock()
        .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
        .unwrap_or(0);
    cnt == 0
}

fn req_str<'a>(v: &'a Value, key: &str, min_l: usize, max_l: usize) -> Result<&'a str, Response> {
    let Some(s) = v.get(key).and_then(|x| x.as_str()) else {
        return Err(api_err(StatusCode::BAD_REQUEST, format!("Invalid '{key}'")));
    };
    let t = s.trim();
    if t.len() < min_l || s.len() > max_l {
        return Err(api_err(StatusCode::BAD_REQUEST, format!("Invalid '{key}'")));
    }
    Ok(t)
}

fn req_i64(v: &Value, key: &str, min_v: i64, max_v: i64, default: Option<i64>) -> Result<i64, Response> {
    let val = match v.get(key) {
        Some(x) => match x.as_i64() {
            Some(n) => n,
            None => return Err(api_err(StatusCode::BAD_REQUEST, format!("Invalid '{key}'"))),
        },
        None => match default {
            Some(d) => d,
            None => return Err(api_err(StatusCode::BAD_REQUEST, format!("Missing '{key}'"))),
        },
    };
    if val < min_v || val > max_v {
        return Err(api_err(StatusCode::BAD_REQUEST, format!("Invalid '{key}' (must be {min_v}..{max_v})")));
    }
    Ok(val)
}

async fn security_headers_mw(
    State(cfg): State<Arc<AppConfig>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|info| info.0);
    let https = is_https_req(req.headers(), peer, &cfg.server.trusted_proxies);
    let path = req.uri().path();
    let dav = path == "/dav" || path.starts_with("/dav/");
    let hosted = path.starts_with("/hosted/");
    let oauth_authz = path == "/oauth/authorize";
    let private = dav || path.starts_with("/api/") || path.starts_with("/hosted/")
        || matches!(path, "/oauth/authorize" | "/oauth/token" | "/oauth/userinfo" | "/oauth/revoke" | "/oauth/introspect");
    let dav_download = dav && matches!(*req.method(), Method::GET | Method::HEAD);
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert("X-Content-Type-Options", HeaderValue::from_static("nosniff"));
    if oauth_authz {
        h.insert("X-Frame-Options", HeaderValue::from_static("DENY"));
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action *"),
        );
    } else {
        h.insert("X-Frame-Options", HeaderValue::from_static("SAMEORIGIN"));
    }
    h.insert("Referrer-Policy", HeaderValue::from_static("no-referrer"));
    if private {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store, no-transform"));
    }
    if dav_download {
        h.insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("attachment"));
    }
    if hosted {
        // An opaque origin prevents hosted documents from accessing cloud credentials or DOM.
        h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(
            "sandbox allow-scripts allow-forms; default-src 'self' data: blob:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'"
        ));
    }
    h.insert(
        "Permissions-Policy",
        HeaderValue::from_static("geolocation=(), microphone=(self), camera=(), usb=()"),
    );
    if https {
        h.insert(
            "Strict-Transport-Security",
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    resp
}

// ============================================================================
// STATIC EMBEDDED FRONTEND
// ============================================================================

async fn serve_index() -> Response {
    match FrontendAssets::get("index.html") {
        Some(f) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CACHE_CONTROL, "no-cache, must-revalidate"),
            ],
            f.data.into_owned(),
        )
            .into_response(),
        None => Json(json!({ "status": "Alpha Cloud Rust API running (frontend missing)" })).into_response(),
    }
}

async fn serve_static(AxPath(path): AxPath<String>) -> Response {
    let clean = path.trim_start_matches('/');
    match FrontendAssets::get(clean) {
        Some(f) => {
            let mime = mime_guess::from_path(clean).first_or_octet_stream().essence_str().to_string();
            let cc = if clean.ends_with(".js") || clean.ends_with(".css") || clean == "sw.js" {
                "no-cache, must-revalidate"
            } else {
                "public, max-age=86400"
            };
            let mut response = (
                StatusCode::OK,
                [(header::CONTENT_TYPE, mime), (header::CACHE_CONTROL, cc.to_string())],
                f.data.into_owned(),
            )
                .into_response();
            if clean == "sw.js" {
                response.headers_mut().insert("Service-Worker-Allowed", HeaderValue::from_static("/"));
            }
            if clean == "alpha-auth.js" {
                response.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
            }
            response
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

// ============================================================================
// AUTH & SETUP
// ============================================================================

async fn health(State(st): State<AppState>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "app_name": "Alpha Cloud",
        "engine": "rust",
        "needs_setup": needs_setup(&st),
        "sync_seq": st.sync.current_seq(),
        "online_devices": st.sync.online_device_count(),
        "ts": now_ts(),
    }))
}

async fn setup_admin(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    if !needs_setup(&st) {
        return api_err(StatusCode::CONFLICT, "Initial setup already completed");
    }
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let username = match req_str(&b, "username", 2, 64) { Ok(s) => s, Err(r) => return r };
    let password = match req_str(&b, "password", 8, 256) { Ok(s) => s, Err(r) => return r };
    let pw_hash = match hash_password(password) { Ok(h) => h, Err(e) => return api_err(StatusCode::BAD_REQUEST, e) };
    let created = st.db.lock().execute(
        "INSERT INTO users (username, password_hash, role, created_at)
         SELECT ?, ?, 'admin', ? WHERE NOT EXISTS (SELECT 1 FROM users)",
        params![username, pw_hash, now_ts()],
    );
    match created {
        Ok(0) => return api_err(StatusCode::CONFLICT, "Initial setup already completed"),
        Ok(_) => {}
        Err(err) => {
            tracing::error!(%err, "Initial administrator creation failed");
            return api_err(StatusCode::SERVICE_UNAVAILABLE, "Could not complete setup");
        }
    }
    st.db.audit(username, "setup_admin", "ok", None, Some(&client_ip(&headers, None)), None);
    Json(json!({ "ok": true, "username": username })).into_response()
}

async fn login(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let ip = client_ip_trusted(&headers, Some(peer), &st.cfg.server.trusted_proxies);
    if !st.login_limiter.allow(&format!("login:{ip}")) {
        st.db.audit("unknown", "login", "rate_limited", None, Some(&ip), None);
        return api_err(StatusCode::TOO_MANY_REQUESTS, "Too many login attempts; wait 60s");
    }
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let username = match req_str(&b, "username", 1, 64) { Ok(s) => s, Err(r) => return r };
    let password = match req_str(&b, "password", 1, 256) { Ok(s) => s, Err(r) => return r };

    type LoginUserRow = (i64, String, String, String, i64, Option<String>, i64, Option<i64>);
    let user_row: Option<LoginUserRow> = st
        .db
        .read()
        .query_row(
            "SELECT id, username, password_hash, role, disabled, totp_secret, COALESCE(totp_enabled, 0), last_totp_step FROM users WHERE username = ?",
            params![username],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)),
        )
        .optional()
        .unwrap_or(None);

    let Some((uid, uname, pw_hash, role, disabled, totp_secret, totp_enabled, last_totp_step)) = user_row else {
        st.db.audit(username, "login", "failed", None, Some(&ip), None);
        return api_err(StatusCode::UNAUTHORIZED, "Invalid username or password");
    };
    let pw_check = password.to_string();
    let hash_check = pw_hash.clone();
    let pw_ok = tokio::task::spawn_blocking(move || verify_password(&pw_check, &hash_check))
        .await
        .unwrap_or(false);
    if disabled != 0 || !pw_ok {
        st.db.audit(username, "login", "failed", None, Some(&ip), None);
        return api_err(StatusCode::UNAUTHORIZED, "Invalid username or password");
    }
    // Transparently upgrade legacy PBKDF2 hash -> Argon2id on successful login
    if needs_rehash(&pw_hash) {
        let pw_up = password.to_string();
        if let Ok(Ok(new_h)) = tokio::task::spawn_blocking(move || hash_password(&pw_up)).await {
            let _ = st.db.lock().execute("UPDATE users SET password_hash=? WHERE id=?", params![new_h, uid]);
        }
    }
    if totp_enabled != 0 {
        if !st.totp_limiter.allow(&format!("totp:{uid}:{ip}")) {
            return api_err(StatusCode::TOO_MANY_REQUESTS, "Too many 2FA attempts; wait 60s");
        }
        let code = b.get("totp_code").and_then(|v| v.as_str()).unwrap_or("");
        if code.trim().is_empty() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "detail": "Two-factor authenticator code required", "totp_required": true })),
            )
                .into_response();
        }
        let stored_sec = totp_secret.as_deref().unwrap_or("");
        let (sec, was_legacy) = decrypt_secret(&st.cfg.paths.session_key, TOTP_SEC_CTX, stored_sec)
            .unwrap_or((String::new(), false));
        if was_legacy && !sec.is_empty() {
            if let Ok(enc) = encrypt_secret(&st.cfg.paths.session_key, TOTP_SEC_CTX, &sec) {
                let _ = st.db.lock().execute("UPDATE users SET totp_secret=? WHERE id=?", params![enc, uid]);
            }
        }
        let Some(matched_step) = totp::verify_totp_step(&sec, code, now_ts()) else {
            st.db.audit(&uname, "login_2fa", "failed", None, Some(&ip), None);
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "detail": "Invalid 6-digit authenticator code", "totp_required": true })),
            )
                .into_response();
        };
        if last_totp_step.is_some_and(|prev| matched_step <= prev) {
            st.db.audit(&uname, "login_2fa_replay", "failed", None, Some(&ip), None);
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "detail": "Code already used — wait for next 30s code", "totp_required": true })),
            )
                .into_response();
        }
        let updated = st
            .db
            .lock()
            .execute(
                "UPDATE users SET last_totp_step=? WHERE id=? AND (last_totp_step IS NULL OR last_totp_step < ?)",
                params![matched_step, uid, matched_step],
            )
            .unwrap_or(0);
        if updated == 0 {
            st.db.audit(&uname, "login_2fa_replay", "failed", None, Some(&ip), None);
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "detail": "Code already used — wait for next 30s code", "totp_required": true })),
            )
                .into_response();
        }
        st.totp_limiter.reset(&format!("totp:{uid}:{ip}"));
    }

    let raw_token = random_token_urlsafe(32);
    let tok_hash = hash_token(&raw_token);
    let csrf = new_csrf_token();
    let now = now_ts();
    let ttl = st.cfg.server.session_ttl_seconds;
    let exp = now + ttl;
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
    let ua_trim: String = ua.chars().take(180).collect();

    {
        let conn = st.db.lock();
        if let Err(err) = conn.execute(
            "INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at, created_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![tok_hash, uid, csrf, exp, now, ip, ua_trim],
        ) {
            tracing::error!(%err, "Login could not create session");
            return api_err(StatusCode::SERVICE_UNAVAILABLE, "Could not create session");
        }
        let _ = conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", params![now, uid]);
    }
    st.login_limiter.reset(&format!("login:{ip}"));
    let _ = st.sync.prune_stale_devices(true);
    let did = dev_id(&headers, None).unwrap_or_else(|| format!("sess-{}", &tok_hash[..12]));
    let device = st.sync.upsert_device(&did, uid, Some(&tok_hash), ua, &ip, None, None, None);
    st.sync.publish("devices_updated", "devices", json!({"device_id": device["device_id"], "action": "login"}), &uname, Some(&did), None, true);
    st.db.audit(&uname, "login", "ok", None, Some(&ip), None);

    let secure_attr = if is_https_req(&headers, Some(peer), &st.cfg.server.trusted_proxies) { "; Secure" } else { "" };
    let cookie = format!("{SESSION_COOKIE}={raw_token}; Max-Age={ttl}; HttpOnly; SameSite=Lax; Path=/{secure_attr}");
    let mut resp = Json(json!({
        "token": raw_token,
        "csrf_token": csrf,
        "user": { "id": uid, "username": uname, "role": role },
        "device": device,
        "sync_seq": st.sync.current_seq(),
        "expires_at": exp,
    }))
    .into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

async fn logout(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let revoke = || -> rusqlite::Result<()> {
        let mut conn = st.db.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM sync_devices WHERE session_token_hash = ?", params![u.token_hash])?;
        tx.execute("DELETE FROM sessions WHERE token_hash = ?", params![u.token_hash])?;
        tx.commit()
    };
    if let Err(err) = revoke() {
        tracing::error!(%err, "Logout could not revoke session");
        return api_err(StatusCode::SERVICE_UNAVAILABLE, "Could not revoke session");
    }
    let ip = client_ip_trusted(&headers, Some(peer), &st.cfg.server.trusted_proxies);
    st.sync.publish("devices_updated", "devices", json!({"action": "logout"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
    st.db.audit(&u.username, "logout", "ok", None, Some(&ip), None);
    let mut resp = Json(json!({ "ok": true })).into_response();
    let secure_attr = if is_https_req(&headers, Some(peer), &st.cfg.server.trusted_proxies) { "; Secure" } else { "" };
    let cookie = format!("{SESSION_COOKIE}=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/{secure_attr}");
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

async fn me(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let prefs = st.sync.get_preferences(u.id);
    Json(json!({
        "id": u.id,
        "username": u.username,
        "role": u.role,
        "csrf_token": u.csrf_token,
        "preferences": prefs["preferences"],
        "sync_seq": st.sync.current_seq(),
    }))
    .into_response()
}

// ============================================================================
// SIGN IN WITH ALPHA CLOUD (OAuth 2.0 + OpenID Connect Identity Provider)
// ============================================================================

fn oauth_issuer(st: &AppState, headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    if let Some(ref pub_url) = st.cfg.server.public_url {
        let trimmed = pub_url.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let scheme = if is_https_req(headers, peer, &st.cfg.server.trusted_proxies) {
        "https"
    } else {
        "http"
    };
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains('@'))
        .map(String::from)
        .unwrap_or_else(|| format!("127.0.0.1:{}", st.cfg.server.port));
    format!("{scheme}://{host}")
}

fn oauth_session_user(st: &AppState, headers: &HeaderMap) -> Option<(i64, String, String)> {
    let tok = parse_cookie(headers, SESSION_COOKIE)?;
    if tok.is_empty() {
        return None;
    }
    let th = hash_token(&tok);
    let row: Option<(i64, i64, String, String, i64)> = st
        .db
        .read()
        .query_row(
            "SELECT s.expires_at, u.id, u.username, u.role, u.disabled \
             FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
            params![th],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .unwrap_or(None);
    let (exp, id, username, role, disabled) = row?;
    if exp <= now_ts() || disabled != 0 {
        return None;
    }
    Some((id, username, role))
}

fn parse_form_urlencoded(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k_dec = urlencoding::decode(&k.replace('+', " ")).map(|c| c.into_owned()).unwrap_or_else(|_| k.to_string());
        let v_dec = urlencoding::decode(&v.replace('+', " ")).map(|c| c.into_owned()).unwrap_or_else(|_| v.to_string());
        map.insert(k_dec, v_dec);
    }
    map
}

fn parse_oauth_params(headers: &HeaderMap, body: &[u8]) -> HashMap<String, String> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ct.contains("application/json") {
        if let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(body) {
            let mut map = HashMap::new();
            for (k, v) in obj {
                let s = match v {
                    Value::String(s) => s,
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    _ => continue,
                };
                map.insert(k, s);
            }
            return map;
        }
    }
    let text = String::from_utf8_lossy(body);
    parse_form_urlencoded(&text)
}

fn parse_basic_client_auth(headers: &HeaderMap) -> Option<(String, String)> {
    use base64::{engine::general_purpose::STANDARD as B64_STD, Engine};
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    if auth.len() <= 6 || !auth[..6].eq_ignore_ascii_case("basic ") {
        return None;
    }
    let decoded = B64_STD.decode(auth[6..].trim().as_bytes()).ok()?;
    let s = String::from_utf8(decoded).ok()?;
    let (id, secret) = s.split_once(':')?;
    let id_dec = urlencoding::decode(&id.replace('+', " ")).map(|c| c.into_owned()).unwrap_or_else(|_| id.to_string());
    let sec_dec = urlencoding::decode(&secret.replace('+', " ")).map(|c| c.into_owned()).unwrap_or_else(|_| secret.to_string());
    Some((id_dec, sec_dec))
}

fn oauth_apply_cors(st: &AppState, headers: &HeaderMap, mut resp: Response, allow_any: bool) -> Response {
    let h = resp.headers_mut();
    if allow_any {
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
        h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, OPTIONS"));
        h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("Authorization, Content-Type"));
        return resp;
    }
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if st.oauth.is_origin_allowed(origin) {
            if let Ok(hv) = HeaderValue::from_str(origin) {
                h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, hv);
                h.insert(header::VARY, HeaderValue::from_static("Origin"));
                h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, OPTIONS"));
                h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("Authorization, Content-Type"));
                h.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
            }
        }
    }
    resp
}

fn oauth_err(status: StatusCode, error: &str, description: &str) -> Response {
    (
        status,
        Json(json!({
            "error": error,
            "error_description": description,
        })),
    )
        .into_response()
}

fn html_response(status: StatusCode, html: String) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
        .into_response()
}

async fn oauth_discovery(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let issuer = oauth_issuer(&st, &headers, Some(peer));
    let resp = Json(st.oauth.discovery(&issuer)).into_response();
    oauth_apply_cors(&st, &headers, resp, true)
}

async fn oauth_jwks(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let mut resp = Json(st.oauth.jwks()).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=3600"));
    oauth_apply_cors(&st, &headers, resp, true)
}

async fn oauth_health(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let issuer = oauth_issuer(&st, &headers, Some(peer));
    let resp = Json(json!({
        "ok": true,
        "service": "alpha-cloud-auth",
        "issuer": issuer,
        "ts": now_ts(),
    }))
    .into_response();
    oauth_apply_cors(&st, &headers, resp, true)
}

async fn oauth_cors_preflight(State(st): State<AppState>, headers: HeaderMap) -> Response {
    oauth_apply_cors(&st, &headers, StatusCode::NO_CONTENT.into_response(), false)
}

async fn oauth_authorize_get(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let client_id = q.get("client_id").map(String::as_str).unwrap_or("").trim();
    let redirect_uri = q.get("redirect_uri").map(String::as_str).unwrap_or("").trim();
    let response_type = q.get("response_type").map(String::as_str).unwrap_or("").trim();
    let state_param = q.get("state").map(String::as_str).unwrap_or("");
    let nonce = q.get("nonce").map(String::as_str).unwrap_or("");
    let req_scope = q.get("scope").map(String::as_str).unwrap_or("openid profile role");
    let code_challenge = q.get("code_challenge").map(String::as_str).unwrap_or("").trim();
    let code_challenge_method = q.get("code_challenge_method").map(String::as_str).unwrap_or("").trim();
    let prompt = q.get("prompt").map(String::as_str).unwrap_or("").trim();
    let login_hint = q.get("login_hint").map(String::as_str).unwrap_or("").trim();

    let Some(client) = st.oauth.get_client(client_id) else {
        return html_response(
            StatusCode::BAD_REQUEST,
            render_error_page("Unknown application", "This client_id is not registered with Alpha Cloud."),
        );
    };
    if !client.enabled {
        return html_response(
            StatusCode::FORBIDDEN,
            render_error_page("Application disabled", "An administrator has disabled Sign in with Alpha Cloud for this app."),
        );
    }
    if redirect_uri.is_empty() || !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        return html_response(
            StatusCode::BAD_REQUEST,
            render_error_page("Invalid redirect URI", "The redirect_uri does not match any URL registered for this application."),
        );
    }

    let redirect_with_err = |err: &str, desc: &str| {
        let mut p = vec![("error", err), ("error_description", desc)];
        if !state_param.is_empty() {
            p.push(("state", state_param));
        }
        axum::response::Redirect::temporary(&append_query_params(redirect_uri, &p)).into_response()
    };

    if response_type != "code" {
        return redirect_with_err("unsupported_response_type", "Only response_type=code is supported");
    }
    if !code_challenge.is_empty() && code_challenge_method != "S256" {
        return redirect_with_err("invalid_request", "Only PKCE code_challenge_method=S256 is supported");
    }
    if client.client_type == "public" && code_challenge.is_empty() {
        return redirect_with_err("invalid_request", "PKCE code_challenge (S256) is required for public clients");
    }

    let effective_scope = filter_requested_scopes(req_scope, &client.scopes);
    let session_user = oauth_session_user(&st, &headers);
    let force_login = prompt.split_whitespace().any(|p| p == "login");
    let force_consent = prompt.split_whitespace().any(|p| p == "consent");
    let prompt_none = prompt.split_whitespace().any(|p| p == "none");

    // Silent / instant SSO for signed-in users on trusted or previously approved apps
    if let Some((uid, ref uname, _)) = session_user {
        if !force_login && !force_consent && (client.trusted || st.oauth.has_consent(uid, &client.client_id, &effective_scope)) {
            st.oauth.save_consent(uid, &client.client_id, &effective_scope);
            match st.oauth.issue_auth_code(
                &client.client_id,
                uid,
                redirect_uri,
                &effective_scope,
                if nonce.is_empty() { None } else { Some(nonce) },
                if code_challenge.is_empty() { None } else { Some(code_challenge) },
                if code_challenge_method.is_empty() { None } else { Some(code_challenge_method) },
                now_ts(),
            ) {
                Ok(code) => {
                    let ip = client_ip_trusted(&headers, Some(peer), &st.cfg.server.trusted_proxies);
                    st.db.audit(uname, "oauth_authorize_sso", "ok", Some(&client.name), Some(&ip), Some(&effective_scope));
                    let mut p = vec![("code", code.as_str())];
                    if !state_param.is_empty() {
                        p.push(("state", state_param));
                    }
                    return axum::response::Redirect::temporary(&append_query_params(redirect_uri, &p)).into_response();
                }
                Err(e) => {
                    return redirect_with_err("server_error", &e);
                }
            }
        }
    }

    if prompt_none {
        let code = if session_user.is_none() { "login_required" } else { "consent_required" };
        return redirect_with_err(code, "User interaction is required");
    }

    let csrf = new_csrf_token();
    let secure_attr = if is_https_req(&headers, Some(peer), &st.cfg.server.trusted_proxies) { "; Secure" } else { "" };
    let csrf_cookie = format!("{OAUTH_CSRF_COOKIE}={csrf}; Max-Age=900; HttpOnly; SameSite=Lax; Path=/oauth{secure_attr}");
    let user_ref = session_user.as_ref().map(|(_, u, r)| (u.as_str(), r.as_str()));
    let html = render_authorize_page(
        &client.name,
        &client.client_id,
        redirect_uri,
        &effective_scope,
        state_param,
        nonce,
        code_challenge,
        code_challenge_method,
        &csrf,
        user_ref,
        force_login,
        login_hint,
        None,
        false,
    );
    let mut resp = html_response(StatusCode::OK, html);
    if let Ok(hv) = HeaderValue::from_str(&csrf_cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

async fn oauth_authorize_post(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let params_map = parse_oauth_params(&headers, &body);
    let get_p = |k: &str| params_map.get(k).map(String::as_str).unwrap_or("").trim();
    let wants_json = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("application/json"));

    let ip = client_ip_trusted(&headers, Some(peer), &st.cfg.server.trusted_proxies);
    let csrf_form = get_p("csrf_token");
    let csrf_cookie = parse_cookie(&headers, OAUTH_CSRF_COOKIE).unwrap_or_default();
    if csrf_form.is_empty() || csrf_cookie.is_empty() || !constant_time_eq(csrf_form, &csrf_cookie) {
        if wants_json {
            return oauth_err(StatusCode::FORBIDDEN, "invalid_request", "Invalid or expired security token. Refresh the page and try again.");
        }
        return html_response(
            StatusCode::FORBIDDEN,
            render_error_page("Security check failed", "The authorization request expired. Please start sign-in again from the app."),
        );
    }

    let client_id = get_p("client_id");
    let redirect_uri = get_p("redirect_uri");
    let state_param = params_map.get("state").map(String::as_str).unwrap_or("");
    let nonce = get_p("nonce");
    let req_scope = get_p("scope");
    let code_challenge = get_p("code_challenge");
    let code_challenge_method = get_p("code_challenge_method");
    let action = get_p("action");

    let Some(client) = st.oauth.get_client(client_id) else {
        if wants_json { return oauth_err(StatusCode::BAD_REQUEST, "invalid_client", "Unknown client_id"); }
        return html_response(StatusCode::BAD_REQUEST, render_error_page("Unknown application", "This client_id is not registered."));
    };
    if !client.enabled {
        if wants_json { return oauth_err(StatusCode::FORBIDDEN, "unauthorized_client", "Application is disabled"); }
        return html_response(StatusCode::FORBIDDEN, render_error_page("Application disabled", "This app has been disabled by an administrator."));
    }
    if redirect_uri.is_empty() || !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        if wants_json { return oauth_err(StatusCode::BAD_REQUEST, "invalid_request", "Invalid redirect_uri"); }
        return html_response(StatusCode::BAD_REQUEST, render_error_page("Invalid redirect URI", "The redirect URI is not registered for this app."));
    }
    if !code_challenge.is_empty() && code_challenge_method != "S256" {
        if wants_json { return oauth_err(StatusCode::BAD_REQUEST, "invalid_request", "Only PKCE S256 is supported"); }
        return html_response(StatusCode::BAD_REQUEST, render_error_page("Invalid PKCE", "Only S256 code_challenge_method is supported."));
    }
    if client.client_type == "public" && code_challenge.is_empty() {
        if wants_json { return oauth_err(StatusCode::BAD_REQUEST, "invalid_request", "PKCE code_challenge is required"); }
        return html_response(StatusCode::BAD_REQUEST, render_error_page("PKCE required", "Public apps must provide a PKCE S256 challenge."));
    }

    let effective_scope = filter_requested_scopes(if req_scope.is_empty() { "openid profile role" } else { req_scope }, &client.scopes);

    let finish_redirect = |target: String, extra_cookies: Vec<String>| {
        let mut resp = if wants_json {
            Json(json!({ "redirect_to": target })).into_response()
        } else {
            axum::response::Redirect::temporary(&target).into_response()
        };
        for c in extra_cookies {
            if let Ok(hv) = HeaderValue::from_str(&c) {
                resp.headers_mut().append(header::SET_COOKIE, hv);
            }
        }
        resp
    };

    if action == "deny" {
        let mut p = vec![("error", "access_denied"), ("error_description", "The user cancelled authorization")];
        if !state_param.is_empty() {
            p.push(("state", state_param));
        }
        return finish_redirect(append_query_params(redirect_uri, &p), vec![]);
    }

    let secure_attr = if is_https_req(&headers, Some(peer), &st.cfg.server.trusted_proxies) { "; Secure" } else { "" };
    let mut cookies_to_set = Vec::new();
    let (uid, uname) = if action == "approve" {
        let Some((id, name, _)) = oauth_session_user(&st, &headers) else {
            if wants_json { return oauth_err(StatusCode::UNAUTHORIZED, "login_required", "Please sign in to Alpha Cloud first."); }
            let html = render_authorize_page(
                &client.name, &client.client_id, redirect_uri, &effective_scope, state_param, nonce,
                code_challenge, code_challenge_method, csrf_form, None, true, "", Some("Session expired — please sign in again."), false,
            );
            return html_response(StatusCode::UNAUTHORIZED, html);
        };
        (id, name)
    } else if action == "login_approve" {
        if !st.login_limiter.allow(&format!("login:{ip}")) {
            st.db.audit("unknown", "oauth_login", "rate_limited", Some(&client.name), Some(&ip), None);
            if wants_json { return oauth_err(StatusCode::TOO_MANY_REQUESTS, "slow_down", "Too many login attempts; wait 60s"); }
            let html = render_authorize_page(
                &client.name, &client.client_id, redirect_uri, &effective_scope, state_param, nonce,
                code_challenge, code_challenge_method, csrf_form, None, true, get_p("username"), Some("Too many login attempts; wait 60s"), false,
            );
            return html_response(StatusCode::TOO_MANY_REQUESTS, html);
        }
        let username = get_p("username");
        let password = params_map.get("password").map(String::as_str).unwrap_or("");
        let totp_code = get_p("totp_code");

        type LoginUserRow = (i64, String, String, String, i64, Option<String>, i64, Option<i64>);
        let user_row: Option<LoginUserRow> = st
            .db
            .read()
            .query_row(
                "SELECT id, username, password_hash, role, disabled, totp_secret, COALESCE(totp_enabled, 0), last_totp_step FROM users WHERE username = ?",
                params![username],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)),
            )
            .optional()
            .unwrap_or(None);

        let fail_login = |msg: &str, need_totp: bool| {
            if wants_json {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "error": "invalid_grant", "error_description": msg, "totp_required": need_totp })),
                )
                    .into_response();
            }
            let html = render_authorize_page(
                &client.name, &client.client_id, redirect_uri, &effective_scope, state_param, nonce,
                code_challenge, code_challenge_method, csrf_form, None, true, username, Some(msg), need_totp,
            );
            html_response(StatusCode::UNAUTHORIZED, html)
        };

        let Some((id, name, pw_hash, _role, disabled, totp_secret, totp_enabled, last_totp_step)) = user_row else {
            st.db.audit(username, "oauth_login", "failed", Some(&client.name), Some(&ip), None);
            return fail_login("Invalid username or password", false);
        };
        let pw_check = password.to_string();
        let hash_check = pw_hash.clone();
        let pw_ok = tokio::task::spawn_blocking(move || verify_password(&pw_check, &hash_check))
            .await
            .unwrap_or(false);
        if disabled != 0 || !pw_ok {
            st.db.audit(username, "oauth_login", "failed", Some(&client.name), Some(&ip), None);
            return fail_login("Invalid username or password", false);
        }
        if needs_rehash(&pw_hash) {
            let pw_up = password.to_string();
            if let Ok(Ok(new_h)) = tokio::task::spawn_blocking(move || hash_password(&pw_up)).await {
                let _ = st.db.lock().execute("UPDATE users SET password_hash=? WHERE id=?", params![new_h, id]);
            }
        }
        if totp_enabled != 0 {
            if !st.totp_limiter.allow(&format!("totp:{id}:{ip}")) {
                return fail_login("Too many 2FA attempts; wait 60s", true);
            }
            if totp_code.is_empty() {
                return fail_login("Two-factor authenticator code required", true);
            }
            let stored_sec = totp_secret.as_deref().unwrap_or("");
            let (sec, was_legacy) = decrypt_secret(&st.cfg.paths.session_key, TOTP_SEC_CTX, stored_sec)
                .unwrap_or((String::new(), false));
            if was_legacy && !sec.is_empty() {
                if let Ok(enc) = encrypt_secret(&st.cfg.paths.session_key, TOTP_SEC_CTX, &sec) {
                    let _ = st.db.lock().execute("UPDATE users SET totp_secret=? WHERE id=?", params![enc, id]);
                }
            }
            let Some(matched_step) = totp::verify_totp_step(&sec, totp_code, now_ts()) else {
                st.db.audit(&name, "oauth_login_2fa", "failed", Some(&client.name), Some(&ip), None);
                return fail_login("Invalid 6-digit authenticator code", true);
            };
            if last_totp_step.is_some_and(|prev| matched_step <= prev) {
                return fail_login("Code already used — wait for next 30s code", true);
            }
            let updated = st
                .db
                .lock()
                .execute(
                    "UPDATE users SET last_totp_step=? WHERE id=? AND (last_totp_step IS NULL OR last_totp_step < ?)",
                    params![matched_step, id, matched_step],
                )
                .unwrap_or(0);
            if updated == 0 {
                return fail_login("Code already used — wait for next 30s code", true);
            }
            st.totp_limiter.reset(&format!("totp:{id}:{ip}"));
        }

        // Also issue an Alpha Cloud session cookie so future sign-ins across apps are instant one-click SSO!
        let raw_token = random_token_urlsafe(32);
        let tok_hash = hash_token(&raw_token);
        let sess_csrf = new_csrf_token();
        let now = now_ts();
        let ttl = st.cfg.server.session_ttl_seconds;
        let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
        let ua_trim: String = ua.chars().take(180).collect();
        {
            let conn = st.db.lock();
            let _ = conn.execute(
                "INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at, created_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?)",
                params![tok_hash, id, sess_csrf, now + ttl, now, ip, ua_trim],
            );
            let _ = conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", params![now, id]);
        }
        st.login_limiter.reset(&format!("login:{ip}"));
        cookies_to_set.push(format!("{SESSION_COOKIE}={raw_token}; Max-Age={ttl}; HttpOnly; SameSite=Lax; Path=/{secure_attr}"));
        (id, name)
    } else {
        return oauth_err(StatusCode::BAD_REQUEST, "invalid_request", "Invalid action");
    };

    st.oauth.save_consent(uid, &client.client_id, &effective_scope);
    let code = match st.oauth.issue_auth_code(
        &client.client_id,
        uid,
        redirect_uri,
        &effective_scope,
        if nonce.is_empty() { None } else { Some(nonce) },
        if code_challenge.is_empty() { None } else { Some(code_challenge) },
        if code_challenge_method.is_empty() { None } else { Some(code_challenge_method) },
        now_ts(),
    ) {
        Ok(c) => c,
        Err(e) => return oauth_err(StatusCode::INTERNAL_SERVER_ERROR, "server_error", &e),
    };
    st.db.audit(&uname, "oauth_authorize", "ok", Some(&client.name), Some(&ip), Some(&effective_scope));
    // Clear CSRF cookie after successful authorization
    cookies_to_set.push(format!("{OAUTH_CSRF_COOKIE}=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/oauth{secure_attr}"));

    let mut p = vec![("code", code.as_str())];
    if !state_param.is_empty() {
        p.push(("state", state_param));
    }
    finish_redirect(append_query_params(redirect_uri, &p), cookies_to_set)
}

async fn oauth_token(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = client_ip_trusted(&headers, Some(peer), &st.cfg.server.trusted_proxies);
    let params_map = parse_oauth_params(&headers, &body);
    let get_p = |k: &str| params_map.get(k).map(String::as_str).unwrap_or("").trim();
    let basic = parse_basic_client_auth(&headers);
    let client_id = basic
        .as_ref()
        .map(|(id, _)| id.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| get_p("client_id"));
    let client_secret = basic
        .as_ref()
        .map(|(_, s)| s.as_str())
        .unwrap_or_else(|| get_p("client_secret"));

    let grant_type = get_p("grant_type");
    let Some(client) = st.oauth.get_client(client_id) else {
        let resp = oauth_err(StatusCode::UNAUTHORIZED, "invalid_client", "Unknown client_id");
        return oauth_apply_cors(&st, &headers, resp, false);
    };
    if !client.enabled {
        let resp = oauth_err(StatusCode::FORBIDDEN, "unauthorized_client", "Client is disabled");
        return oauth_apply_cors(&st, &headers, resp, false);
    }
    if client.client_type == "confidential" && !st.oauth.verify_client_secret(&client, client_secret) {
        st.db.audit(&client.name, "oauth_token", "failed", Some("bad_secret"), Some(&ip), None);
        let resp = oauth_err(StatusCode::UNAUTHORIZED, "invalid_client", "Invalid client_secret");
        return oauth_apply_cors(&st, &headers, resp, false);
    }

    let issuer = oauth_issuer(&st, &headers, Some(peer));
    let issued = match grant_type {
        "authorization_code" => {
            let code = get_p("code");
            let redirect_uri = get_p("redirect_uri");
            let verifier = params_map.get("code_verifier").map(String::as_str);
            st.oauth.exchange_code(&issuer, &client, code, redirect_uri, verifier)
        }
        "refresh_token" => {
            let rt = get_p("refresh_token");
            st.oauth.refresh_tokens(&issuer, &client, rt)
        }
        _ => {
            let resp = oauth_err(StatusCode::BAD_REQUEST, "unsupported_grant_type", "Use authorization_code or refresh_token");
            return oauth_apply_cors(&st, &headers, resp, false);
        }
    };

    let resp = match issued {
        Ok(toks) => {
            let mut body_json = json!({
                "access_token": toks.access_token,
                "id_token": toks.id_token,
                "token_type": "Bearer",
                "expires_in": toks.expires_in,
                "scope": toks.scope,
            });
            if let Some(rt) = toks.refresh_token {
                body_json["refresh_token"] = json!(rt);
            }
            Json(body_json).into_response()
        }
        Err(e) => {
            st.db.audit(&client.name, "oauth_token", "failed", Some(grant_type), Some(&ip), Some(&e));
            oauth_err(StatusCode::BAD_REQUEST, "invalid_grant", &e)
        }
    };
    oauth_apply_cors(&st, &headers, resp, false)
}

async fn oauth_userinfo(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|a| {
            if a.len() > 7 && a[..7].eq_ignore_ascii_case("bearer ") {
                Some(a[7..].trim())
            } else {
                None
            }
        });
    let Some(token) = bearer else {
        let resp = oauth_err(StatusCode::UNAUTHORIZED, "invalid_token", "Bearer access token required");
        return oauth_apply_cors(&st, &headers, resp, false);
    };
    let Some((user, _cid, scope, _exp, _iat)) = st.oauth.lookup_access_token(token) else {
        let resp = oauth_err(StatusCode::UNAUTHORIZED, "invalid_token", "Access token invalid or expired");
        return oauth_apply_cors(&st, &headers, resp, false);
    };
    let scopes: std::collections::HashSet<&str> = scope.split_whitespace().collect();
    let mut out = json!({ "sub": format!("ac:{}", user.id) });
    if scopes.contains("profile") {
        out["preferred_username"] = json!(user.username);
        out["name"] = json!(user.username);
    }
    if scopes.contains("role") || scopes.contains("profile") {
        out["role"] = json!(user.role);
    }
    oauth_apply_cors(&st, &headers, Json(out).into_response(), false)
}

async fn oauth_revoke(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let params_map = parse_oauth_params(&headers, &body);
    let token = params_map.get("token").map(String::as_str).unwrap_or("").trim();
    let basic = parse_basic_client_auth(&headers);
    let client_id = basic
        .as_ref()
        .map(|(id, _)| id.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| params_map.get("client_id").map(String::as_str).filter(|s| !s.is_empty()));
    let scoped_cid = if let Some(cid) = client_id {
        if let Some(c) = st.oauth.get_client(cid) {
            if c.client_type == "confidential" {
                let sec = basic.as_ref().map(|(_, s)| s.as_str()).or_else(|| params_map.get("client_secret").map(String::as_str)).unwrap_or("");
                if !st.oauth.verify_client_secret(&c, sec) {
                    return oauth_apply_cors(&st, &headers, oauth_err(StatusCode::UNAUTHORIZED, "invalid_client", "Invalid client credentials"), false);
                }
            }
            Some(cid)
        } else {
            None
        }
    } else {
        None
    };
    st.oauth.revoke_token(token, scoped_cid);
    oauth_apply_cors(&st, &headers, Json(json!({ "ok": true })).into_response(), false)
}

async fn oauth_introspect(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let params_map = parse_oauth_params(&headers, &body);
    let basic = parse_basic_client_auth(&headers);
    let authorized = if let Some((cid, sec)) = basic.as_ref() {
        st.oauth
            .get_client(cid)
            .is_some_and(|c| c.enabled && c.client_type == "confidential" && st.oauth.verify_client_secret(&c, sec))
    } else if let (Some(cid), Some(sec)) = (params_map.get("client_id"), params_map.get("client_secret")) {
        st.oauth
            .get_client(cid)
            .is_some_and(|c| c.enabled && c.client_type == "confidential" && st.oauth.verify_client_secret(&c, sec))
    } else {
        auth_user(&st, &headers, &Method::POST, None, true).is_ok()
    };
    if !authorized {
        return oauth_err(StatusCode::UNAUTHORIZED, "invalid_client", "Confidential client credentials or admin session required");
    }
    let token = params_map.get("token").map(String::as_str).unwrap_or("").trim();
    match st.oauth.lookup_access_token(token) {
        Some((user, cid, scope, exp, iat)) => Json(json!({
            "active": true,
            "sub": format!("ac:{}", user.id),
            "username": user.username,
            "preferred_username": user.username,
            "role": user.role,
            "scope": scope,
            "client_id": cid,
            "exp": exp,
            "iat": iat,
            "token_type": "Bearer",
        }))
        .into_response(),
        None => Json(json!({ "active": false })).into_response(),
    }
}

// ---- Admin OAuth Client Management & User Connected Apps ----

async fn admin_oauth_list(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), true) { Ok(u) => u, Err(r) => return r };
    let issuer = oauth_issuer(&st, &headers, Some(peer));
    Json(json!({
        "issuer": issuer,
        "discovery_url": format!("{issuer}/.well-known/openid-configuration"),
        "jwks_url": format!("{issuer}/oauth/jwks"),
        "sdk_url": format!("{issuer}/static/alpha-auth.js"),
        "clients": st.oauth.list_clients(),
    }))
    .into_response()
}

fn parse_string_list(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::Array(arr)) => arr.iter().filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(String::from)).collect(),
        Some(Value::String(s)) => s.split([',', '\n', ' ']).map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect(),
        _ => vec![],
    }
}

async fn admin_oauth_create(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let name = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let ctype = b.get("client_type").and_then(|v| v.as_str()).unwrap_or("public");
    let redirs = parse_string_list(b.get("redirect_uris"));
    let origins = parse_string_list(b.get("allowed_origins"));
    let scopes = b.get("scopes").and_then(|v| v.as_str()).unwrap_or("openid profile role offline_access");
    let trusted = b.get("trusted").and_then(|v| v.as_bool()).unwrap_or(true);
    match st.oauth.create_client(name, ctype, &redirs, &origins, scopes, trusted, u.id) {
        Ok(res) => {
            st.db.audit(&u.username, "oauth_client_create", "ok", Some(name), Some(&client_ip(&headers, None)), None);
            (StatusCode::CREATED, Json(res)).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn admin_oauth_update(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(client_id): AxPath<String>,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::PUT, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let name = b.get("name").and_then(|v| v.as_str());
    let redirs_opt = b.get("redirect_uris").map(|v| parse_string_list(Some(v)));
    let origins_opt = b.get("allowed_origins").map(|v| parse_string_list(Some(v)));
    let scopes = b.get("scopes").and_then(|v| v.as_str());
    let trusted = b.get("trusted").and_then(|v| v.as_bool());
    let enabled = b.get("enabled").and_then(|v| v.as_bool());
    match st.oauth.update_client(
        &client_id,
        name,
        redirs_opt.as_deref(),
        origins_opt.as_deref(),
        scopes,
        trusted,
        enabled,
    ) {
        Ok(res) => {
            st.db.audit(&u.username, "oauth_client_update", "ok", Some(&client_id), Some(&client_ip(&headers, None)), None);
            Json(res).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn admin_oauth_rotate_secret(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(client_id): AxPath<String>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    match st.oauth.rotate_secret(&client_id) {
        Ok(res) => {
            st.db.audit(&u.username, "oauth_client_rotate", "ok", Some(&client_id), Some(&client_ip(&headers, None)), None);
            Json(res).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn admin_oauth_delete(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(client_id): AxPath<String>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, true) { Ok(u) => u, Err(r) => return r };
    let ok = st.oauth.delete_client(&client_id);
    if ok {
        st.db.audit(&u.username, "oauth_client_delete", "ok", Some(&client_id), Some(&client_ip(&headers, None)), None);
    }
    Json(json!({ "ok": ok })).into_response()
}

async fn auth_connected_apps(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    Json(json!({ "apps": st.oauth.list_user_connected_apps(u.id) })).into_response()
}

async fn auth_revoke_connected_app(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(client_id): AxPath<String>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, false) { Ok(u) => u, Err(r) => return r };
    match st.oauth.revoke_user_app(u.id, &client_id) {
        Ok(revoked) => {
            st.db.audit(&u.username, "oauth_app_revoke", "ok", Some(&client_id), Some(&client_ip(&headers, None)), None);
            Json(json!({ "ok": true, "revoked_tokens": revoked })).into_response()
        }
        Err(e) => api_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

// ============================================================================
// REAL-TIME CROSS-DEVICE SYNC (SSE + CATCH-UP + PREFS + DEVICES)
// ============================================================================

async fn sync_state(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    if let Some(did) = dev_id(&headers, Some(&q)) {
        let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
        st.sync.upsert_device(&did, u.id, Some(&u.token_hash), ua, &client_ip_trusted(&headers, Some(peer), &st.cfg.server.trusted_proxies), None, None, None);
    }
    let prefs = st.sync.get_preferences(u.id);
    let is_admin = u.role == "admin";
    let devices = st.sync.list_devices(u.id, is_admin);
    let online = devices.iter().filter(|d| d["online"].as_bool().unwrap_or(false)).count();
    let seq = st.sync.current_seq();
    let recent = st.sync.changes_since((seq - 25).max(0), Some(u.id), is_admin, 25);
    Json(json!({
        "seq": seq,
        "online_devices": online,
        "total_devices": devices.len(),
        "devices": devices,
        "preferences": prefs["preferences"],
        "preferences_version": prefs["version"],
        "recent_events": recent,
        "server_ts": now_ts(),
    }))
    .into_response()
}

async fn sync_changes(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let since: i64 = q.get("since").and_then(|s| s.parse().ok()).unwrap_or(0);
    let limit: usize = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(100).clamp(1, 200);
    let events = st.sync.changes_since(since, Some(u.id), u.role == "admin", limit);
    Json(json!({
        "seq": st.sync.current_seq(),
        "events": events,
        "server_ts": now_ts(),
    }))
    .into_response()
}

async fn sync_update_prefs(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::PUT, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let updates = b.get("preferences").unwrap_or(&b);
    let res = st.sync.update_preferences(u.id, updates, &u.username, dev_id(&headers, None).as_deref());
    Json(res).into_response()
}

async fn sync_list_devices(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let devices = st.sync.list_devices(u.id, u.role == "admin");
    let online = devices.iter().filter(|d| d["online"].as_bool().unwrap_or(false)).count();
    Json(json!({ "devices": devices, "online_count": online })).into_response()
}

async fn sync_ping_device(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let did = b
        .get("device_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| dev_id(&headers, None))
        .unwrap_or_else(|| format!("sess-{}", &u.token_hash[..12]));
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
    let rec = st.sync.upsert_device(
        &did,
        u.id,
        Some(&u.token_hash),
        ua,
        &client_ip(&headers, None),
        b.get("device_name").and_then(|v| v.as_str()),
        b.get("active_tab").and_then(|v| v.as_str()),
        b.get("sync_cursor").and_then(|v| v.as_i64()),
    );
    let cid = rec["device_id"].as_str().unwrap_or(&did).to_string();
    st.sync.publish(
        "devices_updated",
        "devices",
        json!({ "device_id": cid, "active_tab": rec["last_tab"] }),
        &u.username,
        Some(&cid),
        None,
        false,
    );
    Json(json!({ "device": rec, "seq": st.sync.current_seq() })).into_response()
}

async fn sync_rename_device(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(device_id): AxPath<String>,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let name = match req_str(&b, "device_name", 1, 60) { Ok(s) => s, Err(r) => return r };
    match st.sync.rename_device(&device_id, name, u.id, u.role == "admin") {
        Ok(rec) => {
            st.db.audit(&u.username, "device_rename", "ok", Some(&format!("{device_id}:{name}")), Some(&client_ip(&headers, None)), None);
            Json(json!({ "device": rec })).into_response()
        }
        Err((code, msg)) => api_err(StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST), msg),
    }
}

async fn sync_revoke_device(State(st): State<AppState>, headers: HeaderMap, AxPath(device_id): AxPath<String>) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, false) { Ok(u) => u, Err(r) => return r };
    match st.sync.revoke_device(&device_id, u.id, u.role == "admin") {
        Ok(true) => {
            st.db.audit(&u.username, "device_revoke", "ok", Some(&device_id), Some(&client_ip(&headers, None)), None);
            Json(json!({ "ok": true, "device_id": device_id })).into_response()
        }
        Ok(false) => api_err(StatusCode::NOT_FOUND, "Device not found"),
        Err((code, msg)) => api_err(StatusCode::from_u16(code).unwrap_or(StatusCode::FORBIDDEN), msg),
    }
}

struct StreamGuard {
    sync: SyncHub,
    device_id: String,
    username: String,
}
impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.sync.unregister_stream(&self.device_id);
        self.sync.publish(
            "devices_updated",
            "devices",
            json!({ "device_id": self.device_id, "online": false, "online_count": self.sync.online_device_count() }),
            &self.username,
            Some(&self.device_id),
            None,
            false,
        );
    }
}

async fn sync_stream(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let did = dev_id(&headers, Some(&q)).unwrap_or_else(|| format!("sess-{}", &u.token_hash[..12]));
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
    let device = st.sync.upsert_device(
        &did,
        u.id,
        Some(&u.token_hash),
        ua,
        &client_ip_trusted(&headers, Some(peer), &st.cfg.server.trusted_proxies),
        None,
        q.get("tab").map(|s| s.as_str()),
        None,
    );
    let canonical_id = device["device_id"].as_str().unwrap_or(&did).to_string();
    let since_seq: i64 = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .or_else(|| q.get("since").map(|s| s.as_str()))
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| st.sync.current_seq());

    let rx = st.sync.subscribe();
    st.sync.register_stream(&canonical_id);
    st.sync.publish(
        "devices_updated",
        "devices",
        json!({
            "device_id": canonical_id,
            "device_name": device["device_name"],
            "online": true,
            "online_count": st.sync.online_device_count(),
        }),
        &u.username,
        Some(&canonical_id),
        None,
        false,
    );

    let hello = SyncEvent {
        seq: st.sync.current_seq(),
        event_type: "connected".into(),
        scope: "sync".into(),
        actor: u.username.clone(),
        source_device_id: None,
        target_user_id: None,
        payload: json!({
            "device_id": canonical_id,
            "device_name": device["device_name"],
            "online_devices": st.sync.online_device_count(),
            "server_ts": now_ts(),
        }),
        ts: now_ts(),
    };
    let missed = if since_seq < st.sync.current_seq() {
        st.sync.changes_since(since_seq, Some(u.id), u.role == "admin", 50)
    } else {
        vec![]
    };
    let guard = Arc::new(StreamGuard {
        sync: st.sync.clone(),
        device_id: canonical_id,
        username: u.username.clone(),
    });
    let uid = u.id;
    let is_admin = u.role == "admin";
    let sync_clone = st.sync.clone();
    let session_db = st.db.clone();
    let session_hash = u.token_hash;
    let role = u.role;

    let initial_stream = stream::iter(std::iter::once(hello).chain(missed)).map(|ev| {
        let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
        Ok::<Event, Infallible>(Event::default().id(ev.seq.to_string()).event(ev.event_type).data(data))
    });

    let live_stream = stream::unfold((rx, guard), move |(mut rx, guard)| {
        let sync_inner = sync_clone.clone();
        let db = session_db.clone();
        let session_hash = session_hash.clone();
        let role = role.clone();
        async move {
            loop {
                let event = tokio::time::timeout(Duration::from_secs(15), rx.recv()).await;
                let session_valid = db.read().query_row(
                    "SELECT EXISTS(SELECT 1 FROM sessions s JOIN users u ON u.id = s.user_id
                     WHERE s.token_hash = ? AND s.user_id = ? AND s.expires_at > ?
                     AND u.disabled = 0 AND u.role = ?)",
                    params![session_hash, uid, now_ts(), role],
                    |row| row.get::<_, bool>(0),
                ).unwrap_or(false);
                if !session_valid {
                    return None;
                }
                match event {
                    Ok(Ok(ev)) => {
                        if let Some(target) = ev.target_user_id {
                            if !is_admin && target != uid {
                                continue;
                            }
                        }
                        let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
                        let sse_ev = Event::default().id(ev.seq.to_string()).event(ev.event_type).data(data);
                        return Some((Ok::<Event, Infallible>(sse_ev), (rx, guard)));
                    }
                    Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => continue,
                    Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => return None,
                    Err(_) => {
                        let hb = json!({
                            "seq": sync_inner.current_seq(),
                            "type": "heartbeat",
                            "scope": "sync",
                            "payload": {
                                "online_devices": sync_inner.online_device_count(),
                                "server_ts": now_ts(),
                            },
                            "ts": now_ts(),
                        });
                        let sse_ev = Event::default()
                            .id(sync_inner.current_seq().to_string())
                            .event("heartbeat")
                            .data(hb.to_string());
                        return Some((Ok::<Event, Infallible>(sse_ev), (rx, guard)));
                    }
                }
            }
        }
    });

    let combined = initial_stream.chain(live_stream);
    let mut resp = Sse::new(combined).keep_alive(KeepAlive::new().interval(Duration::from_secs(20)).text("ping")).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache, no-transform"));
    resp.headers_mut().insert("X-Accel-Buffering", HeaderValue::from_static("no"));
    resp
}

// ============================================================================
// OVERVIEW
// ============================================================================

async fn overview(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let bypass = q.get("fresh").map(|s| s == "1" || s == "true").unwrap_or(false);
    if !bypass {
        if let Some(cached) = st.overview_cache.get(&"overview".to_string()) {
            return Json(cached).into_response();
        }
    }
    let cfg_c = st.cfg.clone();
    let telem = tokio::task::spawn_blocking(move || telemetry::collect_telemetry(&cfg_c))
        .await
        .unwrap_or_else(|_| json!({}));
    let vols = st.storage.refresh_volumes();
    let total_b: i64 = vols.iter().filter(|v| v["online"].as_i64() == Some(1)).map(|v| v["total_bytes"].as_i64().unwrap_or(0)).sum();
    let free_b: i64 = vols.iter().filter(|v| v["online"].as_i64() == Some(1)).map(|v| v["free_bytes"].as_i64().unwrap_or(0)).sum();
    let apps = st.apps.list_apps();
    let cams = st.cctv.list_cameras();
    let (file_count, photo_count, media_count, vault_count, dev_count) = {
        let conn = st.db.lock();
        let fc: i64 = conn.query_row("SELECT COUNT(*) FROM files WHERE is_dir=0 AND is_trashed=0", [], |r| r.get(0)).unwrap_or(0);
        let pc: i64 = conn.query_row("SELECT COUNT(*) FROM photos", [], |r| r.get(0)).unwrap_or(0);
        let mc: i64 = conn.query_row("SELECT COUNT(*) FROM media_items", [], |r| r.get(0)).unwrap_or(0);
        let vc: i64 = conn.query_row("SELECT COUNT(*) FROM vault_items", [], |r| r.get(0)).unwrap_or(0);
        let dc: i64 = conn.query_row("SELECT COUNT(*) FROM sync_devices", [], |r| r.get(0)).unwrap_or(0);
        (fc, pc, mc, vc, dc)
    };
    let payload = json!({
        "app_name": "Alpha Cloud",
        "telemetry": telem,
        "storage": {
            "volumes": vols,
            "total_bytes": total_b,
            "free_bytes": free_b,
            "used_bytes": (total_b - free_b).max(0),
            "file_count": file_count,
            "photo_count": photo_count,
            "media_count": media_count,
            "vault_count": vault_count,
        },
        "services": {
            "cloudhub": "running",
            "alpha_cloud": "running",
            "apps_running": apps.iter().filter(|a| a["status"].as_str() == Some("running")).count(),
            "apps_total": apps.len(),
            "cameras_online": cams.iter().filter(|c| c["online"].as_i64() == Some(1)).count(),
            "cameras_total": cams.len(),
        },
        "sync": {
            "seq": st.sync.current_seq(),
            "online_devices": st.sync.online_device_count(),
            "active_streams": st.sync.active_stream_count(),
            "total_devices": dev_count,
        },
    });
    st.overview_cache.insert("overview".into(), payload.clone());
    Json(payload).into_response()
}

// ============================================================================
// STORAGE & DRIVE
// ============================================================================

async fn list_volumes(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    Json(json!({ "volumes": st.storage.refresh_volumes() })).into_response()
}

async fn scan_storage(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    if st.storage.is_scanning() {
        return Json(json!({
            "busy": true,
            "added": 0,
            "updated": 0,
            "skipped": 0,
            "dirs_added": 0,
            "duration_ms": 0,
            "indexed": 0,
        })).into_response();
    }
    let st_clone = st.clone();
    let res = tokio::task::spawn_blocking(move || {
        let s = st_clone.storage.scan_existing_files();
        let m = if s["busy"].as_bool() == Some(true) {
            json!({"indexed": 0})
        } else {
            st_clone.photos.sync_all_media(true)
        };
        (s, m)
    })
    .await
    .unwrap_or_else(|_| (json!({"added":0,"updated":0}), json!({"indexed":0})));
    let combined = json!({
        "busy": res.0["busy"].as_bool().unwrap_or(false),
        "added": res.0["added"],
        "updated": res.0["updated"],
        "skipped": res.0["skipped"],
        "dirs_added": res.0["dirs_added"],
        "duration_ms": res.0["duration_ms"],
        "indexed": res.1["indexed"],
    });
    if combined["busy"].as_bool() != Some(true) {
        st.overview_cache.clear();
        st.db.audit(&u.username, "storage_scan", "ok", None, Some(&client_ip(&headers, None)), Some(&combined.to_string()));
        st.sync.publish("storage_scanned", "storage", combined.clone(), &u.username, dev_id(&headers, None).as_deref(), None, true);
    }
    Json(combined).into_response()
}

async fn list_files(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let path = q.get("path").map(|s| s.as_str()).unwrap_or("/");
    let trashed = q.get("trashed").map(|s| s.eq_ignore_ascii_case("true")).unwrap_or(false);
    let fav = q.get("favorites").map(|s| s.eq_ignore_ascii_case("true")).unwrap_or(false);
    let search = q.get("search").map(|s| s.as_str()).filter(|s| !s.is_empty());
    let norm = match normalize_virtual_path(path) { Ok(p) => p, Err(e) => return api_err(StatusCode::BAD_REQUEST, e) };
    let is_admin = u.role == "admin";
    match st.storage.list_dir(path, trashed, search, fav) {
        Ok(items) => {
            let visible: Vec<Value> = items
                .into_iter()
                .filter(|it| {
                    let fid = it["id"].as_str().unwrap_or("");
                    st.storage.can_access(fid, u.id, is_admin, false)
                })
                .collect();
            Json(json!({ "path": norm, "items": visible })).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn recent_files(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let is_admin = u.role == "admin";
    let items: Vec<Value> = st
        .storage
        .list_recent(30)
        .into_iter()
        .filter(|it| st.storage.can_access(it["id"].as_str().unwrap_or(""), u.id, is_admin, false))
        .collect();
    Json(json!({ "items": items })).into_response()
}

async fn duplicate_files(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let is_admin = u.role == "admin";
    let groups: Vec<Value> = st
        .storage
        .find_duplicates()
        .into_iter()
        .filter_map(|mut g| {
            let files: Vec<Value> = g["files"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|f| st.storage.can_access(f["id"].as_str().unwrap_or(""), u.id, is_admin, false))
                .collect();
            if files.len() < 2 {
                return None;
            }
            if let Some(m) = g.as_object_mut() {
                m.insert("count".into(), json!(files.len()));
                m.insert("files".into(), json!(files));
            }
            Some(g)
        })
        .collect();
    Json(json!({ "groups": groups })).into_response()
}

async fn get_file_meta(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(file_id): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    if !st.storage.can_access(&file_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    match st.storage.get_file(&file_id) {
        Some(rec) => Json(rec).into_response(),
        None => api_err(StatusCode::NOT_FOUND, "File not found"),
    }
}

async fn make_dir(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let path = match req_str(&b, "path", 1, 512) { Ok(s) => s, Err(r) => return r };
    let vol = b.get("volume_id").and_then(|v| v.as_str()).unwrap_or("auto");
    match st.storage.ensure_dir(path, vol) {
        Ok(rec) => {
            st.db.audit(&u.username, "mkdir", "ok", Some(path), Some(&client_ip(&headers, None)), None);
            st.sync.publish("folder_created", "files", json!({"path": rec["virtual_path"], "parent_path": rec["parent_path"]}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(rec).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn make_dirs_batch(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let vol = b.get("volume_id").and_then(|v| v.as_str()).unwrap_or("auto").to_string();
    let paths: Vec<String> = b
        .get("paths")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty() && s.len() <= 1024)
                .take(5000)
                .collect()
        })
        .unwrap_or_default();
    if paths.is_empty() {
        return Json(json!({ "created": 0, "existing": 0 })).into_response();
    }
    let stor = st.storage.clone();
    let res = tokio::task::spawn_blocking(move || stor.ensure_dirs_batch(&paths, &vol))
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
    match res {
        Ok(val) => {
            if val["created"].as_u64().unwrap_or(0) > 0 {
                st.sync.publish("folder_created", "files", val.clone(), &u.username, dev_id(&headers, None).as_deref(), None, true);
            }
            Json(val).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn check_existing_files(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let base_path = b.get("base_path").and_then(|v| v.as_str()).unwrap_or("/").to_string();
    let verify_disk = b.get("verify_disk").and_then(|v| v.as_bool()).unwrap_or(true);
    let Some(raw_files) = b.get("files").and_then(|v| v.as_array()) else {
        return api_err(StatusCode::BAD_REQUEST, "Missing 'files' array");
    };
    if raw_files.len() > 25_000 {
        return api_err(StatusCode::PAYLOAD_TOO_LARGE, "Too many entries in one batch (max 25,000)");
    }
    let entries: Vec<CheckFileEntry> = raw_files
        .iter()
        .filter_map(|item| {
            let rel_path = item.get("rel_path").and_then(|v| v.as_str())?;
            let size = item.get("size").and_then(|v| v.as_i64()).unwrap_or(0);
            let mtime_ms = item.get("mtime_ms").and_then(|v| v.as_i64());
            let blake3 = item.get("blake3").and_then(|v| v.as_str()).map(|s| s.to_string());
            Some(CheckFileEntry {
                rel_path: rel_path.to_string(),
                size,
                mtime_ms,
                blake3,
            })
        })
        .collect();
    let stor = st.storage.clone();
    let is_admin = u.role == "admin";
    let uid = u.id;
    let res = tokio::task::spawn_blocking(move || stor.check_existing_files(&base_path, &entries, uid, is_admin, verify_disk))
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
    match res {
        Ok(val) => Json(val).into_response(),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn upload_file(State(st): State<AppState>, headers: HeaderMap, mut mp: Multipart) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let mut visibility = "shared".to_string();
    let mut dir_path = "/".to_string();
    let mut volume_id = "auto".to_string();
    let mut expected_sha: Option<String> = None;
    let mut filename: Option<String> = None;
    let mut tmp_path: Option<PathBuf> = None;

    loop {
        let field = match mp.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                if let Some(ref p) = tmp_path { let _ = fs::remove_file(p); }
                return api_err(StatusCode::BAD_REQUEST, format!("Multipart error: {e}"));
            }
        };
        let mut field = field;
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "dir_path" => { if let Ok(t) = field.text().await { dir_path = t; } }
            "volume_id" => { if let Ok(t) = field.text().await { volume_id = t; } }
            "visibility" => { if let Ok(t) = field.text().await { if t == "private" || t == "shared" { visibility = t; } } }
            "expected_sha256" => { if let Ok(t) = field.text().await { if !t.is_empty() { expected_sha = Some(t); } } }
            "file" => {
                if let Some(ref old_p) = tmp_path { let _ = fs::remove_file(old_p); }
                filename = Some(field.file_name().unwrap_or("upload.bin").to_string());
                let Ok((p, mut w)) = UploadManager::buffered_create_tmp(&st.storage.uploads_tmp, "up") else {
                    return api_err(StatusCode::INTERNAL_SERVER_ERROR, "Failed creating temp file");
                };
                loop {
                    match field.chunk().await {
                        Ok(Some(chunk)) => {
                            if w.write_all(&chunk).is_err() {
                                let _ = fs::remove_file(&p);
                                return api_err(StatusCode::INTERNAL_SERVER_ERROR, "Disk write error");
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            let _ = fs::remove_file(&p);
                            return api_err(StatusCode::BAD_REQUEST, format!("Upload stream interrupted: {e}"));
                        }
                    }
                }
                if w.flush().is_err() {
                    let _ = fs::remove_file(&p);
                    return api_err(StatusCode::INTERNAL_SERVER_ERROR, "Disk flush error");
                }
                tmp_path = Some(p);
            }
            _ => {}
        }
    }

    let (Some(fname), Some(tp)) = (filename, tmp_path) else {
        return api_err(StatusCode::BAD_REQUEST, "Missing 'file' upload");
    };
    let incoming_sz = fs::metadata(&tp).map(|m| m.len() as i64).unwrap_or(0);
    if let Err(msg) = st.storage.check_user_quota(u.id, u.role == "admin", incoming_sz) {
        let _ = fs::remove_file(&tp);
        return api_err(StatusCode::INSUFFICIENT_STORAGE, msg);
    }
    let clean_f = Path::new(&fname).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    if let Ok(target_vp) = normalize_virtual_path(&format!("{}/{}", dir_path.trim_end_matches('/'), clean_f)) {
        let existing_id: Option<String> = st
            .db
            .read()
            .query_row("SELECT id FROM files WHERE virtual_path = ?", params![target_vp], |r| r.get(0))
            .optional()
            .unwrap_or(None);
        if let Some(ref eid) = existing_id {
            if !st.storage.can_access(eid, u.id, u.role == "admin", true) {
                let _ = fs::remove_file(&tp);
                return api_err(StatusCode::FORBIDDEN, "Write permission denied on existing file");
            }
        }
    }
    let stor = st.storage.clone();
    let dp_c = dir_path.clone();
    let fn_c = fname.clone();
    let vid_c = volume_id.clone();
    let vis_c = visibility.clone();
    let uid_c = u.id;
    let tp_cleanup = tp.clone();
    let res = tokio::task::spawn_blocking(move || {
        stor.finalize_staged_file(&dp_c, &fn_c, &tp, &vid_c, Some(uid_c), &vis_c, expected_sha.as_deref(), true)
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    if res.is_err() {
        let _ = fs::remove_file(&tp_cleanup);
    }
    match res {
        Ok(rec) => {
            let fid = rec["id"].as_str().unwrap_or("").to_string();
            let vpath = rec["virtual_path"].as_str().unwrap_or("").to_string();
            let rname = rec["name"].as_str().unwrap_or("").to_string();
            let media = is_media_name(&rname);
            if let Err(err) = st.post_tx.try_send(PostProcessJob {
                file_id: fid,
                virtual_path: vpath.clone(),
                filename: rname.clone(),
                is_media_photo: media,
                is_media_library: vpath.to_ascii_lowercase().starts_with("/movies/")
                    || vpath.to_ascii_lowercase().starts_with("/series/")
                    || vpath.to_ascii_lowercase().starts_with("/music/"),
                move_to_volume_id: None,
                actor_username: u.username.clone(),
            }) {
                tracing::warn!(%err, path = %vpath, "Post-process queue full; job skipped");
            }
            st.overview_cache.clear();
            st.db.audit(&u.username, "upload", "ok", Some(&vpath), Some(&client_ip(&headers, None)), None);
            st.sync.publish(
                "file_uploaded",
                "files",
                json!({"id": rec["id"], "name": rname, "path": vpath, "size_bytes": rec["size_bytes"], "is_media": media}),
                &u.username,
                dev_id(&headers, None).as_deref(),
                None,
                true,
            );
            Json(rec).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn upload_init(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let dir_path = b.get("dir_path").and_then(|v| v.as_str()).unwrap_or("/");
    let filename = match req_str(&b, "filename", 1, 255) { Ok(s) => s, Err(r) => return r };
    let total_size = match req_i64(&b, "total_size", 0, 100 * 1024 * 1024 * 1024, None) { Ok(n) => n, Err(r) => return r };
    let chunk_size = match req_i64(&b, "chunk_size", 65536, 16 * 1024 * 1024, Some(4 * 1024 * 1024)) { Ok(n) => n, Err(r) => return r };
    let volume_id = b.get("volume_id").and_then(|v| v.as_str()).unwrap_or("auto");
    let expected_sha = b.get("expected_sha256").and_then(|v| v.as_str());

    let vdir = match normalize_virtual_path(dir_path) { Ok(p) => p, Err(e) => return api_err(StatusCode::BAD_REQUEST, e) };
    let clean_name = Path::new(filename).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "upload.bin".into());
    let vpath = normalize_virtual_path(&format!("{}/{}", vdir.trim_end_matches('/'), clean_name)).unwrap_or_else(|_| format!("/{clean_name}"));
    // ACL + quota guard on legacy v1 upload init
    if let Some(eid) = st.db.read().query_row("SELECT id FROM files WHERE virtual_path = ?", params![vpath], |r| r.get::<_, String>(0)).optional().unwrap_or(None) {
        if !st.storage.can_access(&eid, u.id, u.role == "admin", true) {
            return api_err(StatusCode::FORBIDDEN, "Write permission denied on existing file");
        }
    }
    if let Err(msg) = st.storage.check_user_quota(u.id, u.role == "admin", total_size) {
        return api_err(StatusCode::INSUFFICIENT_STORAGE, msg);
    }
    if let Err(e) = st.storage.ensure_dir(&vdir, "auto") {
        return api_err(StatusCode::BAD_REQUEST, e);
    }
    let pref = if volume_id == "auto" { None } else { Some(volume_id) };
    let vol = match st.storage.select_volume(total_size, pref, &vdir) { Ok(v) => v, Err(e) => return api_err(StatusCode::BAD_REQUEST, e) };
    let visibility = if b.get("visibility").and_then(|v| v.as_str()) == Some("private") { "private" } else { "shared" };
    let uid = Uuid::new_v4().simple().to_string();
    let vid = vol["id"].as_str().unwrap_or("").to_string();
    let stage_dir = st.storage.staging_dir_for_volume(&vid, st.cfg.upload.staging_on_target_volume);
    let tmp_file = stage_dir.join(format!("part_{uid}.bin"));
    let _ = File::create(&tmp_file);
    let now = now_ts();
    let _ = st.db.lock().execute(
        "INSERT INTO upload_sessions (id, user_id, owner_id, virtual_path, volume_id, total_size, chunk_size, received_bytes, temp_path, expected_sha256, visibility, state, created_at, updated_at, expires_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, 'uploading', ?, ?, ?)",
        params![uid, u.id, u.id, vpath, vid, total_size, chunk_size, tmp_file.to_string_lossy(), expected_sha, visibility, now, now, now + 86400],
    );
    Json(json!({ "upload_id": uid, "volume_id": vid, "chunk_size": chunk_size, "received_bytes": 0 })).into_response()
}

async fn upload_chunk(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(upload_id): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(offset) = q.get("offset").map(|s| s.as_str()).unwrap_or("0").parse::<i64>() else {
        return api_err(StatusCode::BAD_REQUEST, "Invalid offset");
    };
    let row: Option<(i64, i64, String)> = st
        .db
        .lock()
        .query_row(
            "SELECT received_bytes, total_size, temp_path FROM upload_sessions WHERE id=? AND user_id=?",
            params![upload_id, u.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .unwrap_or(None);
    let Some((rx, total_size, temp_path)) = row else {
        return api_err(StatusCode::NOT_FOUND, "Upload session not found");
    };
    if offset != rx {
        return api_err(StatusCode::CONFLICT, format!("Offset mismatch: expected {rx}"));
    }
    let max_chunk = st.cfg.upload.max_chunk_mb.max(4) * 1024 * 1024;
    if body.len() > max_chunk || offset + (body.len() as i64) > total_size {
        return api_err(StatusCode::PAYLOAD_TOO_LARGE, "Chunk exceeds allowed size or declared total_size");
    }
    let tp_w = temp_path.clone();
    let body_w = body.clone();
    let write_res = tokio::task::spawn_blocking(move || {
        let mut f = OpenOptions::new().create(true).truncate(false).read(true).write(true).open(&tp_w).map_err(|e| e.to_string())?;
        f.seek(SeekFrom::Start(offset as u64)).map_err(|_| "Chunk seek failed".to_string())?;
        f.write_all(&body_w).map_err(|_| "Chunk write failed".to_string())?;
        Ok::<(), String>(())
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    if let Err(e) = write_res {
        return api_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    let new_rx = offset + body.len() as i64;
    let _ = st.db.lock().execute("UPDATE upload_sessions SET received_bytes=? WHERE id=?", params![new_rx, upload_id]);
    Json(json!({ "upload_id": upload_id, "received_bytes": new_rx, "total_size": total_size })).into_response()
}

async fn upload_complete(State(st): State<AppState>, headers: HeaderMap, AxPath(upload_id): AxPath<String>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let row: Option<(String, String, i64, String, Option<String>, String)> = st
        .db
        .lock()
        .query_row(
            "SELECT virtual_path, volume_id, total_size, temp_path, expected_sha256, COALESCE(visibility,'shared') FROM upload_sessions WHERE id=? AND user_id=?",
            params![upload_id, u.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()
        .unwrap_or(None);
    let Some((vpath, vid, total_size, temp_path, exp_sha, visibility)) = row else {
        return api_err(StatusCode::NOT_FOUND, "Upload session not found");
    };
    let tp = PathBuf::from(&temp_path);
    let ok_sz = fs::metadata(&tp).map(|m| m.len() as i64 == total_size).unwrap_or(false);
    if !ok_sz {
        return api_err(StatusCode::BAD_REQUEST, "Incomplete upload");
    }
    let vp = Path::new(&vpath);
    let parent = vp.parent().map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_else(|| "/".into());
    let fname = vp.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "file.bin".into());
    let stor = st.storage.clone();
    let uid_c = u.id;
    let res = tokio::task::spawn_blocking(move || {
        stor.finalize_staged_file(&parent, &fname, &tp, &vid, Some(uid_c), &visibility, exp_sha.as_deref(), true)
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    match res {
        Ok(rec) => {
            let fid = rec["id"].as_str().unwrap_or("").to_string();
            let rname = rec["name"].as_str().unwrap_or("").to_string();
            let rpath = rec["virtual_path"].as_str().unwrap_or("").to_string();
            let media = is_media_name(&rname);
            let _ = st.post_tx.try_send(PostProcessJob {
                file_id: fid,
                virtual_path: rpath.clone(),
                filename: rname.clone(),
                is_media_photo: media,
                is_media_library: rpath.to_ascii_lowercase().starts_with("/movies/")
                    || rpath.to_ascii_lowercase().starts_with("/series/")
                    || rpath.to_ascii_lowercase().starts_with("/music/"),
                move_to_volume_id: None,
                actor_username: u.username.clone(),
            });
            let _ = st.db.lock().execute("DELETE FROM upload_sessions WHERE id=?", params![upload_id]);
            st.overview_cache.clear();
            st.db.audit(&u.username, "upload_resumable", "ok", Some(&rpath), Some(&client_ip(&headers, None)), None);
            st.sync.publish(
                "file_uploaded",
                "files",
                json!({"id": rec["id"], "name": rname, "path": rpath, "size_bytes": rec["size_bytes"], "is_media": media}),
                &u.username,
                dev_id(&headers, None).as_deref(),
                None,
                true,
            );
            Json(rec).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn upload_v2_err(e: UploadErr) -> Response {
    let code = match &e {
        UploadErr::BadRequest(_) => StatusCode::BAD_REQUEST,
        UploadErr::Unauthorized(_) => StatusCode::UNAUTHORIZED,
        UploadErr::Forbidden(_) => StatusCode::FORBIDDEN,
        UploadErr::NotFound(_) => StatusCode::NOT_FOUND,
        UploadErr::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
        UploadErr::Unprocessable(_) => StatusCode::UNPROCESSABLE_ENTITY,
        UploadErr::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    api_err(code, e.message())
}

fn auth_upload_caller(
    st: &AppState,
    headers: &HeaderMap,
    method: &Method,
    q: &HashMap<String, String>,
    upload_id: &str,
) -> Result<(i64, String, bool), Response> {
    if let Some(bg_tok) = q.get("bg_token").filter(|s| !s.is_empty()) {
        if let Some(uid) = st.upload.verify_bg_token(bg_tok, upload_id) {
            let row: Option<(String, String, i64)> = st
                .db
                .lock()
                .query_row("SELECT username, role, disabled FROM users WHERE id = ?", params![uid], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .optional()
                .unwrap_or(None);
            if let Some((uname, role, disabled)) = row {
                if disabled == 0 {
                    return Ok((uid, uname, role == "admin"));
                }
            }
        }
        return Err(api_err(StatusCode::UNAUTHORIZED, "Invalid or expired background upload token"));
    }
    let u = auth_user(st, headers, method, Some(q), false)?;
    Ok((u.id, u.username, u.role == "admin"))
}

async fn upload_v2_init(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let filename = match req_str(&b, "filename", 1, 255) { Ok(s) => s.to_string(), Err(r) => return r };
    let total_size = match req_i64(&b, "total_size", 0, 100 * 1024 * 1024 * 1024, None) { Ok(n) => n, Err(r) => return r };
    let req = InitUploadReq {
        dir_path: b.get("dir_path").and_then(|v| v.as_str()).unwrap_or("/").to_string(),
        filename,
        total_size,
        chunk_size: b.get("chunk_size").and_then(|v| v.as_i64()),
        volume_id: b.get("volume_id").and_then(|v| v.as_str()).unwrap_or("auto").to_string(),
        visibility: b.get("visibility").and_then(|v| v.as_str()).unwrap_or("shared").to_string(),
        fingerprint: b.get("fingerprint").and_then(|v| v.as_str()).map(|s| s.to_string()),
        expected_sha256: b.get("expected_sha256").and_then(|v| v.as_str()).map(|s| s.to_string()),
        target_kind: b.get("target_kind").and_then(|v| v.as_str()).unwrap_or("drive").to_string(),
        target_meta: b.get("target_meta").cloned().unwrap_or_else(|| json!({})),
    };
    match st.upload.init_or_resume(u.id, u.role == "admin", req) {
        Ok(val) => Json(val).into_response(),
        Err(e) => upload_v2_err(e).await,
    }
}

async fn upload_v2_active(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    Json(json!({ "uploads": st.upload.list_active(u.id) })).into_response()
}

async fn upload_v2_status(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(upload_id): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let (uid, _, is_admin) = match auth_upload_caller(&st, &headers, &Method::GET, &q, &upload_id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match st.upload.get_status(&upload_id, uid, is_admin) {
        Ok(val) => Json(val).into_response(),
        Err(e) => upload_v2_err(e).await,
    }
}

async fn upload_v2_chunk(
    State(st): State<AppState>,
    method: Method,
    headers: HeaderMap,
    AxPath((upload_id, chunk_idx)): AxPath<(String, i64)>,
    Query(q): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    let (uid, _, is_admin) = match auth_upload_caller(&st, &headers, &method, &q, &upload_id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let expected_sha = headers
        .get("x-chunk-sha256")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .or_else(|| q.get("sha256").cloned());
    match st
        .upload
        .write_chunk_stream(&upload_id, uid, is_admin, chunk_idx, expected_sha, body.into_data_stream())
        .await
    {
        Ok(val) => Json(val).into_response(),
        Err(e) => upload_v2_err(e).await,
    }
}

async fn upload_v2_complete(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(upload_id): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let (uid, uname, is_admin) = match auth_upload_caller(&st, &headers, &Method::POST, &q, &upload_id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let parsed: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    let wa_pass = parsed.get("passphrase").and_then(|v| v.as_str()).map(|s| s.to_string());
    match st
        .upload
        .complete_upload(&upload_id, uid, is_admin, st.vault.clone(), wa_pass)
        .await
    {
        Ok(val) => {
            st.overview_cache.clear();
            let kind = val["target_kind"].as_str().unwrap_or("drive");
            if kind == "whatsapp" {
                let item = &val["item"];
                st.db.audit(&uname, "vault_upload_v2", "ok", item["title"].as_str(), Some(&client_ip(&headers, None)), None);
                st.sync.publish(
                    "vault_updated",
                    "vault",
                    json!({"id": item["id"], "action": "upload"}),
                    &uname,
                    dev_id(&headers, Some(&q)).as_deref(),
                    Some(uid),
                    true,
                );
            } else {
                let rec = &val["file"];
                let fid = rec["id"].as_str().unwrap_or("").to_string();
                let vpath = rec["virtual_path"].as_str().unwrap_or("").to_string();
                let rname = rec["name"].as_str().unwrap_or("").to_string();
                let media = is_media_name(&rname);
                let is_media_lib = kind == "media"
                    || vpath.to_ascii_lowercase().starts_with("/movies/")
                    || vpath.to_ascii_lowercase().starts_with("/series/")
                    || vpath.to_ascii_lowercase().starts_with("/music/");
                let move_to = val.get("move_to_volume_id").and_then(|v| v.as_str()).map(|s| s.to_string());
                let _ = st.post_tx.try_send(PostProcessJob {
                    file_id: fid,
                    virtual_path: vpath.clone(),
                    filename: rname.clone(),
                    is_media_photo: media,
                    is_media_library: is_media_lib,
                    move_to_volume_id: move_to,
                    actor_username: uname.clone(),
                });
                st.db.audit(&uname, "upload_v2", "ok", Some(&vpath), Some(&client_ip(&headers, None)), None);
                st.sync.publish(
                    "file_uploaded",
                    "files",
                    json!({"id": rec["id"], "name": rname, "path": vpath, "size_bytes": rec["size_bytes"], "is_media": media}),
                    &uname,
                    dev_id(&headers, Some(&q)).as_deref(),
                    None,
                    true,
                );
            }
            Json(val).into_response()
        }
        Err(e) => upload_v2_err(e).await,
    }
}

async fn upload_v2_abort(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(upload_id): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let (uid, _, is_admin) = match auth_upload_caller(&st, &headers, &Method::DELETE, &q, &upload_id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match st.upload.abort_upload(&upload_id, uid, is_admin) {
        Ok(ok) => Json(json!({ "ok": ok })).into_response(),
        Err(e) => upload_v2_err(e).await,
    }
}

fn can_preview_inline(mime: &str) -> bool {
    mime.starts_with("audio/")
        || mime.starts_with("video/")
        || matches!(mime,
            "image/jpeg" | "image/png" | "image/gif" | "image/webp" | "image/avif"
            | "image/bmp" | "image/heic" | "image/heif" | "application/pdf"
            | "text/plain" | "text/vtt" | "application/vnd.apple.mpegurl")
}

async fn serve_physical_file(phys: PathBuf, mime: &str, filename: &str, download: bool, headers: &HeaderMap) -> Response {
    serve_physical_file_cached(phys, mime, filename, download, headers, "private, no-cache").await
}

async fn serve_physical_file_cached(phys: PathBuf, mime: &str, filename: &str, download: bool, headers: &HeaderMap, cache_control: &str) -> Response {
    let Ok(mut file) = tokio::fs::File::open(&phys).await else {
        return api_err(StatusCode::NOT_FOUND, "File missing");
    };
    let Ok(meta) = file.metadata().await else {
        return api_err(StatusCode::SERVICE_UNAVAILABLE, "File metadata unavailable");
    };
    if !meta.is_file() {
        return api_err(StatusCode::NOT_FOUND, "File missing");
    }
    let size = meta.len();
    let mtime_s = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let etag = format!("W/\"{size:x}-{mtime_s:x}\"");

    // 304 Not Modified for cached artwork, subtitles, and immutable HLS segments
    if !download && !headers.contains_key(header::RANGE) {
        if let Some(inm) = headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) {
            if inm.split(',').any(|t| t.trim() == etag || t.trim() == "*") {
                return (
                    StatusCode::NOT_MODIFIED,
                    [
                        (header::ETAG, etag),
                        (header::CACHE_CONTROL, cache_control.to_string()),
                    ],
                )
                    .into_response();
            }
        }
    }

    // Properly honor If-Range when the validator matches ETag (prevents restarting multi-GB videos on seek!)
    let if_range_ok = headers
        .get(header::IF_RANGE)
        .and_then(|v| v.to_str().ok())
        .map(|ir| ir.trim() == etag || ir.trim() == etag.trim_start_matches("W/"))
        .unwrap_or(true);

    let range = if !if_range_ok {
        None
    } else {
        headers.get(header::RANGE).and_then(|value| value.to_str().ok())
            .and_then(|value| parse_byte_range(value, size))
    };
    let (status, length, content_range) = match range {
        Some(Ok((start, end))) => {
            if file.seek(SeekFrom::Start(start)).await.is_err() {
                return api_err(StatusCode::SERVICE_UNAVAILABLE, "File seek failed");
            }
            (StatusCode::PARTIAL_CONTENT, end - start + 1, Some(format!("bytes {start}-{end}/{size}")))
        }
        Some(Err(())) => {
            return (StatusCode::RANGE_NOT_SATISFIABLE,
                [(header::CONTENT_RANGE, format!("bytes */{size}"))]).into_response();
        }
        None => (StatusCode::OK, size, None),
    };

    let disposition = if download || !can_preview_inline(mime) { "attachment" } else { "inline" };
    let fallback: String = filename.chars().map(|ch| {
        if ch.is_ascii_graphic() && !matches!(ch, '"' | '\\' | '%' | '/') || ch == ' ' { ch } else { '_' }
    }).collect();
    let encoded = urlencoding::encode(filename);
    let disposition = format!("{disposition}; filename=\"{fallback}\"; filename*=UTF-8''{encoded}");
    let body = Body::from_stream(ReaderStream::with_capacity(file.take(length), 256 * 1024));
    let mut response = (
        status,
        [
            (header::CONTENT_TYPE, mime.to_string()),
            (header::ACCEPT_RANGES, "bytes".into()),
            (header::CONTENT_LENGTH, length.to_string()),
            (header::CONTENT_DISPOSITION, disposition),
            (header::CACHE_CONTROL, cache_control.to_string()),
            (header::ETAG, etag),
        ],
        body,
    ).into_response();
    if let Some(value) = content_range {
        response.headers_mut().insert(header::CONTENT_RANGE, HeaderValue::from_str(&value).expect("numeric range"));
    }
    response
}

async fn download_or_preview(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(file_id): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    if !st.storage.can_access(&file_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "You do not have permission to access this file");
    }
    let dl = q.get("download").map(|s| s.eq_ignore_ascii_case("true")).unwrap_or(false);
    let Some(rec) = st.storage.get_file(&file_id) else { return api_err(StatusCode::NOT_FOUND, "File not found"); };
    if rec["is_dir"].as_i64() == Some(1) {
        return api_err(StatusCode::NOT_FOUND, "File not found");
    }
    let phys = match st.storage.resolve_physical_path(rec["volume_id"].as_str().unwrap_or(""), rec["rel_path"].as_str().unwrap_or("")) {
        Ok(p) => p,
        Err(e) => return api_err(StatusCode::SERVICE_UNAVAILABLE, e),
    };
    serve_physical_file(phys, rec["mime_type"].as_str().unwrap_or("application/octet-stream"), rec["name"].as_str().unwrap_or("file"), dl, &headers).await
}

async fn rename_move(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(file_id): AxPath<String>,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    if !st.storage.can_access(&file_id, u.id, u.role == "admin", true) {
        return api_err(StatusCode::FORBIDDEN, "Write permission denied");
    }
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    match st.storage.rename_or_move(&file_id, b.get("new_name").and_then(|v| v.as_str()), b.get("new_parent_path").and_then(|v| v.as_str())) {
        Ok(rec) => {
            st.db.audit(&u.username, "rename_move", "ok", rec["virtual_path"].as_str(), Some(&client_ip(&headers, None)), None);
            st.sync.publish("file_updated", "files", json!({"id": rec["id"], "name": rec["name"], "path": rec["virtual_path"], "action": "rename_move"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(rec).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn toggle_favorite(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(file_id): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    if !st.storage.can_access(&file_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    let fav = q.get("favorite").map(|s| s.eq_ignore_ascii_case("true")).unwrap_or(true);
    match st.storage.set_favorite(&file_id, fav) {
        Ok(rec) => {
            st.sync.publish("file_updated", "files", json!({"id": file_id, "name": rec["name"], "favorite": fav, "action": "favorite"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(rec).into_response()
        }
        Err(e) => api_err(StatusCode::NOT_FOUND, e),
    }
}

async fn trash_file(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(file_id): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    if !st.storage.can_access(&file_id, u.id, u.role == "admin", true) {
        return api_err(StatusCode::FORBIDDEN, "Write permission denied");
    }
    st.overview_cache.clear();
    let trashed = q.get("trashed").map(|s| s.eq_ignore_ascii_case("true")).unwrap_or(true);
    match st.storage.trash_or_restore(&file_id, trashed) {
        Ok(rec) => {
            st.sync.publish("file_updated", "files", json!({"id": file_id, "name": rec["name"], "trashed": trashed, "action": if trashed { "trash" } else { "restore" }}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(rec).into_response()
        }
        Err(e) => api_err(StatusCode::NOT_FOUND, e),
    }
}

async fn empty_trash(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, false) { Ok(u) => u, Err(r) => return r };
    let is_admin = u.role == "admin";
    let trashed_ids: Vec<String> = {
        let conn = st.db.read();
        let sql = if is_admin {
            "SELECT id FROM files WHERE is_trashed = 1 ORDER BY is_dir ASC"
        } else {
            "SELECT id FROM files WHERE is_trashed = 1 AND owner_id = ? ORDER BY is_dir ASC"
        };
        conn.prepare(sql)
            .and_then(|mut s| {
                let map_id = |r: &rusqlite::Row<'_>| r.get::<_, String>(0);
                let rows = if is_admin {
                    s.query_map([], map_id)
                } else {
                    s.query_map(params![u.id], map_id)
                };
                Ok(rows?.filter_map(Result::ok).collect())
            })
            .unwrap_or_default()
    };
    let mut cnt = 0usize;
    for id in trashed_ids {
        // Never recursively purge non-trashed children or children owned by other users.
        let safe_to_purge = if let Some(rec) = st.storage.get_file(&id) {
            if rec["is_dir"].as_i64().unwrap_or(0) == 1 {
                let vp = rec["virtual_path"].as_str().unwrap_or("");
                let unsafe_children: i64 = if is_admin {
                    st.db.read().query_row(
                        "SELECT COUNT(*) FROM files WHERE parent_path = ? AND is_trashed = 0",
                        params![vp],
                        |r| r.get(0),
                    )
                } else {
                    st.db.read().query_row(
                        "SELECT COUNT(*) FROM files WHERE parent_path = ? AND (is_trashed = 0 OR owner_id != ?)",
                        params![vp, u.id],
                        |r| r.get(0),
                    )
                }
                .unwrap_or(0);
                unsafe_children == 0
            } else {
                true
            }
        } else {
            false
        };
        if safe_to_purge && st.storage.purge_file_opt(&id, false).is_ok() {
            cnt += 1;
        }
    }
    let res: Result<usize, String> = Ok(cnt);
    match res {
        Ok(deleted) => {
            st.overview_cache.clear();
            st.db.audit(&u.username, "empty_trash", "ok", None, Some(&client_ip(&headers, None)), Some(&format!("{{\"deleted\":{deleted}}}")));
            st.sync.publish("file_deleted", "files", json!({"action": "empty_trash", "deleted": deleted}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(json!({ "ok": true, "deleted": deleted })).into_response()
        }
        Err(e) => api_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn purge_file(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(file_id): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, false) { Ok(u) => u, Err(r) => return r };
    if !st.storage.can_access(&file_id, u.id, u.role == "admin", true) {
        return api_err(StatusCode::FORBIDDEN, "Delete permission denied");
    }
    st.overview_cache.clear();
    let recursive = q.get("recursive").map(|s| s.eq_ignore_ascii_case("true")).unwrap_or(false);
    match st.storage.purge_file_opt(&file_id, recursive) {
        Ok(()) => {
            st.db.audit(&u.username, "purge_file", "ok", Some(&file_id), Some(&client_ip(&headers, None)), None);
            st.sync.publish("file_deleted", "files", json!({"id": file_id}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(json!({ "ok": true })).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn verify_file(State(st): State<AppState>, headers: HeaderMap, AxPath(file_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    if !st.storage.can_access(&file_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    match st.storage.verify_integrity(&file_id) {
        Ok(res) => Json(res).into_response(),
        Err(e) => api_err(StatusCode::NOT_FOUND, e),
    }
}

async fn create_share(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let file_id = match req_str(&b, "file_id", 1, 64) { Ok(s) => s, Err(r) => return r };
    if !st.storage.can_access(file_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    let ttl_h = match req_i64(&b, "ttl_hours", 1, 720, Some(24)) { Ok(n) => n, Err(r) => return r };
    let max_dl = match req_i64(&b, "max_downloads", 0, 1000, Some(0)) { Ok(n) => n, Err(r) => return r };
    let Some(rec) = st.storage.get_file(file_id) else { return api_err(StatusCode::NOT_FOUND, "File not found"); };
    if rec["is_dir"].as_i64() == Some(1) { return api_err(StatusCode::NOT_FOUND, "File not found"); }
    let pw_hash = match b.get("password").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        Some(p) => match hash_password(p) { Ok(h) => Some(h), Err(e) => return api_err(StatusCode::BAD_REQUEST, e) },
        None => None,
    };
    let tok = random_token_urlsafe(24);
    let now = now_ts();
    let exp = now + ttl_h * 3600;
    if let Err(e) = st.db.lock().execute(
        "INSERT INTO share_links (token, file_id, created_by, expires_at, max_downloads, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        params![tok, file_id, u.id, exp, max_dl, pw_hash, now],
    ) {
        return api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("Could not create share link: {e}"));
    }
    st.db.audit(&u.username, "create_share", "ok", rec["virtual_path"].as_str(), Some(&client_ip(&headers, None)), None);
    st.sync.publish("share_created", "files", json!({"file_id": file_id, "name": rec["name"]}), &u.username, dev_id(&headers, None).as_deref(), None, true);
    Json(json!({ "token": tok, "expires_at": exp, "url": format!("/api/share/{tok}") })).into_response()
}

async fn redeem_share(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, AxPath(token): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let row: Option<(String, i64, i64, i64, Option<String>)> = st
        .db
        .lock()
        .query_row(
            "SELECT file_id, expires_at, max_downloads, download_count, password_hash FROM share_links WHERE token=?",
            params![token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .unwrap_or(None);
    let Some((file_id, exp, max_dl, dl_cnt, pw_hash)) = row else {
        return api_err(StatusCode::NOT_FOUND, "Share link expired or invalid");
    };
    if exp < now_ts() { return api_err(StatusCode::NOT_FOUND, "Share link expired or invalid"); }
    if max_dl > 0 && dl_cnt >= max_dl { return api_err(StatusCode::GONE, "Share download limit reached"); }
    if let Some(h) = pw_hash {
        let ip = client_ip_trusted(&headers, Some(peer), &st.cfg.server.trusted_proxies);
        if !st.share_limiter.allow(&format!("share:{token}:{ip}")) {
            return api_err(StatusCode::TOO_MANY_REQUESTS, "Too many share password attempts; wait 60s");
        }
        let pw = headers
            .get("x-share-password")
            .and_then(|v| v.to_str().ok())
            .or_else(|| q.get("password").map(|s| s.as_str()))
            .unwrap_or("")
            .to_string();
        if pw.is_empty() {
            return api_err(StatusCode::UNAUTHORIZED, "Share password required");
        }
        let ok = tokio::task::spawn_blocking(move || verify_password(&pw, &h))
            .await
            .unwrap_or(false);
        if !ok {
            return api_err(StatusCode::UNAUTHORIZED, "Share password required");
        }
        st.share_limiter.reset(&format!("share:{token}:{ip}"));
    }
    let Some(rec) = st.storage.get_file(&file_id) else { return api_err(StatusCode::NOT_FOUND, "Shared file removed"); };
    if rec["is_trashed"].as_i64() == Some(1) || rec["is_dir"].as_i64() == Some(1) {
        return api_err(StatusCode::NOT_FOUND, "Shared file is unavailable");
    }
    let Ok(phys) = st.storage.resolve_physical_path(rec["volume_id"].as_str().unwrap_or(""), rec["rel_path"].as_str().unwrap_or("")) else {
        return api_err(StatusCode::SERVICE_UNAVAILABLE, "Volume offline");
    };
    if !phys.is_file() {
        return api_err(StatusCode::NOT_FOUND, "Shared file missing on storage");
    }
    let bumped = st.db.lock().execute(
        "UPDATE share_links SET download_count = download_count + 1 WHERE token=? AND (max_downloads = 0 OR download_count < max_downloads)",
        params![token],
    ).unwrap_or(0);
    if bumped == 0 {
        return api_err(StatusCode::GONE, "Share download limit reached");
    }
    serve_physical_file(phys, rec["mime_type"].as_str().unwrap_or("application/octet-stream"), rec["name"].as_str().unwrap_or("file"), true, &headers).await
}

// ============================================================================
// PHOTOS
// ============================================================================

async fn photos_timeline(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let items = st.photos.list_timeline(
        q.get("search").map(|s| s.as_str()),
        q.get("album_id").map(|s| s.as_str()),
        200,
        u.id,
        u.role == "admin",
    );
    Json(json!({ "items": items })).into_response()
}

async fn photos_similar(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let dist: u32 = q.get("distance").and_then(|s| s.parse().ok()).unwrap_or(6);
    let groups = st.photos.find_similar_photos(u.id, u.role == "admin", dist);
    Json(json!({ "groups": groups })).into_response()
}

async fn photo_thumb(State(st): State<AppState>, headers: HeaderMap, AxPath(file_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    if !st.storage.can_access(&file_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    if let Some(tp) = st.photos.get_thumb_path(&file_id) {
        return serve_physical_file(tp, "image/jpeg", "thumb.jpg", false, &headers).await;
    }
    if let Some(rec) = st.storage.get_file(&file_id) {
        let mime = rec["mime_type"].as_str().unwrap_or("");
        if mime.starts_with("image/") {
            if let Ok(phys) = st.storage.resolve_physical_path(rec["volume_id"].as_str().unwrap_or(""), rec["rel_path"].as_str().unwrap_or("")) {
                if phys.is_file() {
                    return serve_physical_file(phys, mime, rec["name"].as_str().unwrap_or("img"), false, &headers).await;
                }
            }
        }
    }
    api_err(StatusCode::NOT_FOUND, "Thumbnail unavailable")
}

async fn photo_check_hashes(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let Some(arr) = b.get("sha256_list").and_then(|v| v.as_array()) else {
        return api_err(StatusCode::BAD_REQUEST, "sha256_list must be a list");
    };
    let list: Vec<String> = arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
    Json(json!({ "existing": st.photos.check_existing_hashes(&list, u.id, u.role == "admin") })).into_response()
}

async fn list_albums(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    Json(json!({ "albums": st.photos.list_albums() })).into_response()
}

async fn create_album(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let name = match req_str(&b, "name", 1, 100) { Ok(s) => s, Err(r) => return r };
    let desc = b.get("description").and_then(|v| v.as_str()).unwrap_or("");
    match st.photos.create_album(name, desc) {
        Ok(alb) => {
            st.sync.publish("album_updated", "photos", json!({"id": alb["id"], "name": alb["name"], "action": "create"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(alb).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn add_album_item(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(album_id): AxPath<String>,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let fid = match req_str(&b, "file_id", 1, 64) { Ok(s) => s, Err(r) => return r };
    if !st.storage.can_access(fid, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    st.photos.add_to_album(&album_id, fid);
    st.sync.publish("album_updated", "photos", json!({"id": album_id, "file_id": fid, "action": "add_item"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
    Json(json!({ "ok": true })).into_response()
}

async fn remove_album_item(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath((album_id, file_id)): AxPath<(String, String)>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, false) { Ok(u) => u, Err(r) => return r };
    match st.photos.remove_from_album(&album_id, &file_id) {
        Ok(true) => {
            st.sync.publish("album_updated", "photos", json!({"id": album_id, "file_id": file_id, "action": "remove_item"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(json!({ "ok": true })).into_response()
        }
        Ok(false) => api_err(StatusCode::NOT_FOUND, "Item not in album"),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn delete_album(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(album_id): AxPath<String>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, false) { Ok(u) => u, Err(r) => return r };
    match st.photos.delete_album(&album_id) {
        Ok(true) => {
            st.db.audit(&u.username, "delete_album", "ok", Some(&album_id), Some(&client_ip(&headers, None)), None);
            st.sync.publish("album_updated", "photos", json!({"id": album_id, "action": "delete"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(json!({ "ok": true })).into_response()
        }
        Ok(false) => api_err(StatusCode::NOT_FOUND, "Album not found"),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

// ============================================================================
// CCTV (LIVE VIEW, CONTROLS, EVENTS, REMOTE CLIPS & BACKUPS)
// ============================================================================

async fn list_cameras(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let mut cams = st.cctv.list_cameras();
    if q.get("refresh").map(|s| s.eq_ignore_ascii_case("true")).unwrap_or(false) {
        for c in &cams {
            if c["configured"].as_bool() == Some(true) {
                if let Some(id) = c["id"].as_str() {
                    st.cctv.poll_status(id).await;
                }
            }
        }
        cams = st.cctv.list_cameras();
    }
    Json(json!({ "cameras": cams })).into_response()
}

async fn upsert_camera(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let cam_id = match req_str(&b, "id", 1, 64) { Ok(s) => s, Err(r) => return r };
    let name = match req_str(&b, "name", 1, 128) { Ok(s) => s, Err(r) => return r };
    let base_url = match req_str(&b, "base_url", 8, 256) { Ok(s) => s, Err(r) => return r };
    let rtsp_url = b.get("rtsp_url").and_then(|v| v.as_str());
    let username = b.get("username").and_then(|v| v.as_str()).unwrap_or("homecam");
    let password = b.get("password").and_then(|v| v.as_str());
    let delivery_mode = b.get("delivery_mode").and_then(|v| v.as_str());
    let retention_days = b.get("retention_days").and_then(|v| v.as_i64()).unwrap_or(7);
    let auto_del = b.get("auto_delete_expired").and_then(|v| v.as_bool()).unwrap_or(false);
    match st.cctv.upsert_camera(cam_id, name, base_url, rtsp_url, username, password, delivery_mode, retention_days, auto_del) {
        Ok(res) => {
            st.db.audit(&u.username, "cctv_upsert", "ok", Some(cam_id), Some(&client_ip(&headers, None)), None);
            st.sync.publish("cctv_updated", "cctv", json!({"camera_id": cam_id, "action": "upsert"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(res).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn delete_camera(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, true) { Ok(u) => u, Err(r) => return r };
    match st.cctv.delete_camera(&cam_id) {
        Ok(true) => {
            st.db.audit(&u.username, "cctv_delete", "ok", Some(&cam_id), Some(&client_ip(&headers, None)), None);
            st.sync.publish("cctv_updated", "cctv", json!({"camera_id": cam_id, "action": "delete"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(json!({ "ok": true })).into_response()
        }
        Ok(false) => api_err(StatusCode::NOT_FOUND, "Camera not found"),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn cam_set_delivery(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let mode = b.get("delivery").and_then(|v| v.as_str()).unwrap_or("save_and_upload");
    let saved = match st.cctv.set_delivery_mode(&cam_id, mode) {
        Ok(m) => m,
        Err(e) => return api_err(StatusCode::BAD_REQUEST, e),
    };
    let _ = st.cctv.request_camera_json(
        &cam_id,
        "/api/control",
        reqwest::Method::POST,
        Some(json!({ "action": "set_delivery_mode", "delivery": saved })),
        std::time::Duration::from_secs(5),
    ).await;
    st.db.audit(&u.username, "cctv_delivery", "ok", Some(&format!("{cam_id}:{saved}")), Some(&client_ip(&headers, None)), None);
    Json(json!({ "ok": true, "delivery_mode": saved })).into_response()
}

fn infer_cloud_base_url(st: &AppState, headers: &HeaderMap) -> Option<String> {
    if let Some(pub_url) = st.cfg.server.public_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return Some(pub_url.trim_end_matches('/').to_string());
    }
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok())?.trim();
    if host.is_empty() || host.starts_with("127.0.0.1") || host.starts_with("localhost") {
        return None;
    }
    let scheme = if is_https_req(headers, None, &st.cfg.server.trusted_proxies) { "https" } else { "http" };
    Some(format!("{scheme}://{host}"))
}

async fn cam_issue_ingest_token(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, body: Option<Json<Value>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    let token = match st.cctv.issue_ingest_token(&cam_id) {
        Ok(t) => t,
        Err(e) => return api_err(StatusCode::BAD_REQUEST, e),
    };
    let cloud_url = body
        .and_then(|Json(b)| b.get("cloud_url").and_then(|v| v.as_str()).map(str::to_owned))
        .filter(|s| !s.trim().is_empty())
        .or_else(|| infer_cloud_base_url(&st, &headers));
    let mut pushed = false;
    if let Some(ref url) = cloud_url {
        pushed = st.cctv.request_camera_json(
            &cam_id,
            "/api/control",
            reqwest::Method::POST,
            Some(json!({
                "action": "set_cloud_sync",
                "cloudIngestUrl": url.trim_end_matches('/'),
                "cloudCameraId": cam_id,
                "cloudIngestToken": token,
                "autoUploadOnStop": true
            })),
            std::time::Duration::from_secs(6),
        ).await.is_ok();
    }
    st.db.audit(&u.username, "cctv_ingest_token", "ok", Some(&cam_id), Some(&client_ip(&headers, None)), None);
    Json(json!({ "ok": true, "token": token, "cloud_url": cloud_url, "pushed_to_camera": pushed })).into_response()
}

async fn cam_ingest_recording(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(cam_id): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or("");
    if !st.cctv.verify_ingest_token(&cam_id, bearer) {
        return api_err(StatusCode::UNAUTHORIZED, "Invalid or missing camera ingest token");
    }
    let filename = q.get("filename").map(String::as_str).unwrap_or("");
    let recorded_at_ms = q.get("recordedAtMs").and_then(|s| s.parse::<i64>().ok());
    let sha = headers.get("x-alphacam-sha256").and_then(|v| v.to_str().ok());
    match st.cctv.ingest_recording(&cam_id, filename, recorded_at_ms, sha, body.into_data_stream()).await {
        Ok(res) => {
            st.db.audit("alphacam", "cctv_ingest", "ok", Some(&format!("{cam_id}:{filename}")), Some(&client_ip(&headers, None)), None);
            st.sync.publish("cctv_synced", "cctv", json!({"camera_id": cam_id, "synced": 1, "source": "push", "valid_video": res["valid_video"]}), "alphacam", None, None, true);
            Json(res).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn cam_record_start(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let b = match body { Ok(Json(v)) => v, Err(_) => json!({}) };
    let requested = b.get("delivery").and_then(|v| v.as_str()).unwrap_or("save_and_upload");
    let mut delivery = if requested == "live_stream" { "live_stream" } else { "save_and_upload" };
    let mut fallback_reason: Option<String> = None;

    let _ = st.cctv.set_delivery_mode(&cam_id, delivery);
    let result = if delivery == "live_stream" {
        match st.cctv.start_live_recording(&cam_id).await {
            Ok(v) => Ok(v),
            Err(e) if e.starts_with("FFMPEG_UNAVAILABLE") => {
                delivery = "save_and_upload";
                fallback_reason = Some("ffmpeg unavailable on Alpha Cloud host — fell back to Save + Upload on Stop".into());
                st.cctv.request_camera_json(
                    &cam_id,
                    "/api/control",
                    reqwest::Method::POST,
                    Some(json!({ "action": "record_start", "delivery": "save_and_upload" })),
                    std::time::Duration::from_secs(10),
                ).await
            }
            Err(e) => Err(e),
        }
    } else {
        st.cctv.request_camera_json(
            &cam_id,
            "/api/control",
            reqwest::Method::POST,
            Some(json!({ "action": "record_start", "delivery": "save_and_upload" })),
            std::time::Duration::from_secs(10),
        ).await
    };

    match result {
        Ok(v) => {
            st.db.audit(&u.username, "cctv_record_start", "ok", Some(&format!("{cam_id}:{delivery}")), Some(&client_ip(&headers, None)), None);
            st.sync.publish("cctv_updated", "cctv", json!({"camera_id": cam_id, "action": "record_start", "delivery": delivery}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(json!({
                "ok": true,
                "delivery": delivery,
                "fallback_reason": fallback_reason,
                "detail": v
            })).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn cam_record_stop(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    // Stop live FFmpeg recording if active
    if st.cctv.live_record_info(&cam_id).await.is_some() {
        match st.cctv.stop_live_recording(&cam_id).await {
            Ok(stored) => {
                st.db.audit(&u.username, "cctv_record_stop", "ok", Some(&format!("{cam_id}:live_stream")), Some(&client_ip(&headers, None)), None);
                st.sync.publish("cctv_synced", "cctv", json!({"camera_id": cam_id, "synced": 1, "source": "live_stream", "valid_video": stored["valid_video"]}), &u.username, dev_id(&headers, None).as_deref(), None, true);
                return Json(json!({ "ok": true, "delivery": "live_stream", "recording": stored })).into_response();
            }
            Err(e) => return api_err(StatusCode::BAD_GATEWAY, e),
        }
    }
    match st.cctv.request_camera_json(
        &cam_id,
        "/api/control",
        reqwest::Method::POST,
        Some(json!({ "action": "record_stop" })),
        std::time::Duration::from_secs(12),
    ).await {
        Ok(v) => {
            if v.get("cameraState").is_some() || v.get("streaming").is_some() {
                st.cctv.save_status(&cam_id, &v);
            }
            // Also trigger a quick pull sync as backup if phone hasn't finished pushing yet
            let cctv_bg = st.cctv.clone();
            let cid_bg = cam_id.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                let _ = cctv_bg.sync_recordings(&cid_bg).await;
            });
            st.db.audit(&u.username, "cctv_record_stop", "ok", Some(&format!("{cam_id}:save_and_upload")), Some(&client_ip(&headers, None)), None);
            st.sync.publish("cctv_updated", "cctv", json!({"camera_id": cam_id, "action": "record_stop", "delivery": "save_and_upload"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(json!({ "ok": true, "delivery": "save_and_upload", "status": v })).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn set_cam_creds(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let user = b.get("username").and_then(|v| v.as_str()).unwrap_or("homecam");
    let pw = match req_str(&b, "password", 1, 256) { Ok(s) => s, Err(r) => return r };
    if let Err(e) = st.cctv.set_credentials(&cam_id, user, pw) {
        return api_err(StatusCode::BAD_REQUEST, e);
    }
    let res = st.cctv.poll_status(&cam_id).await;
    st.db.audit(&u.username, "cctv_credentials", "ok", Some(&cam_id), Some(&client_ip(&headers, None)), None);
    st.sync.publish("cctv_updated", "cctv", json!({"camera_id": cam_id, "action": "credentials"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
    Json(res).into_response()
}

async fn set_cam_retention(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let days = match req_i64(&b, "retention_days", 1, 3650, Some(180)) { Ok(n) => n, Err(r) => return r };
    let auto_del = b.get("auto_delete_expired").and_then(|v| v.as_bool()).unwrap_or(false);
    let comp_days = b.get("compress_after_days").and_then(|v| v.as_i64());
    let arch_days = b.get("archive_after_days").and_then(|v| v.as_i64());
    let del_days = b.get("auto_delete_days").and_then(|v| v.as_i64());
    let comp_en = b.get("auto_compress_enabled").and_then(|v| v.as_bool());
    let arch_en = b.get("auto_archive_enabled").and_then(|v| v.as_bool());
    if let Err(e) = st.cctv.update_retention_policy(&cam_id, days, auto_del, comp_days, arch_days, del_days, comp_en, arch_en) {
        return api_err(StatusCode::BAD_REQUEST, e);
    }
    st.db.audit(&u.username, "cctv_retention", "ok", Some(&cam_id), Some(&client_ip(&headers, None)), None);
    st.sync.publish("cctv_updated", "cctv", json!({"camera_id": cam_id, "retention_days": days, "auto_delete_expired": auto_del, "compress_after_days": comp_days, "archive_after_days": arch_days, "auto_delete_days": del_days}), &u.username, dev_id(&headers, None).as_deref(), None, true);
    Json(json!({ "ok": true })).into_response()
}

async fn batch_delete_cam_recordings(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let all_broken = b.get("all_broken").and_then(|v| v.as_bool()).unwrap_or(false);
    let ids: Vec<String> = b.get("ids")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
        .unwrap_or_default();
    match st.cctv.batch_delete_recordings(&cam_id, &ids, all_broken) {
        Ok(res) => {
            st.db.audit(&u.username, "cctv_batch_delete", "ok", Some(&format!("{cam_id}:{}", res["deleted"])), Some(&client_ip(&headers, None)), None);
            st.sync.publish("cctv_updated", "cctv", json!({"camera_id": cam_id, "action": "batch_delete", "deleted": res["deleted"]}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(res).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn batch_delete_remote_recordings(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let files: Vec<String> = b.get("files")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
        .unwrap_or_default();
    let mut deleted = 0usize;
    let mut failed = 0usize;
    for file in files {
        if !CctvManager::is_valid_recording_path(&file) {
            failed += 1;
            continue;
        }
        let path = format!("/api/recordings?file={}", urlencoding::encode(&file));
        match st.cctv.request_camera_json(&cam_id, &path, reqwest::Method::DELETE, None, std::time::Duration::from_secs(6)).await {
            Ok(_) => deleted += 1,
            Err(_) => failed += 1,
        }
    }
    st.db.audit(&u.username, "cctv_batch_delete_remote", "ok", Some(&format!("{cam_id}:{deleted}")), Some(&client_ip(&headers, None)), None);
    Json(json!({ "ok": true, "deleted": deleted, "failed": failed })).into_response()
}

async fn play_cam_recording(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath((cam_id, rec_id)): AxPath<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let dl = q.get("download").map(|s| s.eq_ignore_ascii_case("true")).unwrap_or(false);
    let cctv = st.cctv.clone();
    let resolved = tokio::task::spawn_blocking(move || cctv.resolve_playable_recording(&cam_id, &rec_id)).await;
    match resolved {
        Ok(Ok((phys, name))) => serve_physical_file(phys, "video/mp4", &name, dl, &headers).await,
        Ok(Err(e)) => api_err(StatusCode::NOT_FOUND, e),
        Err(e) => api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn run_cam_lifecycle(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    match st.cctv.run_lifecycle_pass(&cam_id).await {
        Ok(res) => {
            st.db.audit(&u.username, "cctv_lifecycle", "ok", Some(&cam_id), Some(&client_ip(&headers, None)), None);
            st.sync.publish("cctv_updated", "cctv", json!({"camera_id": cam_id, "action": "lifecycle", "result": res}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(res).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn cam_status(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    Json(st.cctv.poll_status(&cam_id).await).into_response()
}

async fn control_cam(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let action = b.get("action").and_then(|v| v.as_str()).unwrap_or("");
    match st.cctv.request_camera_json(&cam_id, "/api/control", reqwest::Method::POST, Some(b.clone()), std::time::Duration::from_secs(10)).await {
        Ok(v) => {
            if v.get("cameraState").is_some() || v.get("streaming").is_some() {
                st.cctv.save_status(&cam_id, &v);
            }
            if !action.is_empty() {
                st.db.audit(&u.username, "cctv_control", "ok", Some(&format!("{cam_id}:{action}")), Some(&client_ip(&headers, None)), None);
            }
            st.sync.publish("cctv_updated", "cctv", json!({"camera_id": cam_id, "action": action}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(v).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn cam_snapshot(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    match st.cctv.request_camera(&cam_id, "/snapshot.jpg", reqwest::Method::GET, None, None, Some(std::time::Duration::from_secs(6))).await {
        Ok(resp) if resp.status().is_success() => match resp.bytes().await {
            Ok(bytes) => (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, HeaderValue::from_static("image/jpeg")),
                    (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                ],
                bytes,
            ).into_response(),
            Err(e) => api_err(StatusCode::BAD_GATEWAY, e.to_string()),
        },
        Ok(resp) => api_err(StatusCode::BAD_GATEWAY, format!("Alpha Cam snapshot returned HTTP {}", resp.status())),
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn cam_stream(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    // timeout=None disables total-body cutoff so live MJPEG streams stay open
    match st.cctv.request_camera(&cam_id, "/stream/mjpeg", reqwest::Method::GET, None, None, None).await {
        Ok(resp) if resp.status().is_success() => {
            let ct = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("multipart/x-mixed-replace; boundary=frame")
                .to_string();
            let body = Body::from_stream(resp.bytes_stream());
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, ct),
                    (header::CACHE_CONTROL, "no-store, no-cache, must-revalidate".to_string()),
                ],
                body,
            ).into_response()
        }
        Ok(resp) => api_err(StatusCode::BAD_GATEWAY, format!("Alpha Cam stream returned HTTP {}", resp.status())),
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn cam_webrtc_offer(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    match st.cctv.request_camera_json(&cam_id, "/api/webrtc/offer", reqwest::Method::POST, Some(b), std::time::Duration::from_secs(12)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn cam_webrtc_ice(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    match st.cctv.request_camera_json(&cam_id, "/api/webrtc/ice", reqwest::Method::POST, Some(b), std::time::Duration::from_secs(6)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn cam_webrtc_close(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::DELETE, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let sid = q.get("id").map(|s| s.as_str()).unwrap_or("");
    if sid.is_empty() || sid.len() > 128 {
        return api_err(StatusCode::BAD_REQUEST, "Invalid session ID");
    }
    let path = format!("/api/webrtc/session?id={}", urlencoding::encode(sid));
    match st.cctv.request_camera_json(&cam_id, &path, reqwest::Method::DELETE, None, std::time::Duration::from_secs(5)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn cam_talk_ws(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath(cam_id): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
    ws: WebSocketUpgrade,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), true) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let (ws_url, auth_header) = match st.cctv.talk_ws_target(&cam_id) {
        Ok(t) => t,
        Err(e) => return api_err(StatusCode::BAD_REQUEST, e),
    };
    let ip = client_ip(&headers, None);
    let username = u.username.clone();
    st.db.audit(&username, "cctv_talk_start", "ok", Some(&cam_id), Some(&ip), None);
    ws.max_message_size(64 * 1024)
        .on_upgrade(move |socket| proxy_cam_talk(socket, ws_url, auth_header))
        .into_response()
}

async fn proxy_cam_talk(client: WebSocket, ws_url: String, auth_header: Option<String>) {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::Message as UpMsg;

    let Ok(mut req) = ws_url.into_client_request() else {
        let _ = client.close().await;
        return;
    };
    if let Some(auth) = auth_header {
        if let Ok(hv) = HeaderValue::from_str(&auth) {
            req.headers_mut().insert(header::AUTHORIZATION, hv);
        }
    }
    let Some((upstream, _)) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio_tungstenite::connect_async(req),
    )
    .await
    .ok()
    .and_then(Result::ok)
    else {
        let _ = client.close().await;
        return;
    };

    let (mut up_tx, mut up_rx) = upstream.split();
    let (mut cl_tx, mut cl_rx) = client.split();

    let c2u = async {
        while let Some(Ok(msg)) = cl_rx.next().await {
            match msg {
                WsMessage::Binary(data) => {
                    if data.len() > 32_768 {
                        break;
                    }
                    if up_tx.send(UpMsg::Binary(data)).await.is_err() {
                        break;
                    }
                }
                WsMessage::Ping(p) => {
                    let _ = up_tx.send(UpMsg::Ping(p)).await;
                }
                WsMessage::Close(_) => break,
                _ => {}
            }
        }
    };
    let u2c = async {
        while let Some(Ok(msg)) = up_rx.next().await {
            match msg {
                UpMsg::Close(_) => break,
                UpMsg::Binary(b) => {
                    if cl_tx.send(WsMessage::Binary(b)).await.is_err() {
                        break;
                    }
                }
                _ => {}
            }
        }
    };

    tokio::select! {
        _ = c2u => {},
        _ = u2c => {},
    }
    let _ = up_tx.close().await;
    let _ = cl_tx.close().await;
}

async fn cam_pair_create(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    match st.cctv.request_camera_json(&cam_id, "/api/pair/create", reqwest::Method::POST, None, std::time::Duration::from_secs(6)).await {
        Ok(v) => {
            st.db.audit(&u.username, "cctv_pair_pin", "ok", Some(&cam_id), Some(&client_ip(&headers, None)), None);
            Json(v).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn cam_events(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    match st.cctv.request_camera_json(&cam_id, "/api/events", reqwest::Method::GET, None, std::time::Duration::from_secs(6)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn batch_delete_cam_events(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    match st.cctv.request_camera_json(&cam_id, "/api/events/batch-delete", reqwest::Method::POST, Some(b), std::time::Duration::from_secs(10)).await {
        Ok(v) => {
            st.db.audit(&u.username, "cctv_events_batch_delete", "ok", Some(&cam_id), Some(&client_ip(&headers, None)), None);
            st.sync.publish("cctv_updated", "cctv", json!({"camera_id": cam_id, "action": "events_deleted"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(v).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn delete_cam_events_all(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, Some(&q), true) { Ok(u) => u, Err(r) => return r };
    let qs = if q.get("all").map(|s| s == "true").unwrap_or(false) { "?all=true".to_string() } else if let Some(id) = q.get("id") { format!("?id={}", urlencoding::encode(id)) } else { "?all=true".to_string() };
    let path = format!("/api/events{qs}");
    match st.cctv.request_camera_json(&cam_id, &path, reqwest::Method::DELETE, None, std::time::Duration::from_secs(10)).await {
        Ok(v) => {
            st.db.audit(&u.username, "cctv_events_clear", "ok", Some(&cam_id), Some(&client_ip(&headers, None)), None);
            st.sync.publish("cctv_updated", "cctv", json!({"camera_id": cam_id, "action": "events_deleted"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(v).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn cam_event_snapshot(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let name = q.get("name").map(|s| s.as_str()).unwrap_or("");
    if !CctvManager::is_valid_snapshot_name(name) {
        return api_err(StatusCode::BAD_REQUEST, "Invalid snapshot filename");
    }
    let path = format!("/api/events/snapshot?name={}", urlencoding::encode(name));
    match st.cctv.request_camera(&cam_id, &path, reqwest::Method::GET, None, None, Some(std::time::Duration::from_secs(6))).await {
        Ok(resp) if resp.status().is_success() => match resp.bytes().await {
            Ok(bytes) => (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, HeaderValue::from_static("image/jpeg")),
                    (header::CACHE_CONTROL, HeaderValue::from_static("private, max-age=3600")),
                ],
                bytes,
            ).into_response(),
            Err(e) => api_err(StatusCode::BAD_GATEWAY, e.to_string()),
        },
        Ok(resp) => api_err(StatusCode::NOT_FOUND, format!("Snapshot unavailable (HTTP {})", resp.status())),
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn cam_remote_recordings(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    match st.cctv.request_camera_json(&cam_id, "/api/recordings", reqwest::Method::GET, None, std::time::Duration::from_secs(8)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn cam_remote_recording_download(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let file = q.get("file").map(|s| s.as_str()).unwrap_or("");
    if !CctvManager::is_valid_recording_path(file) {
        return api_err(StatusCode::BAD_REQUEST, "Invalid recording path");
    }
    let range = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    let path = format!("/api/recordings/download?file={}", urlencoding::encode(file));
    match st.cctv.request_camera(&cam_id, &path, reqwest::Method::GET, None, range, Some(std::time::Duration::from_secs(120))).await {
        Ok(resp) if resp.status().is_success() => {
            let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::OK);
            let mut out_headers = HeaderMap::new();
            out_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("video/mp4"));
            out_headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            out_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
            for h in [header::CONTENT_LENGTH, header::CONTENT_RANGE, header::CONTENT_DISPOSITION] {
                if let Some(val) = resp.headers().get(&h) {
                    if let Ok(hv) = HeaderValue::from_bytes(val.as_bytes()) {
                        out_headers.insert(h, hv);
                    }
                }
            }
            (status, out_headers, Body::from_stream(resp.bytes_stream())).into_response()
        }
        Ok(resp) => api_err(StatusCode::BAD_GATEWAY, format!("Alpha Cam returned HTTP {}", resp.status())),
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn cam_remote_recording_delete(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, Some(&q), true) { Ok(u) => u, Err(r) => return r };
    let file = q.get("file").map(|s| s.as_str()).unwrap_or("");
    if !CctvManager::is_valid_recording_path(file) {
        return api_err(StatusCode::BAD_REQUEST, "Invalid recording path");
    }
    let path = format!("/api/recordings?file={}", urlencoding::encode(file));
    match st.cctv.request_camera_json(&cam_id, &path, reqwest::Method::DELETE, None, std::time::Duration::from_secs(8)).await {
        Ok(v) => {
            st.db.audit(&u.username, "cctv_delete_remote_recording", "ok", Some(file), Some(&client_ip(&headers, None)), None);
            Json(v).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn sync_cam_recordings(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    match st.cctv.sync_recordings(&cam_id).await {
        Ok(res) => {
            st.db.audit(&u.username, "cctv_backup", "ok", Some(&cam_id), Some(&client_ip(&headers, None)), None);
            st.sync.publish("cctv_synced", "cctv", json!({"camera_id": cam_id, "synced": res["synced"], "purged": res["purged"]}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(res).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn list_cam_recordings(State(st): State<AppState>, headers: HeaderMap, AxPath(cam_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    Json(json!({ "recordings": st.cctv.list_archived_recordings(&cam_id) })).into_response()
}

async fn delete_cam_recording(
    State(st): State<AppState>,
    headers: HeaderMap,
    AxPath((cam_id, rec_id)): AxPath<(String, String)>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, true) { Ok(u) => u, Err(r) => return r };
    match st.cctv.delete_recording(&cam_id, &rec_id) {
        Ok(true) => {
            st.db.audit(&u.username, "cctv_delete_recording", "ok", Some(&rec_id), Some(&client_ip(&headers, None)), None);
            st.sync.publish("cctv_updated", "cctv", json!({"camera_id": cam_id, "recording_id": rec_id, "action": "delete_recording"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(json!({ "ok": true })).into_response()
        }
        Ok(false) => api_err(StatusCode::NOT_FOUND, "Recording not found"),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

// ============================================================================
// HOSTED APPS
// ============================================================================

async fn list_hosted_apps(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), true) { Ok(u) => u, Err(r) => return r };
    Json(json!({ "apps": st.apps.list_apps() })).into_response()
}

async fn register_hosted_app(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let name = match req_str(&b, "name", 1, 80) { Ok(s) => s, Err(r) => return r };
    let runtime = match req_str(&b, "runtime", 1, 20) { Ok(s) => s, Err(r) => return r };
    if !matches!(runtime, "static" | "python" | "node" | "java" | "script") {
        return api_err(StatusCode::BAD_REQUEST, "Unsupported runtime");
    }
    let command = match req_str(&b, "command", 1, 512) { Ok(s) => s, Err(r) => return r };
    let port = match req_i64(&b, "port", 1024, 65535, None) { Ok(n) => n, Err(r) => return r };
    let env_map: HashMap<String, String> = b
        .get("env_vars")
        .and_then(|v| v.as_object())
        .map(|o| o.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect())
        .unwrap_or_default();
    match st.apps.register_app(
        name,
        runtime,
        command,
        port,
        b.get("cwd").and_then(|v| v.as_str()),
        b.get("autostart").and_then(|v| v.as_bool()).unwrap_or(false),
        b.get("max_mem_mb").and_then(|v| v.as_i64()).unwrap_or(256),
        b.get("health_path").and_then(|v| v.as_str()).unwrap_or("/"),
        &env_map,
    ) {
        Ok(rec) => {
            st.db.audit(&u.username, "app_register", "ok", Some(name), Some(&client_ip(&headers, None)), None);
            st.sync.publish("apps_updated", "apps", json!({"id": rec["id"], "name": name, "action": "register"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(rec).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn action_hosted_app(State(st): State<AppState>, headers: HeaderMap, AxPath((app_id, action)): AxPath<(String, String)>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    let res = match action.as_str() {
        "start" => st.apps.start_app(&app_id),
        "stop" => st.apps.stop_app(&app_id),
        "restart" => st.apps.restart_app(&app_id),
        _ => return api_err(StatusCode::BAD_REQUEST, "Unsupported action"),
    };
    match res {
        Ok(v) => {
            st.db.audit(&u.username, &format!("app_{action}"), "ok", Some(&app_id), Some(&client_ip(&headers, None)), None);
            st.sync.publish("apps_updated", "apps", json!({"id": app_id, "action": action}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(v).into_response()
        }
        Err(e) => api_err(StatusCode::NOT_FOUND, e),
    }
}

async fn health_hosted_app(State(st): State<AppState>, headers: HeaderMap, AxPath(app_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), true) { Ok(u) => u, Err(r) => return r };
    match st.apps.check_health(&app_id).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => api_err(StatusCode::NOT_FOUND, e),
    }
}

async fn logs_hosted_app(State(st): State<AppState>, headers: HeaderMap, AxPath(app_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), true) { Ok(u) => u, Err(r) => return r };
    Json(json!({ "logs": st.apps.get_logs(&app_id) })).into_response()
}

async fn env_hosted_app(State(st): State<AppState>, headers: HeaderMap, AxPath(app_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::PUT, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let map: HashMap<String, String> = b
        .get("env_vars")
        .and_then(|v| v.as_object())
        .map(|o| o.iter().map(|(k, v)| (k.clone(), v.as_str().map(|s| s.to_string()).unwrap_or_else(|| v.to_string()))).collect())
        .unwrap_or_default();
    match st.apps.update_env(&app_id, &map) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => api_err(StatusCode::NOT_FOUND, e),
    }
}

async fn delete_hosted_app(State(st): State<AppState>, headers: HeaderMap, AxPath(app_id): AxPath<String>) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, true) { Ok(u) => u, Err(r) => return r };
    let _ = st.apps.delete_app(&app_id);
    st.sync.publish("apps_updated", "apps", json!({"id": app_id, "action": "delete"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
    Json(json!({ "ok": true })).into_response()
}

async fn proxy_hosted_app_root(State(st): State<AppState>, method: Method, headers: HeaderMap, uri: axum::http::Uri, AxPath(app_id): AxPath<String>, body: Bytes) -> Response {
    proxy_hosted_inner(st, method, headers, uri.query().map(|s| s.to_string()), app_id, "".into(), body).await
}

async fn proxy_hosted_app(State(st): State<AppState>, method: Method, headers: HeaderMap, uri: axum::http::Uri, AxPath((app_id, subpath)): AxPath<(String, String)>, body: Bytes) -> Response {
    proxy_hosted_inner(st, method, headers, uri.query().map(|s| s.to_string()), app_id, subpath, body).await
}

async fn proxy_hosted_inner(st: AppState, method: Method, headers: HeaderMap, query: Option<String>, app_id: String, subpath: String, body: Bytes) -> Response {
    let _u = match auth_user(&st, &headers, &method, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(app) = st.apps.get_app(&app_id) else { return api_err(StatusCode::NOT_FOUND, "App not found"); };
    let qs = query.map(|q| if q.is_empty() { String::new() } else { format!("?{q}") }).unwrap_or_default();
    let url = format!("http://127.0.0.1:{}/{}{}", app["port"].as_i64().unwrap_or(0), subpath.trim_start_matches('/'), qs);
    let req_m = reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::GET);
    let mut builder = st.http_client.request(req_m, &url).timeout(Duration::from_secs(15));
    if let Some(ct) = headers.get(header::CONTENT_TYPE) {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    if !body.is_empty() {
        builder = builder.body(body);
    }
    match builder.send().await {
        Ok(resp) => {
            let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::OK);
            let ct = resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("application/octet-stream").to_string();
            let stream = Body::from_stream(resp.bytes_stream());
            (status, [(header::CONTENT_TYPE, ct)], stream).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_GATEWAY, format!("Upstream app unavailable: {e}")),
    }
}

// Finance has its own authorization and never receives Cloud credentials.
// Keep the generic hosted-app proxy administrator-only.
async fn proxy_finance(
    State(st): State<AppState>, method: Method, headers: HeaderMap,
    AxPath(path): AxPath<String>, body: Bytes,
) -> Response {
    let user = match auth_user(&st, &headers, &method, None, false) {
        Ok(user) => user,
        Err(response) => return response,
    };
    if user.role != "admin" && user.username != "Ajith" {
        return api_err(StatusCode::FORBIDDEN, "Finance access is not enabled for this Cloud account");
    }
    let allowed = match method {
        Method::GET => path == "health",
        Method::POST => matches!(path.as_str(),
            "auth/register" | "auth/login" | "auth/claim" | "auth/recover" |
            "auth/logout" | "auth/delete" | "sync" | "invites" |
            "invites/accept" | "invites/revoke" | "documents"),
        _ => false,
    };
    if !allowed || body.len() > 16 * 1024 * 1024 {
        return api_err(StatusCode::BAD_REQUEST, "Invalid Finance request");
    }
    let app = match st.apps.get_app("cb0f064f0e") {
        Ok(app) if app["name"] == "Alpha Finance" && app["port"] == 9102 => app,
        _ => return api_err(StatusCode::SERVICE_UNAVAILABLE, "Finance service unavailable"),
    };
    let url = format!("http://127.0.0.1:{}/api/alpha-finance/v1/{}",
        app["port"].as_i64().unwrap_or(0), path);
    let upstream_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(method) => method,
        Err(_) => return api_err(StatusCode::BAD_REQUEST, "Invalid method"),
    };
    let mut request = st.http_client.request(upstream_method, url).timeout(Duration::from_secs(45));
    if !body.is_empty() {
        request = request.header(header::CONTENT_TYPE.as_str(), "application/json").body(body);
    }
    match request.send().await {
        Ok(response) => {
            let status = StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let content_type = response.headers().get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()).unwrap_or("application/json").to_owned();
            (status, [(header::CONTENT_TYPE, content_type)], Body::from_stream(response.bytes_stream())).into_response()
        }
        Err(_) => api_err(StatusCode::BAD_GATEWAY, "Finance service unavailable"),
    }
}

// ============================================================================
// ADMIN
// ============================================================================

async fn list_users(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), true) { Ok(u) => u, Err(r) => return r };
    let users: Vec<Value> = st
        .db
        .lock()
        .prepare("SELECT id, username, role, disabled, created_at, last_login_at FROM users ORDER BY id ASC")
        .and_then(|mut st| {
            let rs = st.query_map([], |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "username": r.get::<_, String>(1)?,
                    "role": r.get::<_, String>(2)?,
                    "disabled": r.get::<_, i64>(3)?,
                    "created_at": r.get::<_, i64>(4)?,
                    "last_login_at": r.get::<_, Option<i64>>(5)?,
                }))
            })?;
            Ok(rs.filter_map(Result::ok).collect())
        })
        .unwrap_or_default();
    Json(json!({ "users": users })).into_response()
}

async fn create_user(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON body"); };
    let username = match req_str(&b, "username", 2, 64) { Ok(s) => s, Err(r) => return r };
    let password = match req_str(&b, "password", 8, 256) { Ok(s) => s, Err(r) => return r };
    let role = b.get("role").and_then(|v| v.as_str()).unwrap_or("user");
    if !matches!(role, "admin" | "user") {
        return api_err(StatusCode::BAD_REQUEST, "Invalid role");
    }
    let pw_hash = match hash_password(password) { Ok(h) => h, Err(e) => return api_err(StatusCode::BAD_REQUEST, e) };
    if let Err(e) = st.db.lock().execute(
        "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
        params![username, pw_hash, role, now_ts()],
    ) {
        return api_err(StatusCode::BAD_REQUEST, e.to_string());
    }
    st.db.audit(&u.username, "create_user", "ok", Some(username), Some(&client_ip(&headers, None)), None);
    st.sync.publish("admin_updated", "admin", json!({"action": "create_user", "username": username}), &u.username, dev_id(&headers, None).as_deref(), None, true);
    Json(json!({ "ok": true })).into_response()
}

async fn delete_user(State(st): State<AppState>, headers: HeaderMap, AxPath(target_uid): AxPath<i64>) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, true) { Ok(u) => u, Err(r) => return r };
    if target_uid == u.id {
        return api_err(StatusCode::BAD_REQUEST, "You cannot delete your own active account");
    }
    let target_opt: Option<(String, String)> = st
        .db
        .lock()
        .query_row("SELECT username, role FROM users WHERE id = ?", params![target_uid], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()
        .unwrap_or(None);
    let Some((tname, trole)) = target_opt else {
        return api_err(StatusCode::NOT_FOUND, "User not found");
    };
    if trole == "admin" {
        let admin_cnt: i64 = st
            .db
            .lock()
            .query_row("SELECT COUNT(*) FROM users WHERE role = 'admin'", [], |r| r.get(0))
            .unwrap_or(0);
        if admin_cnt <= 1 {
            return api_err(StatusCode::BAD_REQUEST, "Cannot delete the last administrator");
        }
    }
    if let Err(e) = st.db.lock().execute("DELETE FROM users WHERE id = ?", params![target_uid]) {
        return api_err(StatusCode::BAD_REQUEST, e.to_string());
    }
    st.webdav.invalidate_auth_cache();
    st.db.audit(&u.username, "delete_user", "ok", Some(&tname), Some(&client_ip(&headers, None)), None);
    st.sync.publish("admin_updated", "admin", json!({"action": "delete_user", "username": tname}), &u.username, dev_id(&headers, None).as_deref(), None, true);
    Json(json!({ "ok": true })).into_response()
}

async fn clear_audit_logs(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, true) { Ok(u) => u, Err(r) => return r };
    let deleted = st.db.lock().execute("DELETE FROM audit_logs", []).unwrap_or(0);
    st.db.audit(&u.username, "clear_audit_logs", "ok", None, Some(&client_ip(&headers, None)), Some(&format!("{{\"deleted\":{deleted}}}")));
    st.sync.publish("admin_updated", "admin", json!({"action": "clear_audit_logs", "deleted": deleted}), &u.username, dev_id(&headers, None).as_deref(), None, true);
    Json(json!({ "ok": true, "deleted": deleted })).into_response()
}

async fn clear_sync_events(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, true) { Ok(u) => u, Err(r) => return r };
    let deleted = st.db.lock().execute("DELETE FROM sync_events", []).unwrap_or(0);
    st.db.audit(&u.username, "clear_sync_events", "ok", None, Some(&client_ip(&headers, None)), Some(&format!("{{\"deleted\":{deleted}}}")));
    Json(json!({ "ok": true, "deleted": deleted })).into_response()
}

async fn audit_logs(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), true) { Ok(u) => u, Err(r) => return r };
    let limit: i64 = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(100).clamp(1, 500);
    let logs: Vec<Value> = st
        .db
        .lock()
        .prepare("SELECT id, ts, actor, action, target, ip, status, detail FROM audit_logs ORDER BY ts DESC LIMIT ?")
        .and_then(|mut st| {
            let rs = st.query_map(params![limit], |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "ts": r.get::<_, i64>(1)?,
                    "actor": r.get::<_, String>(2)?,
                    "action": r.get::<_, String>(3)?,
                    "target": r.get::<_, Option<String>>(4)?,
                    "ip": r.get::<_, Option<String>>(5)?,
                    "status": r.get::<_, String>(6)?,
                    "detail": r.get::<_, Option<String>>(7)?,
                }))
            })?;
            Ok(rs.filter_map(Result::ok).collect())
        })
        .unwrap_or_default();
    Json(json!({ "logs": logs })).into_response()
}

async fn security_summary(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), true) { Ok(u) => u, Err(r) => return r };
    let now = now_ts();
    let (active_sessions, failed_logins) = {
        let conn = st.db.lock();
        let a: i64 = conn.query_row("SELECT COUNT(*) FROM sessions WHERE expires_at > ?", params![now], |r| r.get(0)).unwrap_or(0);
        let f: i64 = conn.query_row("SELECT COUNT(*) FROM audit_logs WHERE action='login' AND status='failed'", [], |r| r.get(0)).unwrap_or(0);
        (a, f)
    };
    Json(json!({
        "engine": "Rust (ARMv8 Crypto)",
        "auth_enforced": true,
        "password_hashing": "argon2id",
        "csrf_protection": true,
        "path_traversal_jail": true,
        "rate_limit_login_per_min": st.cfg.server.rate_limit_login_per_min,
        "active_sessions": active_sessions,
        "failed_logins_recorded": failed_logins,
        "config_path": st.cfg.paths.config.to_string_lossy(),
    }))
    .into_response()
}

// ============================================================================
// v4: DRIVE SEARCH (FTS5), VERSIONS, PERMISSIONS & INTEGRITY SCRUBBER
// ============================================================================

async fn fts_search(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let query = q.get("q").map(|s| s.as_str()).unwrap_or("");
    let is_admin = u.role == "admin";
    let results: Vec<Value> = st
        .storage
        .fts_search(query, 40)
        .into_iter()
        .filter(|r| {
            let rid = r["id"].as_str().unwrap_or("");
            match r["type"].as_str() {
                Some("file") => st.storage.can_access(rid, u.id, is_admin, false),
                Some("media") => user_can_access_media(&st, rid, u.id, is_admin, false),
                _ => true,
            }
        })
        .collect();
    Json(json!({ "query": query, "results": results })).into_response()
}

async fn file_versions(State(st): State<AppState>, headers: HeaderMap, AxPath(file_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    if !st.storage.can_access(&file_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    Json(json!({ "versions": st.storage.list_versions(&file_id) })).into_response()
}

async fn restore_file_version(State(st): State<AppState>, headers: HeaderMap, AxPath((file_id, version_id)): AxPath<(String, String)>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    if !st.storage.can_access(&file_id, u.id, u.role == "admin", true) {
        return api_err(StatusCode::FORBIDDEN, "Write permission denied");
    }
    match st.storage.restore_version(&file_id, &version_id) {
        Ok(rec) => {
            st.sync.publish("file_updated", "files", json!({"id": file_id, "action": "restore_version"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(rec).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn delete_file_version(State(st): State<AppState>, headers: HeaderMap, AxPath((file_id, version_id)): AxPath<(String, String)>) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, false) { Ok(u) => u, Err(r) => return r };
    if !st.storage.can_access(&file_id, u.id, u.role == "admin", true) {
        return api_err(StatusCode::FORBIDDEN, "Write permission denied");
    }
    match st.storage.delete_version(&file_id, &version_id) {
        Ok(true) => Json(json!({ "ok": true })).into_response(),
        Ok(false) => api_err(StatusCode::NOT_FOUND, "Version not found"),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn get_file_permissions(State(st): State<AppState>, headers: HeaderMap, AxPath(file_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let Some(rec) = st.storage.get_file(&file_id) else { return api_err(StatusCode::NOT_FOUND, "File not found"); };
    if u.role != "admin" && rec["owner_id"].as_i64() != Some(u.id) {
        return api_err(StatusCode::FORBIDDEN, "Only the file owner or admin can view permissions");
    }
    Json(json!({
        "visibility": rec["visibility"],
        "owner_id": rec["owner_id"],
        "grants": st.storage.list_permissions(&file_id),
    }))
    .into_response()
}

async fn set_file_visibility(State(st): State<AppState>, headers: HeaderMap, AxPath(file_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::PUT, None, false) { Ok(u) => u, Err(r) => return r };
    let Some(rec) = st.storage.get_file(&file_id) else { return api_err(StatusCode::NOT_FOUND, "File not found"); };
    if u.role != "admin" && rec["owner_id"].as_i64() != Some(u.id) {
        return api_err(StatusCode::FORBIDDEN, "Only the file owner or admin can change visibility");
    }
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let vis = b.get("visibility").and_then(|v| v.as_str()).unwrap_or("shared");
    match st.storage.set_owner_and_visibility(&file_id, None, vis) {
        Ok(()) => {
            st.sync.publish("file_updated", "files", json!({"id": file_id, "visibility": vis, "action": "permissions"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
            Json(json!({ "ok": true, "visibility": vis })).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn grant_file_permission(State(st): State<AppState>, headers: HeaderMap, AxPath(file_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Some(rec) = st.storage.get_file(&file_id) else { return api_err(StatusCode::NOT_FOUND, "File not found"); };
    if u.role != "admin" && rec["owner_id"].as_i64() != Some(u.id) {
        return api_err(StatusCode::FORBIDDEN, "Only owner or admin can grant access");
    }
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let target_uid = match req_i64(&b, "user_id", 1, i64::MAX, None) { Ok(n) => n, Err(r) => return r };
    let level = b.get("level").and_then(|v| v.as_str()).unwrap_or("read");
    match st.storage.grant_permission(&file_id, target_uid, level) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn revoke_file_permission(State(st): State<AppState>, headers: HeaderMap, AxPath((file_id, target_uid)): AxPath<(String, i64)>) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, false) { Ok(u) => u, Err(r) => return r };
    let Some(rec) = st.storage.get_file(&file_id) else { return api_err(StatusCode::NOT_FOUND, "File not found"); };
    if u.role != "admin" && rec["owner_id"].as_i64() != Some(u.id) {
        return api_err(StatusCode::FORBIDDEN, "Only owner or admin can revoke access");
    }
    match st.storage.revoke_permission(&file_id, target_uid) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn start_integrity_scan(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    let (safe, state_s, _) = st.jobs.thermal_check();
    if !safe {
        return api_err(StatusCode::TOO_MANY_REQUESTS, format!("Thermal protection active ({state_s}). Try later."));
    }
    let jid = st.jobs.create_job("integrity_scan", None, "Starting SHA-256 integrity scan", json!({}));
    let st_c = st.clone();
    let jid_c = jid.clone();
    tokio::spawn(async move {
        st_c.jobs.update_job(&jid_c, "running", 5, "Scanning files...");
        let ids: Vec<(String, String)> = st_c
            .db
            .lock()
            .prepare("SELECT id, name FROM files WHERE is_dir=0 AND is_trashed=0")
            .and_then(|mut s| {
                let rs = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
                Ok(rs.filter_map(Result::ok).collect())
            })
            .unwrap_or_default();
        let total = ids.len().max(1);
        let mut ok_cnt = 0usize;
        let mut fail_cnt = 0usize;
        for (i, (fid, _name)) in ids.iter().enumerate() {
            let stor = st_c.storage.clone();
            let fid_c = fid.clone();
            let ok = tokio::task::spawn_blocking(move || {
                stor.verify_integrity(&fid_c).map(|v| v["ok"].as_bool().unwrap_or(false)).unwrap_or(false)
            })
            .await
            .unwrap_or(false);
            if ok { ok_cnt += 1; } else { fail_cnt += 1; }
            if i % 10 == 0 || i + 1 == total {
                let pct = ((i + 1) * 100 / total) as i64;
                st_c.jobs.update_job(&jid_c, "running", pct, &format!("Checked {}/{total} ({fail_cnt} warnings)", i + 1));
            }
        }
        st_c.jobs.update_job(&jid_c, "done", 100, &format!("Verified {ok_cnt} ok, {fail_cnt} warning(s)"));
        st_c.db.audit(&u.username, "integrity_scan", if fail_cnt == 0 { "ok" } else { "warn" }, None, None, Some(&format!("{{\"ok\":{ok_cnt},\"fail\":{fail_cnt}}}")));
    });
    Json(json!({ "ok": true, "job_id": jid })).into_response()
}

// ============================================================================
// v4: NETFLIX-STYLE MEDIA, SUBTITLES, HLS, OPTIONAL TMDB & CHROMECAST
// ============================================================================

async fn media_home(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let mut payload = st.media.home_payload(u.id);
    if u.role != "admin" {
        let can = |it: &Value| {
            let fid = it["file_id"].as_str().unwrap_or("");
            st.storage.can_access(fid, u.id, false, false)
        };
        for key in ["continue_watching", "watchlist", "recently_added", "trending", "recommended", "movies", "documentaries", "anime", "personal", "music"] {
            if let Some(arr) = payload.get_mut(key).and_then(|v| v.as_array_mut()) {
                arr.retain(can);
            }
        }
        // Fix ACL leak: filter series episodes per non-admin user too
        if let Some(series) = payload.get_mut("series").and_then(|v| v.as_array_mut()) {
            series.retain_mut(|show| {
                if let Some(seasons) = show.get_mut("seasons").and_then(|v| v.as_array_mut()) {
                    let mut total = 0usize;
                    seasons.retain_mut(|sea| {
                        if let Some(eps) = sea.get_mut("episodes").and_then(|v| v.as_array_mut()) {
                            eps.retain(can);
                            total += eps.len();
                            !eps.is_empty()
                        } else {
                            false
                        }
                    });
                    let season_count = seasons.len();
                    if let Some(obj) = show.as_object_mut() {
                        obj.insert("season_count".into(), json!(season_count));
                        obj.insert("episode_count".into(), json!(total));
                    }
                    total > 0
                } else {
                    false
                }
            });
        }
        if let Some(sp) = payload.get("spotlight").filter(|v| !v.is_null() && !can(v)) {
            let _ = sp;
            let next_sp = payload["movies"].as_array().and_then(|a| a.first()).cloned().unwrap_or(Value::Null);
            payload["spotlight"] = next_sp;
        }
    }
    Json(payload).into_response()
}

async fn media_scan(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let mm = st.media.clone();
    let res = tokio::task::spawn_blocking(move || mm.scan_library(true))
        .await
        .unwrap_or_else(|_| json!({"added":0,"updated":0}));
    st.overview_cache.clear();
    st.sync.publish("media_updated", "media", res.clone(), &u.username, dev_id(&headers, None).as_deref(), None, true);
    Json(res).into_response()
}

async fn media_detail(State(st): State<AppState>, headers: HeaderMap, AxPath(media_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    match st.media.get_media_detail(&media_id, u.id) {
        Some(item) => Json(item).into_response(),
        None => api_err(StatusCode::NOT_FOUND, "Media item not found"),
    }
}

async fn media_poster(State(st): State<AppState>, headers: HeaderMap, AxPath(media_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    match st.media.get_poster_path(&media_id) {
        Some(p) => serve_physical_file_cached(p, "image/jpeg", "poster.jpg", false, &headers, "private, max-age=86400").await,
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn media_backdrop(State(st): State<AppState>, headers: HeaderMap, AxPath(media_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    match st.media.get_backdrop_path(&media_id) {
        Some(p) => serve_physical_file_cached(p, "image/jpeg", "backdrop.jpg", false, &headers, "private, max-age=86400").await,
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn media_trailer(State(st): State<AppState>, headers: HeaderMap, AxPath(media_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    match st.media.get_trailer_path(&media_id) {
        Some(p) => {
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("mp4");
            let mime = media::media_mime_for_ext(ext, "video/mp4");
            serve_physical_file_cached(p, &mime, "trailer.mp4", false, &headers, "private, max-age=3600").await
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn media_stream(State(st): State<AppState>, headers: HeaderMap, AxPath(media_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    let Some(detail) = st.media.get_media_detail(&media_id, u.id) else {
        return api_err(StatusCode::NOT_FOUND, "Media item not found");
    };
    let vid = detail["volume_id"].as_str().unwrap_or("");
    let rel = detail["rel_path"].as_str().unwrap_or("");
    let phys = match st.storage.resolve_physical_path(vid, rel) {
        Ok(p) => p,
        Err(e) => return api_err(StatusCode::SERVICE_UNAVAILABLE, e),
    };
    let ext = detail["container"].as_str().unwrap_or("");
    let raw_mime = detail["mime_type"].as_str().unwrap_or("video/mp4");
    let mime = media::media_mime_for_ext(ext, raw_mime);
    let fname = detail["filename"].as_str().unwrap_or("media.mp4");
    let dl = q.get("download").map(|s| s.eq_ignore_ascii_case("true")).unwrap_or(false);
    serve_physical_file_cached(phys, &mime, fname, dl, &headers, "private, no-cache").await
}

async fn media_subtitle(State(st): State<AppState>, headers: HeaderMap, AxPath((media_id, sub_id)): AxPath<(String, String)>, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    match st.media.get_subtitle_vtt(&media_id, &sub_id) {
        Ok(vtt) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/vtt; charset=utf-8"), (header::CACHE_CONTROL, "private, max-age=3600")],
            vtt,
        )
            .into_response(),
        Err(e) => api_err(StatusCode::NOT_FOUND, e),
    }
}

async fn media_progress(State(st): State<AppState>, headers: HeaderMap, AxPath(media_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::PUT, None, false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let pos = b.get("position_s").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let dur = b.get("duration_s").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let res = st.media.save_progress(u.id, &media_id, pos, dur);
    st.sync.publish("media_updated", "media", json!({"media_id": media_id, "position_s": pos, "action": "progress"}), &u.username, dev_id(&headers, None).as_deref(), Some(u.id), false);
    Json(res).into_response()
}

async fn media_watchlist(State(st): State<AppState>, headers: HeaderMap, AxPath(media_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    let add = q.get("add").map(|s| s.eq_ignore_ascii_case("true")).unwrap_or(true);
    st.media.toggle_watchlist(u.id, &media_id, add);
    st.sync.publish("media_updated", "media", json!({"media_id": media_id, "in_watchlist": add, "action": "watchlist"}), &u.username, dev_id(&headers, None).as_deref(), Some(u.id), false);
    Json(json!({ "ok": true, "in_watchlist": add })).into_response()
}

async fn media_rating(State(st): State<AppState>, headers: HeaderMap, AxPath(media_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let r = b.get("rating").and_then(|v| v.as_i64()).unwrap_or(0);
    match st.media.set_rating(u.id, &media_id, r) {
        Ok(res) => Json(res).into_response(),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn media_update_markers(State(st): State<AppState>, headers: HeaderMap, AxPath(media_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::PUT, None, false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", true) {
        return api_err(StatusCode::FORBIDDEN, "Write access denied");
    }
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let cat = b.get("category").and_then(|v| v.as_str());
    let genres = b.get("genres").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect());
    let cr = b.get("content_rating").and_then(|v| v.as_str());
    let intro_s = b.get("intro_start_s").and_then(|v| v.as_f64());
    let intro_e = b.get("intro_end_s").and_then(|v| v.as_f64());
    let credits_s = b.get("credits_start_s").and_then(|v| v.as_f64());
    match st.media.update_markers(&media_id, cat, genres, cr, intro_s, intro_e, credits_s) {
        Ok(res) => {
            st.sync.publish("media_updated", "media", json!({"media_id": media_id, "action": "markers"}), &u.username, dev_id(&headers, None).as_deref(), None, false);
            Json(res).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn media_diagnostics(State(st): State<AppState>, headers: HeaderMap, AxPath(media_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    match st.media.get_diagnostics(&media_id, u.id, &st.jobs) {
        Some(d) => Json(d).into_response(),
        None => api_err(StatusCode::NOT_FOUND, "Media not found"),
    }
}

async fn media_capabilities(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, None, false) { Ok(u) => u, Err(r) => return r };
    let (safe, thermal_state, temp_c) = st.jobs.thermal_check();
    Json(json!({
        "ffmpeg": media::probe_ffmpeg_capabilities(),
        "allow_transcode": st.cfg.media.allow_transcode,
        "thermal_safe": safe,
        "thermal_state": thermal_state,
        "battery_temp_c": temp_c,
    })).into_response()
}

async fn auth_set_parental(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::PUT, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let lim = b.get("max_content_rating").and_then(|v| v.as_str()).unwrap_or("");
    match st.media.set_user_parental_limit(u.id, lim) {
        Ok(res) => Json(res).into_response(),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn media_hls_prepare(State(st): State<AppState>, headers: HeaderMap, AxPath(media_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    let quality = q.get("quality").cloned().unwrap_or_else(|| "auto".into());
    match st.media.queue_hls_job(media_id, quality, st.jobs.clone()) {
        Ok(jid) => Json(json!({ "ok": true, "job_id": jid })).into_response(),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn media_hls_file(State(st): State<AppState>, headers: HeaderMap, AxPath((media_id, filename)): AxPath<(String, String)>, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    let Ok(p) = st.media.hls_file_path(&media_id, &filename) else {
        return api_err(StatusCode::BAD_REQUEST, "Invalid HLS path");
    };
    let is_m3u8 = filename.ends_with(".m3u8");
    let mime = if is_m3u8 { "application/vnd.apple.mpegurl" } else { "video/mp2t" };
    let cc = if is_m3u8 { "private, max-age=60" } else { "private, max-age=86400, immutable" };
    serve_physical_file_cached(p, mime, &filename, false, &headers, cc).await
}

async fn media_tmdb_enrich(State(st): State<AppState>, headers: HeaderMap, AxPath(media_id): AxPath<String>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", true) {
        return api_err(StatusCode::FORBIDDEN, "Write access denied");
    }
    match st.media.enrich_tmdb(&media_id).await {
        Ok(res) => {
            st.sync.publish("media_updated", "media", json!({"media_id": media_id, "action": "tmdb"}), &u.username, dev_id(&headers, None).as_deref(), None, false);
            Json(res).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn media_cast_url(State(st): State<AppState>, headers: HeaderMap, AxPath(media_id): AxPath<String>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    let Some(detail) = st.media.get_media_detail(&media_id, u.id) else {
        return api_err(StatusCode::NOT_FOUND, "Media not found");
    };
    let fid = detail["file_id"].as_str().unwrap_or("");
    let tok = cast::sign_cast_token(&st.cfg.paths.session_key, fid, 7200);
    let telem = telemetry::collect_telemetry(&st.cfg);
    let lan_ip = telem["network"]["lan_ip"].as_str().unwrap_or("127.0.0.1");
    let url = format!("http://{lan_ip}:{}/api/media/cast-stream/{tok}", st.cfg.server.port);
    Json(json!({ "ok": true, "url": url, "expires_in_s": 7200, "title": detail["title"], "mime_type": detail["mime_type"] })).into_response()
}

async fn media_cast_stream(State(st): State<AppState>, headers: HeaderMap, AxPath(token): AxPath<String>) -> Response {
    let Some(fid) = cast::verify_cast_token(&st.cfg.paths.session_key, &token) else {
        return api_err(StatusCode::UNAUTHORIZED, "Invalid or expired cast stream token");
    };
    let Some(rec) = st.storage.get_file(&fid) else { return api_err(StatusCode::NOT_FOUND, "File not found"); };
    if rec["is_trashed"].as_i64() == Some(1) || rec["is_dir"].as_i64() == Some(1) {
        return api_err(StatusCode::NOT_FOUND, "File unavailable");
    }
    let phys = match st.storage.resolve_physical_path(rec["volume_id"].as_str().unwrap_or(""), rec["rel_path"].as_str().unwrap_or("")) {
        Ok(p) => p,
        Err(e) => return api_err(StatusCode::SERVICE_UNAVAILABLE, e),
    };
    serve_physical_file(phys, rec["mime_type"].as_str().unwrap_or("video/mp4"), rec["name"].as_str().unwrap_or("stream.mp4"), false, &headers).await
}

async fn cast_list(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    Json(json!({ "devices": cast::list_cast_devices(&st.db) })).into_response()
}

async fn cast_discover(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let _u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let found = tokio::task::spawn_blocking(cast::discover_cast_mdns).await.unwrap_or_default();
    for d in &found {
        let _ = cast::upsert_cast_device(
            &st.db,
            d["name"].as_str().unwrap_or("Cast Device"),
            d["ip"].as_str().unwrap_or(""),
            d["port"].as_i64().unwrap_or(8009),
            d["model"].as_str(),
            false,
        );
    }
    Json(json!({
        "found": found.len(),
        "devices": cast::list_cast_devices(&st.db),
        "note": if found.is_empty() { "No multicast Cast devices answered (Android Wi-Fi often filters mDNS). Add your TV IP manually or use browser Cast/Remote Playback." } else { "Discovery complete" }
    }))
    .into_response()
}

async fn cast_add(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let name = match req_str(&b, "name", 1, 80) { Ok(s) => s, Err(r) => return r };
    let ip = match req_str(&b, "ip", 3, 64) { Ok(s) => s, Err(r) => return r };
    let port = b.get("port").and_then(|v| v.as_i64()).unwrap_or(8009);
    match cast::upsert_cast_device(&st.db, name, ip, port, Some("Manual Cast TV"), true) {
        Ok(r) => Json(r).into_response(),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn cast_delete(State(st): State<AppState>, headers: HeaderMap, AxPath(id): AxPath<String>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::DELETE, None, false) { Ok(u) => u, Err(r) => return r };
    match cast::delete_cast_device(&st.db, &id) {
        Ok(true) => Json(json!({ "ok": true })).into_response(),
        Ok(false) => api_err(StatusCode::NOT_FOUND, "Device not found"),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

// ============================================================================
// v4: ENCRYPTED WHATSAPP BACKUP VAULT
// ============================================================================

async fn wa_local_status(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    Json(whatsapp::check_local_whatsapp_status()).into_response()
}

async fn wa_list_items(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    Json(json!({ "items": st.vault.list_items(u.id, u.role == "admin") })).into_response()
}

async fn wa_upload(State(st): State<AppState>, headers: HeaderMap, mut mp: Multipart) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let mut kind = "chat_export".to_string();
    let mut title = String::new();
    let mut passphrase = String::new();
    let mut volume_id = "auto".to_string();
    let mut filename: Option<String> = None;
    let mut tmp_path: Option<PathBuf> = None;

    loop {
        let field = match mp.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                if let Some(ref p) = tmp_path { let _ = fs::remove_file(p); }
                return api_err(StatusCode::BAD_REQUEST, format!("Multipart error: {e}"));
            }
        };
        let mut field = field;
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "kind" => { if let Ok(t) = field.text().await { kind = t; } }
            "title" => { if let Ok(t) = field.text().await { title = t; } }
            "passphrase" => { if let Ok(t) = field.text().await { passphrase = t; } }
            "volume_id" => { if let Ok(t) = field.text().await { volume_id = t; } }
            "file" => {
                if let Some(ref old_p) = tmp_path { let _ = fs::remove_file(old_p); }
                filename = Some(field.file_name().unwrap_or("backup.bin").to_string());
                let Ok((p, mut w)) = UploadManager::buffered_create_tmp(&st.cfg.paths.vault_tmp, "va") else {
                    return api_err(StatusCode::INTERNAL_SERVER_ERROR, "Failed creating temp file");
                };
                let mut written = 0i64;
                loop {
                    match field.chunk().await {
                        Ok(Some(chunk)) => {
                            written += chunk.len() as i64;
                            if let Err(msg) = st.storage.check_user_quota(u.id, u.role == "admin", written) {
                                let _ = fs::remove_file(&p);
                                return api_err(StatusCode::INSUFFICIENT_STORAGE, msg);
                            }
                            if w.write_all(&chunk).is_err() {
                                let _ = fs::remove_file(&p);
                                return api_err(StatusCode::INTERNAL_SERVER_ERROR, "Disk write error");
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            let _ = fs::remove_file(&p);
                            return api_err(StatusCode::BAD_REQUEST, format!("Upload stream interrupted: {e}"));
                        }
                    }
                }
                if w.flush().is_err() {
                    let _ = fs::remove_file(&p);
                    return api_err(StatusCode::INTERNAL_SERVER_ERROR, "Disk flush error");
                }
                tmp_path = Some(p);
            }
            _ => {}
        }
    }

    let (Some(fname), Some(tp)) = (filename, tmp_path) else {
        return api_err(StatusCode::BAD_REQUEST, "Missing backup file");
    };
    let incoming_sz = fs::metadata(&tp).map(|m| m.len() as i64).unwrap_or(0);
    if let Err(msg) = st.storage.check_user_quota(u.id, u.role == "admin", incoming_sz) {
        let _ = fs::remove_file(&tp);
        return api_err(StatusCode::INSUFFICIENT_STORAGE, msg);
    }
    if passphrase.len() < 8 {
        let _ = fs::remove_file(&tp);
        return api_err(StatusCode::BAD_REQUEST, "Vault passphrase must be at least 8 characters");
    }
    let vault = st.vault.clone();
    let res = tokio::task::spawn_blocking(move || vault.store_encrypted(u.id, &kind, &title, &fname, &tp, &passphrase, &volume_id))
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
    match res {
        Ok(item) => {
            st.overview_cache.clear();
            st.db.audit(&u.username, "vault_upload", "ok", item["title"].as_str(), Some(&client_ip(&headers, None)), None);
            st.sync.publish("vault_updated", "vault", json!({"id": item["id"], "action": "upload"}), &u.username, dev_id(&headers, None).as_deref(), Some(u.id), true);
            Json(item).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn wa_verify(State(st): State<AppState>, headers: HeaderMap, AxPath(item_id): AxPath<String>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let v = st.vault.clone();
    let is_admin = u.role == "admin";
    match tokio::task::spawn_blocking(move || v.verify_item(&item_id, u.id, is_admin)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(r) => Json(r).into_response(),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn wa_decrypt_preview(State(st): State<AppState>, headers: HeaderMap, AxPath(item_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let pass = match req_str(&b, "passphrase", 1, 256) { Ok(s) => s.to_string(), Err(r) => return r };
    let search = b.get("search").and_then(|v| v.as_str()).map(|s| s.to_string());
    let offset = b.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let limit = b.get("limit").and_then(|v| v.as_u64()).unwrap_or(100) as usize;
    let v = st.vault.clone();
    let is_admin = u.role == "admin";
    match tokio::task::spawn_blocking(move || v.decrypt_chat_preview(&item_id, u.id, is_admin, &pass, search.as_deref(), offset, limit))
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
    {
        Ok(r) => Json(r).into_response(),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn wa_download_encrypted(State(st): State<AppState>, headers: HeaderMap, AxPath(item_id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    match st.vault.get_encrypted_path(&item_id, u.id, u.role == "admin") {
        Ok((p, fname)) => serve_physical_file(p, "application/octet-stream", &fname, true, &headers).await,
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn wa_delete(State(st): State<AppState>, headers: HeaderMap, AxPath(item_id): AxPath<String>) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, false) { Ok(u) => u, Err(r) => return r };
    match st.vault.delete_item(&item_id, u.id, u.role == "admin") {
        Ok(true) => {
            st.overview_cache.clear();
            st.db.audit(&u.username, "vault_delete", "ok", Some(&item_id), Some(&client_ip(&headers, None)), None);
            st.sync.publish("vault_updated", "vault", json!({"id": item_id, "action": "delete"}), &u.username, dev_id(&headers, None).as_deref(), Some(u.id), true);
            Json(json!({ "ok": true })).into_response()
        }
        Ok(false) => api_err(StatusCode::NOT_FOUND, "Vault item not found"),
        Err(e) => api_err(StatusCode::FORBIDDEN, e),
    }
}

// ============================================================================
// v4: JOBS, OPTIONAL TMDB SETTINGS & DETAILED SYSTEM HEALTH
// ============================================================================

async fn list_jobs(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    Json(json!({ "jobs": st.jobs.list_jobs(30) })).into_response()
}

async fn cancel_job(State(st): State<AppState>, headers: HeaderMap, AxPath(id): AxPath<String>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    Json(json!({ "ok": st.jobs.cancel_job(&id) })).into_response()
}

async fn get_tmdb_setting(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), true) { Ok(u) => u, Err(r) => return r };
    Json(json!({ "configured": st.media.effective_tmdb_key().is_some() })).into_response()
}

async fn set_tmdb_setting(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::PUT, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let key = b.get("api_key").and_then(|v| v.as_str()).unwrap_or("").trim();
    match st.db.set_setting("tmdb_api_key", key) {
        Ok(()) => {
            st.db.audit(&u.username, "tmdb_setting", "ok", None, Some(&client_ip(&headers, None)), None);
            Json(json!({ "ok": true, "configured": !key.is_empty() })).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn system_health_detail(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let (safe, thermal_state, temp_c) = st.jobs.thermal_check();
    Json(json!({
        "engine": "Alpha Cloud Rust v4",
        "thermal_safe_for_transcode": safe,
        "thermal_state": thermal_state,
        "battery_temp_c": temp_c,
        "ffmpeg": media::probe_ffmpeg_capabilities(),
        "tmdb_configured": st.media.effective_tmdb_key().is_some(),
        "volumes": st.storage.refresh_volumes(),
        "jobs_active": st.jobs.list_jobs(20).into_iter().filter(|j| matches!(j["status"].as_str(), Some("queued" | "running"))).count(),
    }))
    .into_response()
}

// ============================================================================
// v6: WEBDAV, BATCH OPS, STREAMING ZIP, MEDIA POLISH, PLAYLISTS,
//     PHOTOS ORGANIZE, SESSIONS, TOTP 2FA, QUOTAS & ONLINE BACKUPS
// ============================================================================

async fn dav_root(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, method: Method, headers: HeaderMap, body: Body) -> Response {
    let ip = client_ip_trusted(&headers, Some(peer), &st.cfg.server.trusted_proxies);
    st.webdav.handle(method, headers, "", &ip, body).await
}

async fn dav_path(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, method: Method, headers: HeaderMap, AxPath(sub): AxPath<String>, body: Body) -> Response {
    let ip = client_ip_trusted(&headers, Some(peer), &st.cfg.server.trusted_proxies);
    st.webdav.handle(method, headers, &sub, &ip, body).await
}

async fn files_batch(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let action = b.get("action").and_then(|v| v.as_str()).unwrap_or("");
    let ids: Vec<String> = b
        .get("file_ids")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    if ids.is_empty() || ids.len() > 200 {
        return api_err(StatusCode::BAD_REQUEST, "Provide 1..200 file_ids");
    }
    let is_admin = u.role == "admin";
    let mut ok_cnt = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for fid in &ids {
        if !st.storage.can_access(fid, u.id, is_admin, true) {
            errors.push(format!("{fid}: permission denied"));
            continue;
        }
        let res = match action {
            "trash" => st.storage.trash_or_restore(fid, true).map(|_| ()),
            "restore" => st.storage.trash_or_restore(fid, false).map(|_| ()),
            "delete" => st.storage.purge_file_opt(fid, true),
            "move" => {
                let dst = b.get("target_dir").and_then(|v| v.as_str()).unwrap_or("/");
                st.storage.rename_or_move(fid, None, Some(dst)).map(|_| ())
            }
            "visibility" => {
                // Only owner or admin may flip file visibility
                if !is_admin {
                    let owner = st.storage.get_file(fid).and_then(|r| r["owner_id"].as_i64());
                    if owner != Some(u.id) {
                        errors.push(format!("{fid}: only owner or admin can change visibility"));
                        continue;
                    }
                }
                let vis = b.get("visibility").and_then(|v| v.as_str()).unwrap_or("shared");
                st.storage.set_owner_and_visibility(fid, None, vis)
            }
            _ => return api_err(StatusCode::BAD_REQUEST, "Unknown batch action"),
        };
        match res {
            Ok(()) => ok_cnt += 1,
            Err(e) => errors.push(format!("{fid}: {e}")),
        }
    }
    st.overview_cache.clear();
    st.sync.publish("file_updated", "files", json!({"action": format!("batch_{action}"), "count": ok_cnt}), &u.username, dev_id(&headers, None).as_deref(), None, true);
    Json(json!({ "ok": true, "processed": ok_cnt, "errors": errors })).into_response()
}

async fn files_download_zip(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let file_ids: Vec<String> = b
        .get("file_ids")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let dir_path = b.get("dir_path").and_then(|v| v.as_str()).map(|s| s.to_string());
    let is_admin = u.role == "admin";

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    let stor = st.storage.clone();
    let collect_file = |entries: &mut Vec<(String, PathBuf)>, fid: &str, base_prefix: &str| {
        if !stor.can_access(fid, u.id, is_admin, false) { return; }
        let Some(rec) = stor.get_file(fid) else { return; };
        if rec["is_dir"].as_i64() == Some(1) { return; }
        let vid = rec["volume_id"].as_str().unwrap_or("");
        let rel = rec["rel_path"].as_str().unwrap_or("");
        let vpath = rec["virtual_path"].as_str().unwrap_or("");
        if let Ok(p) = stor.resolve_physical_path(vid, rel) {
            if p.is_file() {
                let zname = if !base_prefix.is_empty() && vpath.starts_with(base_prefix) {
                    vpath[base_prefix.len()..].trim_start_matches('/').to_string()
                } else {
                    rec["name"].as_str().unwrap_or("file.bin").to_string()
                };
                entries.push((zname, p));
            }
        }
    };

    if !file_ids.is_empty() {
        for fid in &file_ids {
            if let Some(rec) = stor.get_file(fid) {
                if rec["is_dir"].as_i64() == Some(1) {
                    let prefix = rec["virtual_path"].as_str().unwrap_or("").trim_end_matches('/').to_string();
                    let escaped = prefix.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
                    let sub_ids: Vec<String> = st.db.lock()
                        .prepare("SELECT id FROM files WHERE is_dir=0 AND is_trashed=0 AND virtual_path LIKE ? ESCAPE '\\' LIMIT 500")
                        .and_then(|mut s| Ok(s.query_map(params![format!("{escaped}/%")], |r| r.get(0))?.filter_map(Result::ok).collect()))
                        .unwrap_or_default();
                    let parent = Path::new(&prefix).parent().map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_else(|| "/".into());
                    for sid in sub_ids { collect_file(&mut entries, &sid, &parent); }
                } else {
                    collect_file(&mut entries, fid, "");
                }
            }
        }
    } else if let Some(dp) = dir_path {
        let norm = normalize_virtual_path(&dp).unwrap_or_else(|_| "/".into());
        let like = if norm == "/" { "/%".to_string() } else { format!("{}/%", norm.trim_end_matches('/')) };
        let sub_ids: Vec<String> = st.db.lock()
            .prepare("SELECT id FROM files WHERE is_dir=0 AND is_trashed=0 AND virtual_path LIKE ? LIMIT 500")
            .and_then(|mut s| Ok(s.query_map(params![like], |r| r.get(0))?.filter_map(Result::ok).collect()))
            .unwrap_or_default();
        for sid in sub_ids { collect_file(&mut entries, &sid, &norm); }
    }
    if entries.is_empty() {
        return api_err(StatusCode::BAD_REQUEST, "No accessible files to zip");
    }

    let tmp_zip = st.storage.uploads_tmp.join(format!("zip_{}.zip", Uuid::new_v4().simple()));
    let tmp_c = tmp_zip.clone();
    let build = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let f = File::create(&tmp_c).map_err(|e| e.to_string())?;
        let mut zw = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        let mut used_names = std::collections::HashSet::new();
        for (mut zname, path) in entries {
            while used_names.contains(&zname) { zname = format!("copy_{zname}"); }
            used_names.insert(zname.clone());
            let mut src = File::open(&path).map_err(|e| format!("Cannot read {zname}: {e}"))?;
            let size = src.metadata().map_err(|e| format!("Cannot inspect {zname}: {e}"))?.len();
            zw.start_file(&zname, opts.large_file(size >= u64::from(u32::MAX))).map_err(|e| e.to_string())?;
            let copied = std::io::copy(&mut src, &mut zw).map_err(|e| format!("Cannot archive {zname}: {e}"))?;
            if copied != size {
                return Err(format!("File size changed while archiving {zname}"));
            }
        }
        zw.finish().map_err(|e| e.to_string())?;
        Ok(())
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    if let Err(e) = build {
        let _ = fs::remove_file(&tmp_zip);
        return api_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    // Return a short-lived signed ZIP download URL so browsers stream straight to disk (zero RAM blob!)
    if q.get("mode").map(|s| s.as_str()) == Some("token") {
        let tok = random_token_urlsafe(24);
        st.zip_tokens.insert(tok.clone(), tmp_zip.clone());
        let cleanup = tmp_zip.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(300)).await;
            let _ = fs::remove_file(&cleanup);
        });
        return Json(json!({ "ok": true, "url": format!("/api/files/download-zip/{tok}") })).into_response();
    }
    let resp = serve_physical_file(tmp_zip.clone(), "application/zip", "alpha-cloud-bundle.zip", true, &headers).await;
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let _ = fs::remove_file(&tmp_zip);
    });
    resp
}

async fn files_download_zip_token(State(st): State<AppState>, headers: HeaderMap, AxPath(token): AxPath<String>) -> Response {
    let Some(path) = st.zip_tokens.get(&token) else {
        return api_err(StatusCode::NOT_FOUND, "ZIP link expired or invalid");
    };
    st.zip_tokens.remove(&token);
    let resp = serve_physical_file(path.clone(), "application/zip", "alpha-cloud-bundle.zip", true, &headers).await;
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let _ = fs::remove_file(&path);
    });
    resp
}

async fn media_update_meta(State(st): State<AppState>, headers: HeaderMap, AxPath(media_id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::PUT, None, false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", true) {
        return api_err(StatusCode::FORBIDDEN, "Write access denied");
    }
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let title = b.get("title").and_then(|v| v.as_str());
    let year = b.get("year").and_then(|v| v.as_i64());
    let overview = b.get("overview").and_then(|v| v.as_str());
    match st.media.update_meta(&media_id, title, year, overview) {
        Ok(r) => {
            st.sync.publish("media_updated", "media", json!({"media_id": media_id, "action": "meta"}), &u.username, dev_id(&headers, None).as_deref(), None, false);
            Json(r).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn media_upload_poster(State(st): State<AppState>, headers: HeaderMap, AxPath(media_id): AxPath<String>, mut mp: Multipart) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", true) {
        return api_err(StatusCode::FORBIDDEN, "Write access denied");
    }
    let mut data: Option<Vec<u8>> = None;
    while let Ok(Some(field)) = mp.next_field().await {
        if field.name() == Some("file") {
            if let Ok(b) = field.bytes().await { data = Some(b.to_vec()); }
        }
    }
    let Some(bytes) = data else { return api_err(StatusCode::BAD_REQUEST, "Missing image file"); };
    let m = st.media.clone();
    match tokio::task::spawn_blocking(move || m.save_custom_poster(&media_id, &bytes)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(r) => Json(r).into_response(),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn media_upload_subtitle(State(st): State<AppState>, headers: HeaderMap, AxPath(media_id): AxPath<String>, mut mp: Multipart) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    if !user_can_access_media(&st, &media_id, u.id, u.role == "admin", true) {
        return api_err(StatusCode::FORBIDDEN, "Write access denied");
    }
    let mut lang = "en".to_string();
    let mut label = String::new();
    let mut fname = "sub.srt".to_string();
    let mut text = None;
    while let Ok(Some(field)) = mp.next_field().await {
        match field.name() {
            Some("lang") => { if let Ok(t) = field.text().await { lang = t; } }
            Some("label") => { if let Ok(t) = field.text().await { label = t; } }
            Some("file") => {
                fname = field.file_name().unwrap_or("sub.srt").to_string();
                if let Ok(b) = field.bytes().await { text = Some(String::from_utf8_lossy(&b).to_string()); }
            }
            _ => {}
        }
    }
    let Some(raw) = text else { return api_err(StatusCode::BAD_REQUEST, "Missing subtitle file"); };
    match st.media.add_uploaded_subtitle(&media_id, &lang, &label, &fname, &raw) {
        Ok(r) => Json(r).into_response(),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn playlists_list(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    Json(json!({ "playlists": st.media.list_playlists(u.id) })).into_response()
}

async fn playlists_create(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let name = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
    match st.media.create_playlist(u.id, name) {
        Ok(p) => Json(p).into_response(),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn playlists_delete(State(st): State<AppState>, headers: HeaderMap, AxPath(pid): AxPath<String>) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, false) { Ok(u) => u, Err(r) => return r };
    match st.media.delete_playlist(u.id, &pid) {
        Ok(ok) => Json(json!({ "ok": ok })).into_response(),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn playlists_add_item(State(st): State<AppState>, headers: HeaderMap, AxPath(pid): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let mid = b.get("media_id").and_then(|v| v.as_str()).unwrap_or("");
    if !user_can_access_media(&st, mid, u.id, u.role == "admin", false) {
        return api_err(StatusCode::FORBIDDEN, "Access denied");
    }
    match st.media.add_to_playlist(u.id, &pid, mid) {
        Ok(r) => Json(r).into_response(),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn playlists_remove_item(State(st): State<AppState>, headers: HeaderMap, AxPath((pid, mid)): AxPath<(String, String)>) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, false) { Ok(u) => u, Err(r) => return r };
    match st.media.remove_from_playlist(u.id, &pid, &mid) {
        Ok(ok) => Json(json!({ "ok": ok })).into_response(),
        Err(e) => api_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn photos_organize(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let pm = st.photos.clone();
    let uid = u.id;
    let is_admin = u.role == "admin";
    let res = tokio::task::spawn_blocking(move || pm.organize_by_date(uid, is_admin)).await.unwrap_or_else(|e| json!({"ok": false, "error": e.to_string()}));
    st.sync.publish("file_updated", "files", json!({"action": "organize_photos"}), &u.username, dev_id(&headers, None).as_deref(), None, true);
    Json(res).into_response()
}

async fn auth_sessions_list(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let rows: Vec<Value> = st.db.lock()
        .prepare("SELECT token_hash, ip, user_agent, created_at, expires_at FROM sessions WHERE user_id=? AND expires_at > ? ORDER BY created_at DESC")
        .and_then(|mut s| {
            let rs = s.query_map(params![u.id, now_ts()], |r| {
                let th: String = r.get(0)?;
                let pref: String = th.chars().take(12).collect();
                Ok(json!({
                    "id": pref,
                    "is_current": th == u.token_hash,
                    "ip": r.get::<_, Option<String>>(1)?,
                    "user_agent": r.get::<_, Option<String>>(2)?,
                    "created_at": r.get::<_, i64>(3)?,
                    "expires_at": r.get::<_, i64>(4)?,
                }))
            })?;
            Ok(rs.filter_map(Result::ok).collect())
        })
        .unwrap_or_default();
    Json(json!({ "sessions": rows })).into_response()
}

async fn auth_sessions_revoke(State(st): State<AppState>, headers: HeaderMap, AxPath(prefix): AxPath<String>) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, false) { Ok(u) => u, Err(r) => return r };
    if prefix.len() < 8 || !prefix.chars().all(|c| c.is_ascii_hexdigit()) {
        return api_err(StatusCode::BAD_REQUEST, "Invalid session id");
    }
    let res = (|| -> rusqlite::Result<usize> {
        let mut conn = st.db.lock();
        let tx = conn.transaction()?;
        let like = format!("{prefix}%");
        let _ = tx.execute(
            "DELETE FROM sync_devices WHERE user_id=? AND session_token_hash LIKE ?",
            params![u.id, like],
        )?;
        let revoked = tx.execute(
            "DELETE FROM sessions WHERE user_id=? AND token_hash LIKE ?",
            params![u.id, like],
        )?;
        tx.commit()?;
        Ok(revoked)
    })();
    match res {
        Ok(revoked) => {
            if revoked > 0 {
                st.sync.publish("devices_updated", "devices", json!({"action": "revoke"}), &u.username, None, None, false);
            }
            Json(json!({ "ok": true, "revoked": revoked })).into_response()
        }
        Err(err) => {
            tracing::error!(%err, "Session revocation failed");
            api_err(StatusCode::SERVICE_UNAVAILABLE, "Could not revoke session")
        }
    }
}

// ---- Per-device App Passwords (allows WebDAV while TOTP 2FA is active) ----
async fn app_passwords_list(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let rows: Vec<Value> = st.db.read()
        .prepare("SELECT id, label, scope, created_at, last_used_at FROM app_passwords WHERE user_id=? ORDER BY created_at DESC")
        .and_then(|mut s| {
            let rs = s.query_map(params![u.id], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "label": r.get::<_, String>(1)?,
                    "scope": r.get::<_, String>(2)?,
                    "created_at": r.get::<_, i64>(3)?,
                    "last_used_at": r.get::<_, Option<i64>>(4)?,
                }))
            })?;
            Ok(rs.filter_map(Result::ok).collect())
        })
        .unwrap_or_default();
    Json(json!({ "app_passwords": rows })).into_response()
}

async fn app_passwords_create(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let label = b.get("label").and_then(|v| v.as_str()).unwrap_or("WebDAV Device").trim().chars().take(60).collect::<String>();
    let raw = random_token_urlsafe(24);
    let th = hash_token(&raw);
    let id = Uuid::new_v4().simple().to_string()[..12].to_string();
    let _ = st.db.lock().execute(
        "INSERT INTO app_passwords (id, user_id, label, token_hash, scope, created_at) VALUES (?, ?, ?, ?, 'webdav', ?)",
        params![id, u.id, if label.is_empty() { "WebDAV Device" } else { &label }, th, now_ts()],
    );
    st.db.audit(&u.username, "app_password_create", "ok", Some(&label), Some(&client_ip(&headers, None)), None);
    Json(json!({ "id": id, "label": label, "password": raw, "note": "Copy now — this app password is shown only once." })).into_response()
}

async fn app_passwords_delete(State(st): State<AppState>, headers: HeaderMap, AxPath(id): AxPath<String>) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, false) { Ok(u) => u, Err(r) => return r };
    let n = st.db.lock().execute("DELETE FROM app_passwords WHERE id=? AND user_id=?", params![id, u.id]).unwrap_or(0);
    st.webdav.invalidate_auth_cache();
    Json(json!({ "ok": n > 0 })).into_response()
}

// ---- Lightweight Automation Rules (scrub, encrypted backup, low-space, GC, photo organize) ----
async fn automations_list(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), true) { Ok(u) => u, Err(r) => return r };
    let rules: Vec<Value> = st.db.read()
        .prepare("SELECT id, name, kind, interval_hours, enabled, last_run_at, last_status, created_at FROM automation_rules ORDER BY created_at DESC")
        .and_then(|mut s| {
            let rs = s.query_map([], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "kind": r.get::<_, String>(2)?,
                    "interval_hours": r.get::<_, i64>(3)?,
                    "enabled": r.get::<_, i64>(4)? == 1,
                    "last_run_at": r.get::<_, Option<i64>>(5)?,
                    "last_status": r.get::<_, Option<String>>(6)?,
                    "created_at": r.get::<_, i64>(7)?,
                }))
            })?;
            Ok(rs.filter_map(Result::ok).collect())
        })
        .unwrap_or_default();
    Json(json!({ "rules": rules })).into_response()
}

async fn automations_create(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let name = match req_str(&b, "name", 1, 80) { Ok(s) => s, Err(r) => return r };
    let kind = b.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    if !matches!(kind, "backup_snapshot" | "low_space_check" | "upload_gc" | "photo_organize") {
        return api_err(StatusCode::BAD_REQUEST, "Unsupported automation kind");
    }
    let interval_hours = b.get("interval_hours").and_then(|v| v.as_i64()).unwrap_or(24).clamp(1, 720);
    let id = Uuid::new_v4().simple().to_string()[..12].to_string();
    let _ = st.db.lock().execute(
        "INSERT INTO automation_rules (id, name, kind, interval_hours, enabled, created_at) VALUES (?, ?, ?, ?, 1, ?)",
        params![id, name, kind, interval_hours, now_ts()],
    );
    st.db.audit(&u.username, "automation_create", "ok", Some(name), None, Some(kind));
    Json(json!({ "ok": true, "id": id, "name": name, "kind": kind, "interval_hours": interval_hours })).into_response()
}

async fn automations_toggle(State(st): State<AppState>, headers: HeaderMap, AxPath(id): AxPath<String>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let enabled = b.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
    let n = st.db.lock().execute("UPDATE automation_rules SET enabled=? WHERE id=?", params![if enabled { 1 } else { 0 }, id]).unwrap_or(0);
    Json(json!({ "ok": n > 0, "enabled": enabled })).into_response()
}

async fn automations_delete(State(st): State<AppState>, headers: HeaderMap, AxPath(id): AxPath<String>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::DELETE, None, true) { Ok(u) => u, Err(r) => return r };
    let n = st.db.lock().execute("DELETE FROM automation_rules WHERE id=?", params![id]).unwrap_or(0);
    Json(json!({ "ok": n > 0 })).into_response()
}

async fn totp_status(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    let enabled: i64 = st.db.read()
        .query_row("SELECT COALESCE(totp_enabled, 0) FROM users WHERE id=?", params![u.id], |r| r.get(0))
        .unwrap_or(0);
    Json(json!({ "enabled": enabled != 0 })).into_response()
}

async fn totp_setup(State(st): State<AppState>, headers: HeaderMap, body: Option<Json<Value>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    let row: Option<(String, i64, Option<String>)> = st.db.read()
        .query_row("SELECT password_hash, COALESCE(totp_enabled, 0), totp_secret FROM users WHERE id=?", params![u.id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()
        .unwrap_or(None);
    let Some((pw_hash, already_enabled, cur_sec)) = row else {
        return api_err(StatusCode::NOT_FOUND, "User not found");
    };
    // Prevent silent 2FA downgrade if already enabled
    if already_enabled != 0 {
        if !st.totp_limiter.allow(&format!("totp_setup:{}", u.id)) {
            return api_err(StatusCode::TOO_MANY_REQUESTS, "Too many 2FA attempts; wait 60s");
        }
        let b = body.map(|j| j.0).unwrap_or_else(|| json!({}));
        let pass = b.get("password").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let code = b.get("code").and_then(|v| v.as_str()).unwrap_or("");
        let ok_pw = if !pass.is_empty() {
            let ph = pw_hash.clone();
            tokio::task::spawn_blocking(move || verify_password(&pass, &ph)).await.unwrap_or(false)
        } else { false };
        let ok_code = if !code.is_empty() {
            cur_sec.as_deref()
                .and_then(|s| decrypt_secret(&st.cfg.paths.session_key, TOTP_SEC_CTX, s).ok())
                .is_some_and(|(plain, _)| totp::verify_totp_step(&plain, code, now_ts()).is_some())
        } else { false };
        if !ok_pw && !ok_code {
            return api_err(StatusCode::UNAUTHORIZED, "Confirm password or current 2FA code before resetting 2FA");
        }
    }
    let secret = totp::generate_totp_secret();
    let secret_enc = match encrypt_secret(&st.cfg.paths.session_key, TOTP_SEC_CTX, &secret) {
        Ok(e) => e,
        Err(e) => return api_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let _ = st.db.lock().execute("UPDATE users SET totp_secret=?, totp_enabled=0, last_totp_step=NULL WHERE id=?", params![secret_enc, u.id]);
    let uri = totp::otpauth_uri("Alpha Cloud", &u.username, &secret);
    Json(json!({ "secret": secret, "otpauth_uri": uri })).into_response()
}

async fn totp_enable(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    if !st.totp_limiter.allow(&format!("totp_en:{}", u.id)) {
        return api_err(StatusCode::TOO_MANY_REQUESTS, "Too many 2FA attempts; wait 60s");
    }
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let code = b.get("code").and_then(|v| v.as_str()).unwrap_or("");
    let sec: Option<String> = st.db.read()
        .query_row("SELECT totp_secret FROM users WHERE id=?", params![u.id], |r| r.get(0))
        .optional()
        .unwrap_or(None)
        .flatten();
    let Some(stored_secret) = sec else { return api_err(StatusCode::BAD_REQUEST, "Run 2FA setup first"); };
    let (plain_sec, _) = decrypt_secret(&st.cfg.paths.session_key, TOTP_SEC_CTX, &stored_secret).unwrap_or((String::new(), false));
    let Some(step) = totp::verify_totp_step(&plain_sec, code, now_ts()) else {
        return api_err(StatusCode::BAD_REQUEST, "Invalid 6-digit code");
    };
    let _ = st.db.lock().execute("UPDATE users SET totp_enabled=1, last_totp_step=? WHERE id=?", params![step, u.id]);
    st.webdav.invalidate_auth_cache();
    st.db.audit(&u.username, "totp_enable", "ok", None, Some(&client_ip(&headers, None)), None);
    Json(json!({ "ok": true, "enabled": true })).into_response()
}

async fn totp_disable(State(st): State<AppState>, headers: HeaderMap, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, false) { Ok(u) => u, Err(r) => return r };
    if !st.totp_limiter.allow(&format!("totp_dis:{}", u.id)) {
        return api_err(StatusCode::TOO_MANY_REQUESTS, "Too many 2FA attempts; wait 60s");
    }
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let code = b.get("code").and_then(|v| v.as_str()).unwrap_or("");
    let pass = b.get("password").and_then(|v| v.as_str()).unwrap_or("");
    let row: Option<(String, Option<String>, Option<i64>)> = st.db.read()
        .query_row("SELECT password_hash, totp_secret, last_totp_step FROM users WHERE id=?", params![u.id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()
        .unwrap_or(None);
    let Some((pw_hash, sec, last_step)) = row else { return api_err(StatusCode::NOT_FOUND, "User not found"); };
    let pass_own = pass.to_string();
    let ok_pw = if !pass_own.is_empty() {
        tokio::task::spawn_blocking(move || verify_password(&pass_own, &pw_hash)).await.unwrap_or(false)
    } else { false };
    let ok_code = if !code.is_empty() {
        sec.as_deref()
            .and_then(|s| decrypt_secret(&st.cfg.paths.session_key, TOTP_SEC_CTX, s).ok())
            .and_then(|(plain, _)| totp::verify_totp_step(&plain, code, now_ts()))
            .is_some_and(|step| !last_step.is_some_and(|prev| step <= prev))
    } else { false };
    if !ok_pw && !ok_code {
        return api_err(StatusCode::UNAUTHORIZED, "Valid password or 6-digit code required");
    }
    let _ = st.db.lock().execute("UPDATE users SET totp_enabled=0, totp_secret=NULL, last_totp_step=NULL WHERE id=?", params![u.id]);
    st.webdav.invalidate_auth_cache();
    st.db.audit(&u.username, "totp_disable", "ok", None, Some(&client_ip(&headers, None)), None);
    Json(json!({ "ok": true, "enabled": false })).into_response()
}

async fn auth_my_quota(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match auth_user(&st, &headers, &Method::GET, Some(&q), false) { Ok(u) => u, Err(r) => return r };
    Json(json!({
        "used_bytes": st.storage.user_used_bytes(u.id),
        "quota_bytes": st.storage.user_quota_bytes(u.id),
        "unlimited": u.role == "admin" || st.storage.user_quota_bytes(u.id) == 0,
    }))
    .into_response()
}

async fn admin_quotas_list(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), true) { Ok(u) => u, Err(r) => return r };
    let users: Vec<(i64, String, String, i64)> = st.db.lock()
        .prepare("SELECT id, username, role, COALESCE(quota_bytes, 0) FROM users ORDER BY id ASC")
        .and_then(|mut s| Ok(s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.filter_map(Result::ok).collect()))
        .unwrap_or_default();
    let list: Vec<Value> = users.into_iter().map(|(id, uname, role, qb)| {
        json!({ "id": id, "username": uname, "role": role, "quota_bytes": qb, "used_bytes": st.storage.user_used_bytes(id) })
    }).collect();
    Json(json!({ "quotas": list })).into_response()
}

async fn admin_set_quota(State(st): State<AppState>, headers: HeaderMap, AxPath(target_uid): AxPath<i64>, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let u = match auth_user(&st, &headers, &Method::PUT, None, true) { Ok(u) => u, Err(r) => return r };
    let Ok(Json(b)) = body else { return api_err(StatusCode::BAD_REQUEST, "Invalid JSON"); };
    let quota_gb = b.get("quota_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
    if !quota_gb.is_finite() || quota_gb < 0.0 || quota_gb > 100_000.0 {
        return api_err(StatusCode::BAD_REQUEST, "quota_gb must be a finite number between 0 and 100000");
    }
    let quota_bytes = (quota_gb * 1_073_741_824.0) as i64;
    let updated = st.db.lock().execute("UPDATE users SET quota_bytes=? WHERE id=?", params![quota_bytes, target_uid]).unwrap_or(0);
    if updated == 0 {
        return api_err(StatusCode::NOT_FOUND, "User not found");
    }
    st.db.audit(&u.username, "set_quota", "ok", Some(&format!("uid={target_uid}:{quota_gb}GB")), Some(&client_ip(&headers, None)), None);
    Json(json!({ "ok": true, "user_id": target_uid, "quota_bytes": quota_bytes })).into_response()
}

async fn admin_backups_list(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), true) { Ok(u) => u, Err(r) => return r };
    Json(json!({ "backups": st.backup.list_backups() })).into_response()
}

async fn admin_backups_create(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let u = match auth_user(&st, &headers, &Method::POST, None, true) { Ok(u) => u, Err(r) => return r };
    let bm = st.backup.clone();
    match tokio::task::spawn_blocking(move || bm.create_snapshot(7)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(snap) => {
            st.db.audit(&u.username, "backup_create", "ok", snap["name"].as_str(), Some(&client_ip(&headers, None)), None);
            Json(snap).into_response()
        }
        Err(e) => api_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn admin_backups_download(State(st): State<AppState>, headers: HeaderMap, AxPath(name): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let _u = match auth_user(&st, &headers, &Method::GET, Some(&q), true) { Ok(u) => u, Err(r) => return r };
    let Some(p) = st.backup.resolve_backup(&name) else { return api_err(StatusCode::NOT_FOUND, "Backup not found"); };
    serve_physical_file(p, "application/octet-stream", &name, true, &headers).await
}

async fn admin_backups_delete(State(st): State<AppState>, headers: HeaderMap, AxPath(name): AxPath<String>) -> Response {
    let u = match auth_user(&st, &headers, &Method::DELETE, None, true) { Ok(u) => u, Err(r) => return r };
    let ok = st.backup.delete_backup(&name);
    if ok {
        st.db.audit(&u.username, "backup_delete", "ok", Some(&name), Some(&client_ip(&headers, None)), None);
    }
    Json(json!({ "ok": ok })).into_response()
}

/// Native pure-Rust watchdog subcommand (`alpha-cloud watchdog`) replacing bash/curl polling loops.
async fn run_watchdog(cfg: Arc<AppConfig>) {
    let url = format!("http://127.0.0.1:{}/api/health", cfg.server.port);
    let client = reqwest::Client::builder().timeout(Duration::from_secs(4)).build().unwrap();
    let app_log = cfg.paths.logs.join("cloudhub.log");
    eprintln!("Alpha Cloud native Rust watchdog monitoring {url}");
    loop {
        // Rotate oversized log (> 5 MB)
        if let Ok(meta) = fs::metadata(&app_log) {
            if meta.len() > 5 * 1024 * 1024 {
                let bak = cfg.paths.logs.join("cloudhub.log.1");
                let _ = fs::rename(&app_log, &bak);
                let _ = fs::write(&app_log, b"");
            }
        }
        // Health check Alpha Cloud
        let healthy = client.get(&url).send().await.map(|r| r.status().is_success()).unwrap_or(false);
        if !healthy {
            eprintln!("[watchdog] healthcheck failed; restarting via start_cloudhub.sh");
            let start_sh = cfg.paths.base.join("scripts").join("start_cloudhub.sh");
            if start_sh.is_file() {
                let _ = std::process::Command::new("bash").arg(start_sh).status();
            }
        }
        // Full watchdog.sh parity: supervise sshd/cloudflared on Termux if present
        #[cfg(unix)]
        {
            let pgrep_ok = |pat: &str, exact: bool| {
                let flag = if exact { "-x" } else { "-f" };
                std::process::Command::new("pgrep")
                    .args([flag, pat])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(true)
            };
            if Path::new("/data/data/com.termux/files/usr/bin/sshd").is_file() && !pgrep_ok("sshd", true) {
                eprintln!("[watchdog] sshd missing; restarting");
                let _ = std::process::Command::new("sshd").status();
            }
            if Path::new("/data/data/com.termux/files/usr/bin/cloudflared").is_file() && !pgrep_ok("cloudflared", true) {
                let token_file = cfg.paths.secrets.join("cloudflared.token");
                let named_cfg = std::env::var_os("HOME")
                    .map(|h| PathBuf::from(h).join(".cloudflared").join("config.yml"))
                    .unwrap_or_else(|| PathBuf::from("/data/data/com.termux/files/home/.cloudflared/config.yml"));
                if token_file.is_file() || named_cfg.is_file() {
                    eprintln!("[watchdog] cloudflared missing; restarting named tunnel");
                    let cf_log = cfg.paths.logs.join("cloudflared.log");
                    if let Ok(lf) = OpenOptions::new().create(true).append(true).open(&cf_log) {
                        let mut cmd = std::process::Command::new("cloudflared");
                        if token_file.is_file() {
                            cmd.args(["tunnel", "--protocol", "http2", "--edge-ip-version", "4", "--no-autoupdate", "run", "--token-file"])
                                .arg(&token_file);
                        } else {
                            cmd.args(["tunnel", "--config"])
                                .arg(&named_cfg)
                                .args(["--protocol", "http2", "--edge-ip-version", "4", "--no-autoupdate", "run"]);
                        }
                        let _ = cmd
                            .stdout(lf.try_clone().unwrap_or_else(|_| File::open("/dev/null").unwrap()))
                            .stderr(lf)
                            .spawn();
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
}

#[tokio::main]
async fn main() {
    let _ = tracing_subscriber::fmt()
        .with_target(false)
        .with_level(true)
        .compact()
        .try_init();
    let cfg = load_config(None).expect("Failed to load Alpha Cloud configuration");
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("restore-backup") {
        if args.len() != 4 {
            eprintln!("Usage: alpha-cloud restore-backup <encrypted-snapshot> <new-database-path>");
            std::process::exit(2);
        }
        match backup::restore_snapshot(Path::new(&args[2]), Path::new(&args[3]), &cfg.paths.session_key) {
            Ok(()) => println!("Restored and verified SQLite snapshot"),
            Err(err) => {
                eprintln!("Restore failed: {err}");
                std::process::exit(1);
            }
        }
        return;
    }
    let cfg_arc = Arc::new(cfg.clone());
    if std::env::args().nth(1).as_deref() == Some("watchdog") {
        run_watchdog(cfg_arc).await;
        return;
    }

    let db = Database::open(&cfg.paths.db).expect("Failed to initialize SQLite database");
    let storage = StorageManager::new(db.clone(), cfg.clone());
    let photos = PhotoManager::new(db.clone(), storage.clone(), &cfg);
    let media_mgr = MediaManager::new(db.clone(), storage.clone(), &cfg);
    let vault_mgr = VaultManager::new(db.clone(), storage.clone());
    let upload_mgr = UploadManager::new(db.clone(), storage.clone(), cfg_arc.clone());
    let backup_mgr = BackupManager::new(db.clone(), storage.clone(), cfg_arc.clone());
    let webdav_handler = WebDavHandler::new(db.clone(), storage.clone());
    let oauth_mgr = OAuthManager::new(db.clone(), &cfg.paths.secrets)
        .expect("Failed to initialize Alpha Cloud OAuth/OIDC signing key");
    let (post_tx, mut post_rx) = tokio::sync::mpsc::channel::<PostProcessJob>(128);
    let cctv = CctvManager::new(db.clone(), storage.clone(), &cfg);
    cctv.start_scheduled_backups(&cfg.cctv);
    let apps = AppManager::new(db.clone(), &cfg);
    apps.restore_autostart();
    let sync = SyncHub::new(db.clone());
    let jobs_mgr = JobManager::new(db.clone(), cfg_arc.clone(), sync.clone());
    let limiter = Arc::new(SlidingRateLimiter::new(cfg.server.rate_limit_login_per_min.max(1), 60));

    // Startup + hourly upload GC (reclaims expired sessions & orphaned .bin files)
    {
        let um_gc = upload_mgr.clone();
        let orphan_age = Duration::from_secs(cfg.upload.orphan_max_age_hours.max(1) as u64 * 3600);
        tokio::spawn(async move {
            loop {
                let u_c = um_gc.clone();
                let age = orphan_age;
                let res = tokio::task::spawn_blocking(move || u_c.gc_expired_sessions(age)).await;
                if let Ok((n, bytes)) = res {
                    if n > 0 {
                        eprintln!("Upload GC reclaimed {n} orphaned/expired file(s) ({:.1} MiB)", bytes as f64 / 1_048_576.0);
                    }
                }
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
        });
    }

    // Async post-upload worker: SHA-256, replication, EXIF/thumb, and Media scan off the hot path
    {
        let stor_w = storage.clone();
        let photos_w = photos.clone();
        let media_w = media_mgr.clone();
        let sync_w = sync.clone();
        tokio::spawn(async move {
            while let Some(job) = post_rx.recv().await {
                let st_c = stor_w.clone();
                let fid = job.file_id.clone();
                let _ = tokio::task::spawn_blocking(move || st_c.post_process_file(&fid)).await;
                if job.is_media_photo {
                    if let Some(rec) = stor_w.get_file(&job.file_id) {
                        let p_c = photos_w.clone();
                        let _ = tokio::task::spawn_blocking(move || p_c.index_file(&rec, true)).await;
                    }
                }
                if job.is_media_library {
                    let m_c = media_w.clone();
                    let _ = tokio::task::spawn_blocking(move || m_c.scan_library(true)).await;
                    sync_w.publish("media_updated", "media", json!({"action": "scan", "file": job.filename}), &job.actor_username, None, None, false);
                }
                if let Some(ref target_vid) = job.move_to_volume_id {
                    let st_m = stor_w.clone();
                    let fid_m = job.file_id.clone();
                    let tvid = target_vid.clone();
                    let _ = tokio::task::spawn_blocking(move || st_m.move_file_to_volume(&fid_m, &tvid)).await;
                }
                sync_w.publish("file_updated", "files", json!({"id": job.file_id, "action": "post_processed"}), &job.actor_username, None, None, false);
            }
        });
    }

    // Smart daily encrypted SQLite backup (only runs if >20h since last snapshot — avoids spam on restarts!)
    {
        let bm_bg = backup_mgr.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(120)).await;
            loop {
                let need = bm_bg.latest_backup_age_secs().map(|a| a > 20 * 3600).unwrap_or(true);
                if need {
                    let bm = bm_bg.clone();
                    if let Ok(Ok(snap)) = tokio::task::spawn_blocking(move || bm.create_snapshot(7)).await {
                        tracing::info!(name = snap["name"].as_str().unwrap_or(""), "Daily encrypted backup created");
                    }
                }
                tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
            }
        });
    }

    // Lightweight automation rules runner (hourly check, respects thermal guardrails)
    {
        let db_auto = db.clone();
        let stor_auto = storage.clone();
        let bm_auto = backup_mgr.clone();
        let pm_auto = photos.clone();
        let um_auto = upload_mgr.clone();
        let jobs_auto = jobs_mgr.clone();
        let orphan_age = Duration::from_secs(cfg.upload.orphan_max_age_hours.max(1) as u64 * 3600);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(180)).await;
            loop {
                let due: Vec<(String, String, i64, Option<i64>)> = db_auto
                    .read()
                    .prepare("SELECT id, kind, interval_hours, last_run_at FROM automation_rules WHERE enabled = 1")
                    .and_then(|mut s| Ok(s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.filter_map(Result::ok).collect()))
                    .unwrap_or_default();
                let now = now_ts();
                for (rid, kind, interval_h, last_run) in due {
                    if last_run.is_some_and(|lr| now - lr < interval_h.max(1) * 3600) {
                        continue;
                    }
                    let (safe, _, _) = jobs_auto.thermal_check();
                    if !safe && matches!(kind.as_str(), "integrity_scrub" | "photo_organize") {
                        let _ = db_auto.lock().execute("UPDATE automation_rules SET last_status='paused_thermal' WHERE id=?", params![rid]);
                        continue;
                    }
                    let status_s = match kind.as_str() {
                        "backup_snapshot" => {
                            let bm = bm_auto.clone();
                            match tokio::task::spawn_blocking(move || bm.create_snapshot(7)).await {
                                Ok(Ok(_)) => "ok".to_string(),
                                _ => "error".to_string(),
                            }
                        }
                        "upload_gc" => {
                            let um = um_auto.clone();
                            let age = orphan_age;
                            match tokio::task::spawn_blocking(move || um.gc_expired_sessions(age)).await {
                                Ok((n, _)) => format!("cleaned_{n}"),
                                _ => "error".to_string(),
                            }
                        }
                        "low_space_check" => {
                            let vols = stor_auto.refresh_volumes();
                            let low: Vec<String> = vols.iter()
                                .filter(|v| v["online"].as_i64() == Some(1) && v["free_bytes"].as_i64().unwrap_or(0) < 2 * 1024 * 1024 * 1024)
                                .filter_map(|v| v["id"].as_str().map(String::from))
                                .collect();
                            if low.is_empty() { "ok".into() } else { format!("low:{}", low.join(",")) }
                        }
                        "photo_organize" => {
                            let pm = pm_auto.clone();
                            let _ = tokio::task::spawn_blocking(move || pm.organize_by_date(0, true)).await;
                            "ok".into()
                        }
                        _ => "ok".into(),
                    };
                    let _ = db_auto.lock().execute(
                        "UPDATE automation_rules SET last_run_at=?, last_status=? WHERE id=?",
                        params![now, status_s, rid],
                    );
                }
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
        });
    }

    let addr: SocketAddr = format!("{}:{}", cfg.server.host, cfg.server.port)
        .parse()
        .expect("Invalid bind address");

    let shared_http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("Failed to initialize HTTP client");

    let db_shutdown = db.clone();
    let state = AppState {
        cfg: cfg_arc,
        db,
        storage,
        photos,
        media: media_mgr,
        jobs: jobs_mgr,
        vault: vault_mgr,
        upload: upload_mgr,
        backup: backup_mgr,
        webdav: webdav_handler,
        oauth: oauth_mgr,
        post_tx,
        cctv,
        apps,
        sync,
        login_limiter: limiter,
        share_limiter: Arc::new(SlidingRateLimiter::new(10, 60)),
        totp_limiter: Arc::new(SlidingRateLimiter::new(10, 60)),
        overview_cache: TtlCache::new(3, 8),
        zip_tokens: TtlCache::new(300, 32),
        http_client: shared_http,
    };

    // Hourly OAuth/OIDC expired code & revoked token cleanup
    {
        let oauth_gc = state.oauth.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                oauth_gc.gc_expired();
            }
        });
    }

    // Automatic incremental filesystem auto-indexer (15s after boot + every 180s, thermal-guarded, zero-I/O skip for unchanged files)
    {
        let st_idx = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(15)).await;
            loop {
                let (safe, _, _) = st_idx.jobs.thermal_check();
                if safe && !st_idx.storage.is_scanning() {
                    let st_run = st_idx.clone();
                    if let Ok((s, indexed)) = tokio::task::spawn_blocking(move || {
                        let s = st_run.storage.scan_existing_files();
                        let changed = s["added"].as_i64().unwrap_or(0) > 0
                            || s["updated"].as_i64().unwrap_or(0) > 0
                            || s["dirs_added"].as_i64().unwrap_or(0) > 0;
                        let idx = if changed {
                            st_run.photos.sync_all_media(false)["indexed"].as_i64().unwrap_or(0)
                        } else {
                            0
                        };
                        (s, idx)
                    }).await {
                        let added = s["added"].as_i64().unwrap_or(0);
                        let updated = s["updated"].as_i64().unwrap_or(0);
                        let dirs_added = s["dirs_added"].as_i64().unwrap_or(0);
                        if added > 0 || updated > 0 || dirs_added > 0 {
                            st_idx.overview_cache.clear();
                            let payload = json!({
                                "auto": true,
                                "added": added,
                                "updated": updated,
                                "dirs_added": dirs_added,
                                "skipped": s["skipped"],
                                "duration_ms": s["duration_ms"],
                                "indexed": indexed,
                            });
                            tracing::info!(added, updated, dirs_added, ms = s["duration_ms"].as_u64().unwrap_or(0), "Auto-index found changes");
                            st_idx.sync.publish("storage_scanned", "storage", payload, "system", None, None, true);
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(180)).await;
            }
        });
    }

    // Compress JSON/HTML/CSS/JS/VTT only; skip binary media & SSE streams for zero latency overhead
    let compress_pred = SizeAbove::new(512)
        .and(NotForContentType::IMAGES)
        .and(NotForContentType::const_new("video/"))
        .and(NotForContentType::const_new("audio/"))
        .and(NotForContentType::const_new("text/event-stream"))
        .and(NotForContentType::const_new("application/octet-stream"))
        .and(NotForContentType::const_new("application/zip"))
        .and(NotForContentType::const_new("multipart/x-mixed-replace"));

    let router = Router::new()
        .route("/", get(serve_index))
        .route("/static/*path", get(serve_static))
        .route("/api/health", get(health))
        .route("/api/system/health-detail", get(system_health_detail))
        .route("/api/auth/setup", post(setup_admin))
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/me", get(me))
        .route("/.well-known/openid-configuration", get(oauth_discovery).options(oauth_cors_preflight))
        .route("/oauth/jwks", get(oauth_jwks).options(oauth_cors_preflight))
        .route("/oauth/health", get(oauth_health).options(oauth_cors_preflight))
        .route("/oauth/authorize", get(oauth_authorize_get).post(oauth_authorize_post))
        .route("/oauth/token", post(oauth_token).options(oauth_cors_preflight))
        .route("/oauth/userinfo", get(oauth_userinfo).post(oauth_userinfo).options(oauth_cors_preflight))
        .route("/oauth/revoke", post(oauth_revoke).options(oauth_cors_preflight))
        .route("/oauth/introspect", post(oauth_introspect))
        .route("/api/auth/connected-apps", get(auth_connected_apps))
        .route("/api/auth/connected-apps/:client_id", delete(auth_revoke_connected_app))
        .route("/api/admin/oauth/clients", get(admin_oauth_list).post(admin_oauth_create))
        .route("/api/admin/oauth/clients/:client_id", put(admin_oauth_update).delete(admin_oauth_delete))
        .route("/api/admin/oauth/clients/:client_id/rotate-secret", post(admin_oauth_rotate_secret))
        .route("/api/sync/stream", get(sync_stream))
        .route("/api/sync/state", get(sync_state))
        .route("/api/sync/changes", get(sync_changes))
        .route("/api/sync/preferences", put(sync_update_prefs))
        .route("/api/sync/devices", get(sync_list_devices))
        .route("/api/sync/devices/ping", post(sync_ping_device))
        .route("/api/sync/devices/:device_id/rename", post(sync_rename_device))
        .route("/api/sync/devices/:device_id", delete(sync_revoke_device))
        .route("/api/sync/events", delete(clear_sync_events))
        .route("/api/overview", get(overview))
        .route("/api/storage/volumes", get(list_volumes))
        .route("/api/storage/scan", post(scan_storage))
        .route("/api/storage/integrity-scan", post(start_integrity_scan))
        .route("/api/files", get(list_files))
        .route("/api/files/search", get(fts_search))
        .route("/api/files/recent", get(recent_files))
        .route("/api/files/duplicates", get(duplicate_files))
        .route("/api/files/batch", post(files_batch))
        .route("/api/files/download-zip", post(files_download_zip))
        .route("/api/files/download-zip/:token", get(files_download_zip_token))
        .route("/dav", any(dav_root).layer(DefaultBodyLimit::disable()))
        .route("/dav/", any(dav_root).layer(DefaultBodyLimit::disable()))
        .route("/dav/*path", any(dav_path).layer(DefaultBodyLimit::disable()))
        .route("/api/auth/sessions", get(auth_sessions_list))
        .route("/api/auth/sessions/:prefix", delete(auth_sessions_revoke))
        .route("/api/auth/app-passwords", get(app_passwords_list).post(app_passwords_create))
        .route("/api/auth/app-passwords/:id", delete(app_passwords_delete))
        .route("/api/auth/totp/status", get(totp_status))
        .route("/api/auth/totp/setup", post(totp_setup))
        .route("/api/auth/totp/enable", post(totp_enable))
        .route("/api/auth/totp/disable", post(totp_disable))
        .route("/api/auth/quota", get(auth_my_quota))
        .route("/api/admin/quotas", get(admin_quotas_list))
        .route("/api/admin/users/:user_id/quota", put(admin_set_quota))
        .route("/api/admin/backups", get(admin_backups_list).post(admin_backups_create))
        .route("/api/admin/backups/:name/download", get(admin_backups_download))
        .route("/api/admin/backups/:name", delete(admin_backups_delete))
        .route("/api/automations", get(automations_list).post(automations_create))
        .route("/api/automations/:id/toggle", post(automations_toggle))
        .route("/api/automations/:id", delete(automations_delete))
        .route("/api/photos/organize-by-date", post(photos_organize))
        .route("/api/photos/similar", get(photos_similar))
        .route("/api/media/playlists", get(playlists_list).post(playlists_create))
        .route("/api/media/playlists/:playlist_id", delete(playlists_delete))
        .route("/api/media/playlists/:playlist_id/items", post(playlists_add_item))
        .route("/api/media/playlists/:playlist_id/items/:media_id", delete(playlists_remove_item))
        .route("/api/media/:media_id/meta", put(media_update_meta))
        .route("/api/media/:media_id/poster", post(media_upload_poster))
        .route("/api/media/:media_id/subtitles", post(media_upload_subtitle))
        .route("/api/files/trash", delete(empty_trash))
        .route("/api/files/mkdir", post(make_dir))
        .route("/api/files/mkdir-batch", post(make_dirs_batch).layer(DefaultBodyLimit::max(4 * 1024 * 1024)))
        .route("/api/files/check-existing", post(check_existing_files).layer(DefaultBodyLimit::max(16 * 1024 * 1024)))
        .route("/api/files/upload", post(upload_file))
        .route("/api/files/upload/init", post(upload_init))
        .route("/api/files/upload/:upload_id/chunk", post(upload_chunk))
        .route("/api/files/upload/:upload_id/complete", post(upload_complete))
        .route("/api/v2/uploads/init", post(upload_v2_init))
        .route("/api/v2/uploads/active", get(upload_v2_active))
        .route("/api/v2/uploads/:upload_id", get(upload_v2_status).delete(upload_v2_abort))
        .route(
            "/api/v2/uploads/:upload_id/chunks/:chunk_idx",
            put(upload_v2_chunk).post(upload_v2_chunk).layer(DefaultBodyLimit::disable()),
        )
        .route("/api/v2/uploads/:upload_id/complete", post(upload_v2_complete))
        .route("/api/files/:file_id/meta", get(get_file_meta))
        .route("/api/files/:file_id/content", get(download_or_preview))
        .route("/api/files/:file_id/rename-move", post(rename_move))
        .route("/api/files/:file_id/favorite", post(toggle_favorite))
        .route("/api/files/:file_id/trash", post(trash_file))
        .route("/api/files/:file_id", delete(purge_file))
        .route("/api/files/:file_id/verify", get(verify_file))
        .route("/api/files/:file_id/versions", get(file_versions))
        .route("/api/files/:file_id/versions/:version_id/restore", post(restore_file_version))
        .route("/api/files/:file_id/versions/:version_id", delete(delete_file_version))
        .route("/api/files/:file_id/permissions", get(get_file_permissions).post(grant_file_permission))
        .route("/api/files/:file_id/visibility", put(set_file_visibility))
        .route("/api/files/:file_id/permissions/:user_id", delete(revoke_file_permission))
        .route("/api/shares", post(create_share))
        .route("/api/share/:token", get(redeem_share))
        .route("/api/media/home", get(media_home))
        .route("/api/media/capabilities", get(media_capabilities))
        .route("/api/media/scan", post(media_scan))
        .route("/api/media/cast-stream/:token", get(media_cast_stream))
        .route("/api/media/:media_id", get(media_detail))
        .route("/api/media/:media_id/poster", get(media_poster))
        .route("/api/media/:media_id/backdrop", get(media_backdrop))
        .route("/api/media/:media_id/trailer", get(media_trailer))
        .route("/api/media/:media_id/stream", get(media_stream))
        .route("/api/media/:media_id/subtitles/:sub_id", get(media_subtitle))
        .route("/api/media/:media_id/progress", put(media_progress))
        .route("/api/media/:media_id/watchlist", post(media_watchlist))
        .route("/api/media/:media_id/rating", post(media_rating))
        .route("/api/media/:media_id/markers", put(media_update_markers))
        .route("/api/media/:media_id/diagnostics", get(media_diagnostics))
        .route("/api/media/:media_id/hls/prepare", post(media_hls_prepare))
        .route("/api/media/:media_id/hls/:filename", get(media_hls_file))
        .route("/api/media/:media_id/tmdb", post(media_tmdb_enrich))
        .route("/api/media/:media_id/cast-url", post(media_cast_url))
        .route("/api/auth/parental", put(auth_set_parental))
        .route("/api/cast/devices", get(cast_list).post(cast_add))
        .route("/api/cast/discover", post(cast_discover))
        .route("/api/cast/devices/:id", delete(cast_delete))
        .route("/api/whatsapp/local-status", get(wa_local_status))
        .route("/api/whatsapp/items", get(wa_list_items))
        .route("/api/whatsapp/upload", post(wa_upload).layer(DefaultBodyLimit::disable()))
        .route("/api/whatsapp/items/:id/verify", post(wa_verify))
        .route("/api/whatsapp/items/:id/decrypt-preview", post(wa_decrypt_preview))
        .route("/api/whatsapp/items/:id/download-encrypted", get(wa_download_encrypted))
        .route("/api/whatsapp/items/:id", delete(wa_delete))
        .route("/api/jobs", get(list_jobs))
        .route("/api/jobs/:id/cancel", post(cancel_job))
        .route("/api/settings/tmdb", get(get_tmdb_setting).put(set_tmdb_setting))
        .route("/api/photos/timeline", get(photos_timeline))
        .route("/api/photos/check-hashes", post(photo_check_hashes))
        .route("/api/photos/albums", get(list_albums).post(create_album))
        .route("/api/photos/albums/:album_id", delete(delete_album))
        .route("/api/photos/albums/:album_id/items", post(add_album_item))
        .route("/api/photos/albums/:album_id/items/:file_id", delete(remove_album_item))
        .route("/api/photos/:file_id/thumb", get(photo_thumb))
        .route("/api/cctv/cameras", get(list_cameras).post(upsert_camera))
        .route("/api/cctv/:cam_id", delete(delete_camera))
        .route("/api/cctv/:cam_id/credentials", post(set_cam_creds))
        .route("/api/cctv/:cam_id/retention", post(set_cam_retention))
        .route("/api/cctv/:cam_id/delivery", post(cam_set_delivery))
        .route("/api/cctv/:cam_id/ingest-token", post(cam_issue_ingest_token))
        .route("/api/cctv/:cam_id/ingest", post(cam_ingest_recording)
            .layer(DefaultBodyLimit::max(512 * 1024 * 1024)))
        .route("/api/cctv/:cam_id/record/start", post(cam_record_start))
        .route("/api/cctv/:cam_id/record/stop", post(cam_record_stop))
        .route("/api/cctv/:cam_id/status", get(cam_status))
        .route("/api/cctv/:cam_id/control", post(control_cam))
        .route("/api/cctv/:cam_id/snapshot", get(cam_snapshot))
        .route("/api/cctv/:cam_id/stream", get(cam_stream))
        .route("/api/cctv/:cam_id/webrtc/offer", post(cam_webrtc_offer))
        .route("/api/cctv/:cam_id/webrtc/ice", post(cam_webrtc_ice))
        .route("/api/cctv/:cam_id/webrtc/session", delete(cam_webrtc_close))
        .route("/api/cctv/:cam_id/talk", get(cam_talk_ws))
        .route("/api/cctv/:cam_id/pair/create", post(cam_pair_create))
        .route("/api/cctv/:cam_id/events", get(cam_events).delete(delete_cam_events_all))
        .route("/api/cctv/:cam_id/events/batch-delete", post(batch_delete_cam_events))
        .route("/api/cctv/:cam_id/events/snapshot", get(cam_event_snapshot))
        .route("/api/cctv/:cam_id/remote-recordings", get(cam_remote_recordings).delete(cam_remote_recording_delete))
        .route("/api/cctv/:cam_id/remote-recordings/batch-delete", post(batch_delete_remote_recordings))
        .route("/api/cctv/:cam_id/remote-recordings/download", get(cam_remote_recording_download))
        .route("/api/cctv/:cam_id/sync", post(sync_cam_recordings))
        .route("/api/cctv/:cam_id/lifecycle/run", post(run_cam_lifecycle))
        .route("/api/cctv/:cam_id/recordings", get(list_cam_recordings))
        .route("/api/cctv/:cam_id/recordings/batch-delete", post(batch_delete_cam_recordings))
        .route("/api/cctv/:cam_id/recordings/:rec_id/play", get(play_cam_recording))
        .route("/api/cctv/:cam_id/recordings/:rec_id", delete(delete_cam_recording))
        .route("/api/apps", get(list_hosted_apps).post(register_hosted_app))
        .route("/api/apps/:app_id/health", get(health_hosted_app))
        .route("/api/apps/:app_id/logs", get(logs_hosted_app))
        .route("/api/apps/:app_id/env", put(env_hosted_app))
        .route("/api/apps/:app_id", delete(delete_hosted_app))
        .route("/api/apps/:app_id/:action", post(action_hosted_app))
        .route("/api/finance/v1/*path", get(proxy_finance).post(proxy_finance)
            .layer(DefaultBodyLimit::max(16 * 1024 * 1024)))
        .route("/hosted/:app_id/", get(proxy_hosted_app_root).post(proxy_hosted_app_root).put(proxy_hosted_app_root).delete(proxy_hosted_app_root))
        .route("/hosted/:app_id/*subpath", get(proxy_hosted_app).post(proxy_hosted_app).put(proxy_hosted_app).delete(proxy_hosted_app))
        .route("/api/admin/users", get(list_users).post(create_user))
        .route("/api/admin/users/:user_id", delete(delete_user))
        .route("/api/admin/audit-logs", get(audit_logs).delete(clear_audit_logs))
        .route("/api/admin/security-summary", get(security_summary))
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
        .layer(CompressionLayer::new().compress_when(compress_pred))
        .layer(middleware::from_fn_with_state(state.cfg.clone(), security_headers_mw))
        .with_state(state);

    tracing::info!(%addr, "Alpha Cloud (Rust v7.0) listening");
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4().expect("Failed creating IPv4 socket")
    } else {
        tokio::net::TcpSocket::new_v6().expect("Failed creating IPv6 socket")
    };
    let _ = socket.set_reuseaddr(true);
    let _ = socket.set_nodelay(true);
    socket.bind(addr).expect("Failed to bind port");
    let listener = socket.listen(1024).expect("Failed to listen");
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let mut serve_shutdown = shutdown_rx.clone();
    let db_shutdown = db_shutdown;
    tokio::spawn(async move {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        #[cfg(unix)]
        let terminate = async {
            if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                sig.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();
        tokio::select! {
            _ = ctrl_c => {},
            _ = terminate => {},
        }
        tracing::info!("Shutdown signal received — checkpointing SQLite WAL");
        db_shutdown.checkpoint_wal();
        let _ = shutdown_tx.send(true);
    });

    let serve_fut = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async move {
            let _ = serve_shutdown.changed().await;
        });

    tokio::select! {
        res = serve_fut => {
            if let Err(err) = res {
                tracing::error!(%err, "Server error");
            }
        }
        _ = async move {
            let _ = shutdown_rx.changed().await;
            // Force-exit after 3s so long-lived SSE streams can never leave a zombie process behind.
            tokio::time::sleep(Duration::from_secs(3)).await;
        } => {
            tracing::warn!("Graceful shutdown timed out after 3s (active streams); exiting");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_headers_honor_cloudflare_only_from_trusted_peer() {
        let trusted = vec!["127.0.0.1".to_string(), "::1".to_string()];
        let local_peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let remote_peer: SocketAddr = "203.0.113.10:50000".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", HeaderValue::from_static("198.51.100.7"));
        headers.insert("x-forwarded-for", HeaderValue::from_static("192.0.2.5, 10.0.0.1"));
        headers.insert("cf-visitor", HeaderValue::from_static(r#"{"scheme":"https"}"#));

        assert_eq!(client_ip_trusted(&headers, Some(local_peer), &trusted), "198.51.100.7");
        assert!(is_https_req(&headers, Some(local_peer), &trusted));

        // Untrusted peers cannot spoof client IP or HTTPS scheme
        assert_eq!(client_ip_trusted(&headers, Some(remote_peer), &trusted), "203.0.113.10");
        assert!(!is_https_req(&headers, Some(remote_peer), &trusted));

        // Invalid cf-connecting-ip falls back to x-forwarded-for
        headers.insert("cf-connecting-ip", HeaderValue::from_static("not-an-ip"));
        assert_eq!(client_ip_trusted(&headers, Some(local_peer), &trusted), "192.0.2.5");
    }
}
