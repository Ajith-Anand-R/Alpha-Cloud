use parking_lot::{Mutex, MutexGuard};
use rusqlite::{params, Connection};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

const SCHEMA_SQL: &str = r#"
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;
PRAGMA cache_size=-8000;
PRAGMA temp_store=MEMORY;
PRAGMA mmap_size=67108864;
PRAGMA journal_size_limit=33554432;
PRAGMA wal_autocheckpoint=1000;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    disabled INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    last_login_at INTEGER
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    ip TEXT,
    user_agent TEXT
);

CREATE TABLE IF NOT EXISTS storage_volumes (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    path TEXT NOT NULL,
    fs_type TEXT NOT NULL DEFAULT 'unknown',
    role TEXT NOT NULL DEFAULT 'general',
    priority INTEGER NOT NULL DEFAULT 10,
    min_free_mb INTEGER NOT NULL DEFAULT 512,
    max_file_size INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    online INTEGER NOT NULL DEFAULT 0,
    writable INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    free_bytes INTEGER NOT NULL DEFAULT 0,
    last_seen_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY,
    virtual_path TEXT NOT NULL UNIQUE,
    parent_path TEXT NOT NULL,
    name TEXT NOT NULL,
    is_dir INTEGER NOT NULL DEFAULT 0,
    volume_id TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    sha256 TEXT,
    is_favorite INTEGER NOT NULL DEFAULT 0,
    is_trashed INTEGER NOT NULL DEFAULT 0,
    trashed_at INTEGER,
    replicated_to TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_files_parent ON files(parent_path, is_trashed);
CREATE INDEX IF NOT EXISTS idx_files_sha256 ON files(sha256);
CREATE INDEX IF NOT EXISTS idx_files_updated ON files(updated_at DESC);

CREATE TABLE IF NOT EXISTS upload_sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    virtual_path TEXT NOT NULL,
    volume_id TEXT NOT NULL,
    total_size INTEGER NOT NULL,
    chunk_size INTEGER NOT NULL,
    received_bytes INTEGER NOT NULL DEFAULT 0,
    temp_path TEXT NOT NULL,
    expected_sha256 TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS photos (
    file_id TEXT PRIMARY KEY REFERENCES files(id) ON DELETE CASCADE,
    taken_at INTEGER NOT NULL,
    camera_make TEXT,
    camera_model TEXT,
    width INTEGER,
    height INTEGER,
    thumb_path TEXT,
    lat REAL,
    lon REAL
);

CREATE INDEX IF NOT EXISTS idx_photos_taken ON photos(taken_at DESC);

CREATE TABLE IF NOT EXISTS albums (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS album_items (
    album_id TEXT NOT NULL REFERENCES albums(id) ON DELETE CASCADE,
    file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    added_at INTEGER NOT NULL,
    PRIMARY KEY (album_id, file_id)
);

CREATE TABLE IF NOT EXISTS share_links (
    token TEXT PRIMARY KEY,
    file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    created_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    max_downloads INTEGER NOT NULL DEFAULT 0,
    download_count INTEGER NOT NULL DEFAULT 0,
    password_hash TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS apps (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    runtime TEXT NOT NULL,
    command TEXT NOT NULL,
    cwd TEXT NOT NULL,
    port INTEGER NOT NULL,
    autostart INTEGER NOT NULL DEFAULT 0,
    max_mem_mb INTEGER NOT NULL DEFAULT 256,
    health_path TEXT NOT NULL DEFAULT '/',
    env_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'stopped',
    pid INTEGER,
    last_started_at INTEGER,
    restart_count INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS cctv_cameras (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    base_url TEXT NOT NULL,
    rtsp_url TEXT,
    username TEXT NOT NULL,
    password_enc TEXT,
    retention_days INTEGER NOT NULL DEFAULT 7,
    auto_delete_expired INTEGER NOT NULL DEFAULT 0,
    last_status_json TEXT,
    last_seen_at INTEGER,
    online INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS cctv_recordings (
    id TEXT PRIMARY KEY,
    camera_id TEXT NOT NULL REFERENCES cctv_cameras(id) ON DELETE CASCADE,
    remote_filename TEXT NOT NULL,
    local_file_id TEXT REFERENCES files(id) ON DELETE SET NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    recorded_at INTEGER NOT NULL,
    synced_at INTEGER NOT NULL,
    UNIQUE(camera_id, remote_filename)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    ip TEXT,
    status TEXT NOT NULL,
    detail TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(ts DESC);

CREATE TABLE IF NOT EXISTS sync_devices (
    device_id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_token_hash TEXT,
    device_name TEXT NOT NULL,
    device_type TEXT NOT NULL DEFAULT 'desktop',
    browser TEXT NOT NULL DEFAULT 'Browser',
    os_name TEXT NOT NULL DEFAULT 'Unknown OS',
    ip TEXT,
    last_tab TEXT NOT NULL DEFAULT 'overview',
    sync_cursor INTEGER NOT NULL DEFAULT 0,
    last_seen_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sync_devices_user ON sync_devices(user_id, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS user_preferences (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    prefs_json TEXT NOT NULL DEFAULT '{}',
    version INTEGER NOT NULL DEFAULT 1,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    scope TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'system',
    source_device_id TEXT,
    target_user_id INTEGER,
    payload_json TEXT NOT NULL DEFAULT '{}',
    ts INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sync_events_ts ON sync_events(ts DESC);

-- v4: Per-user file permissions & version history
CREATE TABLE IF NOT EXISTS file_permissions (
    file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    level TEXT NOT NULL CHECK(level IN ('read', 'write', 'admin')),
    granted_at INTEGER NOT NULL,
    PRIMARY KEY (file_id, user_id)
);

CREATE TABLE IF NOT EXISTS file_versions (
    id TEXT PRIMARY KEY,
    file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    version_num INTEGER NOT NULL,
    volume_id TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT,
    created_by INTEGER,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_file_versions_fid ON file_versions(file_id, version_num DESC);

-- v4: Netflix-style Media library
CREATE TABLE IF NOT EXISTS media_items (
    id TEXT PRIMARY KEY,
    file_id TEXT NOT NULL UNIQUE REFERENCES files(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK(kind IN ('movie', 'episode', 'track')),
    title TEXT NOT NULL,
    sort_title TEXT NOT NULL,
    year INTEGER,
    overview TEXT NOT NULL DEFAULT '',
    show_title TEXT,
    season_num INTEGER,
    episode_num INTEGER,
    artist TEXT,
    album TEXT,
    track_num INTEGER,
    duration_s REAL,
    width INTEGER,
    height INTEGER,
    video_codec TEXT,
    audio_codec TEXT,
    container TEXT,
    bitrate_kbps INTEGER,
    direct_play_ok INTEGER NOT NULL DEFAULT 1,
    poster_path TEXT,
    backdrop_path TEXT,
    genres_json TEXT NOT NULL DEFAULT '[]',
    tmdb_id INTEGER,
    added_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_media_kind ON media_items(kind, added_at DESC);
CREATE INDEX IF NOT EXISTS idx_media_show ON media_items(show_title, season_num, episode_num);
CREATE INDEX IF NOT EXISTS idx_media_music ON media_items(artist, album, track_num);

CREATE TABLE IF NOT EXISTS media_subtitles (
    id TEXT PRIMARY KEY,
    media_id TEXT NOT NULL REFERENCES media_items(id) ON DELETE CASCADE,
    lang TEXT NOT NULL DEFAULT 'und',
    label TEXT NOT NULL DEFAULT 'Subtitles',
    source TEXT NOT NULL CHECK(source IN ('sidecar', 'embedded')),
    stream_index INTEGER,
    file_path TEXT,
    format TEXT NOT NULL DEFAULT 'vtt',
    is_default INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_media_subs_mid ON media_subtitles(media_id);

CREATE TABLE IF NOT EXISTS watch_progress (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    media_id TEXT NOT NULL REFERENCES media_items(id) ON DELETE CASCADE,
    position_s REAL NOT NULL DEFAULT 0,
    duration_s REAL NOT NULL DEFAULT 0,
    completed INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, media_id)
);
CREATE INDEX IF NOT EXISTS idx_watch_user ON watch_progress(user_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS watchlist (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    media_id TEXT NOT NULL REFERENCES media_items(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, media_id)
);

-- v4: Encrypted WhatsApp Backup Vault
CREATE TABLE IF NOT EXISTS vault_items (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK(kind IN ('chat_export', 'media_bundle', 'local_db')),
    title TEXT NOT NULL,
    chat_name TEXT,
    source_filename TEXT NOT NULL,
    original_size INTEGER NOT NULL DEFAULT 0,
    encrypted_size INTEGER NOT NULL DEFAULT 0,
    salt_b64 TEXT NOT NULL,
    nonce_prefix_b64 TEXT NOT NULL,
    chunk_size INTEGER NOT NULL DEFAULT 4194304,
    sha256_plain TEXT,
    sha256_enc TEXT,
    message_count INTEGER NOT NULL DEFAULT 0,
    date_range TEXT,
    volume_id TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vault_user ON vault_items(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS vault_integrity_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vault_item_id TEXT NOT NULL REFERENCES vault_items(id) ON DELETE CASCADE,
    checked_at INTEGER NOT NULL,
    ok INTEGER NOT NULL,
    detail TEXT
);

-- v4: Background jobs & thermal tracking
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'done', 'failed', 'paused_thermal', 'cancelled')),
    progress_pct INTEGER NOT NULL DEFAULT 0,
    target_id TEXT,
    message TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status, created_at DESC);

-- v4: Chromecast / Cast devices
CREATE TABLE IF NOT EXISTS cast_devices (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    ip TEXT NOT NULL UNIQUE,
    port INTEGER NOT NULL DEFAULT 8009,
    model TEXT,
    last_seen_at INTEGER NOT NULL,
    manual INTEGER NOT NULL DEFAULT 0
);

-- v4: App-level settings (e.g. optional TMDB API key)
CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

-- v4: Sub-millisecond FTS5 search index (Drive names + Media metadata; never decrypted vault content!)
CREATE VIRTUAL TABLE IF NOT EXISTS search_fts USING fts5(
    entity_type UNINDEXED,
    entity_id UNINDEXED,
    title,
    subtitle,
    tokenize='unicode61'
);

CREATE TABLE IF NOT EXISTS upload_chunks (
    upload_id TEXT NOT NULL REFERENCES upload_sessions(id) ON DELETE CASCADE,
    chunk_index INTEGER NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (upload_id, chunk_index)
);

CREATE TABLE IF NOT EXISTS playlists (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS playlist_items (
    playlist_id TEXT NOT NULL REFERENCES playlists(id) ON DELETE CASCADE,
    media_id TEXT NOT NULL REFERENCES media_items(id) ON DELETE CASCADE,
    position INTEGER NOT NULL DEFAULT 0,
    added_at INTEGER NOT NULL,
    PRIMARY KEY (playlist_id, media_id)
);

-- v7: Per-device WebDAV App Passwords (allows WebDAV alongside TOTP 2FA)
CREATE TABLE IF NOT EXISTS app_passwords (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT 'webdav',
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_app_passwords_user ON app_passwords(user_id);

-- v7: Lightweight automation rules (scrub, backup, low-space check)
CREATE TABLE IF NOT EXISTS automation_rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('integrity_scrub', 'backup_snapshot', 'low_space_check', 'upload_gc', 'photo_organize')),
    interval_hours INTEGER NOT NULL DEFAULT 24,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at INTEGER,
    last_status TEXT,
    created_at INTEGER NOT NULL
);

-- v8: Sign in with Alpha Cloud (OAuth 2.0 + OpenID Connect Identity Provider)
CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    client_type TEXT NOT NULL DEFAULT 'public' CHECK(client_type IN ('public', 'confidential')),
    client_secret_hash TEXT,
    redirect_uris_json TEXT NOT NULL,
    allowed_origins_json TEXT NOT NULL DEFAULT '[]',
    scopes TEXT NOT NULL DEFAULT 'openid profile role',
    trusted INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
);

CREATE TABLE IF NOT EXISTS oauth_auth_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    nonce TEXT,
    code_challenge TEXT,
    code_challenge_method TEXT,
    auth_time INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_oauth_codes_exp ON oauth_auth_codes(expires_at);

CREATE TABLE IF NOT EXISTS oauth_tokens (
    id TEXT PRIMARY KEY,
    access_token_hash TEXT NOT NULL UNIQUE,
    refresh_token_hash TEXT UNIQUE,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scope TEXT NOT NULL,
    access_expires_at INTEGER NOT NULL,
    refresh_expires_at INTEGER,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_user ON oauth_tokens(user_id, client_id, revoked);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_exp ON oauth_tokens(access_expires_at);

CREATE TABLE IF NOT EXISTS oauth_consents (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    scope TEXT NOT NULL,
    approved_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, client_id)
);
"#;

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
    read_conn: Arc<Mutex<Connection>>,
}

impl Database {
    pub fn open(db_path: &Path) -> Result<Self, String> {
        let conn = Connection::open(db_path)
            .map_err(|e| format!("Failed opening SQLite {}: {e}", db_path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(15))
            .map_err(|e| format!("busy_timeout error: {e}"))?;
        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| format!("Schema init error: {e}"))?;
        run_migrations(&conn);
        let read_conn = Connection::open_with_flags(
            db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap_or_else(|_| Connection::open(db_path).expect("fallback reader"));
        let _ = read_conn.busy_timeout(std::time::Duration::from_secs(5));
        let _ = read_conn.execute_batch("PRAGMA query_only=ON; PRAGMA cache_size=-4000; PRAGMA temp_store=MEMORY; PRAGMA mmap_size=67108864;");
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            read_conn: Arc::new(Mutex::new(read_conn)),
        })
    }

    /// Separate read-only SQLite connection so reads don't block behind heavy write transactions.
    pub fn read(&self) -> MutexGuard<'_, Connection> {
        self.read_conn.lock()
    }

    /// Checkpoint WAL cleanly on graceful shutdown.
    pub fn checkpoint_wal(&self) {
        let _ = self.conn.lock().execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    }

    pub fn get_setting(&self, key: &str) -> Option<String> {
        self.conn
            .lock()
            .query_row("SELECT value FROM app_settings WHERE key = ?", params![key], |r| r.get(0))
            .ok()
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), String> {
        self.conn
            .lock()
            .execute(
                "INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, ?) \
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                params![key, value, now_ts()],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock()
    }

    pub fn audit(
        &self,
        actor: &str,
        action: &str,
        status: &str,
        target: Option<&str>,
        ip: Option<&str>,
        detail: Option<&str>,
    ) {
        let conn = self.conn.lock();
        let _ = conn.execute(
            "INSERT INTO audit_logs (ts, actor, action, target, ip, status, detail) VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![now_ts(), actor, action, target, ip, status, detail],
        );
    }
}

fn has_column(conn: &Connection, table: &str, col: &str) -> bool {
    let mut stmt = match conn.prepare(&format!("PRAGMA table_info({table})")) {
        Ok(s) => s,
        Err(_) => return false,
    };
    stmt.query_map([], |r| r.get::<_, String>(1))
        .map(|it| it.filter_map(Result::ok).any(|c| c == col))
        .unwrap_or(false)
}

fn run_migrations(conn: &Connection) {
    // Existing files remain 'shared' so Alpha and Ajith keep seamless access
    if !has_column(conn, "files", "owner_id") {
        let _ = conn.execute("ALTER TABLE files ADD COLUMN owner_id INTEGER", []);
    }
    if !has_column(conn, "files", "visibility") {
        let _ = conn.execute("ALTER TABLE files ADD COLUMN visibility TEXT NOT NULL DEFAULT 'shared'", []);
    }
    if !has_column(conn, "files", "version_num") {
        let _ = conn.execute("ALTER TABLE files ADD COLUMN version_num INTEGER NOT NULL DEFAULT 1", []);
    }
    // Backfill owner_id to first admin if null
    let first_admin: Option<i64> = conn
        .query_row("SELECT id FROM users WHERE role = 'admin' ORDER BY id ASC LIMIT 1", [], |r| r.get(0))
        .ok();
    if let Some(aid) = first_admin {
        let _ = conn.execute("UPDATE files SET owner_id = ? WHERE owner_id IS NULL", params![aid]);
    }
    // Populate FTS5 index once if empty while files exist
    let fts_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM search_fts", [], |r| r.get(0)).unwrap_or(0);
    let file_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM files WHERE is_trashed = 0", [], |r| r.get(0)).unwrap_or(0);
    if fts_cnt == 0 && file_cnt > 0 {
        let _ = conn.execute(
            "INSERT INTO search_fts (entity_type, entity_id, title, subtitle) \
             SELECT 'file', id, name, virtual_path FROM files WHERE is_trashed = 0",
            [],
        );
    }

    // v5 Turbo Upload Engine columns on upload_sessions
    for (col, ddl) in [
        ("owner_id", "ALTER TABLE upload_sessions ADD COLUMN owner_id INTEGER"),
        ("visibility", "ALTER TABLE upload_sessions ADD COLUMN visibility TEXT NOT NULL DEFAULT 'shared'"),
        ("fingerprint", "ALTER TABLE upload_sessions ADD COLUMN fingerprint TEXT"),
        ("total_chunks", "ALTER TABLE upload_sessions ADD COLUMN total_chunks INTEGER NOT NULL DEFAULT 1"),
        ("state", "ALTER TABLE upload_sessions ADD COLUMN state TEXT NOT NULL DEFAULT 'uploading'"),
        ("target_kind", "ALTER TABLE upload_sessions ADD COLUMN target_kind TEXT NOT NULL DEFAULT 'drive'"),
        ("target_meta_json", "ALTER TABLE upload_sessions ADD COLUMN target_meta_json TEXT NOT NULL DEFAULT '{}'"),
        ("updated_at", "ALTER TABLE upload_sessions ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0"),
        ("final_volume_id", "ALTER TABLE upload_sessions ADD COLUMN final_volume_id TEXT"),
    ] {
        if !has_column(conn, "upload_sessions", col) {
            let _ = conn.execute(ddl, []);
        }
    }
    // v6: Per-user quotas & TOTP 2FA columns
    for (col, ddl) in [
        ("quota_bytes", "ALTER TABLE users ADD COLUMN quota_bytes INTEGER NOT NULL DEFAULT 0"),
        ("totp_secret", "ALTER TABLE users ADD COLUMN totp_secret TEXT"),
        ("totp_enabled", "ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0"),
        ("last_totp_step", "ALTER TABLE users ADD COLUMN last_totp_step INTEGER"),
    ] {
        if !has_column(conn, "users", col) {
            let _ = conn.execute(ddl, []);
        }
    }
    // v7: BLAKE3 integrity hash, Zstandard version flag, perceptual photo hash
    if !has_column(conn, "files", "blake3") {
        let _ = conn.execute("ALTER TABLE files ADD COLUMN blake3 TEXT", []);
    }
    if !has_column(conn, "file_versions", "compressed") {
        let _ = conn.execute("ALTER TABLE file_versions ADD COLUMN compressed INTEGER NOT NULL DEFAULT 0", []);
    }
    if !has_column(conn, "photos", "phash") {
        let _ = conn.execute("ALTER TABLE photos ADD COLUMN phash TEXT", []);
    }
    let _ = conn.execute("CREATE INDEX IF NOT EXISTS idx_files_blake3 ON files(blake3)", []);
    let _ = conn.execute("CREATE INDEX IF NOT EXISTS idx_files_parent_name ON files(parent_path, name, is_trashed)", []);
    let _ = conn.execute("CREATE INDEX IF NOT EXISTS idx_files_vpath_diff ON files(virtual_path, is_dir, is_trashed, size_bytes, updated_at)", []);
    let _ = conn.execute("CREATE INDEX IF NOT EXISTS idx_photos_phash ON photos(phash)", []);
    let _ = conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_upload_sessions_fp ON upload_sessions(user_id, fingerprint, state)",
        [],
    );
    let _ = conn.execute("UPDATE upload_sessions SET owner_id = user_id WHERE owner_id IS NULL", []);

    // v8: Flagship Cinema & Media metadata, audio tracks, chapters, HDR, markers, ratings & parental ceiling
    for (col, ddl) in [
        ("category", "ALTER TABLE media_items ADD COLUMN category TEXT NOT NULL DEFAULT 'general'"),
        ("content_rating", "ALTER TABLE media_items ADD COLUMN content_rating TEXT NOT NULL DEFAULT ''"),
        ("hdr_format", "ALTER TABLE media_items ADD COLUMN hdr_format TEXT"),
        ("audio_tracks_json", "ALTER TABLE media_items ADD COLUMN audio_tracks_json TEXT NOT NULL DEFAULT '[]'"),
        ("chapters_json", "ALTER TABLE media_items ADD COLUMN chapters_json TEXT NOT NULL DEFAULT '[]'"),
        ("trailer_rel_path", "ALTER TABLE media_items ADD COLUMN trailer_rel_path TEXT"),
        ("intro_start_s", "ALTER TABLE media_items ADD COLUMN intro_start_s REAL"),
        ("intro_end_s", "ALTER TABLE media_items ADD COLUMN intro_end_s REAL"),
        ("credits_start_s", "ALTER TABLE media_items ADD COLUMN credits_start_s REAL"),
        ("play_count", "ALTER TABLE media_items ADD COLUMN play_count INTEGER NOT NULL DEFAULT 0"),
        ("last_played_at", "ALTER TABLE media_items ADD COLUMN last_played_at INTEGER"),
    ] {
        if !has_column(conn, "media_items", col) {
            let _ = conn.execute(ddl, []);
        }
    }
    if !has_column(conn, "users", "max_content_rating") {
        let _ = conn.execute("ALTER TABLE users ADD COLUMN max_content_rating TEXT NOT NULL DEFAULT ''", []);
    }
    let _ = conn.execute(
        "CREATE TABLE IF NOT EXISTS media_ratings (
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            media_id TEXT NOT NULL REFERENCES media_items(id) ON DELETE CASCADE,
            rating INTEGER NOT NULL CHECK(rating >= 1 AND rating <= 5),
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (user_id, media_id)
        )",
        [],
    );
    let _ = conn.execute("CREATE INDEX IF NOT EXISTS idx_media_category ON media_items(category, added_at DESC)", []);
    let _ = conn.execute("CREATE INDEX IF NOT EXISTS idx_media_trending ON media_items(play_count DESC, last_played_at DESC)", []);

    // CCTV v2 migrations: DB-managed cameras, scoped ingest tokens, delivery mode, MP4 validation
    for (col, ddl) in [
        ("ingest_token_hash", "ALTER TABLE cctv_cameras ADD COLUMN ingest_token_hash TEXT"),
        ("delivery_mode", "ALTER TABLE cctv_cameras ADD COLUMN delivery_mode TEXT NOT NULL DEFAULT 'save_and_upload'"),
        ("enabled", "ALTER TABLE cctv_cameras ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1"),
        ("compress_after_days", "ALTER TABLE cctv_cameras ADD COLUMN compress_after_days INTEGER NOT NULL DEFAULT 7"),
        ("archive_after_days", "ALTER TABLE cctv_cameras ADD COLUMN archive_after_days INTEGER NOT NULL DEFAULT 30"),
        ("auto_delete_days", "ALTER TABLE cctv_cameras ADD COLUMN auto_delete_days INTEGER NOT NULL DEFAULT 180"),
        ("auto_compress_enabled", "ALTER TABLE cctv_cameras ADD COLUMN auto_compress_enabled INTEGER NOT NULL DEFAULT 1"),
        ("auto_archive_enabled", "ALTER TABLE cctv_cameras ADD COLUMN auto_archive_enabled INTEGER NOT NULL DEFAULT 1"),
    ] {
        if !has_column(conn, "cctv_cameras", col) {
            let _ = conn.execute(ddl, []);
        }
    }
    for (col, ddl) in [
        ("source_kind", "ALTER TABLE cctv_recordings ADD COLUMN source_kind TEXT NOT NULL DEFAULT 'pull'"),
        ("codec_info", "ALTER TABLE cctv_recordings ADD COLUMN codec_info TEXT"),
        ("valid_video", "ALTER TABLE cctv_recordings ADD COLUMN valid_video INTEGER NOT NULL DEFAULT 1"),
        ("last_viewed_at", "ALTER TABLE cctv_recordings ADD COLUMN last_viewed_at INTEGER"),
        ("storage_tier", "ALTER TABLE cctv_recordings ADD COLUMN storage_tier TEXT NOT NULL DEFAULT 'raw'"),
        ("compressed_at", "ALTER TABLE cctv_recordings ADD COLUMN compressed_at INTEGER"),
        ("archive_rel_path", "ALTER TABLE cctv_recordings ADD COLUMN archive_rel_path TEXT"),
        ("archive_volume_id", "ALTER TABLE cctv_recordings ADD COLUMN archive_volume_id TEXT"),
        ("archive_entry", "ALTER TABLE cctv_recordings ADD COLUMN archive_entry TEXT"),
    ] {
        if !has_column(conn, "cctv_recordings", col) {
            let _ = conn.execute(ddl, []);
        }
    }
    // Fix legacy rtsp_url entries missing `/stream` path (e.g. `rtsp://192.168.29.121:8554`)
    let _ = conn.execute(
        "UPDATE cctv_cameras SET rtsp_url = rtsp_url || '/stream' \
         WHERE rtsp_url IS NOT NULL AND rtsp_url LIKE 'rtsp://%' AND rtsp_url NOT LIKE 'rtsp://%/%'",
        [],
    );
    // Backfill default 180-day (6-month) retention policy on cameras still on old 7-day default with auto-delete off
    let _ = conn.execute(
        "UPDATE cctv_cameras SET auto_delete_days = 180 WHERE auto_delete_days IS NULL OR auto_delete_days <= 0",
        [],
    );

    // Persistent device name aliases — survives session expiry and device pruning
    let _ = conn.execute(
        "CREATE TABLE IF NOT EXISTS device_aliases (
            device_id TEXT PRIMARY KEY,
            custom_name TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        )",
        [],
    );
    // Preserve any existing custom names that aren't generic "Browser on OS" defaults
    let _ = conn.execute(
        "INSERT OR IGNORE INTO device_aliases (device_id, custom_name, updated_at)
         SELECT device_id, device_name, last_seen_at FROM sync_devices
         WHERE device_name NOT LIKE '% on %' AND TRIM(device_name) != ''",
        [],
    );
    // Clean up any existing generic "Browser on OS" rows immediately
    let _ = conn.execute(
        "UPDATE sync_devices SET device_name = COALESCE(
            (SELECT custom_name FROM device_aliases WHERE device_aliases.device_id = sync_devices.device_id),
            CASE
                WHEN os_name = 'Windows' THEN 'Windows PC'
                WHEN os_name = 'macOS' THEN 'Mac'
                WHEN os_name = 'Linux' THEN 'Linux PC'
                WHEN os_name = 'ChromeOS' THEN 'Chromebook'
                WHEN os_name = 'iPhone' THEN 'iPhone'
                WHEN os_name = 'iPad' THEN 'iPad'
                WHEN os_name LIKE 'Android%' THEN os_name || ' Phone'
                ELSE 'Device'
            END
        )
        WHERE device_name LIKE '% on %'",
        [],
    );
}
