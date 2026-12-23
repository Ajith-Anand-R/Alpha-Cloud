# Alpha Cloud — Changelog

## v7.0 (2026-12-23) — Principal Architecture, Security & Performance Upgrade
- **Security Hardening**:
  - Eliminated **101 inline `onclick` JS-string XSS vectors** across `app.js` via `escJs()` and rewrote `v6_ui.js` to pure delegated `data-v6` event handlers.
  - Closed multi-user **ACL & quota bypasses** across `upload_file`, `upload_init`, `upload_chunk`, `v2/uploads`, `duplicate_files`, `toggle_favorite`, `empty_trash`, `verify_file`, `create_share`, `files_batch` (`visibility`), `photos/*`, `media/*`, `fts_search` (media), and `wa_upload`.
  - Fixed `storage::scan_existing_files()` so `_vault/`, `_versions/`, `_backups/`, `_replicas/`, `_trash/`, and `.alpha_uploads/` are **never** indexed into shared Drive.
  - Upgraded password hashing to **Argon2id** with transparent on-login upgrade from legacy PBKDF2-SHA256.
  - Encrypted `cctv_cameras.password_enc`, `users.totp_secret` (`acsec1:` XChaCha20-Poly1305), and **daily SQLite backups** (`.db.zst.acbk` = Zstandard level 3 + XChaCha20-Poly1305) at rest.
  - Added **TOTP replay protection** (`last_totp_step`), auth gate on resetting enabled 2FA, **per-device WebDAV App Passwords** (so WebDAV works cleanly alongside 2FA), trusted-proxy-gated `X-Forwarded-For` (`ConnectInfo<SocketAddr>`), rate limiting on password-protected shares & 2FA/WebDAV auth, dynamic `Secure` cookies & HSTS on HTTPS, `Permissions-Policy`, hex validation on session revoke, and ancestor canonicalization in `safe_join_root()`.
- **Performance & Hardware Efficiency (Redmi A3x)**:
  - Replaced hand-rolled `TtlCache` with lock-free bounded **`moka::sync::Cache`**.
  - Added **`blake3`** streaming file integrity hashing (5–10× faster than SHA-256 on Cortex-A55) alongside SHA-256 compatibility.
  - Added **Zstandard** compression for archived text/code/log file versions and SQLite backups.
  - Eliminated **~28,800 microSD writes/day** by caching `probe_writable()` (5-min TTL) and fixed Android FUSE `detect_fs_type()` to inspect `/mnt/media_rw/<UUID>`.
  - Released `db.lock()` before copying/compressing file versions; added separate read-only SQLite connection (`db.read()`).
  - Replaced `ifconfig` subprocess with native `libc::getifaddrs`, cached `termux-battery-status` (30s), added `OnceLock<Regex>` across `media.rs`/`telemetry.rs`/`storage.rs`, reused shared `reqwest::Client`, streamed CCTV recordings & app proxy responses, and added **graceful `SIGTERM`/`SIGINT` shutdown with `PRAGMA wal_checkpoint(TRUNCATE)`**.
  - Added structured logging via **`tracing` + `tracing-subscriber`**.
- **Bug Fixes & Features**:
  - Fixed **HLS transcoding bug** (`seg_0000.ts` checked after FFmpeg runs) and bundled offline **`hls.min.js`** for Chrome/Firefox/Edge playback.
  - Fixed `jobs.rs` thermal `"throttle"` mismatch, `photos.rs` UTC→Local timezone in `YYYY/MM` organizer, `photos.rs` EXIF Orientation + GPS + fast `into_dimensions()` + **64-bit perceptual dHash similar-photo finder**, Drive `Select All` + table/list checkboxes, streaming ZIP token download (zero browser RAM blob), FTS5 "Open" outside current folder, Music Playlists card moved to Media tab with working `AlphaMusic` queue/shuffle/repeat, `backupPhotos()` routed to Turbo `AlphaUpload`, subtitle selector by track index, CCTV live MJPEG timeout, `pgrep -x sshd` in Rust watchdog, smart daily backup (>20h age check), lightweight **Automation Rules**, TV/D-pad focus CSS, and **GitHub Actions CI** (`.github/workflows/ci.yml`).
  - Updated WhatsApp Vault UI copy to honestly reflect server-side passphrase encryption during ingest/preview.

## v6.0 (2026-12-23)
- **WebDAV Server (`/dav/`)**: Pure-Rust HTTP Basic Auth WebDAV supporting `OPTIONS`, `PROPFIND`, `GET`/`HEAD` (with HTTP `206` seeking), `PUT`, `MKCOL`, `DELETE` (trash), and `MOVE` — mount directly in Windows Explorer, VLC, or Kodi.
- **Fast-Stage Hot → Archive Uploads**: Stages archive-targeted uploads on fast `hot` internal `f2fs` storage (`150 MB/s`) and moves them asynchronously to `archive` microSD (`33.6 MB/s`) after HTTP `200`.
- **Drive Multi-Select Batch & Streaming ZIP**: Bulk `move`, `visibility`, `trash`, `restore`, `delete` (`/api/files/batch`) and ACL-filtered ZIP bundle download (`/api/files/download-zip`), plus unified FTS5 search modal across Drive and Media.
- **Media Polish & Audio Playlists**: Manual metadata editor (`PUT /api/media/:id/meta`), custom poster upload, manual `.srt`/`.vtt` upload, and per-user Music Playlists with shuffle/repeat.
- **Photos Date Organizer**: One-click `/api/photos/organize-by-date` moves `/Photos` and `/Camera` media into `/Photos/YYYY/MM/`.
- **Security Hardening**: Pure-Rust RFC 6238 **TOTP 2FA**, **Active Sessions Manager** (list & revoke individual logins), and **Per-User Storage Quotas** enforced on HTTP & WebDAV uploads.
- **Automated Online SQLite Backups**: Daily `VACUUM INTO` WAL-safe snapshots mirrored to archive storage, retaining latest 7, with admin UI to snapshot, download, and delete.
- **Native Rust Supervisor Parity**: Extended `alpha-cloud watchdog` to supervise `sshd` and `cloudflared` on Termux alongside `/api/health` and log rotation.
- **Git Version Control**: Initialized SHA-256 Git repository synced to `https://github.com/Ajith-Anand-R/Alpha-Cloud.git` with secret-hardened `.gitignore`.

## v5.1 (2026-12-23)
- Dedicated `1 MiB` overlapping blocking writer task per chunk with incremental `received_bytes` tracking.
- Removed blocking per-chunk client-side SHA-256 pause, bumped sliding window to `6` parallel chunks, throttled Upload Dock DOM updates to `4 Hz`, debounced per-item IndexedDB writes, and added tunnel-vs-LAN speed hint.

## v5.0 (2026-12-23)
- Pure-Rust **Turbo Resumable Upload Engine** (`src/upload.rs`): direct-to-volume staging, lock-free `pwrite` (`write_at`) out-of-order parallel chunks, 16-FD LRU cache, HMAC-signed `?bg_token=` for Chrome Android Background Fetch API, Wake Lock, IndexedDB persistence + fingerprint resume, unified WhatsApp Vault >64 MiB chunked uploads, async post-process queue, `TCP_NODELAY`, and startup/hourly GC.

## v4.0 – v4.1 (2026-12-23)
- Netflix-style Media hub (movies, series grouping, music mini-player, HTTP 206 + suffix Range + ETag 304, SRT→VTT subtitles, watch progress/watchlist + SSE sync, thermal-gated HLS transcoding, optional TMDB & Cast helper).
- Drive v2 (per-user ACLs, 5-version file history, FTS5 search, SHA-256 integrity scan, exFAT >4 GiB auto-fix).
- Encrypted WhatsApp Backup Vault (zero-knowledge XChaCha20-Poly1305 + Argon2id, in-memory chat viewer, honest Android/restore warnings).
- Mobile Back button browser History API manager (`overlayStack`).

## v3.0 – v3.1 (2026-12-23)
- Quiet Precision dark/light/system UI redesign (320–1920px zero overflow, collapsible sidebar, mobile bottom nav & sheets).
- Full delete/clear operations across Trash, recursive folders, Photos/Albums, CCTV recordings, Duplicates, Users, Audit Logs, and Sync Activity.
