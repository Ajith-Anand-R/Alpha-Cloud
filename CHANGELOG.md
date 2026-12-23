# Alpha Cloud — Changelog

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
