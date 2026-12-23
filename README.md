# Alpha Cloud (v6.0)

Self-hosted personal cloud server written in **100% pure Rust** (`axum` + `tokio` + `rusqlite` + `rust-embed`) with a zero-dependency vanilla JS/CSS PWA frontend — engineered to run smoothly on low-RAM Android phones (tested on **Redmi A3x**, `~20 MB` RSS).

## Features
- **Netflix-style Media**: Movies, series (`S01E01` season/episode grouping + next episode), music mini-player & playlists (shuffle/repeat), HTTP `206` + suffix `Range` seeking, weak `ETag`/`304`, pure-Rust `.srt` → `.vtt` subtitles, manual metadata/poster/subtitle uploads, watch progress + watchlist synced via SSE, optional thermal-gated HLS transcoding (`libx264 ultrafast` fallback when Android MediaCodec outputs 0 frames from Termux), optional TMDB metadata, and optional Cast helper.
- **Google Drive-style Storage**: Multi-volume pooling (internal `f2fs` + microSD `exfat`), per-user ACLs (`shared`/`private` + `read`/`write` grants), 5-version file history, Trash & recursive delete, instant **FTS5** search across Drive & Media, multi-select batch actions (`move`, `visibility`, `trash`, `restore`, `delete`), ACL-filtered streaming **ZIP** downloads, duplicate detection, and SHA-256 integrity scanning.
- **Turbo Resumable Upload Engine (v5.1)**: Direct-to-volume staging + **fast-stage `hot` (`internal`) → background move to `archive` (`microSD`)**, parallel out-of-order chunks with lock-free `pwrite` (`write_at`), `1 MiB` coalesced overlapping writer channel, fingerprint auto-resume, HMAC-signed `?bg_token=` for Chrome Android **Background Fetch API**, Screen Wake Lock, IndexedDB persistence + 1-tap Re-select, and startup/hourly orphan GC.
- **WebDAV Server (`/dav/`)**: Mount Alpha Cloud directly in Windows Explorer, VLC, or Kodi using Basic Auth (`OPTIONS`, `PROPFIND`, `GET`/`HEAD` w/ HTTP `206` seeking, `PUT`, `MKCOL`, `DELETE`, `MOVE`).
- **Encrypted WhatsApp Backup Vault**: Zero-knowledge streaming **XChaCha20-Poly1305 + Argon2id** (`ACV1`) encrypted storage for chat exports (`.txt`/`.zip`), media bundles, and local DB copies, with in-memory chat viewer and honest Android Scoped Storage / restore warnings (never promises direct push-restore into WhatsApp).
- **Photos, Live Cam & Security**: EXIF timeline + albums + one-click `YYYY/MM` auto-organization, HomeCam Pro CCTV proxy/sync/recordings, pure-Rust **RFC 6238 TOTP 2FA**, Active Sessions Manager, per-user storage quotas, and automated daily online SQLite **`VACUUM INTO`** backups mirrored to archive storage.
- **Mobile-First UI**: Dark/light/system themes, collapsible sidebar, bottom navigation, mobile Back button `overlayStack` history manager, and 320–1920px zero-overflow layouts.

## Build & Deploy (Android ARM64 via Termux)
```powershell
# Run tests
cd rust-server
cargo test

# Cross-compile ARM64 release & deploy to Redmi A3x
powershell -ExecutionPolicy Bypass -File scripts/deploy_to_phone.ps1 -HostIp 192.168.29.30 -Build
```

## Notes & Platform Limitations
- **Secrets**: `secrets/`, `data/`, `logs/`, `*.db`, and `configs/cloudhub.json` are excluded from Git via `.gitignore`.
- **HTTPS**: On plain HTTP LAN (`http://<ip>:8090`), browsers disable `crypto.subtle` and Background Fetch API. Run `tailscale serve --bg 8090` or configure a named Cloudflare Tunnel for valid TLS everywhere.
- **WhatsApp**: Android 11–16 Scoped Storage restricts direct access to WhatsApp folders; direct push-restore into WhatsApp is not supported.
- **Hardware Transcoding**: On Redmi A3x (Android 16 Termux), `h264_mediacodec` initializes but emits 0 frames from headless shell; Alpha Cloud detects the empty output and falls back cleanly to `libx264 ultrafast`.
- **Force-stop-proof multi-GB background uploads**: Web PWAs cannot survive OS force-stop; Alpha Cloud uses IndexedDB + fingerprint resume to skip all already-uploaded chunks on reopen.
