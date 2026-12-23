# Alpha Cloud (v7.0)

Self-hosted, hardware-aware personal cloud platform written in **100% pure Rust** (`axum` + `tokio` + `hyper` + `rusqlite` WAL/FTS5 + `blake3` + `zstd` + `moka` + `RustCrypto` + `tracing` + `rust-embed`) with a zero-build vanilla JS/CSS PWA frontend and offline `hls.js` — engineered for maximum performance per watt and per MB of RAM on low-end Android phones (**Redmi A3x**, `~25 MiB` RSS, `~5 ms` LAN latency).

## Core Capabilities
- **Netflix-Style Media & Music**: Movies, series (`S01E01` grouping + next episode), Music playlists with working shuffle/repeat & mini-player, HTTP `206` + suffix `Range`, weak `ETag`/`304`, pure-Rust `.srt` → `.vtt` subtitles, manual metadata/poster/subtitle uploads, watch progress + watchlist synced via SSE, offline bundled `hls.min.js`, thermal-gated FFmpeg transcoding (`h264_mediacodec` → `libx264 ultrafast` fallback), optional TMDB metadata, and optional Cast helper.
- **Google Drive-Style NAS**: Multi-volume pooling (internal `f2fs` + 128 GB microSD `exFAT` + USB OTG auto-discovery), per-user ACLs (`shared`/`private` + `read`/`write` grants), **Zstandard-compressed** 5-version file history, Trash & recursive delete, instant **FTS5** search across Drive & Media, multi-select batch actions across Grid/Table/List views, **zero-RAM streaming ZIP** token downloads, duplicate detection, and **BLAKE3**/SHA-256 integrity verification.
- **Turbo Resumable Upload Engine**: Direct-to-volume staging + **fast-stage `hot` (`internal`) → background move to `archive` (`microSD`)**, parallel out-of-order chunks with lock-free `pwrite`, `1 MiB` coalesced writer channel, fingerprint auto-resume, HMAC-signed `?bg_token=` for Chrome Android **Background Fetch API**, Screen Wake Lock, IndexedDB persistence, quota reservation, and orphan GC.
- **WebDAV (`/dav/`) + SFTP (`:8022`)**: Mount directly in Windows Explorer, VLC, or Kodi (`OPTIONS`, `PROPFIND`, `GET`/`HEAD` w/ HTTP `206`, `PUT`, `MKCOL`, `DELETE`, `MOVE`, `COPY`, `LOCK`/`UNLOCK`), with per-device **App Passwords** when TOTP 2FA is enabled.
- **Photos & Perceptual Dedup**: EXIF timeline + orientation rotation + GPS extraction + albums + local-timezone `YYYY/MM` auto-organization + pure-Rust **64-bit perceptual dHash** similar-photo detector.
- **Passphrase-Encrypted WhatsApp Backup Vault**: Streaming **XChaCha20-Poly1305 + Argon2id** (`ACV1`) encrypted storage for chat exports (`.txt`/`.zip`), media bundles, and local DB copies, with in-memory chat viewer and honest Android Scoped Storage / restore warnings (server briefly handles plaintext during ingest/preview; never promises direct push-restore into WhatsApp).
- **Security & Reliability**: **Argon2id** password hashing (transparent PBKDF2 upgrade), encrypted secrets at rest (`acsec1:` XChaCha20-Poly1305), **RFC 6238 TOTP 2FA** with replay protection, Active Sessions & App Passwords Manager, per-user quotas, **Zstandard + XChaCha20-Poly1305 encrypted** daily online SQLite **`VACUUM INTO`** backups mirrored to archive storage, trusted-proxy rate limiting, **`escJs`/delegated XSS protection**, **Automation Rules**, graceful `SIGTERM` WAL checkpointing, native Rust watchdog, and **GitHub Actions CI**.
- **Live Cam (Alpha Cam Integration)** with WebRTC/MJPEG live view, full camera controls, telemetry, motion/AI events, phone recording access, and automated backup archiving, plus a managed hosted-app supervisor.

## Live Cam (Alpha Cam)

Open **Live Cam** in Alpha Cloud (admin-only) to view and control an Alpha Cam phone over your private network — live **WebRTC H.264** or **MJPEG** video, snapshot capture, lens flip, torch, night mode, quality profile, rotation, zoom, exposure, bitrate/MJPEG quality, adaptive bitrate, motion/tamper sensitivity, Edge AI detection, audio flags, phone recording mode, pairing PIN, motion/AI event snapshots, direct phone recording playback/delete, and archived backups under `/Backups/Alpha Cam/<source>/<date>/`.

1. On the camera phone, enable local recording and password protection. Use Alpha Cam's internal or app-managed microSD recording destination.
2. In Alpha Cloud's local `configs/cloudhub.json`, add a camera source pointing to the phone's reachable private-network address:

   ```json
   {
     "cctv": {
       "cameras": [
         { "id": "m01-core", "name": "Galaxy M01 Core", "base_url": "http://192.168.1.42:8080", "rtsp_url": "rtsp://192.168.1.42:8554/stream", "username": "homecam" }
       ],
       "backup_interval_seconds": 0
     }
   }
   ```

3. Restart Alpha Cloud, sign in as administrator, open **Live Cam**, click **Camera Auth** to save the password, then click **Start Live**. Set `backup_interval_seconds` (minimum `60`) to run scheduled clip backups automatically.
4. Two-way mic talk-back (`WS /api/cctv/:cam_id/talk`) works directly inside Alpha Cloud over HTTPS (`tailscale serve`) or `localhost` (browser requirement for microphone access).

## Build, Test & Deploy (Android ARM64 via Termux)
```powershell
# Run tests & syntax checks
cd rust-server
cargo test
cargo clippy --all-targets

# Cross-compile ARM64 release & deploy to Redmi A3x
powershell -ExecutionPolicy Bypass -File scripts/deploy_to_phone.ps1 -HostIp 192.168.29.30 -Build
```

## Notes & Platform Limitations
- **Secrets**: `secrets/`, `data/`, `logs/`, `*.db`, `*.acbk`, and `configs/cloudhub.json` are excluded from Git via `.gitignore`.
- **HTTPS**: On plain HTTP LAN (`http://<ip>:8090`), browsers disable `crypto.subtle` and Background Fetch API. Use `tailscale serve --bg 8090` or a named Cloudflare Tunnel for valid TLS everywhere.
- **WhatsApp**: Android 11–16 Scoped Storage restricts direct access to WhatsApp folders; direct push-restore into WhatsApp is not supported.
- **Hardware Transcoding**: On Redmi A3x (Android 16 Termux), `h264_mediacodec` may emit 0 frames from headless shell; Alpha Cloud checks output *after* FFmpeg exits and falls back cleanly to `libx264 ultrafast`.
- **Background Auto-Backup**: Web PWAs cannot survive OS force-stop; for true background Wi-Fi photo sync + native battery/thermal reporting, see the roadmap Kotlin `WorkManager` companion design.
