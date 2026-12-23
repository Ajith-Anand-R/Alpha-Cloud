# System Architecture (`ARCHITECTURE.md` — v7.0 Pure Rust)

**Target Platform:** Redmi A3x (`EM420H008268`, Android 16, `arm64-v8a`, Unisoc T603 8× Cortex-A55, `2.74 GiB` usable RAM) + Samsung Galaxy M01 Core (`RZ8R10FJKQX`, Android 10 Go, `armv7l`, `890 MiB` RAM)  
**Design Goal:** Zero-cost, unrooted, 24/7 reliable personal cloud & home server — maximum performance per watt, per MB of RAM, and per CPU cycle.

---

## 1. High-Level Topology

```
 [Clients: Phone / Tablet / Laptop / Smart TV / Explorer / VLC / Kodi]
                              │
       LAN (WPA2-PSK)  /  Tailscale WireGuard Mesh (+ tailscale serve HTTPS)
                       /  Optional Named Cloudflare Tunnel
                              ▼
 ┌─────────────────────────────────────────────────────────────────┐
 │ PRIMARY SERVER: Redmi A3x (Termux, Android 16, Unrooted)        │
 │                                                                 │
 │  • OpenSSH Server (:8022, Ed25519 key-only, SFTP)               │
 │  • alpha-cloud (100% Pure Rust Single Binary, ~25 MiB RSS)      │
 │    ├─ Axum + Tokio + Hyper + Tower (HTTP/1.1, Compression, SSE) │
 │    ├─ Embedded PWA (rust-embed, Vanilla JS, offline hls.min.js) │
 │    ├─ Security: Argon2id, XChaCha20-Poly1305, TOTP 2FA (replay  │
 │    │   safe), App Passwords, CSRF, ACLs, Trusted-Proxy RateLim  │
 │    ├─ SQLite WAL + Separate Read Pool + FTS5 Search             │
 │    ├─ Moka Concurrent Bounded TTL Caches (no SD probe wear!)    │
 │    ├─ BLAKE3 Integrity + Zstandard Version & Backup Compression │
 │    ├─ Turbo Upload Engine (pwrite, fast-stage hot→archive)      │
 │    ├─ WebDAV (/dav/, Basic / App Passwords, Range, COPY, LOCK)  │
 │    ├─ Media Engine (Direct Play, Range, SRT→VTT, HLS + hls.js)  │
 │    ├─ Photos (EXIF Orient/GPS, Local YYYY/MM, 64-bit dHash)     │
 │    ├─ Encrypted WhatsApp Vault (ACV1 XChaCha20-Poly1305)        │
 │    ├─ Alpha Cam Live View, Controls, WebRTC/MJPEG & Backups    │
 │    ├─ Hosted App Supervisor + Streaming Reverse Proxy           │
 │    └─ Graceful SIGTERM WAL Checkpoint + Automation Rules        │
 │  • Native Rust Watchdog (`alpha-cloud watchdog`) + Termux:Boot  │
 │                                                                 │
 │  Pooled Storage Roots (application-level logical aggregation):  │
 │   • /storage/emulated/0/CloudHub (Internal f2fs, 50 GB / 40G free)
 │   • /storage/6BD3-31ED/CloudHub  (microSD exFAT, 119 GB / 117G free)
 │   • /storage/<USB_UUID>/CloudHub (Auto-discovered USB OTG)      │
 └──────────────────────────────┬──────────────────────────────────┘
                                │ Optional backup import over private network
                                ▼
 ┌─────────────────────────────────────────────────────────────────┐
 │ ALPHA CAM: Samsung Galaxy M01 Core (local recording)      │
 │  • HTTP/MJPEG Console (:8080, Auth) & RTSP H.264 (:8554)        │
 └─────────────────────────────────────────────────────────────────┘
```

---

## 2. Technology Stack (Verified Active)

| Layer | Technology | Rationale |
| :--- | :--- | :--- |
| **Core Backend** | Rust + Axum 0.7 + Tokio 1 + Hyper | Single ~12 MB ARM64 binary, `~25 MiB` RSS, zero GC pauses, `+sha2,+aes` ARMv8 crypto |
| **Database & Search** | SQLite (`rusqlite 0.32` bundled) + WAL + FTS5 | Separate read-only connection prevents reads stalling behind writes; zero daemon RAM |
| **In-Memory Caching** | `moka::sync::Cache` | Bounded concurrent TTL cache; eliminated ~28,800 SD card probe writes/day |
| **Integrity Hashing** | `blake3` (primary) + `sha2` (compat) | 5–10× faster than SHA-256 on Cortex-A55 |
| **Crypto & Auth** | `argon2` (Argon2id) + `chacha20poly1305` (XChaCha20-Poly1305) | Transparent PBKDF2→Argon2id upgrade; secrets & DB backups encrypted at rest |
| **Compression** | `zstd` (level 3) | Compresses text/code/log file versions and SQLite DB snapshots (~75% smaller) |
| **Media Streaming** | HTTP `206` Range + Direct Play + FFmpeg 9.1 + offline `hls.min.js` | Direct play prioritized; thermal-gated single-concurrency FFmpeg fallback |
| **Photo Dedup** | Pure-Rust 64-bit perceptual dHash | Detects resized/recompressed duplicates in <1 ms with zero AI model RAM |
| **Remote Access** | Tailscale WireGuard (+ `tailscale serve` HTTPS) / optional `cloudflared` | Zero router port-forwarding behind JioFiber CGNAT |
| **Observability** | `tracing` + `tracing-subscriber` + native `libc::getifaddrs` | Zero subprocess `ifconfig` overhead; 30s cached battery telemetry |
| **Frontend** | Zero-build Vanilla JS/CSS PWA + `hls.min.js` | Embedded in binary via `rust-embed`; `escJs()` + delegated `data-v6` XSS-safe handlers |

---

## 3. Future Extensions (Not Yet Implemented / Hardware-Dependent)
- **Tiny Kotlin Android Companion APK (`WorkManager` + SAF):** Reliable background Wi-Fi photo backup surviving OS force-stop, native battery/thermal telemetry without `Termux:API`, and consented SAF access for WhatsApp folder backups.
- **Optional Laptop-Offloaded AI Indexing:** Run OCR / CLIP embeddings on Windows host over LAN and push compact vectors into SQLite, keeping Redmi A3x thermals & RAM pristine.
- **True Client-Side E2EE WhatsApp Vault:** Optional mode over HTTPS (`tailscale serve`) where encryption keys never leave the browser.
