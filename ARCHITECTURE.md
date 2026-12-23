# System Architecture (`ARCHITECTURE.md`)

**Target Platform:** Redmi A3x (`EM420H008268`, Android 16, `arm64-v8a`, 2.8 GiB RAM) + Samsung Galaxy M01 Core (`RZ8R10FJKQX`, Android 10 Go, `armv7l`, 890 MiB RAM)  
**Design Goal:** Zero-cost, unrooted, 24/7 reliable personal cloud & home server accessible worldwide behind JioFiber CGNAT without leaving the Windows laptop powered on.

---

## 1. High-Level Topology

```
 [Remote Client: Phone / Laptop on 4G/5G or External Wi-Fi]
                        │
        Encrypted WireGuard Mesh (Tailscale)
        (JioFiber CGNAT traversal + DERP fallback)
                        │
                        ▼
 ┌──────────────────────────────────────────────────────────────┐
 │ PRIMARY SERVER: Redmi A3x (192.168.29.30 / Tailscale 100.x)  │
 │ Android 16 (Unrooted, SELinux Enforcing)                     │
 │                                                              │
 │  • Tailscale Android App (VpnService tun0)                   │
 │  • Termux + Termux:Boot (Persistent Linux Userland + Boot)   │
 │    ├─ OpenSSH Server (:8022, Ed25519 keys only, SFTP)        │
 │    ├─ CloudHub Backend (Python FastAPI/Uvicorn :8090)        │
 │    │   ├─ Auth & Security Middleware (PBKDF2/Argon2, CSRF,   │
 │    │   │   HMAC Sessions, Rate Limiter, Path Jail)           │
 │    │   ├─ Unified Storage Engine (SQLite WAL index)          │
 │    │   ├─ Personal Drive & Photo Timeline (Pillow + FFmpeg)  │
 │    │   ├─ App Hosting Supervisor & Reverse Proxy             │
 │    │   └─ CCTV Proxy & Recording Archiver                    │
 │    └─ Watchdog / Health Monitor / Log Rotation (cron/loop)   │
 │                                                              │
 │  Storage Roots:                                              │
 │   • /storage/emulated/0/CloudHub (Internal f2fs, 42 GB free) │
 │   • /storage/0CCF-6C4F/CloudHub  (microSD vfat, 5.3 GB free) │
 │   • /storage/<USB_UUID>/CloudHub (Auto-detected USB OTG)     │
 └───────────────────────────────┬──────────────────────────────┘
                                 │ Private LAN (192.168.29.0/24)
                                 ▼
 ┌──────────────────────────────────────────────────────────────┐
 │ CCTV CAMERA NODE: Samsung Galaxy M01 Core (192.168.29.121)   │
 │ Android 10 Go Edition (890 MiB RAM, MT6739)                  │
 │                                                              │
 │  • HomeCam Pro (com.homecam.lite, Foreground Service)        │
 │    ├─ HTTP/WebRTC/MJPEG Console (:8080, Auth protected)      │
 │    ├─ RTSP H.264 Stream (:8554, Hardware OMX.MTK encoder)    │
 │    └─ Motion Detection & Event Snapshots                     │
 └──────────────────────────────────────────────────────────────┘
```

---

## 2. Technology Evaluation & Selection Matrix

| Candidate | Decision | Rationale Based on Device Audit |
| :--- | :--- | :--- |
| **Termux (`v0.118.3` GitHub)** | **SELECTED** | Provides native `arm64-v8a` Linux packages (`python`, `openssh`, `sqlite`, `ffmpeg`, `nodejs`) directly in Android app sandbox with ~50 MB base overhead and no root required. |
| **Termux:Boot (`v0.8.1` GitHub)** | **SELECTED** | Triggers `~/.termux/boot/` startup scripts automatically after device power-loss/reboot. Must match Termux's GitHub signing key. |
| **Native Android Foreground Services** | **SELECTED** | Provided natively by Termux (`termux-wake-lock` + persistent notification), Tailscale (`VpnService`), and HomeCam Pro (`FOREGROUND_SERVICE_CAMERA`) to prevent Android 16 / Go LMK kills. |
| **OpenSSH (`sshd` + `sftp`)** | **SELECTED** | Lightweight (~5 MB RAM), industry-standard encrypted shell & SFTP on port `8022` (non-root), configured for key-only auth (`PasswordAuthentication no`). |
| **Tailscale (Android App)** | **SELECTED** | Official `VpnService` app creates a real system `tun` interface without root. Solves JioFiber IPv4 CGNAT (`49.37.214.164`) via WireGuard NAT traversal + DERP relay fallback, allowing direct access to `:8090` and `:8022` without router port forwarding. |
| **Raw WireGuard** | **REJECTED** | Cannot accept unsolicited inbound connections behind JioFiber IPv4 CGNAT without renting a public VPS relay server (violates zero-cost / no-cloud-hosting goal). |
| **Python 3 (FastAPI / Starlette + Uvicorn)** | **SELECTED** | Installed natively in Termux; async I/O handles streaming uploads/downloads, WebSockets, reverse-proxying, and CCTV relaying in ~70–110 MB RAM. Rapid development and easy maintenance. |
| **SQLite (WAL mode)** | **SELECTED** | Zero-daemon embedded ACID database; ideal for file metadata, EXIF/photo index, users, audit logs, app registry, and CCTV events on 2.8 GiB RAM. |
| **FFmpeg** | **SELECTED** | Available in Termux (`arm64-v8a`); used strictly on-demand for video thumbnail extraction and lightweight remuxing/metadata probing—avoiding continuous CPU transcoding. |
| **Progressive Web App (PWA)** | **SELECTED** | Single responsive web dashboard (`frontend/`) installable on Android, iOS, and desktop with dark/light themes, mobile-first layout, and zero Play Store friction. |
| **File Browser / Nextcloud** | **REJECTED** | Nextcloud (PHP+DB+Redis) exceeds the 2.8 GiB RAM + 2.4 GHz Wi-Fi budget. Standalone FileBrowser lacks unified photo timelines, CCTV proxying, app hosting, and multi-volume storage aggregation. |
| **Syncthing** | **DEFERRED** | Consumes 150–250 MB RAM continuously indexing files; replaced by direct HTTP incremental mobile photo sync + SFTP/WebDAV access to preserve RAM headroom. |
| **WebDAV** | **OPTIONAL / BUILT-IN** | Implemented as a lightweight authenticated route or optional helper only if native OS drive mapping is needed; primary file access uses the Web Drive + SFTP. |
| **Go Server** | **NOT USED FOR CORE** | Go is not installed on the Windows host (`go: MISSING`), whereas Python 3.15 (host) + Termux Python 3.12+ (phone) are native and allow immediate testing. |
| **Android SAF** | **FALLBACK ONLY** | Granting Termux `MANAGE_EXTERNAL_STORAGE` (All Files Access) provides direct POSIX filesystem speed across internal storage, microSD, and USB OTG without SAF URI overhead. |
| **Docker / K8s / VMs** | **REJECTED** | Unrooted Android 16 kernel (`Enforcing` SELinux, no cgroups/namespaces access for `shell`/apps) cannot run native Docker, and QEMU/VM overhead is impractical on 2.8 GiB RAM / Unisoc T603. |

---

## 3. Storage Architecture & Logical Aggregation

Android does **not** support kernel-level RAID, LVM, or UnionFS across unrooted FUSE/vfat mounts. Instead, CloudHub implements **application-level logical storage aggregation**:

1. **Volume Discovery Engine:** Scans mounted storage paths (`/storage/emulated/0`, `/storage/0CCF-6C4F`, and dynamic `/storage/[A-F0-9-]+` USB OTG / SD UUIDs) via `os.statvfs()` and checks writability + filesystem limits (e.g., `vfat` `< 4 GiB` file cap).
2. **Unified Namespace:** Presents a single virtual `/CloudHub` directory tree in the UI and API while tracking each file's physical `volume_id` and `rel_path` in SQLite.
3. **Intelligent Placement Policy:**
   - **Small/Hot Files & Thumbnails/DB:** Prefer `internal` (`f2fs`, fast, supports >4 GB files).
   - **Large Media / Archives / Backups:** Automatically select the connected volume with the largest free space that satisfies file-size constraints (`vfat` 4 GiB check) and threshold guardrails (`min_free_mb`).
4. **Resilience & Replication:**
   - Detects disconnected SD/USB volumes gracefully (marks files `offline` instead of deleting metadata).
   - Optional **critical-folder replication** copies tagged files across two distinct physical volumes (e.g., `internal` ↔ `sdcard0` or `usb0`) with SHA-256 verification.
5. **Distributed Storage Expansion (Future):** Ready for secondary nodes (e.g., Old Redmi phone over SFTP/Tailscale) registered as remote storage backends when connected.

---

## 4. CCTV Integration Architecture

Rather than replacing the already-working `HomeCam Pro` (`com.homecam.lite`) on the 890 MiB RAM Samsung Galaxy M01 Core:
- **M01 Core remains a dedicated, ultra-lean CCTV appliance** on the private home Wi-Fi (`192.168.29.121:8080` / `:8554`), using MediaTek hardware H.264 (`OMX.MTK.VIDEO.ENCODER.AVC`) at `640x480 @ 10–15fps` to stay thermally safe (`~50°C` CPU).
- **Redmi A3x acts as the secure CCTV Gateway & Archiver:**
  - Authenticates to M01 Core locally over LAN using stored encrypted credentials.
  - Proxies live MJPEG / snapshots / status / PTZ-controls / events into the unified CloudHub Dashboard (accessible remotely via Tailscale without exposing M01 Core).
  - Periodically pulls new motion-triggered recordings and snapshots from M01 Core onto Redmi A3x storage, freeing M01 Core's limited `7.2 GB` internal flash.
  - Enforces **user-approved retention policies** (no auto-deletion occurs until explicitly enabled).

---

## 5. Security & Reliability Boundaries

- **Zero Public Port Exposure:** Router port forwarding is disabled. Remote access uses Tailscale WireGuard encryption + device identity.
- **Defense in Depth:** Even inside Tailscale/LAN, CloudHub enforces authenticated sessions (PBKDF2-HMAC-SHA256 password hashing + HMAC-SHA256 HTTP-only/Bearer tokens, login rate-limiting, CSRF protection, strict path-canonicalization jail against traversal, and redacted logs).
- **24/7 Survivability:**
  - Battery optimization whitelist (`deviceidle`) for Termux, Termux:Boot, Tailscale, and HomeCam.
  - `termux-wake-lock` + Termux foreground notification.
  - `Termux:Boot` auto-starts `sshd`, `cloudhub`, and `watchdog` on boot.
  - Thermal monitoring (`dumpsys thermalservice` / battery temp) alerts and throttles background jobs (thumbnailing/hashing) if battery > `42°C` or thermal status elevates.
