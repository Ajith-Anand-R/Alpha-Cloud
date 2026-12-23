# Integration & Verification Test Report (`TEST_REPORT.md`)

**Test Date:** 2026-12-17  
**Automated Suite:** `tests/test_cloudhub.py` (**7/7 PASSED** in `2.91s`) + Live Device Verification on Redmi A3x (`EM420H008268`) & Galaxy M01 Core (`RZ8R10FJKQX`)

---

## 1. Feature Status Matrix

| Feature / Requirement | Status | Evidence |
| :--- | :--- | :--- |
| **Local Web Server & Dashboard (`:8090`)** | **Implemented and Verified** | `/api/health`, `/api/overview`, static PWA served live on `192.168.29.30:8090`. |
| **OpenSSH & SFTP (`:8022`, Ed25519 key-only)** | **Implemented and Verified** | SSH key login & `sftp ls` succeeded; password auth rejected. |
| **Authentication, CSRF, Rate Limit, Path Jail** | **Implemented and Verified** | Tested in `pytest` (`401`, `403`, `429`, `400`) and live (`401` on `/api/overview`). |
| **Unified Storage (`internal` + `sdcard0`)** | **Implemented and Verified** | Both volumes (`50.45 GiB` f2fs + `29.29 GiB` vfat) online & writable in `u:r:untrusted_app_27`. |
| **Large / Resumable Chunked Upload & Range DL** | **Implemented and Verified** | 10 MiB chunked upload + byte-range download + SHA-256 verified live (`3.31s` up, `2.26s` down). |
| **Simultaneous Uploads** | **Implemented and Verified** | 4 concurrent 512 KiB uploads completed in `1.22s`. |
| **Storage Replication (`Backups` -> `sdcard0`)** | **Implemented and Verified** | Live JPEG upload to `/Backups` replicated to `sdcard0` (`replicated_to: sdcard0`). |
| **Photo Timeline, Albums, Incremental Backup, Pillow Thumbs** | **Implemented and Verified** | Verified in `pytest` + live JPEG thumbnail generation (`200 OK`, 382 bytes) on Redmi A3x. |
| **Application Hosting Lifecycle & Proxy** | **Implemented and Verified** | Live Python HTTP server spawned (`PID 17901`), health-checked (`200`), proxied (`/hosted/.../` -> `200`), stopped cleanly. |
| **Automatic Service Recovery (Watchdog)** | **Implemented and Verified** | Killed `uvicorn` (`PID 17739`); `watchdog.sh` automatically restarted it (`PID 17862`) and restored `/api/health`. Updated [watchdog.sh](file:///c:/Users/ajith/Desktop/Server/scripts/watchdog.sh) also rotates `cloudhub.log` (>5 MB) & `watchdog.log` (>2 MB) and logs `tun0` status. |
| **Overnight / Doze / Phantom-Process Hardening** | **Implemented and Verified** | Configured via Wireless ADB: `always_on_vpn_app=com.tailscale.ipn` (`lockdown=0`), `max_phantom_processes=2147483647`, `wifi_sleep_policy=2`, `stay_on_while_plugged_in=15`, `deviceidle` whitelist, and `active` standby bucket (`5`) for `com.termux`, `com.termux.boot`, and `com.tailscale.ipn`. |
| **Termux:Boot Reboot Auto-Start** | **Implemented, Unverified Across Reboot** | `~/.termux/boot/start-cloudhub.sh` installed & executable; full device reboot test not yet executed. |
| **CCTV LAN Connectivity, Live MJPEG & Snapshot Proxy (`192.168.29.121:8080`)** | **Implemented and Verified** | Authenticated proxy verified live: `cameraState=STREAMING` (`9.9 fps`), `GET /api/cctv/m01-core/snapshot` (`200`, `21,917 B` JPEG), and `GET /api/cctv/m01-core/stream` (`200`, `multipart/x-mixed-replace`, `25,249 B` across `11` chunks). |
| **Worldwide Remote Access (Tailscale)** | **Implemented (Tunnel Up on `100.81.7.38`, External Peer Pending)** | Tailscale `1.106.7` signed in and active on `tun0` (`100.81.7.38`); `http://100.81.7.38:8090/api/health` verified from device and reported in `/api/overview`. External mobile-data/off-LAN client test pending Tailscale client on user's remote device. |
| **Standalone Laptop-Unplugged Operation** | **Implemented and Verified** | Redmi A3x unplugged from USB (`adb` detached); SSH (`:8022`), CloudHub (`:8090`), and Tailscale (`100.81.7.38`) remained online independently over Wi-Fi. |
| **2x 128 GB SD Cards, 64 GB USB Pendrive, Old Redmi** | **Not Connected / Unverified** | Hardware not physically attached during audit; USB-C PD simultaneous charge + OTG hub unverified. |
| **Battery % / Temp Inside Termux UI** | **Hardware / Sandbox Limited** | Android 16 SELinux blocks `/sys/class/power_supply` from `untrusted_app`; `Termux:API` companion APK not installed (ADB telemetry works cleanly). |
