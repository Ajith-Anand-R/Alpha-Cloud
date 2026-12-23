# Benchmark Results (`BENCHMARK_RESULTS.md`)

**Test Date:** 2026-12-17  
**Server Device:** Redmi A3x (`EM420H008268`, Unisoc T603 8x Cortex-A55, 2.8 GiB RAM, Android 16)  
**Client & Network:** Windows Host (`192.168.29.224`) → JioFiber 2.4 GHz Wi-Fi (`802.11n`, `72 Mbps` PHY link) → Redmi A3x (`192.168.29.30:8090`)

---

## 1. Measured HTTP & Transfer Benchmarks (`scripts/benchmark_phone.py`)

| Metric | Measured Result | Notes |
| :--- | :--- | :--- |
| `/api/overview` Latency (p50, 10 samples) | **217.6 ms** | Reduced from 298.9 ms after caching `pm list packages` check |
| `/api/overview` Latency (max) | **716.5 ms** | First cold sample / `uptime` + `ifconfig` subprocess overhead |
| **10 MiB Chunked Upload (4 MiB chunks + SHA-256)** | **3.31 s (24.20 Mbps)** | Initial run: 2.97 s (`26.93 Mbps`); full SHA-256 computed on device |
| **10 MiB Download** | **2.26 s (35.46 Mbps)** | Approaches practical ceiling of 2.4 GHz 72 Mbps PHY Wi-Fi |
| **4x Concurrent 512 KiB Uploads** | **1.22 s** | All 4 succeeded with zero errors or lock contention (SQLite WAL) |
| **Data Integrity (`sha256_verified`)** | **true** | Exact byte-for-byte match after upload + download |

---

## 2. Measured Resource & Thermal Footprint on Redmi A3x

| Process / Subsystem | Measured RSS / Value | Notes |
| :--- | :--- | :--- |
| `uvicorn backend.main:app` | **45,160 KB (~44.1 MiB)** | Entire CloudHub backend (Drive, Photos, CCTV Proxy, App Supervisor, Admin) |
| `sshd` (OpenSSH daemon) | **3,908 KB (~3.8 MiB)** | Idle SSH/SFTP server on port `8022` |
| `watchdog.sh` | **4,324 KB (~4.2 MiB)** | 30-second health monitor & auto-recovery loop |
| **Total Server Stack RAM** | **~52.1 MiB** | Leaves >1,300 MiB available RAM on Redmi A3x (`2,805 MiB` total) |
| **Redmi A3x Thermals Under Load** | Battery **34.0–34.5°C**, CPU **39–40°C**, Skin **38°C** | `Thermal Status: 0` (Normal, AC charging at 78%) |
| **Galaxy M01 Core Thermals (`HomeCam Pro`)** | Battery **35.0°C**, CPU **38.6–50.0°C**, Skin **38.0–46.0°C** | `Thermal Status: 0` (50°C observed during active streaming; 38.6°C idle) |

---

## 3. Practical Capacity Guidance

- **Supported Comfortably:** Personal Drive, Photo backup/gallery, SFTP, 1–2 CCTV MJPEG/WebRTC relays, 2–3 lightweight Python/Node/static apps (`< 150 MiB` each).
- **Avoid / Throttle:** Heavy parallel Java Spring Boot services (`> 512 MiB` heap each) and continuous 1080p software video transcoding with FFmpeg (use M01 Core's hardware H.264 encoder + `640x480 @ 10–15fps` instead).
