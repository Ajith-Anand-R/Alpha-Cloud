# Benchmark Results (`BENCHMARK_RESULTS.md`)

## 1. Real-Device Before / After Comparison — Redmi A3x (`EM420H008268`)

**Device:** Redmi A3x (`Unisoc T603` 8× Cortex-A55, `2,805 MiB` usable RAM, Android 16, Termux unrooted)  
**Network:** Windows Host → JioFiber 2.4 GHz Wi-Fi (`802.11n`, `72 Mbps` PHY) → Redmi A3x (`192.168.29.30:8090` / Tailscale `tun0`: `100.81.7.38`)  
**Storage Pool Live:** `internal` (`f2fs` via `fuse`, `43.0 GB` free, `hot`) + `sdcard0` (`exfat` verified via `/mnt/media_rw/6BD3-31ED`, `126.1 GB` free, `archive`) = **`~169 GB` free**

| Metric | Python Baseline (`2026-12-17`) | Rust v6.0 Baseline (`2026-12-23`) | **Rust v7.0 Deployed (`2026-12-23`)** | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Idle RSS Memory (`alpha-cloud`)** | `44.1 MiB` | `25.2 MiB` (`25,756 KB`) | **`17.8 MiB` (`18,260 KB`)** | **-29% vs v6.0, -60% vs Python** |
| **Post-50 MiB-Stress RSS** | — | — | **`21.1 MiB` (`21,600 KB`)** | Zero leak / runaway buffer |
| **Local `/api/health` p50 (10 samples)** | — | `~32.1 ms` | **`~6.8 ms` (min `4.6 ms`)** | **~4.7× faster median** |
| **`/api/overview` Latency (p50)** | `217.6 ms` | — | **`41.8 ms` cached** (`12.8–47.2 ms`, cold `345.7 ms`) | **~5.2× faster than Python** |
| **50 MiB Turbo v2 Upload (8 MiB, 6 workers)** | — | — | **`26.12 s` (`1.91 MB/s` / `16.06 Mbps`)** | Complete ACK took only **`0.20 s`** (O(1) rename) |
| **50 MiB Download (byte-for-byte verified)** | — | — | **`19.18 s` (`2.61 MB/s` / `21.87 Mbps`)** | `BLAKE2b exact_match=True` |
| **1 MiB HTTP `206` Range Seek** | — | — | **`463.0 ms`** | Direct byte-range read |
| **Encrypted SQLite Backup Size** | N/A | `420 KB` unencrypted `.db` | **`20.9 KB` `.db.zst.acbk` (95.0% smaller)** | Zstd lvl 3 + XChaCha20-Poly1305, mirrored to `sdcard0` |
| **ARM64 Stripped Binary Size** | N/A | `11.63 MB` | **`13.44 MB`** | Includes `blake3`, `zstd`, `moka`, `tracing`, & offline `hls.min.js` |
| **microSD `.alpha_cloud_probe` Writes** | Per-request | ~28,800/day | **5-min `moka` cache** | Major flash-wear reduction |
| **Offline `hls.min.js` Delivery** | N/A | Missing | **`200 OK`, Brotli (`br`)** | Cross-browser HLS playback |

---

## 2. Live Backup & Verification Snapshot
- Verified encrypted backup created & mirrored to microSD: `cloudhub_20261223_132558.db.zst.acbk` (`21,430 B`, `blake3: dd492e55dad1e3cb3a19a39a25eaffe1071a609ae717f99e358150a6d67d6b55`).
- Legacy unencrypted `cloudhub_20261223_080107.db` removed from both `~/cloudhub/data/backups/` and `/storage/6BD3-31ED/CloudHub/_backups/`.
- Ephemeral benchmark file & session token deleted cleanly after run.

## 3. Automated Checks
- `cargo test`: **`22/22 PASSED`**
- `node --check`: `app.js`, `v6_ui.js`, `upload_engine.js`, `sw.js` all **OK**
- Unescaped inline `onclick` `esc()` JS args: **`0`** remaining (CI enforced)
