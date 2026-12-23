# CloudHub — Self-Hosted Android Personal Cloud & Home Server

CloudHub turns unrooted Android hardware into a zero-cost, 24/7 personal cloud combining:
- **Personal Drive:** Unified multi-volume storage browser with chunked/resumable uploads, SHA-256 verification, deduplication, inline previews (images, video with HTTP Range seeking, PDF, code/text), favorites, recycle bin, and expiring password-optional share links.
- **Personal Photos:** Date-grouped timeline, EXIF metadata extraction, cached thumbnails, albums, search, and hash-deduplicated incremental mobile backup.
- **Home CCTV Integration:** Proxies and archives feeds, motion events, controls, and recordings from **HomeCam Pro** running on the Samsung Galaxy M01 Core (`192.168.29.121:8080`).
- **Application Hosting:** Process supervisor for lightweight Python, Node.js, static HTML, Java, and webhook services with port conflict checks, health probes, log rotation, isolated env secrets, and authenticated reverse proxying (`/hosted/<id>/`).
- **Worldwide Private Access:** Encrypted WireGuard mesh via **Tailscale** (JioFiber CGNAT traversal + DERP relay fallback) with zero router port-forwarding.

---

## Hardware Roles

| Device | Serial / IP | Role |
| :--- | :--- | :--- |
| **Redmi A3x** (`24048RN6CI`) | `EM420H008268` / `192.168.29.30` | Primary Server (Termux, OpenSSH `:8022`, CloudHub `:8090`, Tailscale) |
| **Samsung Galaxy M01 Core** (`SM-M013F`) | `RZ8R10FJKQX` / `192.168.29.121` | Dedicated CCTV Camera Node (`com.homecam.lite` on `:8080` / `:8554`) |
| **Old Redmi phone** | *Not connected* | Optional future storage/backup node |

---

## Repository Layout

```
Server/
├── backend/              # FastAPI + SQLite WAL personal cloud backend
├── frontend/             # Responsive Dark/Light PWA dashboard
├── configs/              # Runtime config template (cloudhub.example.json)
├── scripts/              # Termux bootstrap, startup, watchdog, deploy, benchmarks
├── tests/                # Pytest security & integration test suite
├── DEVICE_AUDIT.md       # Complete read-only ADB hardware & network audit
├── ARCHITECTURE.md       # Evaluated technology matrix & design decisions
├── SETUP_GUIDE.md        # Step-by-step setup & manual Android actions
├── STORAGE_REPORT.md     # Logical storage aggregation & volume analysis
├── SECURITY_AUDIT.md     # Threat model, hardening controls & verification
├── BENCHMARK_RESULTS.md  # Measured latency, throughput & thermal metrics
├── TEST_REPORT.md        # Observed pass/fail matrix across all features
├── RECOVERY_GUIDE.md     # Disaster recovery & device replacement guide
└── CHANGELOG.md          # Project version history
```

---

## Quick Start (Development & Deployment)

1. **Run unit/integration tests locally:**
   ```powershell
   .\.venv\Scripts\pytest.exe -v tests\test_cloudhub.py
   ```
2. **Deploy to Redmi A3x over ADB:**
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\deploy_to_phone.ps1 -Serial EM420H008268
   ```
3. **Connect over SSH (LAN or Tailscale):**
   ```powershell
   ssh -i $env:USERPROFILE\.ssh\cloudhub_ed25519 -p 8022 u0_a218@192.168.29.30
   ```
4. **Access Dashboard:**
   - Home LAN: `http://192.168.29.30:8090`
   - Worldwide (via Tailscale): `http://<redmi-tailscale-ip>:8090`
