# Changelog (`CHANGELOG.md`)

## [1.0.0] - 2026-12-17
### Added
- **Phase 1 Audit (`DEVICE_AUDIT.md`):** Audited connected Redmi A3x (`EM420H008268`, Android 16) and Samsung Galaxy M01 Core (`RZ8R10FJKQX`, Android 10 Go), plus JioFiber CGNAT/IPv6 environment.
- **Phase 2 Architecture (`ARCHITECTURE.md`):** Selected Termux + Termux:Boot + Tailscale Android + OpenSSH + FastAPI/SQLite WAL + PWA Dashboard + HomeCam Pro CCTV gateway.
- **Phase 3 Server Environment (`scripts/`):** Added idempotent `termux_bootstrap.sh`, `start_cloudhub.sh`, `watchdog.sh`, `termux_boot.sh`, and `deploy_to_phone.ps1`.
- **Phase 4–10 Platform (`backend/`, `frontend/`):** Implemented unified multi-volume storage engine, resumable chunked uploads, SHA-256 integrity & deduplication, EXIF photo timeline & incremental backup, HomeCam Pro CCTV proxy & recording archiver, application hosting supervisor, security hardening, and responsive Dark/Light PWA dashboard.
- **Tests (`tests/test_cloudhub.py`):** Added automated security and integration test suite.
- **Tailscale & Standalone Verification:** Verified Tailscale `tun0` active (`100.81.7.38`), CloudHub reachable on `100.81.7.38:8090` while USB-unplugged from the Windows laptop, and configured initial admin account `Alpha`.
