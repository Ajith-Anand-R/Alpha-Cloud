# Security Audit Report (`SECURITY_AUDIT.md`)

**Audit Date:** 2026-12-17  
**Scope:** Redmi A3x Primary Server, Galaxy M01 Core CCTV Node, JioFiber Network Boundary, CloudHub Codebase

---

## 1. Threat Boundary & Network Exposure

- **Public Internet Exposure:** **Zero ports forwarded** on the JioFiber router (`49.37.214.164` CGNAT). Neither SSH (`:8022`), CloudHub (`:8090`), nor HomeCam (`:8080` / `:8554`) is exposed publicly.
- **Remote Access Plane:** Tailscale (`com.tailscale.ipn` v1.106.7) provides end-to-end WireGuard encryption and device authentication (`Pending manual Tailscale sign-in on Redmi A3x`).
- **Device Integrity:** Both devices remain unrooted with `ro.boot.verifiedbootstate=green`, `ro.secure=1`, and SELinux `Enforcing`.

---

## 2. Implemented & Verified Controls

| Control | Implementation | Verification Result |
| :--- | :--- | :--- |
| **SSH Hardening** | OpenSSH `10.6p2` on `:8022`; `PasswordAuthentication no`, `PubkeyAuthentication yes`, `PermitRootLogin no`, Ed25519 key (`~/.ssh/cloudhub_ed25519`) | **Verified live:** Key login succeeded; password auth rejected with `Permission denied (publickey,keyboard-interactive)`. |
| **Unauthenticated API Rejection** | All CloudHub API routes (except `/api/health`, `/api/auth/setup`, `/api/auth/login`, and token-gated `/api/share/{token}`) require valid session token | **Verified live (`401`):** `GET /api/overview` without token returned HTTP `401`. |
| **Password Hashing** | PBKDF2-HMAC-SHA256 (`260,000` iterations, random 16-byte per-user salt, `hmac.compare_digest`) | **Verified (`pytest`):** Tested in `test_auth_enforcement_and_setup`. |
| **Session & Cookie Security** | `HttpOnly; SameSite=Lax` session cookie + SHA-256 hashed token stored in SQLite + configurable TTL (`86400s`) | **Verified (`pytest` + live login).** |
| **CSRF Protection** | Cookie-authenticated `POST/PUT/PATCH/DELETE` requests require matching `X-CSRF-Token` header | **Verified (`pytest`):** Missing CSRF header returned HTTP `403`. |
| **Login Rate Limiting** | Sliding window (`10/min` default, `5/min` in test) per client IP | **Verified (`pytest`):** 6th rapid failed login returned HTTP `429`. |
| **Path Traversal Jail** | `normalize_virtual_path` + `safe_join_root` canonical `Path.resolve()` containment check + null-byte rejection | **Verified (`pytest`):** `/../../etc/passwd` rejected with HTTP `400`. |
| **Upload Integrity & Temp Isolation** | Chunked/single uploads staged in `data/uploads_tmp` and verified against SHA-256 before moving to storage root | **Verified live:** 10 MB chunked upload SHA-256 verified. |
| **HTTP Security Headers** | `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: same-origin` | **Verified in Starlette middleware.** |
| **Secrets Hygiene** | `.gitignore` excludes `.env`, `secrets/`, `*.key`, `*.db`, `id_ed25519*`; `session.key` chmod `0600`; hosted app env values masked in `/api/apps` listing | **Verified by inspection.** |
| **CCTV Authentication** | Galaxy M01 Core (`192.168.29.121:8080`) enforces HTTP `401` before login; CloudHub proxies authenticated sessions over LAN | **Verified live:** `curl http://192.168.29.121:8080/api/status` returned `401`. |

---

## 3. Residual Risks & Recommendations

1. **HTTP inside Tailscale/LAN:** CloudHub listens on plain HTTP (`:8090`). Over Tailscale, WireGuard already encrypts all traffic end-to-end; on local home Wi-Fi, traffic is protected by WPA2-PSK. If untrusted users share home Wi-Fi, bind CloudHub to `127.0.0.1` + Tailscale IP only or terminate TLS via `tailscale serve` / local self-signed cert.
2. **HomeCam Pro RTSP (`:8554`) on M01 Core:** Only `:8080` `/api/status` was verified to enforce HTTP `401`. Whether `:8554` RTSP enforces authentication was **not verified**; keep M01 Core strictly on the private home LAN without router forwarding.
3. **Android 10 EOL Security Patch on M01 Core (`2023-01-01`):** Keep M01 Core isolated to LAN (`192.168.29.0/24`) with no public exposure and minimal installed apps.
4. **Dependency Scanning:** Installed packages in Termux (`starlette 1.10.0`, `uvicorn 0.58.0`, `python-multipart 0.0.36`, `pillow 13.0.0`) are current latest releases as of 2026-12-17; no automated CVE scanner (`pip-audit`) was run inside Termux.
