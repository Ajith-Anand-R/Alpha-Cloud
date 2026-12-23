# Security Audit Report (`SECURITY_AUDIT.md` — v7.0)

**Updated:** 2026-12-23  
**Scope:** Alpha Cloud v7.0 Pure-Rust Backend, Embedded PWA Frontend, WebDAV, WhatsApp Vault, SQLite Backups, CCTV Proxy

---

## 1. Verified Controls

| Control | Implementation | Verification |
| :--- | :--- | :--- |
| **Password Hashing** | **Argon2id** (`19 MiB`, `t=2`, `p=1`) with transparent upgrade from legacy `pbkdf2_sha256$260000$` on login | Unit test `password_roundtrip_argon2_and_legacy_pbkdf2` |
| **Secrets at Rest** | `totp_secret` & `cctv_cameras.password_enc` encrypted with **XChaCha20-Poly1305** (`acsec1:`, BLAKE3 domain-separated KDF from `session.key`) | Unit test `secret_encryption_roundtrip_and_tamper` |
| **Encrypted DB Backups** | Daily `VACUUM INTO` snapshots compressed with **Zstandard** and encrypted with **XChaCha20-Poly1305** (`ACBK1`, `.db.zst.acbk`, chmod `0600`) before mirroring to microSD | Unit test `encrypted_zstd_backup_creates_valid_sqlite_snapshot` |
| **TOTP 2FA + Replay Guard** | RFC 6238 SHA-1 TOTP with `last_totp_step` replay rejection, auth gate on reset (`totp_setup`), and rate limiting | Unit tests `rfc6238_sha1_vector_matches`, `generated_secret_roundtrips` |
| **WebDAV Auth & 2FA** | Per-IP rate limit (20/min), `spawn_blocking` auth, raw password blocked when 2FA enabled; **per-device App Passwords** supported | Code review + compile |
| **Multi-User ACLs & Quotas** | Enforced across Drive, `upload_file`, `upload_init`, `v2/uploads`, `batch`, `duplicates`, `favorite`, `empty_trash`, `verify`, `shares`, `photos/*`, `media/*`, `fts_search`, and `wa_upload` (with pending session reservation) | Integration tests + code audit |
| **System Dir Isolation** | `scan_existing_files()` explicitly skips `_vault`, `_versions`, `_backups`, `_replicas`, `_trash`, `.alpha_uploads` | Integration test `versioning_acl_fts_and_offline_sd_work` |
| **XSS Protection** | `escJs()` `\uXXXX` escaping on **101** inline `app.js` JS args; pure `data-v6` delegated handlers in `v6_ui.js`; CI regex guard | `grep` check = `0` remaining; CI enforced |
| **Path Traversal Jail** | `normalize_virtual_path` + `safe_join_root` canonicalizing deepest existing ancestor even for non-existent target files | Unit test `path_normalization_and_traversal_jail` |
| **Rate Limiting & Proxy Trust** | Bounded `SlidingRateLimiter` (auto-prunes stale IPs); `X-Forwarded-For` honored **only** from `trusted_proxies` via `ConnectInfo<SocketAddr>`; rate limits on `login`, `redeem_share`, `totp_*`, and WebDAV | Unit tests + code review |
| **HTTP Headers** | `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: same-origin`, `Permissions-Policy`, dynamic `Secure` cookie + `HSTS` on HTTPS | Middleware in `main.rs` |
| **SSH Hardening** | OpenSSH on `:8022`, `PasswordAuthentication no`, Ed25519 key-only | Live phone verified |

---

## 2. Residual Risks & Operational Notes
1. **Plain HTTP on home LAN:** Over plain HTTP, session cookies cannot carry `Secure` and browsers disable WebCrypto/Background Fetch. Enable `tailscale serve --bg 8090` or a named Cloudflare Tunnel for HTTPS everywhere.
2. **Legacy unencrypted DB backup on microSD:** Remove old `cloudhub_20261223_080107.db` from `/storage/6BD3-31ED/CloudHub/_backups/` once a fresh `.db.zst.acbk` backup is generated on v7.0.
3. **WhatsApp Vault trust model:** Current mode encrypts files server-side using the user's passphrase (never stored) and briefly handles plaintext during ingest/in-memory chat preview. It is **not** true zero-knowledge E2EE.
4. **Tailscale (`tun0`):** Observed down on Redmi A3x during `2026-12-23` probe; ensure Tailscale app is signed in and running with Always-on VPN enabled.
5. **Galaxy M01 Core (Android 10 EOL):** Keep strictly on private LAN (`192.168.29.0/24`) with no router port forwarding.
