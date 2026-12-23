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

## 3. Follow-up hardening

- Sessions are checked against SQLite on each authenticated request and before live sync events and heartbeats. Logout and device revocation report database failures, and concurrent setup requests can create only one initial administrator.
- Secure cookies and HSTS depend on the configured proxy allowlist. A trusted proxy must overwrite `X-Forwarded-Proto` with the actual connection protocol before forwarding requests. Local HTTP remains available for current installations.
- File responses allow inline previews for selected formats and send other types as attachments. API and WebDAV responses disable browser caching. The PWA service worker caches only its public shell and assets.
- Database snapshots and archive mirrors stage files on the destination filesystem and publish them after synchronizing the file. Snapshot listing and retention ignore legacy temporary `.tmp.db` files. Restore integrity is covered by the SQLite snapshot round-trip test.
- The dependency audit cleared the seven reported vulnerabilities after upgrading bundled SQLite to `libsqlite3-sys` 0.39.1 and ZIP handling to `zip` 9.10.1. `chrono` still carries an unmaintained dependency warning. [SQLite advisory](https://rustsec.org/advisories/RUSTSEC-2026-0459), [ZIP advisory](https://rustsec.org/advisories/RUSTSEC-2026-0548), [Chrono advisory](https://rustsec.org/advisories/RUSTSEC-2026-0543)
- A deployment with an isolated origin for hosted applications, client-side E2EE for Vault backups, and a physical restore and rollback drill remain open.

## Client backups and hosted applications

The dashboard's Private encrypted backup form encrypts file contents and the original filename in the browser using AES-256-GCM and a PBKDF2-SHA256 passphrase-derived key. Each 1 MiB chunk authenticates its index and the format header. The server receives a randomly named ciphertext file. Download that file from Files and use the local decrypt form with the original passphrase. HTTPS or localhost is required for Web Crypto. Keep the passphrase separately because recovery requires it.

Hosted application responses use a sandboxed, opaque browser origin. Scripts can run inside that sandbox, while network connections are disabled. Hosted pages require an administrator session. Applications requiring same-origin storage or network calls need a separately configured origin and deployment design.

SQLite snapshots retain server-side encryption. The offline command `alpha-cloud restore-backup <encrypted-snapshot> <new-database-path>` uses the configured session key, authenticates the snapshot and runs SQLite integrity checking before publishing a new database. Restore into a new path and keep the existing database and key available for rollback.
