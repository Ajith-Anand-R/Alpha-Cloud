use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use base64::{engine::general_purpose::STANDARD as B64_STD, engine::general_purpose::URL_SAFE_NO_PAD as B64_URL, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hmac::Hmac;
use parking_lot::Mutex;
use pbkdf2::pbkdf2;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

#[allow(dead_code)]
pub const PBKDF2_ITERATIONS: u32 = 260_000;
const SECRET_PREFIX: &str = "acsec1:";

fn argon2_instance() -> Argon2<'static> {
    // Tuned for Redmi A3x (2.74 GiB RAM): 19 MiB mem, t=2, p=1 (~OWASP minimum interactive)
    let params = Params::new(19 * 1024, 2, 1, Some(32)).expect("valid argon2 params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Hash password using Argon2id (PHC format `$argon2id$...`).
pub fn hash_password(password: &str) -> Result<String, String> {
    if password.len() < 8 {
        return Err("Password must be at least 8 characters.".into());
    }
    let mut salt_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|e| format!("Salt error: {e}"))?;
    argon2_instance()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("Argon2id error: {e}"))
}

/// Returns true if stored hash uses legacy PBKDF2 and should be transparently upgraded on login.
pub fn needs_rehash(encoded: &str) -> bool {
    encoded.starts_with("pbkdf2_sha256$")
}

/// Constant-time verification supporting both Argon2id (`$argon2id$...`) and legacy PBKDF2 (`pbkdf2_sha256$...`).
pub fn verify_password(password: &str, encoded: &str) -> bool {
    if encoded.starts_with("$argon2") {
        let Ok(parsed) = PasswordHash::new(encoded) else { return false };
        return Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok();
    }
    let mut parts = encoded.splitn(4, '$');
    let (Some(alg), Some(iters_s), Some(salt_b64), Some(dk_b64)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if alg != "pbkdf2_sha256" {
        return false;
    }
    let Ok(iters) = iters_s.parse::<u32>() else { return false };
    let Ok(salt) = B64_STD.decode(salt_b64.as_bytes()) else { return false };
    let Ok(expected) = B64_STD.decode(dk_b64.as_bytes()) else { return false };
    if expected.is_empty() || expected.len() > 128 {
        return false;
    }
    let mut actual = vec![0u8; expected.len()];
    if pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &salt, iters, &mut actual).is_err() {
        return false;
    }
    bool::from(actual.ct_eq(&expected))
}

/// Domain-separated 256-bit key derived from `session.key` via BLAKE3 KDF.
pub fn derive_app_key(master_key: &str, context: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(master_key.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Encrypt small secret at rest (e.g., TOTP secret, CCTV password) using XChaCha20-Poly1305.
pub fn encrypt_secret(master_key: &str, context: &str, plaintext: &str) -> Result<String, String> {
    if plaintext.is_empty() {
        return Ok(String::new());
    }
    let key = derive_app_key(master_key, context);
    let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;
    let mut nonce_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, Payload { msg: plaintext.as_bytes(), aad: context.as_bytes() })
        .map_err(|_| "Secret encryption failed".to_string())?;
    let mut blob = Vec::with_capacity(24 + ct.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ct);
    Ok(format!("{SECRET_PREFIX}{}", B64_STD.encode(blob)))
}

/// Decrypt secret produced by `encrypt_secret`. Returns `(plaintext, was_legacy_plaintext)`.
pub fn decrypt_secret(master_key: &str, context: &str, stored: &str) -> Result<(String, bool), String> {
    if stored.is_empty() {
        return Ok((String::new(), false));
    }
    let Some(b64) = stored.strip_prefix(SECRET_PREFIX) else {
        // Legacy plaintext row — caller may re-encrypt in place
        return Ok((stored.to_string(), true));
    };
    let blob = B64_STD.decode(b64.as_bytes()).map_err(|_| "Corrupt encrypted secret")?;
    if blob.len() < 24 + 16 {
        return Err("Truncated encrypted secret".into());
    }
    let key = derive_app_key(master_key, context);
    let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;
    let nonce = XNonce::from_slice(&blob[..24]);
    let pt = cipher
        .decrypt(nonce, Payload { msg: &blob[24..], aad: context.as_bytes() })
        .map_err(|_| "Secret decryption failed (wrong key or tampered data)".to_string())?;
    let s = String::from_utf8(pt).map_err(|_| "Decrypted secret is not UTF-8")?;
    Ok((s, false))
}

/// Fast streaming BLAKE3 file checksum (~5-10x faster than SHA-256 on ARM Cortex-A55).
pub fn compute_blake3(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("Failed opening {}: {e}", path.display()))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("Read error: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Single-pass dual streaming hash (SHA-256 + BLAKE3): reads each file from disk only ONCE.
pub fn compute_sha256_and_blake3(path: &Path) -> Result<(String, String), String> {
    let mut f = File::open(path).map_err(|e| format!("Failed opening {}: {e}", path.display()))?;
    let mut sha = Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("Read error: {e}"))?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        sha.update(chunk);
        b3.update(chunk);
    }
    Ok((hex::encode(sha.finalize()), b3.finalize().to_hex().to_string()))
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn random_token_urlsafe(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    B64_URL.encode(&buf)
}

pub fn new_csrf_token() -> String {
    random_token_urlsafe(24)
}

pub fn is_trusted_proxy(peer_ip: Option<IpAddr>, trusted: &[String]) -> bool {
    let Some(ip) = peer_ip else { return false };
    let ip_s = ip.to_string();
    trusted.iter().any(|t| {
        let clean = t.trim();
        clean == ip_s || clean.parse::<IpAddr>().ok() == Some(ip)
    })
}

pub fn normalize_virtual_path(vpath: &str) -> Result<String, String> {
    let cleaned = if vpath.is_empty() { "/" } else { vpath }.replace('\\', "/");
    let cleaned = cleaned.trim();
    if cleaned.contains('\0') {
        return Err("Invalid path".into());
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in cleaned.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err("Parent traversal '..' not allowed".into());
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        Ok("/".into())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

/// Strictly resolve `rel_path` inside `root_path`, preventing directory traversal & symlink escapes
/// even when the target file does not yet exist (walks up to deepest existing ancestor).
pub fn safe_join_root(root_path: &Path, rel_path: &str) -> Result<PathBuf, String> {
    let root = std::fs::canonicalize(root_path).unwrap_or_else(|_| root_path.to_path_buf());
    let cleaned = rel_path.replace('\\', "/");
    let cleaned = cleaned.trim_start_matches('/');
    if cleaned.contains('\0') {
        return Err("Null byte in path".into());
    }
    let mut candidate = root.clone();
    for seg in cleaned.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err("Path traversal rejected".into());
        }
        let p = Path::new(seg);
        if p.components().any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_))) {
            return Err("Invalid path segment".into());
        }
        candidate.push(seg);
    }

    let resolved = if candidate.exists() {
        std::fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone())
    } else {
        // Walk up to deepest existing ancestor and canonicalize it, then re-append missing tail
        let mut ancestor = candidate.as_path();
        let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
        while !ancestor.exists() {
            if let Some(name) = ancestor.file_name() {
                tail.push(name);
            }
            match ancestor.parent() {
                Some(p) if !p.as_os_str().is_empty() => ancestor = p,
                _ => break,
            }
        }
        let mut base = if ancestor.exists() {
            std::fs::canonicalize(ancestor).unwrap_or_else(|_| ancestor.to_path_buf())
        } else {
            root.clone()
        };
        for seg in tail.into_iter().rev() {
            base.push(seg);
        }
        base
    };

    if resolved != root && !resolved.starts_with(&root) {
        return Err("Resolved path escapes storage root".into());
    }
    Ok(resolved)
}

pub struct SlidingRateLimiter {
    max_attempts: usize,
    window: Duration,
    hits: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl SlidingRateLimiter {
    pub fn new(max_attempts: usize, window_seconds: u64) -> Self {
        Self {
            max_attempts,
            window: Duration::from_secs(window_seconds),
            hits: Mutex::new(HashMap::new()),
        }
    }

    pub fn allow(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut map = self.hits.lock();
        // Bound memory under rotating-IP floods
        if map.len() > 256 {
            map.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.duration_since(front) >= self.window {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            if map.len() > 1024 {
                if let Some(k) = map.keys().next().cloned() {
                    map.remove(&k);
                }
            }
        }
        let q = map.entry(key.to_string()).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= self.window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.max_attempts {
            return false;
        }
        q.push_back(now);
        true
    }

    pub fn reset(&self, key: &str) {
        self.hits.lock().remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_roundtrip_argon2_and_legacy_pbkdf2() {
        assert!(hash_password("short").is_err());
        let h = hash_password("AlphaCloud2026!").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(!needs_rehash(&h));
        assert!(verify_password("AlphaCloud2026!", &h));
        assert!(!verify_password("WrongPassword!", &h));

        // Legacy PBKDF2 compatibility
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        let mut dk = [0u8; 32];
        pbkdf2::<Hmac<Sha256>>(b"LegacyPass1!", &salt, 10_000, &mut dk).unwrap();
        let legacy = format!("pbkdf2_sha256$10000${}${}", B64_STD.encode(salt), B64_STD.encode(dk));
        assert!(needs_rehash(&legacy));
        assert!(verify_password("LegacyPass1!", &legacy));
        assert!(!verify_password("Nope12345!", &legacy));
    }

    #[test]
    fn secret_encryption_roundtrip_and_tamper() {
        let k = "super-master-key-for-testing-alpha-cloud-32bytes";
        let enc = encrypt_secret(k, "alpha-cloud:totp", "JBSWY3DPEHPK3PXP").unwrap();
        assert!(enc.starts_with(SECRET_PREFIX));
        let (pt, legacy) = decrypt_secret(k, "alpha-cloud:totp", &enc).unwrap();
        assert_eq!(pt, "JBSWY3DPEHPK3PXP");
        assert!(!legacy);
        // Context mismatch fails
        assert!(decrypt_secret(k, "alpha-cloud:cctv", &enc).is_err());
        // Legacy plaintext passes with legacy=true
        let (pt2, legacy2) = decrypt_secret(k, "alpha-cloud:totp", "PLAIN").unwrap();
        assert_eq!(pt2, "PLAIN");
        assert!(legacy2);
    }

    #[test]
    fn blake3_file_hash_matches_direct() {
        let p = std::env::temp_dir().join("alpha_blake3_test.bin");
        let data = b"Alpha Cloud BLAKE3 streaming integrity test!";
        std::fs::write(&p, data).unwrap();
        let got = compute_blake3(&p).unwrap();
        let exp = blake3::hash(data).to_hex().to_string();
        assert_eq!(got, exp);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn path_normalization_and_traversal_jail() {
        assert_eq!(normalize_virtual_path("Photos//2026/").unwrap(), "/Photos/2026");
        assert!(normalize_virtual_path("/../../etc/passwd").is_err());
        assert!(normalize_virtual_path("/foo\0bar").is_err());
        let root = std::env::temp_dir().join("alpha_cloud_jail_test");
        let _ = std::fs::create_dir_all(&root);
        assert!(safe_join_root(&root, "ok/file.txt").is_ok());
        assert!(safe_join_root(&root, "../escape").is_err());
        assert!(safe_join_root(&root, "nonexistent/../../escape").is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rate_limiter_blocks_after_threshold() {
        let rl = SlidingRateLimiter::new(2, 60);
        assert!(rl.allow("ip1"));
        assert!(rl.allow("ip1"));
        assert!(!rl.allow("ip1"));
        rl.reset("ip1");
        assert!(rl.allow("ip1"));
    }
}
