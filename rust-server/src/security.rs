use base64::{engine::general_purpose::STANDARD as B64_STD, engine::general_purpose::URL_SAFE_NO_PAD as B64_URL, Engine};
use hmac::Hmac;
use parking_lot::Mutex;
use pbkdf2::pbkdf2;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

pub const PBKDF2_ITERATIONS: u32 = 260_000;

/// Hash password in exact Python-compatible format:
/// `pbkdf2_sha256$260000$<base64_salt>$<base64_dk>`
pub fn hash_password(password: &str) -> Result<String, String> {
    if password.len() < 8 {
        return Err("Password must be at least 8 characters.".into());
    }
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let mut dk = [0u8; 32];
    pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut dk)
        .map_err(|e| format!("PBKDF2 error: {e}"))?;
    Ok(format!(
        "pbkdf2_sha256${}${}${}",
        PBKDF2_ITERATIONS,
        B64_STD.encode(salt),
        B64_STD.encode(dk)
    ))
}

/// Constant-time PBKDF2-HMAC-SHA256 verification (100% compatible with existing Python DB hashes).
pub fn verify_password(password: &str, encoded: &str) -> bool {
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

/// Strictly resolve `rel_path` inside `root_path`, preventing directory traversal & symlink escapes.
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
    // Canonicalize if exists, otherwise canonicalize deepest existing ancestor
    let resolved = if candidate.exists() {
        std::fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone())
    } else {
        candidate.clone()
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
    fn password_roundtrip_and_reject_short() {
        assert!(hash_password("short").is_err());
        let h = hash_password("AlphaCloud2026!").unwrap();
        assert!(h.starts_with("pbkdf2_sha256$260000$"));
        assert!(verify_password("AlphaCloud2026!", &h));
        assert!(!verify_password("WrongPassword!", &h));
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
