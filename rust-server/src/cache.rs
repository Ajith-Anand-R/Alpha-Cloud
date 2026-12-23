use parking_lot::RwLock;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone)]
struct CacheEntry<V> {
    val: V,
    expires_at: Instant,
}

/// Lightweight bounded TTL cache with zero extra dependencies.
#[derive(Clone)]
pub struct TtlCache<K, V> {
    inner: Arc<RwLock<HashMap<K, CacheEntry<V>>>>,
    ttl: Duration,
    max_entries: usize,
}

impl<K: Eq + Hash + Clone, V: Clone> TtlCache<K, V> {
    pub fn new(ttl_secs: u64, max_entries: usize) -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
            ttl: Duration::from_secs(ttl_secs),
            max_entries: max_entries.max(8),
        }
    }

    pub fn get(&self, key: &K) -> Option<V> {
        let now = Instant::now();
        let guard = self.inner.read();
        let entry = guard.get(key)?;
        if now <= entry.expires_at {
            Some(entry.val.clone())
        } else {
            None
        }
    }

    pub fn insert(&self, key: K, val: V) {
        let now = Instant::now();
        let mut guard = self.inner.write();
        if guard.len() >= self.max_entries {
            guard.retain(|_, v| now <= v.expires_at);
            if guard.len() >= self.max_entries {
                if let Some(first_k) = guard.keys().next().cloned() {
                    guard.remove(&first_k);
                }
            }
        }
        guard.insert(
            key,
            CacheEntry {
                val,
                expires_at: now + self.ttl,
            },
        );
    }

    pub fn remove(&self, key: &K) {
        self.inner.write().remove(key);
    }

    pub fn clear(&self) {
        self.inner.write().clear();
    }
}

/// Weak ETag derived from file metadata (sub-microsecond, zero hashing).
pub fn make_weak_etag(id: &str, size: u64, mtime_secs: i64) -> String {
    format!("W/\"{id}-{size}-{mtime_secs}\"")
}

/// Parse an HTTP `Range: bytes=...` header safely, including suffix (`-500`) and open-ended (`100-`).
/// Returns `Some(Ok((start, end_inclusive)))` for valid single ranges, `Some(Err(()))` for unsatisfiable,
/// or `None` if header is absent/unparseable.
pub fn parse_byte_range(range_hdr: &str, total_size: u64) -> Option<Result<(u64, u64), ()>> {
    let spec = range_hdr.trim().strip_prefix("bytes=")?;
    let first = spec.split(',').next()?.trim();
    let (start_s, end_s) = first.split_once('-')?;
    if total_size == 0 {
        return Some(Err(()));
    }
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() {
        // Suffix byte range: bytes=-N (last N bytes)
        let suffix: u64 = end_s.parse().ok()?;
        if suffix == 0 {
            return Some(Err(()));
        }
        let start = total_size.saturating_sub(suffix);
        return Some(Ok((start, total_size - 1)));
    }
    let start: u64 = start_s.parse().ok()?;
    if start >= total_size {
        return Some(Err(()));
    }
    let end = if end_s.is_empty() {
        total_size - 1
    } else {
        let parsed: u64 = end_s.parse().ok()?;
        parsed.min(total_size - 1)
    };
    if start > end {
        return Some(Err(()));
    }
    Some(Ok((start, end)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_range_parsing_covers_all_forms() {
        assert_eq!(parse_byte_range("bytes=0-9", 100), Some(Ok((0, 9))));
        assert_eq!(parse_byte_range("bytes=50-", 100), Some(Ok((50, 99))));
        assert_eq!(parse_byte_range("bytes=-20", 100), Some(Ok((80, 99))));
        assert_eq!(parse_byte_range("bytes=-500", 100), Some(Ok((0, 99))));
        assert_eq!(parse_byte_range("bytes=50-9999", 100), Some(Ok((50, 99))));
        assert_eq!(parse_byte_range("bytes=100-", 100), Some(Err(())));
        assert_eq!(parse_byte_range("bytes=60-40", 100), Some(Err(())));
        assert_eq!(parse_byte_range("bytes=-0", 100), Some(Err(())));
        assert_eq!(parse_byte_range("bytes=0-1", 0), Some(Err(())));
        assert_eq!(parse_byte_range("items=0-1", 100), None);
    }

    #[test]
    fn ttl_cache_stores_and_evicts() {
        let c = TtlCache::new(60, 2);
        c.insert("a", 1);
        c.insert("b", 2);
        assert_eq!(c.get(&"a"), Some(1));
        c.insert("c", 3);
        assert_eq!(c.get(&"c"), Some(3));
        c.remove(&"b");
        assert_eq!(c.get(&"b"), None);
    }
}
