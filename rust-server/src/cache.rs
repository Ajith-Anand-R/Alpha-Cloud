use moka::sync::Cache;
use std::hash::Hash;
use std::sync::Arc;
use std::time::Duration;

/// Bounded concurrent TTL cache backed by `moka` (lock-free reads, automatic expiration & LRU/TinyLFU eviction).
#[derive(Clone)]
pub struct TtlCache<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    inner: Arc<Cache<K, V>>,
}

impl<K, V> TtlCache<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    pub fn new(ttl_secs: u64, max_entries: usize) -> Self {
        let cap = max_entries.max(8) as u64;
        let cache = Cache::builder()
            .max_capacity(cap)
            .time_to_live(Duration::from_secs(ttl_secs.max(1)))
            .build();
        Self {
            inner: Arc::new(cache),
        }
    }

    pub fn get(&self, key: &K) -> Option<V> {
        self.inner.get(key)
    }

    pub fn insert(&self, key: K, val: V) {
        self.inner.insert(key, val);
    }

    pub fn remove(&self, key: &K) {
        self.inner.invalidate(key);
    }

    pub fn clear(&self) {
        self.inner.invalidate_all();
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
        let c = TtlCache::new(60, 8);
        c.insert("a", 1);
        c.insert("b", 2);
        assert_eq!(c.get(&"a"), Some(1));
        c.insert("c", 3);
        assert_eq!(c.get(&"c"), Some(3));
        c.remove(&"b");
        assert_eq!(c.get(&"b"), None);
        c.clear();
        assert_eq!(c.get(&"a"), None);
    }
}
