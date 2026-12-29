use crate::db::{now_ts, Database};
use parking_lot::Mutex;
use regex::Regex;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncEvent {
    pub seq: i64,
    #[serde(rename = "type")]
    pub event_type: String,
    pub scope: String,
    pub actor: String,
    pub source_device_id: Option<String>,
    pub target_user_id: Option<i64>,
    pub payload: Value,
    pub ts: i64,
}

#[derive(Debug, Clone)]
pub struct ParsedUa {
    pub device_type: String,
    pub browser: String,
    pub os_name: String,
    pub default_name: String,
}

pub fn parse_user_agent(ua: &str) -> ParsedUa {
    let s = ua.trim().to_lowercase();
    let device_type = if s.contains("ipad") || (s.contains("android") && !s.contains("mobile")) || s.contains("tablet") {
        "tablet"
    } else if s.contains("iphone") || s.contains("ipod") || s.contains("android") || s.contains("mobile") || s.contains("windows phone") {
        "mobile"
    } else {
        "desktop"
    };

    let browser = if s.contains("edg/") || s.contains("edge/") {
        "Edge"
    } else if s.contains("opr/") || s.contains("opera") {
        "Opera"
    } else if s.contains("firefox/") || s.contains("fxios") {
        "Firefox"
    } else if s.contains("crios") || (s.contains("chrome/") && !s.contains("chromium")) {
        "Chrome"
    } else if s.contains("safari/") && !s.contains("chrome/") {
        "Safari"
    } else if s.contains("curl/") {
        "curl"
    } else if s.contains("python") || s.contains("httpx") {
        "API Client"
    } else {
        "Browser"
    };

    let os_name = if s.contains("iphone") {
        "iPhone".to_string()
    } else if s.contains("ipad") {
        "iPad".to_string()
    } else if s.contains("android") {
        let re = Regex::new(r"android\s+([0-9]+)").ok();
        if let Some(m) = re.and_then(|r| r.captures(&s)).and_then(|c| c.get(1)) {
            format!("Android {}", m.as_str())
        } else {
            "Android".to_string()
        }
    } else if s.contains("windows") {
        "Windows".to_string()
    } else if s.contains("mac os x") || s.contains("macintosh") {
        "macOS".to_string()
    } else if s.contains("cros") {
        "ChromeOS".to_string()
    } else if s.contains("linux") {
        "Linux".to_string()
    } else {
        "Device".to_string()
    };

    let default_name = match os_name.as_str() {
        "Windows" => "Windows PC".to_string(),
        "macOS" => "Mac".to_string(),
        "Linux" => "Linux PC".to_string(),
        "ChromeOS" => "Chromebook".to_string(),
        "iPhone" => "iPhone".to_string(),
        "iPad" => "iPad".to_string(),
        other if other.starts_with("Android") => format!("{other} Phone"),
        _ => "Device".to_string(),
    };

    ParsedUa {
        device_type: device_type.to_string(),
        browser: browser.to_string(),
        os_name,
        default_name,
    }
}

pub fn default_prefs() -> Value {
    json!({
        "theme": "amoled",
        "drive_view": "grid",
        "photo_density": "comfortable",
        "sidebar_collapsed": false,
        "auto_sync_toasts": true,
        "compact_numbers": false
    })
}

pub fn sanitize_prefs(raw: &Value) -> serde_json::Map<String, Value> {
    let mut out = serde_json::Map::new();
    let Some(obj) = raw.as_object() else { return out };
    for (k, v) in obj {
        match k.as_str() {
            "theme" => {
                if let Some(s) = v.as_str() {
                    let mapped = match s {
                        "amoled" | "slate" | "light" => Some(s),
                        "dark" | "system" => Some("amoled"),
                        _ => None,
                    };
                    if let Some(theme) = mapped {
                        out.insert(k.clone(), json!(theme));
                    }
                }
            }
            "drive_view" => {
                if let Some(s) = v.as_str() {
                    if matches!(s, "grid" | "list") {
                        out.insert(k.clone(), json!(s));
                    }
                }
            }
            "photo_density" => {
                if let Some(s) = v.as_str() {
                    if matches!(s, "compact" | "comfortable" | "spacious") {
                        out.insert(k.clone(), json!(s));
                    }
                }
            }
            "sidebar_collapsed" | "auto_sync_toasts" | "compact_numbers" => {
                if let Some(b) = v.as_bool() {
                    out.insert(k.clone(), json!(b));
                }
            }
            _ => {}
        }
    }
    out
}

struct SyncInner {
    history: VecDeque<SyncEvent>,
    device_streams: HashMap<String, usize>,
    last_seq: i64,
    last_prune_at: i64,
}

#[derive(Clone)]
pub struct SyncHub {
    db: Database,
    tx: broadcast::Sender<SyncEvent>,
    inner: Arc<Mutex<SyncInner>>,
}

impl SyncHub {
    pub fn new(db: Database) -> Self {
        let (tx, _) = broadcast::channel(256);
        let (last_seq, history) = {
            let conn = db.lock();
            let last: i64 = conn
                .query_row("SELECT COALESCE(MAX(seq), 0) FROM sync_events", [], |r| r.get(0))
                .unwrap_or(0);
            let mut items = VecDeque::with_capacity(128);
            if let Ok(mut stmt) = conn.prepare(
                "SELECT seq, event_type, scope, actor, source_device_id, target_user_id, payload_json, ts \
                 FROM sync_events ORDER BY seq DESC LIMIT 120",
            ) {
                let mut rows: Vec<SyncEvent> = stmt
                    .query_map([], |r| {
                        let p_str: String = r.get(6)?;
                        Ok(SyncEvent {
                            seq: r.get(0)?,
                            event_type: r.get(1)?,
                            scope: r.get(2)?,
                            actor: r.get(3)?,
                            source_device_id: r.get(4)?,
                            target_user_id: r.get(5)?,
                            payload: serde_json::from_str(&p_str).unwrap_or_else(|_| json!({})),
                            ts: r.get(7)?,
                        })
                    })
                    .map(|it| it.filter_map(Result::ok).collect())
                    .unwrap_or_default();
                rows.reverse();
                for e in rows {
                    items.push_back(e);
                }
            }
            (last, items)
        };

        let hub = Self {
            db,
            tx,
            inner: Arc::new(Mutex::new(SyncInner {
                history,
                device_streams: HashMap::new(),
                last_seq,
                last_prune_at: 0,
            })),
        };
        let (pruned_devs, pruned_sess) = hub.prune_stale_devices(true);
        if pruned_devs > 0 || pruned_sess > 0 {
            tracing::info!(pruned_devs, pruned_sess, "Pruned expired sessions and stale sync devices on startup");
        }
        hub
    }

    /// Removes expired sessions and orphaned/expired `sync_devices` rows that have no active SSE stream.
    /// Throttled to once every 60s unless `force` is true.
    pub fn prune_stale_devices(&self, force: bool) -> (usize, usize) {
        let now = now_ts();
        {
            let mut inner = self.inner.lock();
            if !force && now - inner.last_prune_at < 60 {
                return (0, 0);
            }
            inner.last_prune_at = now;
        }
        let online_ids = self.online_device_ids();
        let conn = self.db.lock();
        let pruned_sess = conn
            .execute("DELETE FROM sessions WHERE expires_at <= ?", params![now])
            .unwrap_or(0);
        let stale_ids: Vec<String> = conn
            .prepare(
                "SELECT d.device_id FROM sync_devices d \
                 LEFT JOIN sessions s ON s.token_hash = d.session_token_hash \
                 WHERE s.token_hash IS NULL OR s.expires_at <= ?",
            )
            .and_then(|mut stmt| {
                stmt.query_map(params![now], |r| r.get::<_, String>(0))
                    .map(|it| it.filter_map(Result::ok).collect())
            })
            .unwrap_or_default();
        let mut pruned_devs = 0usize;
        for id in stale_ids {
            if online_ids.contains(&id) {
                continue;
            }
            if conn.execute("DELETE FROM sync_devices WHERE device_id = ?", params![id]).unwrap_or(0) > 0 {
                pruned_devs += 1;
            }
        }
        (pruned_devs, pruned_sess)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<SyncEvent> {
        self.tx.subscribe()
    }

    pub fn current_seq(&self) -> i64 {
        self.inner.lock().last_seq
    }

    pub fn online_device_count(&self) -> usize {
        self.inner.lock().device_streams.values().filter(|&&c| c > 0).count()
    }

    pub fn active_stream_count(&self) -> usize {
        self.inner.lock().device_streams.values().sum()
    }

    pub fn online_device_ids(&self) -> HashSet<String> {
        self.inner
            .lock()
            .device_streams
            .iter()
            .filter(|(_, &c)| c > 0)
            .map(|(k, _)| k.clone())
            .collect()
    }

    pub fn register_stream(&self, device_id: &str) {
        let mut inner = self.inner.lock();
        *inner.device_streams.entry(device_id.to_string()).or_insert(0) += 1;
    }

    pub fn unregister_stream(&self, device_id: &str) {
        let mut inner = self.inner.lock();
        if let Some(c) = inner.device_streams.get_mut(device_id) {
            if *c <= 1 {
                inner.device_streams.remove(device_id);
            } else {
                *c -= 1;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn publish(
        &self,
        event_type: &str,
        scope: &str,
        payload: Value,
        actor: &str,
        source_device_id: Option<&str>,
        target_user_id: Option<i64>,
        persist: bool,
    ) -> SyncEvent {
        let ts = now_ts();
        let seq = if persist {
            let conn = self.db.lock();
            let _ = conn.execute(
                "INSERT INTO sync_events (event_type, scope, actor, source_device_id, target_user_id, payload_json, ts) \
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
                params![event_type, scope, actor, source_device_id, target_user_id, payload.to_string(), ts],
            );
            let s = conn.last_insert_rowid();
            if s % 50 == 0 {
                let _ = conn.execute(
                    "DELETE FROM sync_events WHERE seq NOT IN (SELECT seq FROM sync_events ORDER BY seq DESC LIMIT 500)",
                    [],
                );
            }
            s
        } else {
            self.inner.lock().last_seq
        };

        let evt = SyncEvent {
            seq,
            event_type: event_type.to_string(),
            scope: scope.to_string(),
            actor: actor.to_string(),
            source_device_id: source_device_id.map(|s| s.to_string()),
            target_user_id,
            payload,
            ts,
        };

        {
            let mut inner = self.inner.lock();
            if persist {
                if seq > inner.last_seq {
                    inner.last_seq = seq;
                }
                if inner.history.len() >= 300 {
                    inner.history.pop_front();
                }
                inner.history.push_back(evt.clone());
            }
        }
        let _ = self.tx.send(evt.clone());
        evt
    }

    pub fn changes_since(&self, since_seq: i64, user_id: Option<i64>, is_admin: bool, limit: usize) -> Vec<SyncEvent> {
        let since = since_seq.max(0);
        {
            let inner = self.inner.lock();
            if let Some(first) = inner.history.front() {
                if since >= first.seq - 1 {
                    let mut out: Vec<SyncEvent> = inner
                        .history
                        .iter()
                        .filter(|e| {
                            e.seq > since
                                && (e.target_user_id.is_none() || is_admin || e.target_user_id == user_id)
                        })
                        .cloned()
                        .collect();
                    if out.len() > limit {
                        out = out.split_off(out.len() - limit);
                    }
                    return out;
                }
            }
        }
        let conn = self.db.lock();
        let sql = if is_admin || user_id.is_none() {
            "SELECT seq, event_type, scope, actor, source_device_id, target_user_id, payload_json, ts \
             FROM sync_events WHERE seq > ? ORDER BY seq ASC LIMIT ?"
        } else {
            "SELECT seq, event_type, scope, actor, source_device_id, target_user_id, payload_json, ts \
             FROM sync_events WHERE seq > ? AND (target_user_id IS NULL OR target_user_id = ?) ORDER BY seq ASC LIMIT ?"
        };
        let mut stmt = match conn.prepare(sql) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<SyncEvent> {
            let p_str: String = r.get(6)?;
            Ok(SyncEvent {
                seq: r.get(0)?,
                event_type: r.get(1)?,
                scope: r.get(2)?,
                actor: r.get(3)?,
                source_device_id: r.get(4)?,
                target_user_id: r.get(5)?,
                payload: serde_json::from_str(&p_str).unwrap_or_else(|_| json!({})),
                ts: r.get(7)?,
            })
        };
        let rows = if is_admin || user_id.is_none() {
            stmt.query_map(params![since, limit as i64], map_row)
        } else {
            stmt.query_map(params![since, user_id.unwrap_or(0), limit as i64], map_row)
        };
        rows.map(|it| it.filter_map(Result::ok).collect()).unwrap_or_default()
    }

    pub fn get_preferences(&self, user_id: i64) -> Value {
        let conn = self.db.lock();
        let row: Option<(String, i64, i64)> = conn
            .query_row(
                "SELECT prefs_json, version, updated_at FROM user_preferences WHERE user_id = ?",
                params![user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .unwrap_or(None);
        let mut merged = default_prefs();
        if let Some((pj, version, updated_at)) = row {
            if let Ok(parsed) = serde_json::from_str::<Value>(&pj) {
                if let Some(m) = merged.as_object_mut() {
                    for (k, v) in sanitize_prefs(&parsed) {
                        m.insert(k, v);
                    }
                }
            }
            json!({ "preferences": merged, "version": version, "updated_at": updated_at })
        } else {
            json!({ "preferences": merged, "version": 1, "updated_at": 0 })
        }
    }

    pub fn update_preferences(&self, user_id: i64, updates: &Value, actor: &str, source_device_id: Option<&str>) -> Value {
        let clean = sanitize_prefs(updates);
        let now = now_ts();
        let (merged, version) = {
            let conn = self.db.lock();
            let row: Option<(String, i64)> = conn
                .query_row(
                    "SELECT prefs_json, version FROM user_preferences WHERE user_id = ?",
                    params![user_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .unwrap_or(None);
            let mut merged = default_prefs();
            let mut version = 1i64;
            if let Some((pj, ver)) = row {
                if let Ok(parsed) = serde_json::from_str::<Value>(&pj) {
                    if let Some(m) = merged.as_object_mut() {
                        for (k, v) in sanitize_prefs(&parsed) {
                            m.insert(k, v);
                        }
                    }
                }
                version = ver + 1;
            }
            if let Some(m) = merged.as_object_mut() {
                for (k, v) in clean {
                    m.insert(k, v);
                }
            }
            let _ = conn.execute(
                "INSERT INTO user_preferences (user_id, prefs_json, version, updated_at) VALUES (?, ?, ?, ?) \
                 ON CONFLICT(user_id) DO UPDATE SET prefs_json=excluded.prefs_json, version=excluded.version, updated_at=excluded.updated_at",
                params![user_id, merged.to_string(), version, now],
            );
            (merged, version)
        };
        let res = json!({ "preferences": merged, "version": version, "updated_at": now });
        self.publish("preferences_updated", "preferences", res.clone(), actor, source_device_id, Some(user_id), true);
        res
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_device(
        &self,
        device_id: &str,
        user_id: i64,
        session_token_hash: Option<&str>,
        user_agent: &str,
        ip: &str,
        device_name: Option<&str>,
        active_tab: Option<&str>,
        sync_cursor: Option<i64>,
    ) -> Value {
        let parsed = parse_user_agent(user_agent);
        let now = now_ts();
        let mut clean_id: String = device_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            .take(80)
            .collect();
        if clean_id.is_empty() {
            clean_id = format!("dev-{now}");
        }
        let clean_name = device_name.unwrap_or("").trim().chars().take(60).collect::<String>();
        let clean_tab = active_tab.unwrap_or("").trim().chars().take(32).collect::<String>();
        let cur_seq = self.current_seq();

        let conn = self.db.lock();
        let mut existing: Option<(i64, String, String, i64)> = conn
            .query_row(
                "SELECT user_id, device_name, last_tab, sync_cursor FROM sync_devices WHERE device_id = ?",
                params![clean_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .unwrap_or(None);

        if let Some((owner, _, _, _)) = &existing {
            if *owner != user_id {
                clean_id = format!("{}-{user_id}", &clean_id[..clean_id.len().min(64)]);
                existing = conn
                    .query_row(
                        "SELECT user_id, device_name, last_tab, sync_cursor FROM sync_devices WHERE device_id = ?",
                        params![clean_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()
                    .unwrap_or(None);
            }
        }

        let alias_name: Option<String> = conn
            .query_row(
                "SELECT custom_name FROM device_aliases WHERE device_id = ?",
                params![clean_id],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);

        if let Some((_, ex_name, ex_tab, ex_cur)) = existing {
            let save_name = if let Some(alias) = alias_name.filter(|s| !s.trim().is_empty()) {
                alias
            } else if !clean_name.is_empty() && !clean_name.contains(" on ") {
                let _ = conn.execute(
                    "INSERT INTO device_aliases (device_id, custom_name, updated_at) VALUES (?, ?, ?) \
                     ON CONFLICT(device_id) DO UPDATE SET custom_name=excluded.custom_name, updated_at=excluded.updated_at",
                    params![clean_id, clean_name, now],
                );
                clean_name
            } else if ex_name.contains(" on ") {
                parsed.default_name.clone()
            } else {
                ex_name
            };
            let save_tab = if clean_tab.is_empty() { ex_tab } else { clean_tab };
            let save_cur = sync_cursor.unwrap_or(ex_cur);
            let _ = conn.execute(
                "UPDATE sync_devices SET session_token_hash=COALESCE(?, session_token_hash), device_name=?, \
                 device_type=?, browser=?, os_name=?, ip=?, last_tab=?, sync_cursor=?, last_seen_at=? WHERE device_id=?",
                params![
                    session_token_hash, save_name, parsed.device_type, parsed.browser, parsed.os_name,
                    ip, save_tab, save_cur, now, clean_id
                ],
            );
        } else {
            let save_name = if let Some(alias) = alias_name.filter(|s| !s.trim().is_empty()) {
                alias
            } else if !clean_name.is_empty() && !clean_name.contains(" on ") {
                let _ = conn.execute(
                    "INSERT INTO device_aliases (device_id, custom_name, updated_at) VALUES (?, ?, ?) \
                     ON CONFLICT(device_id) DO UPDATE SET custom_name=excluded.custom_name, updated_at=excluded.updated_at",
                    params![clean_id, clean_name, now],
                );
                clean_name
            } else {
                parsed.default_name
            };
            let save_tab = if clean_tab.is_empty() { "overview".to_string() } else { clean_tab };
            let save_cur = sync_cursor.unwrap_or(cur_seq);
            let _ = conn.execute(
                "INSERT INTO sync_devices (device_id, user_id, session_token_hash, device_name, device_type, browser, os_name, ip, last_tab, sync_cursor, last_seen_at, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    clean_id, user_id, session_token_hash, save_name, parsed.device_type, parsed.browser,
                    parsed.os_name, ip, save_tab, save_cur, now, now
                ],
            );
        }

        let rec = conn
            .query_row(
                "SELECT d.device_id, d.user_id, d.device_name, d.device_type, d.browser, d.os_name, d.ip, d.last_tab, d.sync_cursor, d.last_seen_at, d.created_at, u.username, u.role \
                 FROM sync_devices d JOIN users u ON u.id = d.user_id WHERE d.device_id = ?",
                params![clean_id],
                |r| {
                    Ok(json!({
                        "device_id": r.get::<_, String>(0)?,
                        "user_id": r.get::<_, i64>(1)?,
                        "device_name": r.get::<_, String>(2)?,
                        "device_type": r.get::<_, String>(3)?,
                        "browser": r.get::<_, String>(4)?,
                        "os_name": r.get::<_, String>(5)?,
                        "ip": r.get::<_, Option<String>>(6)?,
                        "last_tab": r.get::<_, String>(7)?,
                        "sync_cursor": r.get::<_, i64>(8)?,
                        "last_seen_at": r.get::<_, i64>(9)?,
                        "created_at": r.get::<_, i64>(10)?,
                        "username": r.get::<_, String>(11)?,
                        "role": r.get::<_, String>(12)?,
                    }))
                },
            )
            .unwrap_or_else(|_| json!({ "device_id": clean_id }));
        drop(conn);
        let online = self.online_device_ids().contains(&clean_id);
        let mut out = rec;
        if let Some(m) = out.as_object_mut() {
            m.insert("online".into(), json!(online));
        }
        out
    }

    pub fn list_devices(&self, user_id: i64, is_admin: bool) -> Vec<Value> {
        let _ = self.prune_stale_devices(false);
        let now = now_ts();
        let online_ids = self.online_device_ids();
        let stream_counts = self.inner.lock().device_streams.clone();
        let conn = self.db.lock();
        let sql = if is_admin {
            "SELECT d.device_id, d.user_id, d.device_name, d.device_type, d.browser, d.os_name, d.ip, d.last_tab, d.sync_cursor, d.last_seen_at, d.created_at, u.username, u.role, \
             CASE WHEN s.token_hash IS NOT NULL AND s.expires_at > ? THEN 1 ELSE 0 END AS session_active \
             FROM sync_devices d JOIN users u ON u.id = d.user_id LEFT JOIN sessions s ON s.token_hash = d.session_token_hash \
             WHERE s.token_hash IS NOT NULL AND s.expires_at > ? \
             ORDER BY d.last_seen_at DESC LIMIT 40"
        } else {
            "SELECT d.device_id, d.user_id, d.device_name, d.device_type, d.browser, d.os_name, d.ip, d.last_tab, d.sync_cursor, d.last_seen_at, d.created_at, u.username, u.role, \
             CASE WHEN s.token_hash IS NOT NULL AND s.expires_at > ? THEN 1 ELSE 0 END AS session_active \
             FROM sync_devices d JOIN users u ON u.id = d.user_id LEFT JOIN sessions s ON s.token_hash = d.session_token_hash \
             WHERE d.user_id = ? AND s.token_hash IS NOT NULL AND s.expires_at > ? \
             ORDER BY d.last_seen_at DESC LIMIT 40"
        };
        let mut stmt = match conn.prepare(sql) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let mapper = |r: &rusqlite::Row<'_>| -> rusqlite::Result<Value> {
            let dev_id: String = r.get(0)?;
            let ip: Option<String> = r.get(6)?;
            let ip_s = ip.clone().unwrap_or_default();
            let online = online_ids.contains(&dev_id);
            let sc = *stream_counts.get(&dev_id).unwrap_or(&0);
            let is_172_priv = ip_s.strip_prefix("172.")
                .and_then(|rest| rest.split('.').next())
                .and_then(|o| o.parse::<u8>().ok())
                .map(|o| (16..=31).contains(&o))
                .unwrap_or(false);
            let is_lan = ip_s.starts_with("192.168.") || ip_s.starts_with("10.") || is_172_priv || ip_s.starts_with("127.") || ip_s == "::1";
            Ok(json!({
                "device_id": dev_id,
                "user_id": r.get::<_, i64>(1)?,
                "device_name": r.get::<_, String>(2)?,
                "device_type": r.get::<_, String>(3)?,
                "browser": r.get::<_, String>(4)?,
                "os_name": r.get::<_, String>(5)?,
                "ip": ip,
                "last_tab": r.get::<_, String>(7)?,
                "sync_cursor": r.get::<_, i64>(8)?,
                "last_seen_at": r.get::<_, i64>(9)?,
                "created_at": r.get::<_, i64>(10)?,
                "username": r.get::<_, String>(11)?,
                "role": r.get::<_, String>(12)?,
                "session_active": r.get::<_, i64>(13)? == 1,
                "online": online,
                "is_lan": is_lan,
                "is_tailscale": ip_s.starts_with("100."),
                "stream_count": sc,
            }))
        };
        let mut out: Vec<Value> = if is_admin {
            stmt.query_map(params![now, now], mapper)
        } else {
            stmt.query_map(params![now, user_id, now], mapper)
        }
        .map(|it| it.filter_map(Result::ok).collect())
        .unwrap_or_default();

        out.sort_by(|a, b| {
            let ao = if a["online"].as_bool().unwrap_or(false) { 0 } else { 1 };
            let bo = if b["online"].as_bool().unwrap_or(false) { 0 } else { 1 };
            ao.cmp(&bo).then_with(|| {
                b["last_seen_at"].as_i64().unwrap_or(0).cmp(&a["last_seen_at"].as_i64().unwrap_or(0))
            })
        });
        out
    }

    pub fn rename_device(&self, device_id: &str, new_name: &str, actor_user_id: i64, is_admin: bool) -> Result<Value, (u16, String)> {
        let clean = new_name.trim().chars().take(60).collect::<String>();
        if clean.is_empty() {
            return Err((400, "Device name cannot be empty".into()));
        }
        let rec = {
            let conn = self.db.lock();
            let owner: Option<i64> = conn
                .query_row("SELECT user_id FROM sync_devices WHERE device_id = ?", params![device_id], |r| r.get(0))
                .optional()
                .unwrap_or(None);
            let Some(owner_id) = owner else {
                return Err((404, "Device not found".into()));
            };
            if !is_admin && owner_id != actor_user_id {
                return Err((403, "Cannot rename another user's device".into()));
            }
            let _ = conn.execute("UPDATE sync_devices SET device_name = ? WHERE device_id = ?", params![clean, device_id]);
            let _ = conn.execute(
                "INSERT INTO device_aliases (device_id, custom_name, updated_at) VALUES (?, ?, ?) \
                 ON CONFLICT(device_id) DO UPDATE SET custom_name=excluded.custom_name, updated_at=excluded.updated_at",
                params![device_id, clean, now_ts()],
            );
            conn.query_row(
                "SELECT d.device_id, d.user_id, d.device_name, d.device_type, d.browser, d.os_name, d.ip, d.last_tab, d.last_seen_at, u.username \
                 FROM sync_devices d JOIN users u ON u.id = d.user_id WHERE d.device_id = ?",
                params![device_id],
                |r| {
                    Ok(json!({
                        "device_id": r.get::<_, String>(0)?,
                        "user_id": r.get::<_, i64>(1)?,
                        "device_name": r.get::<_, String>(2)?,
                        "device_type": r.get::<_, String>(3)?,
                        "browser": r.get::<_, String>(4)?,
                        "os_name": r.get::<_, String>(5)?,
                        "ip": r.get::<_, Option<String>>(6)?,
                        "last_tab": r.get::<_, String>(7)?,
                        "last_seen_at": r.get::<_, i64>(8)?,
                        "username": r.get::<_, String>(9)?,
                    }))
                },
            )
            .map_err(|e| (500, e.to_string()))?
        };
        let online = self.online_device_ids().contains(device_id);
        let mut out = rec;
        if let Some(m) = out.as_object_mut() {
            m.insert("online".into(), json!(online));
        }
        let actor = out["username"].as_str().unwrap_or("user").to_string();
        let owner_uid = out["user_id"].as_i64();
        self.publish("devices_updated", "devices", json!({"device_id": device_id, "device_name": clean}), &actor, Some(device_id), owner_uid, true);
        Ok(out)
    }

    pub fn revoke_device(&self, device_id: &str, actor_user_id: i64, is_admin: bool) -> Result<bool, (u16, String)> {
        let owner_id = {
            let revoke_error = |err| {
                tracing::error!(%err, "Device revocation failed");
                (503, "Could not revoke device".into())
            };
            let mut conn = self.db.lock();
            let tx = conn.transaction().map_err(revoke_error)?;
            let row: Option<(i64, Option<String>)> = tx
                .query_row(
                    "SELECT user_id, session_token_hash FROM sync_devices WHERE device_id = ?",
                    params![device_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(revoke_error)?;
            let Some((owner_id, tok_hash)) = row else {
                return Ok(false);
            };
            if !is_admin && owner_id != actor_user_id {
                return Err((403, "Cannot revoke another user's device".into()));
            }
            if let Some(th) = tok_hash {
                tx.execute("DELETE FROM sessions WHERE token_hash = ?", params![th]).map_err(revoke_error)?;
            }
            tx.execute("DELETE FROM sync_devices WHERE device_id = ?", params![device_id]).map_err(revoke_error)?;
            tx.commit().map_err(revoke_error)?;
            owner_id
        };
        self.publish(
            "device_revoked",
            "devices",
            json!({"device_id": device_id}),
            if is_admin { "admin" } else { "user" },
            None,
            Some(owner_id),
            false,
        );
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ua_parser_identifies_devices() {
        let mob = parse_user_agent("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Safari/605.1");
        assert_eq!(mob.device_type, "mobile");
        assert_eq!(mob.os_name, "iPhone");
        assert_eq!(mob.browser, "Safari");

        let desk = parse_user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0");
        assert_eq!(desk.device_type, "desktop");
        assert_eq!(desk.os_name, "Windows");
        assert_eq!(desk.browser, "Chrome");

        let andr = parse_user_agent("Mozilla/5.0 (Linux; Android 16; 24048RN6CI) Mobile Chrome/131.0");
        assert_eq!(andr.device_type, "mobile");
        assert_eq!(andr.os_name, "Android 16");
    }

    #[test]
    fn sanitize_prefs_filters_invalid() {
        let out = sanitize_prefs(&json!({
            "theme": "slate",
            "drive_view": "invalid",
            "photo_density": "spacious",
            "auto_sync_toasts": false,
            "evil_key": 123
        }));
        assert_eq!(out.get("theme"), Some(&json!("slate")));
        assert!(out.get("drive_view").is_none());
        assert_eq!(out.get("photo_density"), Some(&json!("spacious")));
        assert_eq!(out.get("auto_sync_toasts"), Some(&json!(false)));
        assert!(out.get("evil_key").is_none());

        let legacy = sanitize_prefs(&json!({ "theme": "dark" }));
        assert_eq!(legacy.get("theme"), Some(&json!("amoled")));
    }
}
