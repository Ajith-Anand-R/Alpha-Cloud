use crate::db::{now_ts, Database};
use crate::security::constant_time_eq;
use hmac::{Hmac, Mac};
use rusqlite::params;
use serde_json::{json, Value};
use sha2::Sha256;
use std::net::{IpAddr, UdpSocket};
use std::time::Duration;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

/// Generate a short-lived HMAC-signed stream token so Cast devices / TVs can fetch LAN media without cookies.
pub fn sign_cast_token(secret: &str, file_id: &str, ttl_secs: i64) -> String {
    let exp = now_ts() + ttl_secs.clamp(60, 14400);
    let payload = format!("{file_id}.{exp}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(payload.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{payload}.{sig}")
}

pub fn verify_cast_token(secret: &str, token: &str) -> Option<String> {
    let mut parts = token.rsplitn(3, '.');
    let (Some(sig), Some(exp_s), Some(fid)) = (parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    let exp: i64 = exp_s.parse().ok()?;
    if exp < now_ts() {
        return None;
    }
    let payload = format!("{fid}.{exp}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(payload.as_bytes());
    let expected = hex::encode(mac.finalize().into_bytes());
    if constant_time_eq(&expected, sig) {
        Some(fid.to_string())
    } else {
        None
    }
}

/// Best-effort UDP mDNS query for `_googlecast._tcp.local` (Android may filter multicast without Wi-Fi lock).
pub fn discover_cast_mdns() -> Vec<Value> {
    let mut found: Vec<Value> = Vec::new();
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return found };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(800)));
    // Minimal DNS PTR query for _googlecast._tcp.local
    let mut pkt = vec![
        0x00, 0x00, // ID
        0x00, 0x00, // Flags
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for lbl in ["_googlecast", "_tcp", "local"] {
        pkt.push(lbl.len() as u8);
        pkt.extend_from_slice(lbl.as_bytes());
    }
    pkt.extend_from_slice(&[0x00, 0x00, 0x0c, 0x00, 0x01]); // PTR IN
    let _ = sock.send_to(&pkt, "224.0.0.251:5353");
    let mut buf = [0u8; 1500];
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut seen_ips: Vec<IpAddr> = Vec::new();
    while std::time::Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) if n > 12 => {
                if !seen_ips.contains(&src.ip()) {
                    seen_ips.push(src.ip());
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let model = if text.contains("Chromecast") { "Chromecast" } else { "Cast Device" };
                    found.push(json!({
                        "ip": src.ip().to_string(),
                        "port": 8009,
                        "name": format!("{model} ({})", src.ip()),
                        "model": model,
                    }));
                }
            }
            _ => break,
        }
    }
    found
}

pub fn list_cast_devices(db: &Database) -> Vec<Value> {
    db.lock()
        .prepare("SELECT id, name, ip, port, model, last_seen_at, manual FROM cast_devices ORDER BY last_seen_at DESC")
        .and_then(|mut st| {
            let rs = st.query_map([], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "ip": r.get::<_, String>(2)?,
                    "port": r.get::<_, i64>(3)?,
                    "model": r.get::<_, Option<String>>(4)?,
                    "last_seen_at": r.get::<_, i64>(5)?,
                    "manual": r.get::<_, i64>(6)? == 1,
                }))
            })?;
            Ok(rs.filter_map(Result::ok).collect())
        })
        .unwrap_or_default()
}

pub fn upsert_cast_device(db: &Database, name: &str, ip: &str, port: i64, model: Option<&str>, manual: bool) -> Result<Value, String> {
    if ip.parse::<IpAddr>().is_err() {
        return Err("Invalid IP address".into());
    }
    let id = Uuid::new_v4().simple().to_string()[..10].to_string();
    let now = now_ts();
    db.lock()
        .execute(
            "INSERT INTO cast_devices (id, name, ip, port, model, last_seen_at, manual) VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(ip) DO UPDATE SET name=excluded.name, port=excluded.port, model=COALESCE(excluded.model, cast_devices.model), last_seen_at=excluded.last_seen_at",
            params![id, name.trim(), ip.trim(), port.clamp(1, 65535), model, now, if manual { 1 } else { 0 }],
        )
        .map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "ip": ip.trim(), "name": name.trim(), "port": port }))
}

pub fn delete_cast_device(db: &Database, id: &str) -> Result<bool, String> {
    let n = db.lock().execute("DELETE FROM cast_devices WHERE id=?", params![id]).map_err(|e| e.to_string())?;
    Ok(n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cast_token_signs_and_verifies() {
        let tok = sign_cast_token("secret123", "file_abc", 300);
        assert_eq!(verify_cast_token("secret123", &tok).as_deref(), Some("file_abc"));
        assert!(verify_cast_token("wrong", &tok).is_none());
        assert!(verify_cast_token("secret123", &format!("{tok}x")).is_none());
    }
}
