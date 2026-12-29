use crate::db::{now_ts, Database};
use crate::security::safe_join_root;
use crate::storage::{compute_sha256, StorageManager};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use regex::Regex;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::path::Path;
use uuid::Uuid;

pub const VAULT_MAGIC: &[u8; 4] = b"ACV1";
pub const DEFAULT_CHUNK_SIZE: usize = 4 * 1024 * 1024; // 4 MiB streaming chunks (low RAM on Redmi A3x)

/// Derive a 256-bit key with Argon2id tuned for Android 2.8 GiB RAM (19 MiB mem, t=2, p=1).
pub fn derive_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    if passphrase.len() < 8 {
        return Err("Vault passphrase must be at least 8 characters.".into());
    }
    let params = Params::new(19 * 1024, 2, 1, Some(32)).map_err(|e| e.to_string())?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| format!("Key derivation failed: {e}"))?;
    Ok(key)
}

fn chunk_nonce(prefix16: &[u8; 16], index: u64) -> XNonce {
    let mut n = [0u8; 24];
    n[..16].copy_from_slice(prefix16);
    n[16..].copy_from_slice(&index.to_le_bytes());
    *XNonce::from_slice(&n)
}

/// Streaming chunked XChaCha20-Poly1305 encryption (`ACV1` format) with AAD binding item_id + chunk index + is_last.
pub fn encrypt_file_streaming(
    src_path: &Path,
    dst_path: &Path,
    passphrase: &str,
    item_id: &str,
    chunk_size: usize,
) -> Result<(String, String, String, String, i64, i64), String> {
    let mut salt = [0u8; 16];
    let mut nonce_prefix = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_prefix);

    let key = derive_key(passphrase, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;

    let mut reader = File::open(src_path).map_err(|e| format!("Failed opening source: {e}"))?;
    if let Some(p) = dst_path.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    let mut writer = File::create(dst_path).map_err(|e| format!("Failed creating vault file: {e}"))?;

    // Write ACV1 header (magic[4] + salt[16] + nonce_prefix[16] + chunk_size_le[4])
    writer.write_all(VAULT_MAGIC).map_err(|e| e.to_string())?;
    writer.write_all(&salt).map_err(|e| e.to_string())?;
    writer.write_all(&nonce_prefix).map_err(|e| e.to_string())?;
    writer.write_all(&(chunk_size as u32).to_le_bytes()).map_err(|e| e.to_string())?;

    let mut plain_hasher = Sha256::new();
    let mut plain_total = 0i64;
    let mut chunk_idx = 0u64;
    let mut buf = vec![0u8; chunk_size];
    let mut next_buf = vec![0u8; chunk_size];

    let mut read_n = read_full(&mut reader, &mut buf)?;
    loop {
        let peek_n = if read_n == chunk_size { read_full(&mut reader, &mut next_buf)? } else { 0 };
        let is_last = peek_n == 0;
        let pt = &buf[..read_n];
        plain_hasher.update(pt);
        plain_total += read_n as i64;

        let nonce = chunk_nonce(&nonce_prefix, chunk_idx);
        let aad = format!("{item_id}:{chunk_idx}:{}", if is_last { 1 } else { 0 });
        let ct = cipher
            .encrypt(&nonce, Payload { msg: pt, aad: aad.as_bytes() })
            .map_err(|_| "AEAD encryption error".to_string())?;

        writer.write_all(&(ct.len() as u32).to_le_bytes()).map_err(|e| e.to_string())?;
        writer.write_all(&[if is_last { 1u8 } else { 0u8 }]).map_err(|e| e.to_string())?;
        writer.write_all(&ct).map_err(|e| e.to_string())?;

        if is_last {
            break;
        }
        std::mem::swap(&mut buf, &mut next_buf);
        read_n = peek_n;
        chunk_idx += 1;
    }
    writer.flush().map_err(|e| e.to_string())?;
    drop(writer);

    let sha_plain = hex::encode(plain_hasher.finalize());
    let sha_enc = compute_sha256(dst_path)?;
    let enc_total = fs::metadata(dst_path).map(|m| m.len() as i64).unwrap_or(0);
    Ok((
        B64.encode(salt),
        B64.encode(nonce_prefix),
        sha_plain,
        sha_enc,
        plain_total,
        enc_total,
    ))
}

fn read_full(r: &mut impl Read, buf: &mut [u8]) -> Result<usize, String> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match r.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("Read error: {e}")),
        }
    }
    Ok(filled)
}

/// Decrypt an `ACV1` vault file into an in-memory Vec (capped safely for chat previews; streaming download can write directly).
pub fn decrypt_file_to_vec(enc_path: &Path, passphrase: &str, item_id: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut r = BufReader::new(File::open(enc_path).map_err(|e| format!("Open error: {e}"))?);
    let mut hdr = [0u8; 40];
    r.read_exact(&mut hdr).map_err(|_| "Corrupted vault header")?;
    if &hdr[..4] != VAULT_MAGIC {
        return Err("Invalid vault file format".into());
    }
    let salt = &hdr[4..20];
    let mut nonce_prefix = [0u8; 16];
    nonce_prefix.copy_from_slice(&hdr[20..36]);
    let key = derive_key(passphrase, salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;

    let mut out = Vec::new();
    let mut chunk_idx = 0u64;
    loop {
        let mut meta = [0u8; 5];
        r.read_exact(&mut meta).map_err(|_| "Truncated vault file")?;
        let ct_len = u32::from_le_bytes([meta[0], meta[1], meta[2], meta[3]]) as usize;
        let is_last = meta[4] == 1;
        if ct_len > max_bytes + 64 {
            return Err("Vault chunk exceeds preview safety cap; download decrypted copy instead".into());
        }
        let mut ct = vec![0u8; ct_len];
        r.read_exact(&mut ct).map_err(|_| "Truncated vault payload")?;
        let nonce = chunk_nonce(&nonce_prefix, chunk_idx);
        let aad = format!("{item_id}:{chunk_idx}:{}", if is_last { 1 } else { 0 });
        let pt = cipher
            .decrypt(&nonce, Payload { msg: &ct, aad: aad.as_bytes() })
            .map_err(|_| "Incorrect passphrase or tampered backup file".to_string())?;
        if out.len() + pt.len() > max_bytes {
            return Err("Decrypted backup exceeds in-memory preview limit (download encrypted archive instead)".into());
        }
        out.extend_from_slice(&pt);
        if is_last {
            break;
        }
        chunk_idx += 1;
    }
    Ok(out)
}

/// Pure-Rust parser for user-exported WhatsApp `.txt` chats (Android & iOS formats).
pub fn parse_whatsapp_chat_txt(raw: &str) -> Vec<Value> {
    let clean = raw.strip_prefix('\u{feff}').unwrap_or(raw).replace("\r\n", "\n").replace('\r', "\n");
    let android_re = Regex::new(r"^(\d{1,2}/\d{1,2}/\d{2,4},?\s+\d{1,2}:\d{2}(?:\s*[APMapm]{2})?)\s*[-–]\s*([^:]+?):\s*(.*)$").unwrap();
    let ios_re = Regex::new(r"^\[(\d{1,2}/\d{1,2}/\d{2,4},?\s+\d{1,2}:\d{2}(?::\d{2})?(?:\s*[APMapm]{2})?)\]\s*([^:]+?):\s*(.*)$").unwrap();
    let sys_android_re = Regex::new(r"^(\d{1,2}/\d{1,2}/\d{2,4},?\s+\d{1,2}:\d{2}(?:\s*[APMapm]{2})?)\s*[-–]\s*(.*)$").unwrap();

    let mut msgs: Vec<Value> = Vec::new();
    for line in clean.lines() {
        if let Some(cap) = android_re.captures(line).or_else(|| ios_re.captures(line)) {
            msgs.push(json!({
                "ts": cap[1].trim(),
                "sender": cap[2].trim(),
                "text": cap[3].trim(),
                "system": false,
            }));
        } else if let Some(cap) = sys_android_re.captures(line) {
            msgs.push(json!({
                "ts": cap[1].trim(),
                "sender": "System",
                "text": cap[2].trim(),
                "system": true,
            }));
        } else if let Some(last) = msgs.last_mut() {
            if let Some(prev_txt) = last["text"].as_str().map(|s| s.to_string()) {
                last["text"] = json!(format!("{prev_txt}\n{line}"));
            }
        }
    }
    msgs
}

/// Extract text chat from either a raw `.txt` buffer or inside a WhatsApp exported `.zip`.
pub fn extract_chat_text_from_bytes(filename: &str, bytes: &[u8]) -> Option<String> {
    const MAX_CHAT_TEXT_BYTES: usize = 16 * 1024 * 1024;
    if filename.to_ascii_lowercase().ends_with(".txt") {
        return (bytes.len() <= MAX_CHAT_TEXT_BYTES).then(|| String::from_utf8_lossy(bytes).into_owned());
    }
    if filename.to_ascii_lowercase().ends_with(".zip") {
        let cursor = std::io::Cursor::new(bytes);
        let mut archive = zip::ZipArchive::new(cursor).ok()?;
        for i in 0..archive.len() {
            let file = archive.by_index(i).ok()?;
            if file.is_file() && file.size() <= MAX_CHAT_TEXT_BYTES as u64
                && file.name().ok()?.to_ascii_lowercase().ends_with(".txt")
            {
                let mut s = String::new();
                if file.take(MAX_CHAT_TEXT_BYTES as u64 + 1).read_to_string(&mut s).is_ok()
                    && s.len() <= MAX_CHAT_TEXT_BYTES
                {
                    return Some(s);
                }
            }
        }
    }
    None
}

/// Read-only probe of WhatsApp local backup folder status on Android host.
pub fn check_local_whatsapp_status() -> Value {
    let base = Path::new("/storage/emulated/0/Android/media/com.whatsapp/WhatsApp");
    let dbs = base.join("Databases");
    let accessible = base.is_dir();
    let mut found_dbs: Vec<Value> = Vec::new();
    if dbs.is_dir() {
        if let Ok(entries) = fs::read_dir(&dbs) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if name.contains("msgstore") || name.ends_with(".crypt14") || name.ends_with(".crypt15") {
                    let sz = ent.metadata().map(|m| m.len()).unwrap_or(0);
                    found_dbs.push(json!({ "name": name, "size_bytes": sz }));
                }
            }
        }
    }
    json!({
        "android_path": base.to_string_lossy(),
        "accessible": accessible,
        "databases_found": found_dbs,
        "restriction_note": "Android 11-16 Scoped Storage restricts direct app access to Android/media/com.whatsapp. Uninstalling WhatsApp often deletes local backups. Always export/copy backups explicitly with permission.",
        "direct_restore_supported": false,
        "restore_note": "Alpha Cloud stores encrypted archives & exports safely, but cannot directly push chats back into WhatsApp. Official restoration uses Google Drive or manually placing msgstore.db.crypt15 into Android/media/com.whatsapp/WhatsApp/Databases/ before verifying your phone number.",
    })
}

#[derive(Clone)]
pub struct VaultManager {
    pub db: Database,
    pub storage: StorageManager,
}

impl VaultManager {
    pub fn new(db: Database, storage: StorageManager) -> Self {
        Self { db, storage }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_encrypted(
        &self,
        user_id: i64,
        kind: &str,
        title: &str,
        source_filename: &str,
        src_tmp: &Path,
        passphrase: &str,
        volume_pref: &str,
    ) -> Result<Value, String> {
        if !matches!(kind, "chat_export" | "media_bundle" | "local_db") {
            return Err("Invalid vault backup kind".into());
        }
        let item_id = Uuid::new_v4().simple().to_string();
        let plain_sz = fs::metadata(src_tmp).map_err(|e| e.to_string())?.len() as i64;
        let pref = if volume_pref == "auto" { None } else { Some(volume_pref) };
        let vol = self.storage.select_volume(plain_sz + 1024 * 1024, pref, "/Backups/WhatsApp")?;
        let vid = vol["id"].as_str().unwrap_or("").to_string();
        let rel = format!("_vault/{item_id}.acv1");
        let dst_phys = safe_join_root(Path::new(vol["path"].as_str().unwrap_or("")), &rel)?;

        // Extract optional non-sensitive chat summary in memory if <= 24 MiB export
        let mut msg_count = 0i64;
        let mut date_range: Option<String> = None;
        if kind == "chat_export" && plain_sz <= 24 * 1024 * 1024 {
            if let Ok(bytes) = fs::read(src_tmp) {
                if let Some(txt) = extract_chat_text_from_bytes(source_filename, &bytes) {
                    let parsed = parse_whatsapp_chat_txt(&txt);
                    msg_count = parsed.len() as i64;
                    if let (Some(first), Some(last)) = (parsed.first(), parsed.last()) {
                        let a = first["ts"].as_str().unwrap_or("");
                        let b = last["ts"].as_str().unwrap_or("");
                        if !a.is_empty() && !b.is_empty() {
                            date_range = Some(format!("{a} — {b}"));
                        }
                    }
                }
            }
        }

        let (salt_b64, nonce_b64, sha_plain, sha_enc, orig_sz, enc_sz) =
            match encrypt_file_streaming(src_tmp, &dst_phys, passphrase, &item_id, DEFAULT_CHUNK_SIZE) {
                Ok(v) => v,
                Err(e) => {
                    let _ = fs::remove_file(&dst_phys);
                    return Err(e);
                }
            };

        let now = now_ts();
        let clean_title = if title.trim().is_empty() { source_filename } else { title.trim() };
        if let Err(e) = self.db.lock().execute(
            "INSERT INTO vault_items (id, user_id, kind, title, chat_name, source_filename, original_size, encrypted_size, salt_b64, nonce_prefix_b64, chunk_size, sha256_plain, sha256_enc, message_count, date_range, volume_id, rel_path, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                item_id, user_id, kind, clean_title, clean_title, source_filename,
                orig_sz, enc_sz, salt_b64, nonce_b64, DEFAULT_CHUNK_SIZE as i64,
                sha_plain, sha_enc, msg_count, date_range, vid, rel, now
            ],
        ) {
            let _ = fs::remove_file(&dst_phys);
            return Err(e.to_string());
        }
        let _ = fs::remove_file(src_tmp);
        Ok(json!({
            "id": item_id,
            "kind": kind,
            "title": clean_title,
            "original_size": orig_sz,
            "encrypted_size": enc_sz,
            "sha256_enc": sha_enc,
            "message_count": msg_count,
            "date_range": date_range,
            "created_at": now,
        }))
    }

    pub fn list_items(&self, user_id: i64, is_admin: bool) -> Vec<Value> {
        let sql = if is_admin {
            "SELECT id, user_id, kind, title, source_filename, original_size, encrypted_size, sha256_enc, message_count, date_range, volume_id, created_at \
             FROM vault_items ORDER BY created_at DESC"
        } else {
            "SELECT id, user_id, kind, title, source_filename, original_size, encrypted_size, sha256_enc, message_count, date_range, volume_id, created_at \
             FROM vault_items WHERE user_id = ? ORDER BY created_at DESC"
        };
        let conn = self.db.lock();
        let mut stmt = match conn.prepare(sql) { Ok(s) => s, Err(_) => return vec![] };
        let map_row = |r: &rusqlite::Row<'_>| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "user_id": r.get::<_, i64>(1)?,
                "kind": r.get::<_, String>(2)?,
                "title": r.get::<_, String>(3)?,
                "source_filename": r.get::<_, String>(4)?,
                "original_size": r.get::<_, i64>(5)?,
                "encrypted_size": r.get::<_, i64>(6)?,
                "sha256_enc": r.get::<_, Option<String>>(7)?,
                "message_count": r.get::<_, i64>(8)?,
                "date_range": r.get::<_, Option<String>>(9)?,
                "volume_id": r.get::<_, String>(10)?,
                "created_at": r.get::<_, i64>(11)?,
            }))
        };
        if is_admin {
            stmt.query_map([], map_row).map(|it| it.filter_map(Result::ok).collect()).unwrap_or_default()
        } else {
            stmt.query_map(params![user_id], map_row).map(|it| it.filter_map(Result::ok).collect()).unwrap_or_default()
        }
    }

    pub fn verify_item(&self, item_id: &str, user_id: i64, is_admin: bool) -> Result<Value, String> {
        let (owner, vid, rel, exp_sha): (i64, String, String, Option<String>) = self
            .db
            .lock()
            .query_row("SELECT user_id, volume_id, rel_path, sha256_enc FROM vault_items WHERE id=?", params![item_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .map_err(|_| "Vault item not found")?;
        if !is_admin && owner != user_id {
            return Err("Access denied".into());
        }
        let phys = self.storage.resolve_physical_path(&vid, &rel)?;
        let actual = compute_sha256(&phys)?;
        let ok = exp_sha.as_deref().map(|s| s.eq_ignore_ascii_case(&actual)).unwrap_or(false);
        let detail = if ok { "Encrypted SHA-256 matches" } else { "Checksum mismatch or missing baseline" };
        let _ = self.db.lock().execute(
            "INSERT INTO vault_integrity_log (vault_item_id, checked_at, ok, detail) VALUES (?, ?, ?, ?)",
            params![item_id, now_ts(), if ok { 1 } else { 0 }, detail],
        );
        Ok(json!({ "ok": ok, "actual_sha256": actual, "expected_sha256": exp_sha, "detail": detail }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn decrypt_chat_preview(
        &self,
        item_id: &str,
        user_id: i64,
        is_admin: bool,
        passphrase: &str,
        search: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Value, String> {
        let (owner, kind, fname, vid, rel): (i64, String, String, String, String) = self
            .db
            .lock()
            .query_row("SELECT user_id, kind, source_filename, volume_id, rel_path FROM vault_items WHERE id=?", params![item_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .map_err(|_| "Vault item not found")?;
        if !is_admin && owner != user_id {
            return Err("Access denied".into());
        }
        if kind != "chat_export" {
            return Err("In-memory chat viewer supports exported .txt/.zip chats only. Local .crypt14/.crypt15 databases remain end-to-end encrypted by WhatsApp.".into());
        }
        let phys = self.storage.resolve_physical_path(&vid, &rel)?;
        let bytes = decrypt_file_to_vec(&phys, passphrase, item_id, 32 * 1024 * 1024)?;
        let txt = extract_chat_text_from_bytes(&fname, &bytes)
            .ok_or("No WhatsApp .txt chat transcript found inside backup archive")?;
        let mut msgs = parse_whatsapp_chat_txt(&txt);
        if let Some(q) = search.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()) {
            msgs.retain(|m| {
                m["text"].as_str().unwrap_or("").to_ascii_lowercase().contains(&q)
                    || m["sender"].as_str().unwrap_or("").to_ascii_lowercase().contains(&q)
            });
        }
        let total = msgs.len();
        let page: Vec<Value> = msgs.into_iter().skip(offset).take(limit.clamp(1, 300)).collect();
        Ok(json!({ "total": total, "offset": offset, "messages": page }))
    }

    pub fn delete_item(&self, item_id: &str, user_id: i64, is_admin: bool) -> Result<bool, String> {
        let row: Option<(i64, String, String)> = self
            .db
            .lock()
            .query_row("SELECT user_id, volume_id, rel_path FROM vault_items WHERE id=?", params![item_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((owner, vid, rel)) = row else { return Ok(false) };
        if !is_admin && owner != user_id {
            return Err("Access denied".into());
        }
        if let Ok(p) = self.storage.resolve_physical_path(&vid, &rel) {
            let _ = fs::remove_file(p);
        }
        self.db.lock().execute("DELETE FROM vault_items WHERE id=?", params![item_id]).map_err(|e| e.to_string())?;
        Ok(true)
    }

    pub fn get_encrypted_path(&self, item_id: &str, user_id: i64, is_admin: bool) -> Result<(std::path::PathBuf, String), String> {
        let (owner, fname, vid, rel): (i64, String, String, String) = self
            .db
            .lock()
            .query_row("SELECT user_id, source_filename, volume_id, rel_path FROM vault_items WHERE id=?", params![item_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .map_err(|_| "Vault item not found")?;
        if !is_admin && owner != user_id {
            return Err("Access denied".into());
        }
        let phys = self.storage.resolve_physical_path(&vid, &rel)?;
        Ok((phys, format!("{fname}.acv1")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_encrypt_decrypt_roundtrip_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("ac_vault_test_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("chat.txt");
        let enc = dir.join("chat.acv1");
        let msg = "23/12/26, 10:15 - Alpha: Hello encrypted world!\n23/12/26, 10:16 - Ajith: Verified!\n";
        fs::write(&src, msg).unwrap();

        let (_, _, sha_p, _, orig_sz, _) = encrypt_file_streaming(&src, &enc, "StrongVaultPass!", "item1", 32).unwrap();
        assert_eq!(orig_sz as usize, msg.len());
        assert!(!sha_p.is_empty());

        let dec = decrypt_file_to_vec(&enc, "StrongVaultPass!", "item1", 1024 * 1024).unwrap();
        assert_eq!(String::from_utf8(dec).unwrap(), msg);

        // Wrong passphrase must fail
        assert!(decrypt_file_to_vec(&enc, "WrongPassphrase!", "item1", 1024 * 1024).is_err());

        // Wrong item ID (AAD mismatch) must fail
        assert!(decrypt_file_to_vec(&enc, "StrongVaultPass!", "item2", 1024 * 1024).is_err());

        // Tampering 1 byte of ciphertext must fail
        let mut raw = fs::read(&enc).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        fs::write(&enc, &raw).unwrap();
        assert!(decrypt_file_to_vec(&enc, "StrongVaultPass!", "item1", 1024 * 1024).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn whatsapp_chat_parser_supports_android_and_ios() {
        let sample = "23/12/26, 10:15 - Alpha: Hi there\nsecond line\n[23/12/26, 10:16:02] Ajith: Hey!";
        let msgs = parse_whatsapp_chat_txt(sample);
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0]["sender"], "Alpha");
        assert_eq!(msgs[0]["text"], "Hi there\nsecond line");
        assert_eq!(msgs[1]["sender"], "Ajith");
        assert_eq!(msgs[1]["text"], "Hey!");

        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zip.start_file("chat.txt", opts).unwrap();
        zip.write_all(sample.as_bytes()).unwrap();
        let bytes = zip.finish().unwrap().into_inner();
        assert_eq!(extract_chat_text_from_bytes("export.zip", &bytes).as_deref(), Some(sample));
    }
}
