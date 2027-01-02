use crate::db::{now_ts, Database};
use crate::security::{constant_time_eq, hash_token, random_token_urlsafe};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64_URL, Engine};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;

pub const AUTH_CODE_TTL_SECS: i64 = 120;
pub const ACCESS_TOKEN_TTL_SECS: i64 = 3600;
pub const ID_TOKEN_TTL_SECS: i64 = 3600;
pub const REFRESH_TOKEN_TTL_SECS: i64 = 30 * 24 * 3600;
pub const SUPPORTED_SCOPES: &[&str] = &["openid", "profile", "role", "offline_access"];
pub const OAUTH_CSRF_COOKIE: &str = "ac_oauth_csrf";

#[derive(Clone)]
pub struct OAuthManager {
    db: Database,
    keypair: Arc<Ed25519KeyPair>,
    kid: String,
    public_x_b64: String,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct OAuthClient {
    pub client_id: String,
    pub name: String,
    pub client_type: String,
    pub client_secret_hash: Option<String>,
    pub redirect_uris: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub scopes: Vec<String>,
    pub trusted: bool,
    pub enabled: bool,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct IssuedTokens {
    pub access_token: String,
    pub id_token: String,
    pub refresh_token: Option<String>,
    pub scope: String,
    pub expires_in: i64,
}

#[derive(Clone, Debug)]
pub struct UserClaims {
    pub id: i64,
    pub username: String,
    pub role: String,
}

impl OAuthManager {
    pub fn new(db: Database, secrets_dir: &Path) -> Result<Self, String> {
        let key_path = secrets_dir.join("oidc_ed25519.pkcs8");
        let pkcs8_bytes = if key_path.is_file() {
            fs::read(&key_path).map_err(|e| format!("Failed reading OIDC key: {e}"))?
        } else {
            let rng = SystemRandom::new();
            let doc = Ed25519KeyPair::generate_pkcs8(&rng)
                .map_err(|_| "Failed generating Ed25519 OIDC key".to_string())?;
            let bytes = doc.as_ref().to_vec();
            fs::write(&key_path, &bytes).map_err(|e| format!("Failed writing OIDC key: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
            }
            bytes
        };

        let keypair = Ed25519KeyPair::from_pkcs8(&pkcs8_bytes)
            .map_err(|_| "Invalid PKCS#8 Ed25519 OIDC key in secrets/oidc_ed25519.pkcs8".to_string())?;
        let pub_bytes = keypair.public_key().as_ref();
        let public_x_b64 = B64_URL.encode(pub_bytes);
        let mut h = Sha256::new();
        h.update(pub_bytes);
        let kid = hex::encode(&h.finalize()[..8]);

        Ok(Self {
            db,
            keypair: Arc::new(keypair),
            kid,
            public_x_b64,
        })
    }

    pub fn jwks(&self) -> Value {
        json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "use": "sig",
                "alg": "EdDSA",
                "kid": self.kid,
                "x": self.public_x_b64,
            }]
        })
    }

    pub fn discovery(&self, issuer: &str) -> Value {
        let base = issuer.trim_end_matches('/');
        json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/oauth/authorize"),
            "token_endpoint": format!("{base}/oauth/token"),
            "userinfo_endpoint": format!("{base}/oauth/userinfo"),
            "jwks_uri": format!("{base}/oauth/jwks"),
            "revocation_endpoint": format!("{base}/oauth/revoke"),
            "introspection_endpoint": format!("{base}/oauth/introspect"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["EdDSA"],
            "scopes_supported": SUPPORTED_SCOPES,
            "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
            "code_challenge_methods_supported": ["S256"],
            "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "preferred_username", "name", "role"],
            "service_name": "Alpha Cloud Auth",
        })
    }

    pub fn sign_id_token(
        &self,
        issuer: &str,
        client_id: &str,
        user: &UserClaims,
        scope: &str,
        auth_time: i64,
        nonce: Option<&str>,
    ) -> String {
        let now = now_ts();
        let header = json!({
            "alg": "EdDSA",
            "typ": "JWT",
            "kid": self.kid,
        });
        let scopes: HashSet<&str> = scope.split_whitespace().collect();
        let mut payload = json!({
            "iss": issuer.trim_end_matches('/'),
            "sub": format!("ac:{}", user.id),
            "aud": client_id,
            "iat": now,
            "exp": now + ID_TOKEN_TTL_SECS,
            "auth_time": auth_time,
        });
        if let Some(n) = nonce.filter(|s| !s.is_empty()) {
            payload["nonce"] = json!(n);
        }
        if scopes.contains("profile") {
            payload["preferred_username"] = json!(user.username);
            payload["name"] = json!(user.username);
        }
        if scopes.contains("role") || scopes.contains("profile") {
            payload["role"] = json!(user.role);
        }
        let h_b64 = B64_URL.encode(header.to_string().as_bytes());
        let p_b64 = B64_URL.encode(payload.to_string().as_bytes());
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig = self.keypair.sign(signing_input.as_bytes());
        let s_b64 = B64_URL.encode(sig.as_ref());
        format!("{signing_input}.{s_b64}")
    }

    #[cfg(test)]
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.keypair.public_key().as_ref().to_vec()
    }

    pub fn get_client(&self, client_id: &str) -> Option<OAuthClient> {
        let row = self
            .db
            .read()
            .query_row(
                "SELECT client_id, name, client_type, client_secret_hash, redirect_uris_json, \
                 allowed_origins_json, scopes, trusted, enabled, created_at, last_used_at \
                 FROM oauth_clients WHERE client_id = ?",
                params![client_id],
                |r| {
                    let redirs_s: String = r.get(4)?;
                    let origins_s: String = r.get(5)?;
                    let scopes_s: String = r.get(6)?;
                    Ok(OAuthClient {
                        client_id: r.get(0)?,
                        name: r.get(1)?,
                        client_type: r.get(2)?,
                        client_secret_hash: r.get(3)?,
                        redirect_uris: serde_json::from_str(&redirs_s).unwrap_or_default(),
                        allowed_origins: serde_json::from_str(&origins_s).unwrap_or_default(),
                        scopes: scopes_s
                            .split_whitespace()
                            .map(|s| s.to_string())
                            .collect(),
                        trusted: r.get::<_, i64>(7)? != 0,
                        enabled: r.get::<_, i64>(8)? != 0,
                        created_at: r.get(9)?,
                        last_used_at: r.get(10)?,
                    })
                },
            )
            .optional()
            .unwrap_or(None);
        row
    }

    pub fn list_clients(&self) -> Vec<Value> {
        let now = now_ts();
        self.db
            .read()
            .prepare(
                "SELECT c.client_id, c.name, c.client_type, c.redirect_uris_json, \
                 c.allowed_origins_json, c.scopes, c.trusted, c.enabled, c.created_at, c.last_used_at, \
                 (SELECT COUNT(*) FROM oauth_tokens t WHERE t.client_id = c.client_id AND t.revoked = 0 AND (t.refresh_expires_at IS NULL OR t.refresh_expires_at > ?)) AS active_tokens \
                 FROM oauth_clients c ORDER BY c.created_at DESC",
            )
            .and_then(|mut st| {
                let rs = st.query_map(params![now], |r| {
                    let redirs: Vec<String> = r
                        .get::<_, String>(3)
                        .ok()
                        .and_then(|s| serde_json::from_str(&s).ok())
                        .unwrap_or_default();
                    let origins: Vec<String> = r
                        .get::<_, String>(4)
                        .ok()
                        .and_then(|s| serde_json::from_str(&s).ok())
                        .unwrap_or_default();
                    Ok(json!({
                        "client_id": r.get::<_, String>(0)?,
                        "name": r.get::<_, String>(1)?,
                        "client_type": r.get::<_, String>(2)?,
                        "redirect_uris": redirs,
                        "allowed_origins": origins,
                        "scopes": r.get::<_, String>(5)?,
                        "trusted": r.get::<_, i64>(6)? != 0,
                        "enabled": r.get::<_, i64>(7)? != 0,
                        "created_at": r.get::<_, i64>(8)?,
                        "last_used_at": r.get::<_, Option<i64>>(9)?,
                        "active_tokens": r.get::<_, i64>(10)?,
                    }))
                })?;
                Ok(rs.filter_map(Result::ok).collect())
            })
            .unwrap_or_default()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_client(
        &self,
        name: &str,
        client_type: &str,
        redirect_uris: &[String],
        allowed_origins: &[String],
        scopes: &str,
        trusted: bool,
        created_by: i64,
    ) -> Result<Value, String> {
        let clean_name = name.trim();
        if clean_name.is_empty() || clean_name.len() > 80 {
            return Err("App name must be 1–80 characters".into());
        }
        let ctype = if client_type == "confidential" {
            "confidential"
        } else {
            "public"
        };
        let clean_redirs = validate_redirect_uris(redirect_uris)?;
        let clean_origins = normalize_origins(allowed_origins, &clean_redirs)?;
        let clean_scopes = normalize_scopes(scopes);
        let client_id = format!("ac_{}", &Uuid::new_v4().simple().to_string()[..16]);
        let (secret_plain, secret_hash) = if ctype == "confidential" {
            let s = format!("acs_{}", random_token_urlsafe(24));
            let h = hash_token(&s);
            (Some(s), Some(h))
        } else {
            (None, None)
        };
        let now = now_ts();
        let redirs_json = serde_json::to_string(&clean_redirs).map_err(|e| e.to_string())?;
        let origins_json = serde_json::to_string(&clean_origins).map_err(|e| e.to_string())?;
        self.db
            .lock()
            .execute(
                "INSERT INTO oauth_clients (client_id, name, client_type, client_secret_hash, redirect_uris_json, allowed_origins_json, scopes, trusted, enabled, created_by, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
                params![
                    client_id,
                    clean_name,
                    ctype,
                    secret_hash,
                    redirs_json,
                    origins_json,
                    clean_scopes,
                    if trusted { 1 } else { 0 },
                    created_by,
                    now
                ],
            )
            .map_err(|e| e.to_string())?;
        let mut resp = json!({
            "client_id": client_id,
            "name": clean_name,
            "client_type": ctype,
            "redirect_uris": clean_redirs,
            "allowed_origins": clean_origins,
            "scopes": clean_scopes,
            "trusted": trusted,
            "enabled": true,
            "created_at": now,
        });
        if let Some(s) = secret_plain {
            resp["client_secret"] = json!(s);
            resp["note"] = json!("Copy this client secret now — it is shown only once.");
        }
        Ok(resp)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_client(
        &self,
        client_id: &str,
        name: Option<&str>,
        redirect_uris: Option<&[String]>,
        allowed_origins: Option<&[String]>,
        scopes: Option<&str>,
        trusted: Option<bool>,
        enabled: Option<bool>,
    ) -> Result<Value, String> {
        let existing = self
            .get_client(client_id)
            .ok_or_else(|| "OAuth app not found".to_string())?;
        let new_name = name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&existing.name);
        if new_name.len() > 80 {
            return Err("App name must be 1–80 characters".into());
        }
        let new_redirs = match redirect_uris {
            Some(r) => validate_redirect_uris(r)?,
            None => existing.redirect_uris.clone(),
        };
        let new_origins = match allowed_origins {
            Some(o) => normalize_origins(o, &new_redirs)?,
            None if redirect_uris.is_some() => normalize_origins(&[], &new_redirs)?,
            None => existing.allowed_origins.clone(),
        };
        let new_scopes = match scopes {
            Some(s) => normalize_scopes(s),
            None => existing.scopes.join(" "),
        };
        let new_trusted = trusted.unwrap_or(existing.trusted);
        let new_enabled = enabled.unwrap_or(existing.enabled);

        let redirs_json = serde_json::to_string(&new_redirs).map_err(|e| e.to_string())?;
        let origins_json = serde_json::to_string(&new_origins).map_err(|e| e.to_string())?;
        self.db
            .lock()
            .execute(
                "UPDATE oauth_clients SET name=?, redirect_uris_json=?, allowed_origins_json=?, scopes=?, trusted=?, enabled=? WHERE client_id=?",
                params![
                    new_name,
                    redirs_json,
                    origins_json,
                    new_scopes,
                    if new_trusted { 1 } else { 0 },
                    if new_enabled { 1 } else { 0 },
                    client_id
                ],
            )
            .map_err(|e| e.to_string())?;

        Ok(json!({
            "client_id": client_id,
            "name": new_name,
            "client_type": existing.client_type,
            "redirect_uris": new_redirs,
            "allowed_origins": new_origins,
            "scopes": new_scopes,
            "trusted": new_trusted,
            "enabled": new_enabled,
        }))
    }

    pub fn rotate_secret(&self, client_id: &str) -> Result<Value, String> {
        let client = self
            .get_client(client_id)
            .ok_or_else(|| "OAuth app not found".to_string())?;
        if client.client_type != "confidential" {
            return Err("Public PKCE clients do not have a client secret".into());
        }
        let secret = format!("acs_{}", random_token_urlsafe(24));
        let sh = hash_token(&secret);
        self.db
            .lock()
            .execute(
                "UPDATE oauth_clients SET client_secret_hash=? WHERE client_id=?",
                params![sh, client_id],
            )
            .map_err(|e| e.to_string())?;
        Ok(json!({
            "client_id": client_id,
            "client_secret": secret,
            "note": "Copy this new client secret now — the previous secret is invalidated.",
        }))
    }

    pub fn delete_client(&self, client_id: &str) -> bool {
        self.db
            .lock()
            .execute("DELETE FROM oauth_clients WHERE client_id=?", params![client_id])
            .unwrap_or(0)
            > 0
    }

    pub fn verify_client_secret(&self, client: &OAuthClient, provided: &str) -> bool {
        if client.client_type != "confidential" {
            return false;
        }
        let Some(expected) = client.client_secret_hash.as_deref() else {
            return false;
        };
        if provided.is_empty() {
            return false;
        }
        constant_time_eq(&hash_token(provided), expected)
    }

    pub fn is_origin_allowed(&self, origin: &str) -> bool {
        let clean = origin.trim().trim_end_matches('/');
        if clean.is_empty() {
            return false;
        }
        let rows: Vec<String> = self
            .db
            .read()
            .prepare("SELECT allowed_origins_json, redirect_uris_json FROM oauth_clients WHERE enabled = 1")
            .and_then(|mut st| {
                let rs = st.query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?;
                let mut out = Vec::new();
                for pair in rs.filter_map(Result::ok) {
                    if let Ok(list) = serde_json::from_str::<Vec<String>>(&pair.0) {
                        out.extend(list);
                    }
                    if let Ok(redirs) = serde_json::from_str::<Vec<String>>(&pair.1) {
                        for u in redirs {
                            if let Some(o) = extract_origin(&u) {
                                out.push(o);
                            }
                        }
                    }
                }
                Ok(out)
            })
            .unwrap_or_default();
        rows.iter().any(|o| o.trim_end_matches('/').eq_ignore_ascii_case(clean))
    }

    pub fn has_consent(&self, user_id: i64, client_id: &str, requested_scope: &str) -> bool {
        let stored: Option<String> = self
            .db
            .read()
            .query_row(
                "SELECT scope FROM oauth_consents WHERE user_id = ? AND client_id = ?",
                params![user_id, client_id],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        let Some(s) = stored else { return false };
        let granted: HashSet<&str> = s.split_whitespace().collect();
        requested_scope
            .split_whitespace()
            .all(|req| granted.contains(req))
    }

    pub fn save_consent(&self, user_id: i64, client_id: &str, scope: &str) {
        let _ = self.db.lock().execute(
            "INSERT INTO oauth_consents (user_id, client_id, scope, approved_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT(user_id, client_id) DO UPDATE SET scope = excluded.scope, approved_at = excluded.approved_at",
            params![user_id, client_id, scope, now_ts()],
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_auth_code(
        &self,
        client_id: &str,
        user_id: i64,
        redirect_uri: &str,
        scope: &str,
        nonce: Option<&str>,
        code_challenge: Option<&str>,
        code_challenge_method: Option<&str>,
        auth_time: i64,
    ) -> Result<String, String> {
        let code = format!("acc_{}", random_token_urlsafe(24));
        let ch = hash_token(&code);
        let exp = now_ts() + AUTH_CODE_TTL_SECS;
        self.db
            .lock()
            .execute(
                "INSERT INTO oauth_auth_codes (code_hash, client_id, user_id, redirect_uri, scope, nonce, code_challenge, code_challenge_method, auth_time, expires_at, used) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
                params![
                    ch,
                    client_id,
                    user_id,
                    redirect_uri,
                    scope,
                    nonce.filter(|s| !s.is_empty()),
                    code_challenge.filter(|s| !s.is_empty()),
                    code_challenge_method.filter(|s| !s.is_empty()),
                    auth_time,
                    exp
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(code)
    }

    pub fn exchange_code(
        &self,
        issuer: &str,
        client: &OAuthClient,
        code: &str,
        redirect_uri: &str,
        code_verifier: Option<&str>,
    ) -> Result<IssuedTokens, String> {
        if code.is_empty() {
            return Err("Missing authorization code".into());
        }
        let ch = hash_token(code);
        let now = now_ts();

        type CodeRow = (
            String,
            i64,
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            i64,
            i64,
            i64,
        );
        let row: Option<CodeRow> = {
            let mut conn = self.db.lock();
            let tx = conn.transaction().map_err(|e| e.to_string())?;
            let r: Option<CodeRow> = tx
                .query_row(
                    "SELECT client_id, user_id, redirect_uri, scope, nonce, code_challenge, code_challenge_method, auth_time, expires_at, used \
                     FROM oauth_auth_codes WHERE code_hash = ?",
                    params![ch],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                            r.get(8)?,
                            r.get(9)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if let Some(ref found) = r {
                if found.9 == 0 {
                    tx.execute(
                        "UPDATE oauth_auth_codes SET used = 1 WHERE code_hash = ?",
                        params![ch],
                    )
                    .map_err(|e| e.to_string())?;
                }
            }
            tx.commit().map_err(|e| e.to_string())?;
            r
        };

        let Some((
            row_cid,
            user_id,
            row_redir,
            scope,
            nonce,
            challenge,
            challenge_method,
            auth_time,
            exp,
            used,
        )) = row
        else {
            return Err("Invalid authorization code".into());
        };
        if used != 0 {
            return Err("Authorization code already used".into());
        }
        if exp < now {
            return Err("Authorization code expired".into());
        }
        if row_cid != client.client_id {
            return Err("Authorization code was issued to a different client".into());
        }
        if row_redir != redirect_uri {
            return Err("redirect_uri mismatch".into());
        }
        // PKCE verification
        if let Some(expected_challenge) = challenge.as_deref() {
            if challenge_method.as_deref() != Some("S256") {
                return Err("Unsupported PKCE method".into());
            }
            let Some(verifier) = code_verifier.filter(|v| !v.is_empty()) else {
                return Err("Missing PKCE code_verifier".into());
            };
            if !verify_pkce_s256(verifier, expected_challenge) {
                return Err("Invalid PKCE code_verifier".into());
            }
        } else if client.client_type == "public" {
            return Err("PKCE code_challenge is required for public clients".into());
        }

        let user = self
            .load_active_user(user_id)
            .ok_or_else(|| "User account is disabled or deleted".to_string())?;

        self.mint_tokens(issuer, &client.client_id, &user, &scope, auth_time, nonce.as_deref())
    }

    pub fn refresh_tokens(
        &self,
        issuer: &str,
        client: &OAuthClient,
        refresh_token: &str,
    ) -> Result<IssuedTokens, String> {
        if refresh_token.is_empty() {
            return Err("Missing refresh_token".into());
        }
        let rh = hash_token(refresh_token);
        let now = now_ts();
        let row: Option<(String, String, i64, String, Option<i64>, i64)> = {
            let mut conn = self.db.lock();
            let tx = conn.transaction().map_err(|e| e.to_string())?;
            let r = tx
                .query_row(
                    "SELECT id, client_id, user_id, scope, refresh_expires_at, revoked FROM oauth_tokens WHERE refresh_token_hash = ?",
                    params![rh],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if let Some((ref tid, ref row_cid, _, _, _, revoked)) = r {
                if revoked == 0 && row_cid == &client.client_id {
                    tx.execute("UPDATE oauth_tokens SET revoked = 1 WHERE id = ?", params![tid])
                        .map_err(|e| e.to_string())?;
                }
            }
            tx.commit().map_err(|e| e.to_string())?;
            r
        };

        let Some((_tid, row_cid, user_id, scope, exp_opt, revoked)) = row else {
            return Err("Invalid refresh token".into());
        };
        if revoked != 0 {
            return Err("Refresh token has been revoked".into());
        }
        if row_cid != client.client_id {
            return Err("Refresh token was issued to a different client".into());
        }
        if exp_opt.is_some_and(|e| e < now) {
            return Err("Refresh token expired".into());
        }
        let user = self
            .load_active_user(user_id)
            .ok_or_else(|| "User account is disabled or deleted".to_string())?;
        self.mint_tokens(issuer, &client.client_id, &user, &scope, now, None)
    }

    fn mint_tokens(
        &self,
        issuer: &str,
        client_id: &str,
        user: &UserClaims,
        scope: &str,
        auth_time: i64,
        nonce: Option<&str>,
    ) -> Result<IssuedTokens, String> {
        let now = now_ts();
        let tid = Uuid::new_v4().simple().to_string()[..16].to_string();
        let access_token = format!("aca_{}", random_token_urlsafe(32));
        let access_hash = hash_token(&access_token);
        let want_refresh = scope.split_whitespace().any(|s| s == "offline_access");
        let (refresh_token, refresh_hash, refresh_exp) = if want_refresh {
            let rt = format!("acr_{}", random_token_urlsafe(32));
            let rh = hash_token(&rt);
            (Some(rt), Some(rh), Some(now + REFRESH_TOKEN_TTL_SECS))
        } else {
            (None, None, None)
        };
        let access_exp = now + ACCESS_TOKEN_TTL_SECS;

        {
            let conn = self.db.lock();
            conn.execute(
                "INSERT INTO oauth_tokens (id, access_token_hash, refresh_token_hash, client_id, user_id, scope, access_expires_at, refresh_expires_at, revoked, created_at, last_used_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
                params![
                    tid,
                    access_hash,
                    refresh_hash,
                    client_id,
                    user.id,
                    scope,
                    access_exp,
                    refresh_exp,
                    now,
                    now
                ],
            )
            .map_err(|e| e.to_string())?;
            let _ = conn.execute(
                "UPDATE oauth_clients SET last_used_at = ? WHERE client_id = ?",
                params![now, client_id],
            );
        }

        let id_token = self.sign_id_token(issuer, client_id, user, scope, auth_time, nonce);
        Ok(IssuedTokens {
            access_token,
            id_token,
            refresh_token,
            scope: scope.to_string(),
            expires_in: ACCESS_TOKEN_TTL_SECS,
        })
    }

    pub fn lookup_access_token(&self, token: &str) -> Option<(UserClaims, String, String, i64, i64)> {
        if token.is_empty() {
            return None;
        }
        let th = hash_token(token);
        let now = now_ts();
        type TokenLookupRow = (String, String, i64, String, String, i64, String, i64, i64);
        let row: Option<TokenLookupRow> = self
            .db
            .read()
            .query_row(
                "SELECT t.id, t.client_id, u.id, u.username, u.role, u.disabled, t.scope, t.access_expires_at, t.created_at \
                 FROM oauth_tokens t JOIN users u ON u.id = t.user_id \
                 WHERE t.access_token_hash = ? AND t.revoked = 0",
                params![th],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                    ))
                },
            )
            .optional()
            .unwrap_or(None);
        let (tid, client_id, uid, username, role, disabled, scope, exp, iat) = row?;
        if disabled != 0 || exp <= now {
            return None;
        }
        let _ = self
            .db
            .lock()
            .execute("UPDATE oauth_tokens SET last_used_at = ? WHERE id = ?", params![now, tid]);
        Some((UserClaims { id: uid, username, role }, client_id, scope, exp, iat))
    }

    pub fn revoke_token(&self, token: &str, client_id: Option<&str>) -> bool {
        if token.is_empty() {
            return false;
        }
        let h = hash_token(token);
        let conn = self.db.lock();
        let n = if let Some(cid) = client_id {
            conn.execute(
                "UPDATE oauth_tokens SET revoked = 1 WHERE client_id = ? AND (access_token_hash = ? OR refresh_token_hash = ?)",
                params![cid, h, h],
            )
            .unwrap_or(0)
        } else {
            conn.execute(
                "UPDATE oauth_tokens SET revoked = 1 WHERE access_token_hash = ? OR refresh_token_hash = ?",
                params![h, h],
            )
            .unwrap_or(0)
        };
        n > 0
    }

    pub fn list_user_connected_apps(&self, user_id: i64) -> Vec<Value> {
        let now = now_ts();
        self.db
            .read()
            .prepare(
                "SELECT c.client_id, c.name, o.scope, o.approved_at, \
                 (SELECT MAX(t.last_used_at) FROM oauth_tokens t WHERE t.client_id = c.client_id AND t.user_id = ? AND t.revoked = 0) AS last_used, \
                 (SELECT COUNT(*) FROM oauth_tokens t WHERE t.client_id = c.client_id AND t.user_id = ? AND t.revoked = 0 AND (t.refresh_expires_at IS NULL OR t.refresh_expires_at > ?)) AS active_sessions \
                 FROM oauth_consents o JOIN oauth_clients c ON c.client_id = o.client_id \
                 WHERE o.user_id = ? ORDER BY COALESCE(last_used, o.approved_at) DESC",
            )
            .and_then(|mut st| {
                let rs = st.query_map(params![user_id, user_id, now, user_id], |r| {
                    Ok(json!({
                        "client_id": r.get::<_, String>(0)?,
                        "name": r.get::<_, String>(1)?,
                        "scope": r.get::<_, String>(2)?,
                        "approved_at": r.get::<_, i64>(3)?,
                        "last_used_at": r.get::<_, Option<i64>>(4)?,
                        "active_sessions": r.get::<_, i64>(5)?,
                    }))
                })?;
                Ok(rs.filter_map(Result::ok).collect())
            })
            .unwrap_or_default()
    }

    pub fn revoke_user_app(&self, user_id: i64, client_id: &str) -> Result<usize, String> {
        let mut conn = self.db.lock();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let revoked = tx
            .execute(
                "UPDATE oauth_tokens SET revoked = 1 WHERE user_id = ? AND client_id = ? AND revoked = 0",
                params![user_id, client_id],
            )
            .map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM oauth_consents WHERE user_id = ? AND client_id = ?",
            params![user_id, client_id],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(revoked)
    }

    pub fn gc_expired(&self) {
        let now = now_ts();
        let conn = self.db.lock();
        let _ = conn.execute("DELETE FROM oauth_auth_codes WHERE expires_at < ? OR used = 1", params![now - 300]);
        let _ = conn.execute(
            "DELETE FROM oauth_tokens WHERE (revoked = 1 AND created_at < ?) OR (refresh_expires_at IS NOT NULL AND refresh_expires_at < ?) OR (refresh_expires_at IS NULL AND access_expires_at < ?)",
            params![now - 86400, now - 86400, now - 86400],
        );
    }

    fn load_active_user(&self, user_id: i64) -> Option<UserClaims> {
        self.db
            .read()
            .query_row(
                "SELECT id, username, role, disabled FROM users WHERE id = ?",
                params![user_id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .unwrap_or(None)
            .and_then(|(id, username, role, disabled)| {
                if disabled == 0 {
                    Some(UserClaims { id, username, role })
                } else {
                    None
                }
            })
    }
}

pub fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> bool {
    if verifier.len() < 43 || verifier.len() > 128 {
        return false;
    }
    let mut h = Sha256::new();
    h.update(verifier.as_bytes());
    let computed = B64_URL.encode(h.finalize());
    constant_time_eq(&computed, expected_challenge)
}

pub fn normalize_scopes(raw: &str) -> String {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for s in raw.split(|c: char| c.is_whitespace() || c == ',') {
        let t = s.trim();
        if SUPPORTED_SCOPES.contains(&t) && seen.insert(t) {
            out.push(t);
        }
    }
    if !seen.contains("openid") {
        out.insert(0, "openid");
    }
    out.join(" ")
}

pub fn filter_requested_scopes(requested: &str, allowed: &[String]) -> String {
    let allowed_set: HashSet<&str> = allowed.iter().map(|s| s.as_str()).collect();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for s in requested.split_whitespace() {
        let t = s.trim();
        if allowed_set.contains(t) && SUPPORTED_SCOPES.contains(&t) && seen.insert(t) {
            out.push(t);
        }
    }
    if !seen.contains("openid") {
        out.insert(0, "openid");
    }
    out.join(" ")
}

pub fn extract_origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme_l = scheme.to_ascii_lowercase();
    if scheme_l != "http" && scheme_l != "https" {
        return None;
    }
    let host_port = rest.split(['/', '?', '#']).next()?.trim();
    if host_port.is_empty() {
        return None;
    }
    Some(format!("{scheme_l}://{host_port}"))
}

fn validate_redirect_uris(uris: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in uris {
        let u = raw.trim();
        if u.is_empty() {
            continue;
        }
        if u.contains('*') || u.contains('#') {
            return Err(format!("Redirect URI cannot contain wildcards or fragments: {u}"));
        }
        let lower = u.to_ascii_lowercase();
        let valid_scheme = lower.starts_with("https://")
            || lower.starts_with("http://")
            || (u.contains("://") && !lower.starts_with("javascript:") && !lower.starts_with("data:"));
        if !valid_scheme {
            return Err(format!("Invalid redirect URI: {u}"));
        }
        if seen.insert(u.to_string()) {
            out.push(u.to_string());
        }
    }
    if out.is_empty() {
        return Err("At least one redirect URI is required".into());
    }
    Ok(out)
}

fn normalize_origins(origins: &[String], redirect_uris: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in origins {
        let o = raw.trim().trim_end_matches('/');
        if o.is_empty() {
            continue;
        }
        if o == "*" {
            return Err("Wildcard '*' is not permitted in allowed origins".into());
        }
        if let Some(norm) = extract_origin(o) {
            if seen.insert(norm.to_ascii_lowercase()) {
                out.push(norm);
            }
        } else {
            return Err(format!("Invalid origin: {o}"));
        }
    }
    if out.is_empty() {
        for r in redirect_uris {
            if let Some(norm) = extract_origin(r) {
                if seen.insert(norm.to_ascii_lowercase()) {
                    out.push(norm);
                }
            }
        }
    }
    Ok(out)
}

pub fn append_query_params(base_uri: &str, params: &[(&str, &str)]) -> String {
    let sep = if base_uri.contains('?') { '&' } else { '?' };
    let qs = params
        .iter()
        .map(|(k, v)| format!("{}={}", urlencoding::encode(k), urlencoding::encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    format!("{base_uri}{sep}{qs}")
}

fn html_esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn scope_label(scope: &str) -> &'static str {
    match scope {
        "openid" => "Verify your Alpha Cloud identity",
        "profile" => "Read your username and display name",
        "role" => "Read your account role (admin / user)",
        "offline_access" => "Stay signed in while away (refresh token)",
        _ => "Access basic account information",
    }
}

pub fn render_error_page(title: &str, message: &str) -> String {
    let t = html_esc(title);
    let m = html_esc(message);
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>{t} — Alpha Cloud Auth</title>
<style>{AUTH_CSS}</style>
</head>
<body>
  <div class="shell">
    <div class="card">
      <div class="brand">
        <img src="/static/assets/alpha-cloud-logo.png" alt="Alpha Cloud" class="logo" />
        <div>
          <div class="brand-title">Alpha Cloud</div>
          <div class="brand-sub">Authorization Error</div>
        </div>
      </div>
      <h1 class="h1">{t}</h1>
      <p class="err-box">{m}</p>
      <a class="btn ghost" href="/">Back to Alpha Cloud</a>
    </div>
  </div>
</body>
</html>"#
    )
}

#[allow(clippy::too_many_arguments)]
pub fn render_authorize_page(
    client_name: &str,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    state: &str,
    nonce: &str,
    code_challenge: &str,
    code_challenge_method: &str,
    csrf_token: &str,
    current_user: Option<(&str, &str)>,
    force_login: bool,
    login_hint: &str,
    error_msg: Option<&str>,
    totp_required: bool,
) -> String {
    let cn = html_esc(client_name);
    let cid = html_esc(client_id);
    let redir = html_esc(redirect_uri);
    let redir_host = html_esc(extract_origin(redirect_uri).as_deref().unwrap_or(redirect_uri));
    let sc = html_esc(scope);
    let st = html_esc(state);
    let nn = html_esc(nonce);
    let cc = html_esc(code_challenge);
    let ccm = html_esc(code_challenge_method);
    let csrf = html_esc(csrf_token);
    let hint = html_esc(login_hint);

    let scope_items = scope
        .split_whitespace()
        .map(|s| {
            format!(
                r#"<li><span class="check" aria-hidden="true">✓</span><span>{}</span></li>"#,
                html_esc(scope_label(s))
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    let err_html = error_msg
        .map(|e| format!(r#"<div class="err-box" id="errBox" role="alert">{}</div>"#, html_esc(e)))
        .unwrap_or_else(|| r#"<div class="err-box hidden" id="errBox" role="alert"></div>"#.to_string());

    let hidden_fields = format!(
        r#"<input type="hidden" name="client_id" value="{cid}" />
<input type="hidden" name="redirect_uri" value="{redir}" />
<input type="hidden" name="scope" value="{sc}" />
<input type="hidden" name="state" value="{st}" />
<input type="hidden" name="nonce" value="{nn}" />
<input type="hidden" name="code_challenge" value="{cc}" />
<input type="hidden" name="code_challenge_method" value="{ccm}" />
<input type="hidden" name="csrf_token" value="{csrf}" />"#
    );

    let body_section = if let (Some((uname, role)), false) = (current_user, force_login) {
        let u_esc = html_esc(uname);
        let r_esc = html_esc(role);
        let initial = html_esc(&uname.chars().next().unwrap_or('A').to_ascii_uppercase().to_string());
        format!(
            r#"<div class="user-pill">
  <div class="avatar">{initial}</div>
  <div class="user-meta">
    <div class="user-name">{u_esc}</div>
    <div class="user-role">Signed in to Alpha Cloud · {r_esc}</div>
  </div>
</div>
<div class="scopes">
  <div class="scopes-title"><strong>{cn}</strong> would like to:</div>
  <ul>{scope_items}</ul>
</div>
{err_html}
<form method="post" action="/oauth/authorize" class="actions" id="consentForm">
  {hidden_fields}
  <button type="submit" name="action" value="approve" class="btn primary">Continue as {u_esc}</button>
  <button type="submit" name="action" value="deny" class="btn ghost">Cancel</button>
</form>
<form method="get" action="/oauth/authorize" class="switch-wrap">
  <input type="hidden" name="response_type" value="code" />
  <input type="hidden" name="client_id" value="{cid}" />
  <input type="hidden" name="redirect_uri" value="{redir}" />
  <input type="hidden" name="scope" value="{sc}" />
  <input type="hidden" name="state" value="{st}" />
  <input type="hidden" name="nonce" value="{nn}" />
  <input type="hidden" name="code_challenge" value="{cc}" />
  <input type="hidden" name="code_challenge_method" value="{ccm}" />
  <input type="hidden" name="prompt" value="login" />
  <button type="submit" class="link-btn">Use a different Alpha Cloud account</button>
</form>"#
        )
    } else {
        let totp_cls = if totp_required { "" } else { " hidden" };
        format!(
            r#"<div class="scopes compact">
  <div class="scopes-title">Sign in to continue to <strong>{cn}</strong></div>
  <ul>{scope_items}</ul>
</div>
{err_html}
<form method="post" action="/oauth/authorize" class="form" id="loginForm" autocomplete="on">
  {hidden_fields}
  <input type="hidden" name="action" value="login_approve" />
  <label class="field">
    <span>Username</span>
    <input type="text" name="username" value="{hint}" placeholder="Alpha Cloud username" autocomplete="username" autocapitalize="none" spellcheck="false" required />
  </label>
  <label class="field">
    <span>Password</span>
    <input type="password" name="password" placeholder="Enter your password" autocomplete="current-password" required />
  </label>
  <label class="field{totp_cls}" id="totpField">
    <span>Authenticator 6-digit code</span>
    <input type="text" name="totp_code" inputmode="numeric" maxlength="6" placeholder="123456" autocomplete="one-time-code" class="mono" />
  </label>
  <button type="submit" class="btn primary" id="loginBtn">Sign in &amp; Authorize</button>
</form>
<form method="post" action="/oauth/authorize" class="cancel-wrap">
  {hidden_fields}
  <button type="submit" name="action" value="deny" class="link-btn">Cancel and return to {cn}</button>
</form>"#
        )
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
<title>Sign in with Alpha Cloud</title>
<style>{AUTH_CSS}</style>
</head>
<body>
  <div class="shell">
    <div class="card">
      <div class="brand">
        <img src="/static/assets/alpha-cloud-logo.png" alt="Alpha Cloud" class="logo" />
        <div>
          <div class="brand-title">Sign in with Alpha Cloud</div>
          <div class="brand-sub">Redirecting to <span class="mono">{redir_host}</span></div>
        </div>
      </div>
      {body_section}
      <div class="foot">
        <span class="dot"></span>
        <span>Protected by Alpha Cloud Identity (OAuth 2.0 + PKCE · EdDSA)</span>
      </div>
    </div>
  </div>
  <script>
  (function() {{
    var f = document.getElementById('loginForm');
    if (!f) return;
    f.addEventListener('submit', async function(ev) {{
      ev.preventDefault();
      var btn = document.getElementById('loginBtn');
      var err = document.getElementById('errBox');
      var totp = document.getElementById('totpField');
      if (btn) {{ btn.disabled = true; btn.textContent = 'Verifying…'; }}
      if (err) {{ err.classList.add('hidden'); err.textContent = ''; }}
      try {{
        var body = new URLSearchParams(new FormData(f));
        var res = await fetch('/oauth/authorize', {{
          method: 'POST',
          headers: {{ 'Accept': 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' }},
          body: body.toString(),
          credentials: 'same-origin'
        }});
        var data = await res.json().catch(function() {{ return {{}}; }});
        if (res.ok && data.redirect_to) {{
          window.location.assign(data.redirect_to);
          return;
        }}
        if (data.totp_required && totp) {{
          totp.classList.remove('hidden');
          var inp = totp.querySelector('input');
          if (inp) inp.focus();
        }}
        if (err) {{
          err.textContent = data.error_description || data.detail || 'Authentication failed';
          err.classList.remove('hidden');
        }}
      }} catch (e) {{
        if (err) {{ err.textContent = 'Network error — please try again.'; err.classList.remove('hidden'); }}
      }} finally {{
        if (btn) {{ btn.disabled = false; btn.textContent = 'Sign in & Authorize'; }}
      }}
    }});
  }})();
  </script>
</body>
</html>"#
    )
}

const AUTH_CSS: &str = r#"
:root {
  --bg: #000000;
  --card: #0e1015;
  --border: rgba(255,255,255,0.10);
  --text: #f5f7fb;
  --muted: #98a2b3;
  --accent: #3b82f6;
  --accent-hover: #2563eb;
  --surface: rgba(255,255,255,0.05);
  --danger-bg: rgba(239,68,68,0.12);
  --danger-text: #fca5a5;
  --ok: #22c55e;
}
@media (prefers-color-scheme: light) {
  :root {
    --bg: #f3f5f9;
    --card: #ffffff;
    --border: rgba(15,23,42,0.10);
    --text: #0f172a;
    --muted: #64748b;
    --surface: #f1f5f9;
    --danger-bg: rgba(239,68,68,0.08);
    --danger-text: #b91c1c;
  }
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; min-height: 100vh; }
.shell { min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; background: radial-gradient(circle at 20% 20%, rgba(59,130,246,0.14), transparent 45%), radial-gradient(circle at 80% 80%, rgba(99,102,241,0.10), transparent 45%); }
.card { width: 100%; max-width: 420px; background: var(--card); border: 1px solid var(--border); border-radius: 20px; padding: 28px; box-shadow: 0 24px 60px rgba(0,0,0,0.45); }
.brand { display: flex; align-items: center; gap: 12px; margin-bottom: 22px; }
.logo { width: 42px; height: 42px; border-radius: 12px; object-fit: cover; border: 1px solid var(--border); }
.brand-title { font-size: 16px; font-weight: 700; letter-spacing: -0.01em; }
.brand-sub { font-size: 12px; color: var(--muted); margin-top: 2px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 300px; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.h1 { font-size: 20px; margin: 0 0 12px; }
.user-pill { display: flex; align-items: center; gap: 12px; padding: 12px; border-radius: 14px; background: var(--surface); border: 1px solid var(--border); margin-bottom: 18px; }
.avatar { width: 40px; height: 40px; border-radius: 50%; background: linear-gradient(135deg, #3b82f6, #6366f1); color: #fff; font-weight: 700; font-size: 16px; display: flex; align-items: center; justify-content: center; flex-shrink: 0; }
.user-name { font-size: 14.5px; font-weight: 600; }
.user-role { font-size: 12px; color: var(--muted); }
.scopes { padding: 14px; border-radius: 14px; background: var(--surface); border: 1px solid var(--border); margin-bottom: 16px; }
.scopes-title { font-size: 13px; margin-bottom: 10px; color: var(--text); }
.scopes ul { list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 7px; }
.scopes li { display: flex; align-items: center; gap: 8px; font-size: 12.5px; color: var(--muted); }
.check { color: var(--ok); font-weight: 700; }
.form { display: flex; flex-direction: column; gap: 12px; }
.field { display: flex; flex-direction: column; gap: 6px; font-size: 12.5px; color: var(--muted); font-weight: 500; }
.field input { width: 100%; padding: 11px 12px; border-radius: 11px; border: 1px solid var(--border); background: var(--surface); color: var(--text); font-size: 14px; outline: none; }
.field input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(59,130,246,0.18); }
.actions { display: flex; flex-direction: column; gap: 10px; }
.btn { display: inline-flex; align-items: center; justify-content: center; width: 100%; padding: 12px 16px; border-radius: 12px; border: 1px solid transparent; font-size: 14px; font-weight: 600; cursor: pointer; text-decoration: none; transition: background 0.15s, transform 0.08s; }
.btn:active { transform: scale(0.99); }
.btn.primary { background: var(--accent); color: #fff; }
.btn.primary:hover { background: var(--accent-hover); }
.btn.primary:disabled { opacity: 0.6; cursor: not-allowed; }
.btn.ghost { background: var(--surface); color: var(--text); border-color: var(--border); }
.switch-wrap, .cancel-wrap { margin-top: 12px; text-align: center; }
.link-btn { background: none; border: none; color: var(--muted); font-size: 12.5px; cursor: pointer; text-decoration: underline; padding: 4px; }
.link-btn:hover { color: var(--text); }
.err-box { padding: 10px 12px; border-radius: 10px; background: var(--danger-bg); color: var(--danger-text); font-size: 12.5px; margin-bottom: 12px; }
.hidden { display: none !important; }
.foot { display: flex; align-items: center; gap: 7px; justify-content: center; margin-top: 20px; font-size: 11px; color: var(--muted); }
.dot { width: 6px; height: 6px; border-radius: 50%; background: var(--ok); }
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{UnparsedPublicKey, ED25519};

    #[test]
    fn oauth_full_pkce_oidc_and_refresh_flow() {
        let dir = std::env::temp_dir().join(format!("alpha_oauth_test_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("test.db")).unwrap();
        let now = now_ts();
        db.lock()
            .execute(
                "INSERT INTO users (username, password_hash, role, disabled, created_at) VALUES ('ajith', 'hash', 'admin', 0, ?)",
                params![now],
            )
            .unwrap();
        let uid: i64 = db
            .read()
            .query_row("SELECT id FROM users WHERE username='ajith'", [], |r| r.get(0))
            .unwrap();

        let mgr = OAuthManager::new(db.clone(), &dir).unwrap();
        let created = mgr
            .create_client(
                "Alpha Finance",
                "public",
                &["http://localhost:3000/callback".to_string()],
                &[],
                "openid profile role offline_access",
                true,
                uid,
            )
            .unwrap();
        let cid = created["client_id"].as_str().unwrap().to_string();
        assert!(created.get("client_secret").is_none());

        let client = mgr.get_client(&cid).unwrap();
        assert!(mgr.is_origin_allowed("http://localhost:3000"));
        assert!(!mgr.is_origin_allowed("https://evil.example"));

        // PKCE S256 challenge
        let verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_-";
        let mut h = Sha256::new();
        h.update(verifier.as_bytes());
        let challenge = B64_URL.encode(h.finalize());

        let code = mgr
            .issue_auth_code(
                &cid,
                uid,
                "http://localhost:3000/callback",
                "openid profile role offline_access",
                Some("nonce123"),
                Some(&challenge),
                Some("S256"),
                now,
            )
            .unwrap();

        // Wrong PKCE verifier fails (and consumes code to prevent brute force)
        assert!(mgr
            .exchange_code(
                "https://cloud.local",
                &client,
                &code,
                "http://localhost:3000/callback",
                Some("wrong_verifier_0123456789012345678901234567890123456789"),
            )
            .is_err());

        // Fresh code succeeds
        let code2 = mgr
            .issue_auth_code(
                &cid,
                uid,
                "http://localhost:3000/callback",
                "openid profile role offline_access",
                Some("nonce123"),
                Some(&challenge),
                Some("S256"),
                now,
            )
            .unwrap();
        let tokens = mgr
            .exchange_code(
                "https://cloud.local",
                &client,
                &code2,
                "http://localhost:3000/callback",
                Some(verifier),
            )
            .unwrap();

        // Replay fails
        assert!(mgr
            .exchange_code(
                "https://cloud.local",
                &client,
                &code2,
                "http://localhost:3000/callback",
                Some(verifier),
            )
            .is_err());

        // Verify EdDSA ID token signature using public key
        let parts: Vec<&str> = tokens.id_token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let msg = format!("{}.{}", parts[0], parts[1]);
        let sig = B64_URL.decode(parts[2]).unwrap();
        let pk = UnparsedPublicKey::new(&ED25519, mgr.public_key_bytes());
        pk.verify(msg.as_bytes(), &sig).unwrap();

        let claims: Value =
            serde_json::from_slice(&B64_URL.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["preferred_username"], "ajith");
        assert_eq!(claims["role"], "admin");
        assert_eq!(claims["nonce"], "nonce123");
        assert_eq!(claims["aud"], cid);

        // Userinfo lookup
        let (u, got_cid, _, _, _) = mgr.lookup_access_token(&tokens.access_token).unwrap();
        assert_eq!(u.username, "ajith");
        assert_eq!(got_cid, cid);

        // Refresh rotates old refresh token
        let rt1 = tokens.refresh_token.unwrap();
        let tokens2 = mgr.refresh_tokens("https://cloud.local", &client, &rt1).unwrap();
        assert!(mgr.refresh_tokens("https://cloud.local", &client, &rt1).is_err());

        // Revoke removes access
        assert!(mgr.revoke_token(&tokens2.access_token, Some(&cid)));
        assert!(mgr.lookup_access_token(&tokens2.access_token).is_none());

        // User connected apps & revoke
        mgr.save_consent(uid, &cid, "openid profile role");
        assert_eq!(mgr.list_user_connected_apps(uid).len(), 1);
        mgr.revoke_user_app(uid, &cid).unwrap();
        assert!(mgr.list_user_connected_apps(uid).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn confidential_client_secret_and_redirect_validation() {
        let dir = std::env::temp_dir().join(format!("alpha_oauth_conf_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("test.db")).unwrap();
        let now = now_ts();
        db.lock()
            .execute(
                "INSERT INTO users (username, password_hash, role, disabled, created_at) VALUES ('admin', 'hash', 'admin', 0, ?)",
                params![now],
            )
            .unwrap();
        let uid: i64 = db
            .read()
            .query_row("SELECT id FROM users WHERE username='admin'", [], |r| r.get(0))
            .unwrap();
        let mgr = OAuthManager::new(db, &dir).unwrap();

        // Wildcard redirect URI rejected
        assert!(mgr
            .create_client("Bad", "public", &["https://*.example.com/cb".into()], &[], "openid", false, uid)
            .is_err());

        let created = mgr
            .create_client("Server App", "confidential", &["https://app.example.com/cb".into()], &[], "openid profile", false, uid)
            .unwrap();
        let cid = created["client_id"].as_str().unwrap();
        let secret = created["client_secret"].as_str().unwrap();
        let client = mgr.get_client(cid).unwrap();
        assert!(mgr.verify_client_secret(&client, secret));
        assert!(!mgr.verify_client_secret(&client, "wrong"));

        let rotated = mgr.rotate_secret(cid).unwrap();
        let secret2 = rotated["client_secret"].as_str().unwrap();
        let client2 = mgr.get_client(cid).unwrap();
        assert!(!mgr.verify_client_secret(&client2, secret));
        assert!(mgr.verify_client_secret(&client2, secret2));

        let _ = fs::remove_dir_all(&dir);
    }
}
