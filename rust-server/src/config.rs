use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub cctv: CctvConfig,
    #[serde(default)]
    pub thermal: ThermalConfig,
    #[serde(default)]
    pub media: MediaConfig,
    #[serde(default)]
    pub vault: VaultConfig,
    #[serde(default)]
    pub upload: UploadConfig,
    #[serde(skip)]
    pub paths: RuntimePaths,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadConfig {
    #[serde(default = "default_upload_max_chunk_mb")]
    pub max_chunk_mb: usize,
    #[serde(default = "default_upload_default_chunk_mb")]
    pub default_chunk_mb: usize,
    #[serde(default = "default_upload_ttl_hours")]
    pub session_ttl_hours: i64,
    #[serde(default = "default_orphan_age_hours")]
    pub orphan_max_age_hours: i64,
    #[serde(default = "default_staging_on_target")]
    pub staging_on_target_volume: bool,
    #[serde(default = "default_fast_stage_hot")]
    pub fast_stage_hot: bool,
}
impl Default for UploadConfig {
    fn default() -> Self {
        Self {
            max_chunk_mb: default_upload_max_chunk_mb(),
            default_chunk_mb: default_upload_default_chunk_mb(),
            session_ttl_hours: default_upload_ttl_hours(),
            orphan_max_age_hours: default_orphan_age_hours(),
            staging_on_target_volume: default_staging_on_target(),
            fast_stage_hot: default_fast_stage_hot(),
        }
    }
}
fn default_upload_max_chunk_mb() -> usize { 16 }
fn default_upload_default_chunk_mb() -> usize { 8 }
fn default_upload_ttl_hours() -> i64 { 72 }
fn default_orphan_age_hours() -> i64 { 24 }
fn default_staging_on_target() -> bool { true }
fn default_fast_stage_hot() -> bool { true }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaConfig {
    #[serde(default = "default_media_folders")]
    pub library_folders: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_transcode: bool,
    #[serde(default = "default_hls_cache_mb")]
    pub hls_cache_mb: u64,
    #[serde(default)]
    pub tmdb_api_key: Option<String>,
    #[serde(default)]
    pub tmdb_api_key_env: Option<String>,
}
impl Default for MediaConfig {
    fn default() -> Self {
        Self {
            library_folders: default_media_folders(),
            allow_transcode: true,
            hls_cache_mb: default_hls_cache_mb(),
            tmdb_api_key: None,
            tmdb_api_key_env: Some("TMDB_API_KEY".into()),
        }
    }
}
fn default_media_folders() -> Vec<String> {
    vec!["/Movies".into(), "/Series".into(), "/Music".into()]
}
fn default_hls_cache_mb() -> u64 { 2048 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    #[serde(default = "default_vault_chunk_mb")]
    pub max_chunk_mb: usize,
    #[serde(default = "default_true")]
    pub show_local_path_status: bool,
}
impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            max_chunk_mb: default_vault_chunk_mb(),
            show_local_path_status: true,
        }
    }
}
fn default_vault_chunk_mb() -> usize { 4 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_session_ttl")]
    pub session_ttl_seconds: i64,
    #[serde(default = "default_max_chunk_mb")]
    pub max_upload_chunk_mb: usize,
    #[serde(default = "default_rate_limit")]
    pub rate_limit_login_per_min: usize,
    #[serde(default = "default_trusted_proxies")]
    pub trusted_proxies: Vec<String>,
    #[serde(default = "default_true")]
    pub encrypt_backups: bool,
    #[serde(default)]
    pub public_url: Option<String>,
}
impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
            session_ttl_seconds: default_session_ttl(),
            max_upload_chunk_mb: default_max_chunk_mb(),
            rate_limit_login_per_min: default_rate_limit(),
            trusted_proxies: default_trusted_proxies(),
            encrypt_backups: true,
            public_url: None,
        }
    }
}
fn default_host() -> String { "0.0.0.0".into() }
fn default_port() -> u16 { 8090 }
fn default_session_ttl() -> i64 { 86400 }
fn default_max_chunk_mb() -> usize { 4 }
fn default_rate_limit() -> usize { 10 }
fn default_trusted_proxies() -> Vec<String> { vec!["127.0.0.1".into(), "::1".into()] }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageRootCfg {
    pub id: String,
    #[serde(default)]
    pub label: String,
    pub path: String,
    #[serde(default = "default_priority")]
    pub priority: i64,
    #[serde(default = "default_min_free_mb")]
    pub min_free_mb: i64,
    #[serde(default)]
    pub max_file_size_bytes: i64,
    #[serde(default = "default_role")]
    pub role: String,
}
fn default_priority() -> i64 { 10 }
fn default_min_free_mb() -> i64 { 512 }
fn default_role() -> String { "general".into() }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    #[serde(default)]
    pub roots: Vec<StorageRootCfg>,
    #[serde(default = "default_true")]
    pub auto_discover_external: bool,
    #[serde(default)]
    pub replicate_critical: bool,
    #[serde(default)]
    pub critical_folders: Vec<String>,
}
impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            roots: vec![],
            auto_discover_external: true,
            replicate_critical: false,
            critical_folders: vec![],
        }
    }
}
fn default_true() -> bool { true }

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CctvConfig {
    #[serde(default)]
    pub cameras: Vec<CameraCfg>,
    #[serde(default)]
    pub backup_interval_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CameraCfg {
    pub id: String,
    pub name: String,
    pub base_url: String,
    #[serde(default)]
    pub rtsp_url: Option<String>,
    #[serde(default = "default_cam_user")]
    pub username: String,
    #[serde(default)]
    pub password_env: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default = "default_retention_days")]
    pub retention_days: i64,
    #[serde(default)]
    pub auto_delete_expired: bool,
}
fn default_cam_user() -> String { "homecam".into() }
fn default_retention_days() -> i64 { 7 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThermalConfig {
    #[serde(default = "default_warn_temp")]
    pub warn_temp_c: f64,
    #[serde(default = "default_throttle_temp")]
    pub throttle_temp_c: f64,
    #[serde(default = "default_crit_temp")]
    pub critical_temp_c: f64,
}
impl Default for ThermalConfig {
    fn default() -> Self {
        Self {
            warn_temp_c: default_warn_temp(),
            throttle_temp_c: default_throttle_temp(),
            critical_temp_c: default_crit_temp(),
        }
    }
}
fn default_warn_temp() -> f64 { 40.0 }
fn default_throttle_temp() -> f64 { 43.0 }
fn default_crit_temp() -> f64 { 46.0 }

#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct RuntimePaths {
    pub base: PathBuf,
    pub config: PathBuf,
    pub data: PathBuf,
    pub db: PathBuf,
    pub logs: PathBuf,
    pub secrets: PathBuf,
    pub session_key: String,
    pub thumbs: PathBuf,
    pub subs: PathBuf,
    pub hls: PathBuf,
    pub posters: PathBuf,
    pub uploads_tmp: PathBuf,
    pub hosted_apps: PathBuf,
    pub vault_tmp: PathBuf,
}

fn load_dotenv(path: &Path) {
    let Ok(content) = fs::read_to_string(path) else { return };
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'');
            if !key.is_empty() && std::env::var_os(key).is_none() {
                std::env::set_var(key, val);
            }
        }
    }
}

pub fn load_config(config_path: Option<PathBuf>) -> Result<AppConfig, String> {
    // Base dir: env ALPHA_CLOUD_HOME / CLOUDHUB_HOME, else parent of exe if inside rust-server, else cwd
    let base_dir = std::env::var_os("ALPHA_CLOUD_HOME")
        .or_else(|| std::env::var_os("CLOUDHUB_HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    load_dotenv(&base_dir.join(".env"));
    load_dotenv(&base_dir.join("secrets").join(".env"));

    let chosen_cfg = config_path
        .or_else(|| std::env::var_os("CLOUDHUB_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| {
            let p = base_dir.join("configs").join("cloudhub.json");
            if p.is_file() { p } else { base_dir.join("configs").join("cloudhub.example.json") }
        });

    let cfg: AppConfig = if chosen_cfg.is_file() {
        let raw = fs::read_to_string(&chosen_cfg)
            .map_err(|e| format!("Failed reading config {}: {e}", chosen_cfg.display()))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("Invalid JSON in {}: {e}", chosen_cfg.display()))?
    } else {
        AppConfig::default()
    };

    let data_dir = std::env::var_os("CLOUDHUB_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| base_dir.join("data"));
    let logs_dir = std::env::var_os("CLOUDHUB_LOGS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| base_dir.join("logs"));
    let secrets_dir = std::env::var_os("CLOUDHUB_SECRETS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| base_dir.join("secrets"));
    configure_paths(cfg, base_dir, chosen_cfg, data_dir, logs_dir, secrets_dir)
}

#[cfg(test)]
pub fn test_config(base: &Path) -> AppConfig {
    configure_paths(AppConfig::default(), base.to_path_buf(), base.join("cloudhub.json"),
        base.join("data"), base.join("logs"), base.join("secrets")).unwrap()
}

fn configure_paths(
    mut cfg: AppConfig,
    base_dir: PathBuf,
    chosen_cfg: PathBuf,
    data_dir: PathBuf,
    logs_dir: PathBuf,
    secrets_dir: PathBuf,
) -> Result<AppConfig, String> {
    let thumbs_dir = data_dir.join("thumbs");
    let subs_dir = data_dir.join("subs");
    let hls_dir = data_dir.join("hls");
    let posters_dir = data_dir.join("posters");
    let uploads_dir = data_dir.join("uploads_tmp");
    let apps_dir = data_dir.join("hosted_apps");
    let vault_tmp_dir = data_dir.join("vault_tmp");

    for d in [
        &data_dir, &logs_dir, &secrets_dir, &thumbs_dir, &subs_dir,
        &hls_dir, &posters_dir, &uploads_dir, &apps_dir, &vault_tmp_dir,
    ] {
        fs::create_dir_all(d).map_err(|e| format!("Failed creating dir {}: {e}", d.display()))?;
    }

    let key_file = secrets_dir.join("session.key");
    if !key_file.is_file() {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let hex_key = hex::encode(bytes);
        fs::write(&key_file, &hex_key).map_err(|e| format!("Failed writing session.key: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600));
        }
    }
    let session_key = fs::read_to_string(&key_file)
        .map_err(|e| format!("Failed reading session.key {}: {e}", key_file.display()))?
        .trim()
        .to_string();
    if session_key.len() < 32 {
        return Err(format!("session.key at {} is too short or empty (need >= 32 chars)", key_file.display()));
    }

    cfg.paths = RuntimePaths {
        base: base_dir,
        config: chosen_cfg,
        db: data_dir.join("cloudhub.db"),
        data: data_dir,
        logs: logs_dir,
        secrets: secrets_dir,
        session_key,
        thumbs: thumbs_dir,
        subs: subs_dir,
        hls: hls_dir,
        posters: posters_dir,
        uploads_tmp: uploads_dir,
        hosted_apps: apps_dir,
        vault_tmp: vault_tmp_dir,
    };

    Ok(cfg)
}

#[allow(dead_code)]
pub fn _unused_map_hint(_: HashMap<String, String>) {}
