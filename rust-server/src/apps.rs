use crate::config::AppConfig;
use crate::db::{now_ts, Database};
use crate::security::safe_join_root;
use parking_lot::Mutex;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

fn read_proc_rss_mb(pid: u32) -> Option<f64> {
    let text = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in text.lines() {
        if line.starts_with("VmRSS:") {
            let kb: f64 = line.split_whitespace().nth(1)?.parse().ok()?;
            return Some((kb / 1024.0 * 10.0).round() / 10.0);
        }
    }
    None
}

#[cfg(unix)]
fn is_pid_alive(pid: u32) -> bool {
    unsafe { libc::kill(pid as i32, 0) == 0 }
}
#[cfg(not(unix))]
fn is_pid_alive(_pid: u32) -> bool {
    false
}

#[derive(Clone)]
pub struct AppManager {
    db: Database,
    apps_dir: PathBuf,
    logs_dir: PathBuf,
    procs: Arc<Mutex<HashMap<String, Child>>>,
    http: reqwest::Client,
}

impl AppManager {
    pub fn new(db: Database, cfg: &AppConfig) -> Self {
        let logs_dir = cfg.paths.logs.join("apps");
        let _ = fs::create_dir_all(&logs_dir);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            db,
            apps_dir: cfg.paths.hosted_apps.clone(),
            logs_dir,
            procs: Arc::new(Mutex::new(HashMap::new())),
            http,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_app(
        &self,
        name: &str,
        runtime: &str,
        command: &str,
        port: i64,
        cwd: Option<&str>,
        autostart: bool,
        max_mem_mb: i64,
        health_path: &str,
        env_vars: &HashMap<String, String>,
    ) -> Result<Value, String> {
        if !(1024..=65535).contains(&port) {
            return Err("Port must be between 1024 and 65535".into());
        }
        let app_id = Uuid::new_v4().simple().to_string()[..10].to_string();
        let app_cwd = match cwd.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let lower = raw.to_ascii_lowercase();
                if lower.contains(".ssh") || lower.contains("/secrets") || lower.contains("\\secrets") {
                    return Err("Working directory cannot point to sensitive credential folders".into());
                }
                PathBuf::from(raw)
            }
            None => self.apps_dir.join(&app_id),
        };
        fs::create_dir_all(&app_cwd).map_err(|e| format!("Failed creating cwd: {e}"))?;
        let now = now_ts();
        let conn = self.db.lock();
        if let Some(conflict) = conn
            .query_row("SELECT name FROM apps WHERE port = ?", params![port], |r| r.get::<_, String>(0))
            .optional()
            .unwrap_or(None)
        {
            return Err(format!("Port {port} already assigned to '{conflict}'"));
        }
        let env_json = serde_json::to_string(env_vars).unwrap_or_else(|_| "{}".into());
        conn.execute(
            "INSERT INTO apps (id, name, runtime, command, cwd, port, autostart, max_mem_mb, health_path, env_json, status, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'stopped', ?)",
            params![
                app_id, name.trim(), runtime.trim(), command.trim(), app_cwd.to_string_lossy(), port,
                if autostart { 1 } else { 0 }, max_mem_mb, if health_path.is_empty() { "/" } else { health_path },
                env_json, now
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(json!({
            "id": app_id, "name": name.trim(), "runtime": runtime.trim(), "command": command.trim(),
            "cwd": app_cwd.to_string_lossy(), "port": port, "status": "stopped", "created_at": now
        }))
    }

    pub fn list_apps(&self) -> Vec<Value> {
        let mut procs = self.procs.lock();
        let rows: Vec<Value> = {
            let conn = self.db.lock();
            conn.prepare("SELECT id, name, runtime, command, cwd, port, autostart, max_mem_mb, health_path, env_json, status, pid, last_started_at, restart_count, created_at FROM apps ORDER BY created_at DESC")
                .and_then(|mut st| {
                    let rs = st.query_map([], |r| {
                        let id: String = r.get(0)?;
                        let pid: Option<i64> = r.get(11)?;
                        let env_s: String = r.get(9)?;
                        let env_keys: Vec<String> = serde_json::from_str::<HashMap<String, String>>(&env_s)
                            .map(|m| { let mut ks: Vec<_> = m.into_keys().collect(); ks.sort(); ks })
                            .unwrap_or_default();
                        let running = if let Some(ch) = procs.get_mut(&id) {
                            matches!(ch.try_wait(), Ok(None))
                        } else if let Some(p) = pid.filter(|&x| x > 0) {
                            is_pid_alive(p as u32)
                        } else {
                            false
                        };
                        let rss = if running { pid.and_then(|p| read_proc_rss_mb(p as u32)) } else { None };
                        Ok(json!({
                            "id": id,
                            "name": r.get::<_, String>(1)?,
                            "runtime": r.get::<_, String>(2)?,
                            "command": r.get::<_, String>(3)?,
                            "cwd": r.get::<_, String>(4)?,
                            "port": r.get::<_, i64>(5)?,
                            "autostart": r.get::<_, i64>(6)?,
                            "max_mem_mb": r.get::<_, i64>(7)?,
                            "health_path": r.get::<_, String>(8)?,
                            "env_keys": env_keys,
                            "status": if running { "running" } else { "stopped" },
                            "pid": pid,
                            "rss_mb": rss,
                            "last_started_at": r.get::<_, Option<i64>>(12)?,
                            "restart_count": r.get::<_, i64>(13)?,
                            "created_at": r.get::<_, i64>(14)?,
                        }))
                    })?;
                    Ok(rs.filter_map(Result::ok).collect())
                })
                .unwrap_or_default()
        };
        rows
    }

    pub fn get_app(&self, app_id: &str) -> Result<Value, String> {
        self.db
            .lock()
            .query_row(
                "SELECT id, name, runtime, command, cwd, port, health_path, env_json, pid FROM apps WHERE id = ?",
                params![app_id],
                |r| {
                    Ok(json!({
                        "id": r.get::<_, String>(0)?,
                        "name": r.get::<_, String>(1)?,
                        "runtime": r.get::<_, String>(2)?,
                        "command": r.get::<_, String>(3)?,
                        "cwd": r.get::<_, String>(4)?,
                        "port": r.get::<_, i64>(5)?,
                        "health_path": r.get::<_, String>(6)?,
                        "env_json": r.get::<_, String>(7)?,
                        "pid": r.get::<_, Option<i64>>(8)?,
                    }))
                },
            )
            .optional()
            .unwrap_or(None)
            .ok_or_else(|| format!("Unknown app '{app_id}'"))
    }

    pub fn update_env(&self, app_id: &str, env_vars: &HashMap<String, String>) -> Result<(), String> {
        self.get_app(app_id)?;
        let s = serde_json::to_string(env_vars).unwrap_or_else(|_| "{}".into());
        let _ = self.db.lock().execute("UPDATE apps SET env_json=? WHERE id=?", params![s, app_id]);
        Ok(())
    }

    pub fn start_app(&self, app_id: &str) -> Result<Value, String> {
        let app = self.get_app(app_id)?;
        let mut procs = self.procs.lock();
        if let Some(ch) = procs.get_mut(app_id) {
            if matches!(ch.try_wait(), Ok(None)) {
                return Ok(json!({ "id": app_id, "status": "running", "pid": ch.id() }));
            }
        }
        #[cfg(unix)]
        if let Some(pid) = app["pid"].as_i64().filter(|pid| *pid > 0) {
            let expected = PathBuf::from(app["cwd"].as_str().unwrap_or("."));
            if is_pid_alive(pid as u32) &&
                std::fs::read_link(format!("/proc/{pid}/cwd")).ok().zip(expected.canonicalize().ok())
                    .is_some_and(|(actual, expected)| actual == expected) {
                return Ok(json!({"id":app_id,"status":"running","pid":pid}));
            }
        }
        let cwd = PathBuf::from(app["cwd"].as_str().unwrap_or("."));
        let _ = fs::create_dir_all(&cwd);
        let log_file = self.logs_dir.join(format!("{app_id}.log"));
        if let Ok(meta) = fs::metadata(&log_file) {
            if meta.len() > 2 * 1024 * 1024 {
                let _ = fs::rename(&log_file, self.logs_dir.join(format!("{app_id}.log.1")));
            }
        }
        let argv = shell_words::split(app["command"].as_str().unwrap_or("")).map_err(|e| format!("Invalid command: {e}"))?;
        if argv.is_empty() {
            return Err("Empty command".into());
        }
        let mut lf = OpenOptions::new().create(true).append(true).open(&log_file).map_err(|e| e.to_string())?;
        let _ = writeln!(lf, "\n--- START {} ---", now_ts());
        let lf_err = lf.try_clone().map_err(|e| e.to_string())?;
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .current_dir(&cwd)
            .env("PORT", app["port"].as_i64().unwrap_or(9100).to_string())
            .stdout(Stdio::from(lf))
            .stderr(Stdio::from(lf_err));
        if let Ok(env_map) = serde_json::from_str::<HashMap<String, String>>(app["env_json"].as_str().unwrap_or("{}")) {
            for (k, v) in env_map {
                cmd.env(k, v);
            }
        }
        let child = cmd.spawn().map_err(|e| format!("Spawn failed: {e}"))?;
        let pid = child.id();
        procs.insert(app_id.to_string(), child);
        let _ = self.db.lock().execute(
            "UPDATE apps SET status='running', pid=?, last_started_at=? WHERE id=?",
            params![pid as i64, now_ts(), app_id],
        );
        Ok(json!({ "id": app_id, "status": "running", "pid": pid }))
    }

    pub fn stop_app(&self, app_id: &str) -> Result<Value, String> {
        let app = self.get_app(app_id)?;
        let mut procs = self.procs.lock();
        if let Some(mut ch) = procs.remove(app_id) {
            let _ = ch.kill();
            let _ = ch.wait();
        } else if let Some(pid) = app["pid"].as_i64().filter(|pid| *pid > 0) {
            #[cfg(unix)]
            {
                let expected = PathBuf::from(app["cwd"].as_str().unwrap_or("."));
                if std::fs::read_link(format!("/proc/{pid}/cwd")).ok().zip(expected.canonicalize().ok())
                    .is_some_and(|(actual, expected)| actual == expected) {
                    unsafe { libc::kill(pid as i32, libc::SIGTERM); }
                }
            }
            let _ = pid;
        }
        let _ = self.db.lock().execute("UPDATE apps SET status='stopped', pid=NULL WHERE id=?", params![app_id]);
        Ok(json!({ "id": app_id, "status": "stopped" }))
    }

    pub fn restore_autostart(&self) {
        for app in self.list_apps() {
            if app["autostart"].as_i64() == Some(1) {
                if let Some(id) = app["id"].as_str() {
                    if let Err(error) = self.start_app(id) {
                        tracing::warn!(app_id=id, %error, "Hosted app autostart failed");
                    }
                }
            }
        }
    }

    pub fn restart_app(&self, app_id: &str) -> Result<Value, String> {
        self.stop_app(app_id)?;
        let res = self.start_app(app_id)?;
        let _ = self.db.lock().execute("UPDATE apps SET restart_count = restart_count + 1 WHERE id=?", params![app_id]);
        Ok(res)
    }

    pub fn delete_app(&self, app_id: &str) -> Result<(), String> {
        let _ = self.stop_app(app_id);
        let _ = self.db.lock().execute("DELETE FROM apps WHERE id=?", params![app_id]);
        for suffix in ["log", "log.1"] {
            if let Ok(p) = safe_join_root(&self.logs_dir, &format!("{app_id}.{suffix}")) {
                let _ = fs::remove_file(p);
            }
        }
        Ok(())
    }

    pub async fn check_health(&self, app_id: &str) -> Result<Value, String> {
        let app = self.get_app(app_id)?;
        let raw_hp = app["health_path"].as_str().unwrap_or("/");
        let hp = if raw_hp.starts_with('/') && !raw_hp.starts_with("//") { raw_hp } else { "/" };
        let url = format!("http://127.0.0.1:{}{}", app["port"].as_i64().unwrap_or(0), hp);
        match self.http.get(&url).send().await {
            Ok(r) => Ok(json!({ "id": app_id, "healthy": r.status().as_u16() < 500, "http_status": r.status().as_u16() })),
            Err(e) => Ok(json!({ "id": app_id, "healthy": false, "error": e.to_string() })),
        }
    }

    pub fn get_logs(&self, app_id: &str) -> String {
        use std::io::{Read, Seek, SeekFrom};
        let Ok(p) = safe_join_root(&self.logs_dir, &format!("{app_id}.log")) else { return String::new() };
        let Ok(mut f) = fs::File::open(p) else { return String::new() };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        let tail_bytes: u64 = 64 * 1024;
        if len > tail_bytes {
            let _ = f.seek(SeekFrom::Start(len - tail_bytes));
        }
        let mut buf = Vec::new();
        let _ = f.read_to_end(&mut buf);
        let text = String::from_utf8_lossy(&buf);
        let lines: Vec<&str> = text.lines().collect();
        let start = lines.len().saturating_sub(120);
        lines[start..].join("\n")
    }
}
