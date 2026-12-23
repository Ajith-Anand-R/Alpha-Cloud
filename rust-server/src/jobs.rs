use crate::config::AppConfig;
use crate::db::{now_ts, Database};
use crate::sync::SyncHub;
use crate::telemetry::collect_telemetry;
use rusqlite::params;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Semaphore;
use uuid::Uuid;

/// Coordinates background work with strict 1-FFmpeg concurrency and thermal guardrails for Redmi A3x.
#[derive(Clone)]
pub struct JobManager {
    db: Database,
    cfg: Arc<AppConfig>,
    sync: SyncHub,
    /// Strictly 1 heavy FFmpeg job at a time to protect 2.8 GiB RAM & thermals.
    ffmpeg_gate: Arc<Semaphore>,
}

impl JobManager {
    pub fn new(db: Database, cfg: Arc<AppConfig>, sync: SyncHub) -> Self {
        // Recover any jobs orphaned as 'running' across restarts
        let _ = db.lock().execute(
            "UPDATE jobs SET status='failed', message='Interrupted by restart', updated_at=? WHERE status='running'",
            params![now_ts()],
        );
        Self {
            db,
            cfg,
            sync,
            ffmpeg_gate: Arc::new(Semaphore::new(1)),
        }
    }

    pub fn ffmpeg_permit(&self) -> Arc<Semaphore> {
        self.ffmpeg_gate.clone()
    }

    /// Check current host thermal safety before launching CPU-heavy jobs.
    pub fn thermal_check(&self) -> (bool, String, Option<f64>) {
        let t = collect_telemetry(&self.cfg);
        let temp = t["battery"]["temperature_c"].as_f64();
        let state = t["thermal_state"].as_str().unwrap_or("normal").to_string();
        let safe = match temp {
            Some(c) => c < self.cfg.thermal.throttle_temp_c,
            None => state != "critical" && state != "throttling",
        };
        (safe, state, temp)
    }

    pub fn create_job(&self, kind: &str, target_id: Option<&str>, message: &str, payload: Value) -> String {
        let id = Uuid::new_v4().simple().to_string()[..12].to_string();
        let now = now_ts();
        let _ = self.db.lock().execute(
            "INSERT INTO jobs (id, kind, status, progress_pct, target_id, message, payload_json, created_at, updated_at) \
             VALUES (?, ?, 'queued', 0, ?, ?, ?, ?, ?)",
            params![id, kind, target_id, message, payload.to_string(), now, now],
        );
        self.emit(&id, kind, "queued", 0, message);
        id
    }

    pub fn update_job(&self, id: &str, status: &str, progress_pct: i64, message: &str) {
        let _ = self.db.lock().execute(
            "UPDATE jobs SET status=?, progress_pct=?, message=?, updated_at=? WHERE id=?",
            params![status, progress_pct.clamp(0, 100), message, now_ts(), id],
        );
        let kind: String = self
            .db
            .lock()
            .query_row("SELECT kind FROM jobs WHERE id=?", params![id], |r| r.get(0))
            .unwrap_or_else(|_| "job".into());
        self.emit(id, &kind, status, progress_pct, message);
    }

    pub fn cancel_job(&self, id: &str) -> bool {
        let n = self
            .db
            .lock()
            .execute(
                "UPDATE jobs SET status='cancelled', message='Cancelled by user', updated_at=? WHERE id=? AND status IN ('queued','paused_thermal')",
                params![now_ts(), id],
            )
            .unwrap_or(0);
        if n > 0 {
            self.emit(id, "job", "cancelled", 0, "Cancelled by user");
        }
        n > 0
    }

    pub fn list_jobs(&self, limit: i64) -> Vec<Value> {
        let conn = self.db.lock();
        conn.prepare(
            "SELECT id, kind, status, progress_pct, target_id, message, created_at, updated_at \
             FROM jobs ORDER BY updated_at DESC LIMIT ?",
        )
        .and_then(|mut st| {
            let rs = st.query_map(params![limit.clamp(1, 100)], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "kind": r.get::<_, String>(1)?,
                    "status": r.get::<_, String>(2)?,
                    "progress_pct": r.get::<_, i64>(3)?,
                    "target_id": r.get::<_, Option<String>>(4)?,
                    "message": r.get::<_, String>(5)?,
                    "created_at": r.get::<_, i64>(6)?,
                    "updated_at": r.get::<_, i64>(7)?,
                }))
            })?;
            Ok(rs.filter_map(Result::ok).collect())
        })
        .unwrap_or_default()
    }

    fn emit(&self, id: &str, kind: &str, status: &str, progress_pct: i64, message: &str) {
        self.sync.publish(
            "job_updated",
            "jobs",
            json!({
                "id": id,
                "kind": kind,
                "status": status,
                "progress_pct": progress_pct,
                "message": message,
            }),
            "system",
            None,
            None,
            false,
        );
    }
}
