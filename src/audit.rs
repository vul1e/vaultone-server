//! Append-only audit log with optional streaming to a SIEM webhook
//! (Splunk HEC / Datadog / generic HTTP JSON endpoint).

use crate::db::Db;
use anyhow::Result;
use serde_json::json;

/// Settings that can be changed at runtime (via config or an admin endpoint).
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct AuditConfig {
    /// Optional SIEM webhook URL. When set, every audit event is POSTed as
    /// JSON to this endpoint (fire-and-forget).
    pub siem_webhook: Option<String>,
}

/// Write an audit event. Always persisted to SQLite (append-only); if a SIEM
/// webhook is configured it is streamed in the background.
pub async fn record(
    db: &Db,
    actor: &str,
    action: &str,
    resource: &str,
    detail: &str,
    ip: &str,
    cfg: &AuditConfig,
) -> Result<()> {
    let ts = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO audit (ts, actor, action, resource, detail, ip) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(&ts)
    .bind(actor)
    .bind(action)
    .bind(resource)
    .bind(detail)
    .bind(ip)
    .execute(db)
    .await?;

    if let Some(url) = &cfg.siem_webhook {
        let event = json!({
            "ts": ts,
            "actor": actor,
            "action": action,
            "resource": resource,
            "detail": detail,
            "ip": ip,
            "source": "vaultone",
        });
        let url = url.clone();
        tokio::spawn(async move {
            let client = reqwest::Client::new();
            let _ = client
                .post(&url)
                .json(&event)
                .timeout(std::time::Duration::from_secs(5))
                .send()
                .await;
        });
    }
    Ok(())
}

pub async fn recent(db: &Db, limit: i64) -> Result<Vec<serde_json::Value>> {
    let rows = sqlx::query_as::<_, (i64, String, String, String, String, String, String)>(
        "SELECT id, ts, actor, action, resource, detail, ip FROM audit ORDER BY id DESC LIMIT ?",
    )
    .bind(limit)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, ts, actor, action, resource, detail, ip)| {
            json!({"id": id, "ts": ts, "actor": actor, "action": action, "resource": resource, "detail": detail, "ip": ip})
        })
        .collect())
}
