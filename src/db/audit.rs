//! `audit_log`: who changed what. Written by the REST channel for every
//! call that can change state (see `crate::rest::dispatch`).

use sqlx::MySqlPool;

use crate::error::Result;

pub async fn record(
    pool: &MySqlPool,
    actor: &str,
    organization_id: Option<&str>,
    action: &str,
    target: Option<&str>,
    detail: &serde_json::Value,
) -> Result<()> {
    sqlx::query("INSERT INTO audit_log (actor, organization_id, action, target, detail) VALUES (?, ?, ?, ?, ?)")
        .bind(actor)
        .bind(organization_id)
        .bind(action)
        .bind(target.map(|t| t.chars().take(253).collect::<String>()))
        .bind(detail.to_string())
        .execute(pool)
        .await?;
    Ok(())
}
