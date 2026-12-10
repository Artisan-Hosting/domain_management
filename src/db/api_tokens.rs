//! `api_tokens`: credentials for the REST channel (`crate::rest`).
//!
//! The token itself is shown once at mint time and never stored; rows hold
//! its SHA-256. A token has 256 random bits, so looking it up by hash is
//! safe without a constant-time comparison.

use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::{MySqlPool, Row};

use crate::error::Result;
use crate::rest::principal::{ApiPrincipal, Scopes};

/// Every token starts with this, so one pasted somewhere it should not be
/// is recognisable (and greppable by secret scanners).
pub const TOKEN_PREFIX: &str = "aisd_";

#[derive(Debug, Clone)]
pub struct ApiTokenRow {
    pub id: u64,
    pub name: String,
    pub organization_id: String,
    pub scopes: String,
    pub runner_ids: Vec<String>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

/// A fresh random token: `aisd_` + base64url(32 bytes).
pub fn generate() -> String {
    use base64::Engine;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("{TOKEN_PREFIX}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

/// What is stored for, and looked up by, a token.
pub fn hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

pub async fn insert(
    pool: &MySqlPool,
    name: &str,
    token_hash: &str,
    organization_id: &str,
    scopes: Scopes,
    runner_ids: &[String],
) -> Result<u64> {
    let runners = serde_json::to_string(runner_ids).unwrap_or_else(|_| "[]".to_owned());
    let result = sqlx::query(
        "INSERT INTO api_tokens (name, token_hash, organization_id, scopes, runner_ids) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(name)
    .bind(token_hash)
    .bind(organization_id)
    .bind(scopes.to_list())
    .bind(runners)
    .execute(pool)
    .await?;
    Ok(result.last_insert_id())
}

/// The principal for a presented token, if it is known and not revoked.
pub async fn find_active_by_hash(pool: &MySqlPool, token_hash: &str) -> Result<Option<ApiPrincipal>> {
    let row = sqlx::query(
        "SELECT id, name, organization_id, scopes, CAST(runner_ids AS CHAR) AS runner_ids \
         FROM api_tokens WHERE token_hash = ? AND revoked_at IS NULL",
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else { return Ok(None) };
    let scopes: String = row.get("scopes");
    Ok(Some(ApiPrincipal {
        token_id: row.get("id"),
        name: row.get("name"),
        organization_id: row.get("organization_id"),
        // A row edited by hand into nonsense grants nothing rather than failing open.
        scopes: Scopes::parse(&scopes).unwrap_or_default(),
        runner_ids: parse_runners(row.get("runner_ids")),
    }))
}

/// Records use, at most once a minute per token so a busy client is not a
/// write per request.
pub async fn touch(pool: &MySqlPool, id: u64) -> Result<()> {
    sqlx::query(
        "UPDATE api_tokens SET last_used_at = NOW() \
         WHERE id = ? AND (last_used_at IS NULL OR last_used_at < NOW() - INTERVAL 1 MINUTE)",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn list(pool: &MySqlPool) -> Result<Vec<ApiTokenRow>> {
    let rows = sqlx::query(
        "SELECT id, name, organization_id, scopes, CAST(runner_ids AS CHAR) AS runner_ids, \
                CAST(UNIX_TIMESTAMP(created_at) AS SIGNED) AS created_at, \
                CAST(UNIX_TIMESTAMP(last_used_at) AS SIGNED) AS last_used_at, \
                CAST(UNIX_TIMESTAMP(revoked_at) AS SIGNED) AS revoked_at \
         FROM api_tokens ORDER BY name",
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| ApiTokenRow {
            id: row.get("id"),
            name: row.get("name"),
            organization_id: row.get("organization_id"),
            scopes: row.get("scopes"),
            runner_ids: parse_runners(row.get("runner_ids")),
            created_at: row.get("created_at"),
            last_used_at: row.get("last_used_at"),
            revoked_at: row.get("revoked_at"),
        })
        .collect())
}

/// Revokes by name. Returns whether an active token was revoked.
pub async fn revoke(pool: &MySqlPool, name: &str) -> Result<bool> {
    let result = sqlx::query("UPDATE api_tokens SET revoked_at = NOW() WHERE name = ? AND revoked_at IS NULL")
        .bind(name)
        .execute(pool)
        .await?;
    Ok(result.rows_affected() > 0)
}

fn parse_runners(raw: Option<String>) -> Vec<String> {
    raw.and_then(|json| serde_json::from_str(&json).ok()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_prefixed_unique_and_hash_to_hex() {
        let a = generate();
        let b = generate();
        assert!(a.starts_with(TOKEN_PREFIX));
        assert_ne!(a, b);
        assert_eq!(a.len(), TOKEN_PREFIX.len() + 43);
        assert_eq!(hash(&a).len(), 64);
        assert_eq!(hash(&a), hash(&a));
        assert_ne!(hash(&a), hash(&b));
    }

    #[test]
    fn runner_lists_tolerate_null_and_garbage() {
        assert!(parse_runners(None).is_empty());
        assert!(parse_runners(Some("not json".into())).is_empty());
        assert_eq!(parse_runners(Some(r#"["r1","r2"]"#.into())), vec!["r1", "r2"]);
    }
}
