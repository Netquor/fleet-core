//! Responses kept by idempotency key, so a retried management call does not repeat its effect.

use crate::{secs, Result};
use sqlx::PgConnection;
use std::time::Duration;

pub async fn get(conn: &mut PgConnection, key: &str) -> Result<Option<serde_json::Value>> {
    Ok(sqlx::query_scalar("SELECT response FROM idempotency WHERE key = $1").bind(key).fetch_optional(conn).await?)
}

/// Stores the response unless the key is taken. Returns whether this call stored it.
pub async fn put(conn: &mut PgConnection, key: &str, response: &serde_json::Value) -> Result<bool> {
    let r = sqlx::query("INSERT INTO idempotency (key, response) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING")
        .bind(key)
        .bind(response)
        .execute(conn)
        .await?;
    Ok(r.rows_affected() > 0)
}

/// Deletes keys older than `max_age`; returns how many.
pub async fn prune(conn: &mut PgConnection, max_age: Duration) -> Result<u64> {
    let r = sqlx::query("DELETE FROM idempotency WHERE created_at < now() - make_interval(secs => $1)")
        .bind(secs(max_age))
        .execute(conn)
        .await?;
    Ok(r.rows_affected())
}
