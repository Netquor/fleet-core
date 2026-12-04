//! Named leases for jobs that must run in one place at a time.

use crate::{secs, Result};
use sqlx::PgConnection;
use std::time::Duration;

/// Takes the lease when it is free, expired, or already `holder`'s (which renews it). One statement.
pub async fn try_acquire(conn: &mut PgConnection, name: &str, holder: &str, ttl: Duration) -> Result<bool> {
    let row = sqlx::query(
        "INSERT INTO leases (name, holder, expires_at) VALUES ($1, $2, now() + make_interval(secs => $3))
         ON CONFLICT (name) DO UPDATE SET holder = EXCLUDED.holder, expires_at = EXCLUDED.expires_at
         WHERE leases.holder = EXCLUDED.holder OR leases.expires_at < now()
         RETURNING 1",
    )
    .bind(name)
    .bind(holder)
    .bind(secs(ttl))
    .fetch_optional(conn)
    .await?;
    Ok(row.is_some())
}

/// Gives the lease up if `holder` has it. Returns whether it did.
pub async fn release(conn: &mut PgConnection, name: &str, holder: &str) -> Result<bool> {
    let r = sqlx::query("DELETE FROM leases WHERE name = $1 AND holder = $2").bind(name).bind(holder).execute(conn).await?;
    Ok(r.rows_affected() > 0)
}
