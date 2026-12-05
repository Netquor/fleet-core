//! Named leases for jobs that must run in one place at a time.

use crate::{secs, Result};
use sqlx::PgConnection;
use std::time::Duration;

/// How far past `ttl` a lease may lie in the future before it is taken for a clock mistake and treated as expired.
pub const FUTURE_GRACE_SECS: i64 = 60;

/// Takes the lease when it is free, expired, or already `holder`'s (which renews it). One statement.
///
/// Time is the database's own (`now()`), so every instance agrees. After a failover the new primary's clock may differ
/// from the old one's; a lease written under the old clock then looks different than its writer meant. A clock that
/// is ahead makes a lease expire early (a second instance may run a job the first is still running: every job under a
/// lease is safe to run twice). A clock that is behind makes a lease look held for longer, by the skew: its holder
/// renews it and pulls it back to `now() + ttl`, and if the holder is gone, a lease that lies more than a minute beyond
/// `ttl` from now cannot have been written by a correct clock with this `ttl`, so it counts as expired and is taken.
/// A skew up to `ttl` plus a minute costs nothing but a wait; beyond it the lease heals at once.
pub async fn try_acquire(conn: &mut PgConnection, name: &str, holder: &str, ttl: Duration) -> Result<bool> {
    let row = sqlx::query(
        "INSERT INTO leases (name, holder, expires_at) VALUES ($1, $2, now() + make_interval(secs => $3))
         ON CONFLICT (name) DO UPDATE SET holder = EXCLUDED.holder, expires_at = EXCLUDED.expires_at
         WHERE leases.holder = EXCLUDED.holder OR leases.expires_at < now()
            OR leases.expires_at > EXCLUDED.expires_at + make_interval(secs => $4)
         RETURNING 1",
    )
    .bind(name)
    .bind(holder)
    .bind(secs(ttl))
    .bind(FUTURE_GRACE_SECS as f64)
    .fetch_optional(conn)
    .await?;
    Ok(row.is_some())
}

/// Gives the lease up if `holder` has it. Returns whether it did.
pub async fn release(conn: &mut PgConnection, name: &str, holder: &str) -> Result<bool> {
    let r = sqlx::query("DELETE FROM leases WHERE name = $1 AND holder = $2").bind(name).bind(holder).execute(conn).await?;
    Ok(r.rows_affected() > 0)
}
