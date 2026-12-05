//! Which instances are running now. A row per instance, written every few seconds; nothing here is per device.

use crate::{secs, Result};
use sqlx::PgConnection;
use std::time::Duration;

/// Records that `holder` is alive and returns how many instances are: this one plus every other whose row is no
/// older than `live_within`. Rows nobody has refreshed for an hour are deleted. One statement, one commit.
pub async fn heartbeat(conn: &mut PgConnection, holder: &str, live_within: Duration) -> Result<i64> {
    let live: i64 = sqlx::query_scalar(
        "WITH me AS (
             INSERT INTO instances (holder, seen_at) VALUES ($1, now())
             ON CONFLICT (holder) DO UPDATE SET seen_at = now() RETURNING 1
         ), gone AS (
             DELETE FROM instances WHERE seen_at < now() - interval '1 hour' AND holder <> $1 RETURNING 1
         )
         SELECT 1 + (SELECT count(*) FROM instances WHERE holder <> $1 AND seen_at > now() - make_interval(secs => $2))",
    )
    .bind(holder)
    .bind(secs(live_within))
    .fetch_one(conn)
    .await?;
    Ok(live)
}

/// Removes `holder`'s row (the instance is stopping), so the others take its share at their next heartbeat.
pub async fn leave(conn: &mut PgConnection, holder: &str) -> Result<()> {
    sqlx::query("DELETE FROM instances WHERE holder = $1").bind(holder).execute(conn).await?;
    Ok(())
}
