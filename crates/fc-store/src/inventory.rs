//! Inventory freshness: when each device's inventory is due, and what has been asked and answered.
//!
//! The engine owns the schedule for MDM devices (the device API owns it for agent-only devices). A device is due when
//! its last answer is older than the refresh interval, or when it has never answered; it is not asked again while an
//! inventory command is still waiting, so a slow or offline device is not given the same five commands every round.

use crate::{secs, Result};
use sqlx::{PgConnection, Row};
use std::time::Duration;

/// The devices whose inventory is due, in id order, at most `limit`. A device with no state row is due; one with an
/// inventory command still pending is not.
pub async fn due(conn: &mut PgConnection, limit: i64) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT e.id
         FROM enrollments e
         LEFT JOIN inventory_state s ON s.enrollment_id = e.id
         WHERE e.enabled AND e.parent_id IS NULL
           AND (s.next_due_at IS NULL OR s.next_due_at <= now())
           AND NOT EXISTS (
               SELECT 1 FROM command_queue q JOIN commands c ON c.uuid = q.command_uuid
               WHERE q.enrollment_id = e.id AND q.state IN ('queued', 'not_now') AND c.correlation_id = 'inventory')
         ORDER BY e.id
         LIMIT $1",
    )
    .bind(limit)
    .fetch_all(conn)
    .await?)
}

/// Records that the inventory commands were queued for these devices and holds them back until the next interval, so a
/// device that does not answer is not asked again on the next round.
pub async fn mark_queued(conn: &mut PgConnection, ids: &[String], refresh: Duration) -> Result<u64> {
    if ids.is_empty() {
        return Ok(0);
    }
    Ok(sqlx::query(
        "INSERT INTO inventory_state (enrollment_id, last_queued_at, next_due_at)
         SELECT id, now(), now() + make_interval(secs => $2::float8) FROM unnest($1::text[]) AS id ORDER BY id
         ON CONFLICT (enrollment_id) DO UPDATE
         SET last_queued_at = EXCLUDED.last_queued_at, next_due_at = EXCLUDED.next_due_at",
    )
    .bind(ids)
    .bind(secs(refresh))
    .execute(conn)
    .await?
    .rows_affected())
}

/// Records an inventory answer and moves the next refresh on. Called in the transaction that records the command result.
pub async fn answered(conn: &mut PgConnection, id: &str, refresh: Duration) -> Result<()> {
    sqlx::query(
        "INSERT INTO inventory_state (enrollment_id, last_answered_at, next_due_at)
         VALUES ($1, now(), now() + make_interval(secs => $2::float8))
         ON CONFLICT (enrollment_id) DO UPDATE
         SET last_answered_at = now(), next_due_at = now() + make_interval(secs => $2::float8)",
    )
    .bind(id)
    .bind(secs(refresh))
    .execute(conn)
    .await?;
    Ok(())
}

/// Makes a device due at once: it just enrolled, or its inventory was lost.
pub async fn mark_due(conn: &mut PgConnection, id: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO inventory_state (enrollment_id, next_due_at) VALUES ($1, now())
         ON CONFLICT (enrollment_id) DO UPDATE SET next_due_at = LEAST(inventory_state.next_due_at, now())",
    )
    .bind(id)
    .execute(conn)
    .await?;
    Ok(())
}

/// How many devices are due now, and how many have never answered (for metrics and for a product that wants to know how
/// much of its inventory is fresh).
pub async fn summary(conn: &mut PgConnection) -> Result<(i64, i64)> {
    let row = sqlx::query(
        "SELECT count(*) FILTER (WHERE s.next_due_at IS NULL OR s.next_due_at <= now()) AS due,
                count(*) FILTER (WHERE s.last_answered_at IS NULL) AS never_answered
         FROM enrollments e LEFT JOIN inventory_state s ON s.enrollment_id = e.id
         WHERE e.enabled AND e.parent_id IS NULL",
    )
    .fetch_one(conn)
    .await?;
    Ok((row.try_get("due")?, row.try_get("never_answered")?))
}
