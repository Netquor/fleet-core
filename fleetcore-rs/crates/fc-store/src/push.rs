//! Wake-ups: who can be pushed, and the shared queue of pushes to send.

use crate::{secs, strs, Result};
use fc_domain::{EnrollmentId, PushInfo};
use sqlx::{PgConnection, Row};
use std::time::Duration;
use time::OffsetDateTime;

/// Push details of the enabled enrollments that have a usable token. Others are left out of the answer.
pub async fn push_info(conn: &mut PgConnection, ids: &[EnrollmentId]) -> Result<Vec<(EnrollmentId, PushInfo)>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT id, topic, push_token, push_magic FROM enrollments
         WHERE id = ANY($1) AND enabled AND NOT push_invalid
           AND push_token IS NOT NULL AND topic IS NOT NULL AND push_magic IS NOT NULL",
    )
    .bind(strs(ids))
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok((
                EnrollmentId(r.try_get("id")?),
                PushInfo { topic: r.try_get("topic")?, token: r.try_get("push_token")?, push_magic: r.try_get("push_magic")? },
            ))
        })
        .collect()
}

/// APNs said the token is dead; it stays so until the next TokenUpdate.
pub async fn mark_push_invalid(conn: &mut PgConnection, ids: &[EnrollmentId]) -> Result<u64> {
    if ids.is_empty() {
        return Ok(0);
    }
    let r = sqlx::query("UPDATE enrollments SET push_invalid = true, updated_at = now() WHERE id = ANY($1) AND NOT push_invalid")
        .bind(strs(ids))
        .execute(conn)
        .await?;
    Ok(r.rows_affected())
}

/// Queues wake-ups. An id already queued keeps the earlier of the two `not_before` times. Returns the rows written.
pub async fn enqueue_push(conn: &mut PgConnection, ids: &[EnrollmentId], not_before: OffsetDateTime) -> Result<u64> {
    if ids.is_empty() {
        return Ok(0);
    }
    // Sorted so concurrent callers lock rows in the same order.
    let r = sqlx::query(
        "INSERT INTO push_queue (enrollment_id, not_before)
         SELECT id, $2 FROM unnest($1::text[]) AS id GROUP BY id ORDER BY id
         ON CONFLICT (enrollment_id) DO UPDATE SET not_before = LEAST(push_queue.not_before, EXCLUDED.not_before)",
    )
    .bind(strs(ids))
    .bind(not_before)
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

/// Takes up to `limit` due wake-ups for this caller. Each claimed row is pushed `lease` into the future and its
/// `attempts` raised, so a claimer that crashes before [`complete_pushes`] has its rows come back after the lease.
/// Rows another instance has locked are skipped, never waited for.
pub async fn claim_pushes(conn: &mut PgConnection, limit: i64, lease: Duration) -> Result<Vec<EnrollmentId>> {
    let ids: Vec<String> = sqlx::query_scalar(
        "WITH c AS (
             SELECT enrollment_id FROM push_queue WHERE not_before <= now()
             ORDER BY not_before LIMIT $1 FOR UPDATE SKIP LOCKED
         )
         UPDATE push_queue p SET not_before = now() + make_interval(secs => $2), attempts = p.attempts + 1
         FROM c WHERE p.enrollment_id = c.enrollment_id RETURNING p.enrollment_id",
    )
    .bind(limit)
    .bind(secs(lease))
    .fetch_all(conn)
    .await?;
    Ok(ids.into_iter().map(EnrollmentId).collect())
}

/// Removes wake-ups that were sent (or given up on).
pub async fn complete_pushes(conn: &mut PgConnection, ids: &[EnrollmentId]) -> Result<u64> {
    if ids.is_empty() {
        return Ok(0);
    }
    let r = sqlx::query("DELETE FROM push_queue WHERE enrollment_id = ANY($1)").bind(strs(ids)).execute(conn).await?;
    Ok(r.rows_affected())
}
