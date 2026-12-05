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

/// APNs said these tokens are dead. Each pair is (enrollment, the token APNs refused); a row is marked only while
/// its `push_token` still equals that token, so a TokenUpdate that arrived between the push and this call (a new,
/// good token) is left alone. It stays marked until the next TokenUpdate. Returns the enrollments marked.
pub async fn mark_push_invalid(conn: &mut PgConnection, refused: &[(EnrollmentId, Vec<u8>)]) -> Result<Vec<EnrollmentId>> {
    if refused.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<&str> = refused.iter().map(|(i, _)| i.as_str()).collect();
    let tokens: Vec<Vec<u8>> = refused.iter().map(|(_, t)| t.clone()).collect();
    let marked: Vec<String> = sqlx::query_scalar(
        "UPDATE enrollments e SET push_invalid = true, updated_at = now()
         FROM unnest($1::text[], $2::bytea[]) AS t(id, token)
         WHERE e.id = t.id AND e.push_token = t.token AND NOT e.push_invalid
         RETURNING e.id",
    )
    .bind(ids)
    .bind(tokens)
    .fetch_all(conn)
    .await?;
    Ok(marked.into_iter().map(EnrollmentId).collect())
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

/// A wake-up taken by [`claim_pushes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claimed {
    pub id: EnrollmentId,
    /// How many times this wake-up has been claimed, this claim included. Read from the row, so it is exact across
    /// instances and survives a crashed claimer.
    pub attempts: i32,
}

/// Takes up to `limit` due wake-ups for this caller. Each claimed row is pushed `lease` into the future and its
/// `attempts` raised, so a claimer that crashes before settling has its rows come back after the lease. The lease
/// is only that safety net: a failed push is put back with [`reschedule_pushes`].
/// Rows another instance has locked are skipped, never waited for.
pub async fn claim_pushes(conn: &mut PgConnection, limit: i64, lease: Duration) -> Result<Vec<Claimed>> {
    let rows = sqlx::query(
        "WITH c AS (
             SELECT enrollment_id FROM push_queue WHERE not_before <= now()
             ORDER BY not_before LIMIT $1 FOR UPDATE SKIP LOCKED
         )
         UPDATE push_queue p SET not_before = now() + make_interval(secs => $2), attempts = p.attempts + 1
         FROM c WHERE p.enrollment_id = c.enrollment_id RETURNING p.enrollment_id, p.attempts",
    )
    .bind(limit)
    .bind(secs(lease))
    .fetch_all(conn)
    .await?;
    rows.iter().map(|r| Ok(Claimed { id: EnrollmentId(r.try_get("enrollment_id")?), attempts: r.try_get("attempts")? })).collect()
}

/// Like [`claim_pushes`], for a paced sender: takes `oldest` due wake-ups, oldest first, and `youngest` more, newest
/// first. The oldest share guarantees every wake-up is reached in order; the youngest share means a small command queued
/// behind a huge one is woken within a round or two instead of after the whole backlog. A row cannot be taken twice.
pub async fn claim_pushes_fair(conn: &mut PgConnection, oldest: i64, youngest: i64, lease: Duration) -> Result<Vec<Claimed>> {
    let rows = sqlx::query(
        "WITH old AS (
             SELECT enrollment_id FROM push_queue WHERE not_before <= now()
             ORDER BY not_before LIMIT $1 FOR UPDATE SKIP LOCKED
         ), young AS (
             SELECT enrollment_id FROM push_queue
             WHERE not_before <= now() AND enrollment_id NOT IN (SELECT enrollment_id FROM old)
             ORDER BY not_before DESC LIMIT $2 FOR UPDATE SKIP LOCKED
         ), c AS (
             SELECT enrollment_id FROM old UNION SELECT enrollment_id FROM young
         )
         UPDATE push_queue p SET not_before = now() + make_interval(secs => $3), attempts = p.attempts + 1
         FROM c WHERE p.enrollment_id = c.enrollment_id RETURNING p.enrollment_id, p.attempts",
    )
    .bind(oldest)
    .bind(youngest)
    .bind(secs(lease))
    .fetch_all(conn)
    .await?;
    rows.iter().map(|r| Ok(Claimed { id: EnrollmentId(r.try_get("enrollment_id")?), attempts: r.try_get("attempts")? })).collect()
}

/// Puts claimed wake-ups back to be tried again after the given delays (from now). Returns the rows changed.
pub async fn reschedule_pushes(conn: &mut PgConnection, items: &[(EnrollmentId, Duration)]) -> Result<u64> {
    if items.is_empty() {
        return Ok(0);
    }
    let ids: Vec<&str> = items.iter().map(|(i, _)| i.as_str()).collect();
    let delays: Vec<f64> = items.iter().map(|(_, d)| secs(*d)).collect();
    let r = sqlx::query(
        "UPDATE push_queue p SET not_before = now() + make_interval(secs => t.delay)
         FROM unnest($1::text[], $2::float8[]) AS t(id, delay) WHERE p.enrollment_id = t.id",
    )
    .bind(ids)
    .bind(delays)
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

/// The statement behind [`enqueue_stale`]. Public so a test can ask Postgres for its plan.
///
/// It starts from the pending rows of `command_queue` (the partial index `command_queue_pending`, which holds only
/// rows still queued or not-now, in `enrollment_id` order), never from the history, and goes on to `enrollments`
/// by primary key and `push_queue` by primary key.
#[doc(hidden)]
pub const ENQUEUE_STALE_SQL: &str = "
    WITH cand AS (
        SELECT DISTINCT q.enrollment_id AS id FROM command_queue q
        WHERE q.state IN ('queued', 'not_now') AND q.enrollment_id > $1 AND q.queued_at < now() - make_interval(secs => $2)
        ORDER BY id LIMIT $3
    ), ok AS (
        SELECT c.id FROM cand c JOIN enrollments e ON e.id = c.id
        WHERE e.enabled AND NOT e.push_invalid AND e.push_token IS NOT NULL AND e.topic IS NOT NULL
          AND e.push_magic IS NOT NULL AND NOT EXISTS (SELECT 1 FROM push_queue p WHERE p.enrollment_id = c.id)
    ), ins AS (
        INSERT INTO push_queue (enrollment_id, not_before)
        SELECT id, now() + make_interval(secs => $4 * random()) FROM ok ORDER BY id
        ON CONFLICT (enrollment_id) DO NOTHING RETURNING 1
    )
    SELECT (SELECT count(*) FROM ins) AS queued, (SELECT count(*) FROM cand) AS examined, (SELECT max(id) FROM cand) AS last";

/// One batch of the re-push sweep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleBatch {
    /// Wake-ups queued.
    pub queued: u64,
    /// Enrollments with an old pending command that this batch looked at (queued or not).
    pub examined: u64,
    /// The greatest id looked at: pass it as `after` for the next batch. `None` when there was nothing more.
    pub last: Option<String>,
}

/// Looks at up to `limit` enrollments (in id order, after `after`) whose oldest pending command was queued more than
/// `older_than` ago, and queues a wake-up for those that are enabled, hold a usable token and are not queued yet.
/// Each wake-up is due at a random moment within `spread` from now, so a recovering system is not hit at once.
pub async fn enqueue_stale(conn: &mut PgConnection, after: &str, older_than: Duration, limit: i64, spread: Duration) -> Result<StaleBatch> {
    let row = sqlx::query(ENQUEUE_STALE_SQL).bind(after).bind(secs(older_than)).bind(limit).bind(secs(spread)).fetch_one(conn).await?;
    let queued: i64 = row.try_get("queued")?;
    let examined: i64 = row.try_get("examined")?;
    Ok(StaleBatch { queued: queued as u64, examined: examined as u64, last: row.try_get("last")? })
}

/// Removes wake-ups that were sent (or given up on).
pub async fn complete_pushes(conn: &mut PgConnection, ids: &[EnrollmentId]) -> Result<u64> {
    if ids.is_empty() {
        return Ok(0);
    }
    let r = sqlx::query("DELETE FROM push_queue WHERE enrollment_id = ANY($1)").bind(strs(ids)).execute(conn).await?;
    Ok(r.rows_affected())
}

/// The wake-up queue as a gauge reads it: how many wake-ups wait, and how long the oldest one that is already due has
/// been due, in seconds (`None` when none is due). Read from the database on each call.
pub async fn queue_stats(conn: &mut PgConnection) -> Result<(u64, Option<f64>)> {
    let row = sqlx::query(
        "SELECT (SELECT count(*) FROM push_queue) AS depth,
                (SELECT extract(epoch FROM now() - not_before)::float8 FROM push_queue
                 WHERE not_before <= now() ORDER BY not_before LIMIT 1) AS oldest_due",
    )
    .fetch_one(conn)
    .await?;
    let depth: i64 = row.try_get("depth")?;
    Ok((depth as u64, row.try_get("oldest_due")?))
}
