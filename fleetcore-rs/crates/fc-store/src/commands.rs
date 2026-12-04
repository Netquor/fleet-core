//! The command queue. A command is stored once; each enrollment has one queue row for it.

use crate::{secs, strs, Result, StoreError};
use fc_domain::{Command, EnrollmentId, QueueState};
use sqlx::{PgConnection, Row};
use std::time::Duration;
use time::OffsetDateTime;

fn state(s: &str) -> Result<QueueState> {
    QueueState::parse(s).ok_or_else(|| StoreError::Corrupt(format!("queue state {s:?}")))
}

/// Queues `cmd` for every id that is an enrollment, in one statement however many ids there are.
/// Returns how many queue rows were added and the ids that are not enrollments. Queuing the same command for the
/// same enrollment again adds nothing.
pub async fn enqueue(conn: &mut PgConnection, cmd: &Command, ids: &[EnrollmentId]) -> Result<(u64, Vec<EnrollmentId>)> {
    let row = sqlx::query(
        "WITH c AS (
             INSERT INTO commands (uuid, request_type, payload) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING
         ), want AS (
             SELECT DISTINCT id FROM unnest($4::text[]) AS id
         ), known AS (
             SELECT w.id FROM want w JOIN enrollments e ON e.id = w.id
         ), ins AS (
             INSERT INTO command_queue (enrollment_id, command_uuid)
             SELECT id, $1 FROM known ORDER BY id
             ON CONFLICT DO NOTHING RETURNING 1
         )
         SELECT (SELECT count(*) FROM ins) AS queued,
                ARRAY(SELECT w.id FROM want w WHERE NOT EXISTS (SELECT 1 FROM known k WHERE k.id = w.id) ORDER BY w.id) AS unknown",
    )
    .bind(&cmd.uuid)
    .bind(&cmd.request_type)
    .bind(&cmd.payload)
    .bind(strs(ids))
    .fetch_one(conn)
    .await?;
    let queued: i64 = row.try_get("queued")?;
    let unknown: Vec<String> = row.try_get("unknown")?;
    Ok((queued as u64, unknown.into_iter().map(EnrollmentId).collect()))
}

/// The oldest pending command: every `queued` row goes first, then `not_now` rows when `include_not_now`.
/// Sets `sent_at`.
pub async fn next(conn: &mut PgConnection, id: &EnrollmentId, include_not_now: bool) -> Result<Option<Command>> {
    let row = sqlx::query(
        "WITH n AS (
             SELECT command_uuid FROM command_queue
             WHERE enrollment_id = $1 AND state IN ('queued', 'not_now') AND (state = 'queued' OR $2)
             ORDER BY (state = 'not_now'), seq LIMIT 1
         ), u AS (
             UPDATE command_queue q SET sent_at = now() FROM n
             WHERE q.enrollment_id = $1 AND q.command_uuid = n.command_uuid RETURNING q.command_uuid
         )
         SELECT c.uuid, c.request_type, c.payload FROM u JOIN commands c ON c.uuid = u.command_uuid",
    )
    .bind(id.as_str())
    .bind(include_not_now)
    .fetch_optional(conn)
    .await?;
    row.map(|r| Ok(Command { uuid: r.try_get("uuid")?, request_type: r.try_get("request_type")?, payload: r.try_get("payload")?, queries: Vec::new() }))
        .transpose()
}

/// The command [`next`] would hand out, without writing anything: a read-only statement, so a device that has nothing
/// to do and a device that is handed a command both cost no commit. The caller records that the command was sent with
/// [`mark_sent`], in a batch, when it suits.
pub async fn peek_next(conn: &mut PgConnection, id: &EnrollmentId, include_not_now: bool) -> Result<Option<Command>> {
    let row = sqlx::query(
        "SELECT c.uuid, c.request_type, c.payload
         FROM (SELECT command_uuid FROM command_queue
               WHERE enrollment_id = $1 AND state IN ('queued', 'not_now') AND (state = 'queued' OR $2)
               ORDER BY (state = 'not_now'), seq LIMIT 1) n
         JOIN commands c ON c.uuid = n.command_uuid",
    )
    .bind(id.as_str())
    .bind(include_not_now)
    .fetch_optional(conn)
    .await?;
    row.map(|r| Ok(Command { uuid: r.try_get("uuid")?, request_type: r.try_get("request_type")?, payload: r.try_get("payload")?, queries: Vec::new() }))
        .transpose()
}

/// Sets `sent_at` on the queue rows `(enrollment, command)` in one statement, in key order so concurrent callers lock in
/// the same order. Returns the rows changed (a row answered and deleted meanwhile is simply not there).
pub async fn mark_sent(conn: &mut PgConnection, sent: &[(EnrollmentId, String)]) -> Result<u64> {
    if sent.is_empty() {
        return Ok(0);
    }
    let ids: Vec<&str> = sent.iter().map(|(i, _)| i.as_str()).collect();
    let uuids: Vec<&str> = sent.iter().map(|(_, u)| u.as_str()).collect();
    let r = sqlx::query(
        "UPDATE command_queue q SET sent_at = now()
         FROM (SELECT DISTINCT e, u FROM unnest($1::text[], $2::text[]) AS t(e, u) ORDER BY e, u) t
         WHERE q.enrollment_id = t.e AND q.command_uuid = t.u",
    )
    .bind(ids)
    .bind(uuids)
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

/// Locks the queue row of a command and returns its state and request type. Call inside a transaction, then
/// [`finish`].
pub async fn state_for_update(conn: &mut PgConnection, id: &EnrollmentId, command_uuid: &str) -> Result<Option<(QueueState, String)>> {
    let row = sqlx::query(
        "SELECT q.state, c.request_type FROM command_queue q JOIN commands c ON c.uuid = q.command_uuid
         WHERE q.enrollment_id = $1 AND q.command_uuid = $2 FOR UPDATE OF q",
    )
    .bind(id.as_str())
    .bind(command_uuid)
    .fetch_optional(conn)
    .await?;
    row.map(|r| {
        let s: String = r.try_get("state")?;
        Ok((state(&s)?, r.try_get("request_type")?))
    })
    .transpose()
}

/// Records the device's answer: state, the raw report and `answered_at`. Returns whether the row exists.
pub async fn finish(conn: &mut PgConnection, id: &EnrollmentId, command_uuid: &str, to: QueueState, result: &[u8]) -> Result<bool> {
    let r = sqlx::query(
        "UPDATE command_queue SET state = $3, result = $4, answered_at = now() WHERE enrollment_id = $1 AND command_uuid = $2",
    )
    .bind(id.as_str())
    .bind(command_uuid)
    .bind(to.as_str())
    .bind(result)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() > 0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueEntry {
    pub seq: i64,
    pub command_uuid: String,
    pub request_type: String,
    pub state: QueueState,
    pub queued_at: OffsetDateTime,
    pub sent_at: Option<OffsetDateTime>,
    pub answered_at: Option<OffsetDateTime>,
    /// The report plist; only read when asked for.
    pub result: Option<Vec<u8>>,
}

/// Newest first. Page with `before`: the `seq` of the last entry of the previous page.
pub async fn list(conn: &mut PgConnection, id: &EnrollmentId, limit: i64, before: Option<i64>, include_results: bool) -> Result<Vec<QueueEntry>> {
    let rows = sqlx::query(
        "SELECT q.seq, q.command_uuid, COALESCE(c.request_type, '') AS request_type, q.state, q.queued_at, q.sent_at,
                q.answered_at, CASE WHEN $4 THEN q.result END AS result
         FROM command_queue q LEFT JOIN commands c ON c.uuid = q.command_uuid
         WHERE q.enrollment_id = $1 AND ($3::bigint IS NULL OR q.seq < $3)
         ORDER BY q.seq DESC LIMIT $2",
    )
    .bind(id.as_str())
    .bind(limit)
    .bind(before)
    .bind(include_results)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            let s: String = r.try_get("state")?;
            Ok(QueueEntry {
                seq: r.try_get("seq")?,
                command_uuid: r.try_get("command_uuid")?,
                request_type: r.try_get("request_type")?,
                state: state(&s)?,
                queued_at: r.try_get("queued_at")?,
                sent_at: r.try_get("sent_at")?,
                answered_at: r.try_get("answered_at")?,
                result: r.try_get("result")?,
            })
        })
        .collect()
}

/// `(pending, stale, stale_ids)`: pending queue rows everywhere; the number of enrollments whose oldest pending
/// command was queued more than `stale_after` ago (0 when `None`); and up to `stale_limit` of their ids.
pub async fn summary(conn: &mut PgConnection, stale_after: Option<Duration>, stale_limit: i32) -> Result<(u64, u64, Vec<EnrollmentId>)> {
    let row = sqlx::query(
        "SELECT (SELECT count(*) FROM command_queue WHERE state IN ('queued', 'not_now')) AS pending,
                s.n AS stale, s.ids AS ids
         FROM (SELECT count(*) AS n, (array_agg(enrollment_id ORDER BY enrollment_id))[1:$2::int] AS ids
               FROM (SELECT DISTINCT enrollment_id FROM command_queue
                     WHERE $1::float8 IS NOT NULL AND state IN ('queued', 'not_now')
                       AND queued_at < now() - make_interval(secs => $1::float8)) d) s",
    )
    .bind(stale_after.map(secs))
    .bind(stale_limit)
    .fetch_one(conn)
    .await?;
    let pending: i64 = row.try_get("pending")?;
    let stale: i64 = row.try_get("stale")?;
    let ids: Option<Vec<String>> = row.try_get("ids")?;
    Ok((pending as u64, stale as u64, ids.unwrap_or_default().into_iter().map(EnrollmentId).collect()))
}

/// Deletes the pending (`queued` and `not_now`) rows of one enrollment; answered ones stay as history.
pub async fn clear_pending(conn: &mut PgConnection, id: &EnrollmentId) -> Result<u64> {
    let r = sqlx::query("DELETE FROM command_queue WHERE enrollment_id = $1 AND state IN ('queued', 'not_now')")
        .bind(id.as_str())
        .execute(conn)
        .await?;
    Ok(r.rows_affected())
}

/// What the command queue holds that has not been answered, read from the partial indexes on pending rows: how many
/// queue rows are pending (`queued` or `not_now`) and how old the oldest one is, in seconds (`None` when nothing is
/// pending). This is the source of the queue gauges: it is read from the database each time, never counted in memory.
pub async fn pending_stats(conn: &mut PgConnection) -> Result<(u64, Option<f64>)> {
    let row = sqlx::query(
        "SELECT (SELECT count(*) FROM command_queue WHERE state IN ('queued', 'not_now')) AS pending,
                (SELECT extract(epoch FROM now() - queued_at)::float8 FROM command_queue
                 WHERE state IN ('queued', 'not_now') ORDER BY queued_at LIMIT 1) AS oldest",
    )
    .fetch_one(conn)
    .await?;
    let pending: i64 = row.try_get("pending")?;
    Ok((pending as u64, row.try_get("oldest")?))
}
