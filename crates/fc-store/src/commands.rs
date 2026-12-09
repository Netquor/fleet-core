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
             INSERT INTO commands (uuid, request_type, payload, correlation_id) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING
         ), want AS (
             SELECT DISTINCT id FROM unnest($5::text[]) AS id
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
    .bind(&cmd.correlation_id)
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
         SELECT c.uuid, c.request_type, c.payload, c.correlation_id FROM u JOIN commands c ON c.uuid = u.command_uuid",
    )
    .bind(id.as_str())
    .bind(include_not_now)
    .fetch_optional(conn)
    .await?;
    row.map(|r| Ok(Command { uuid: r.try_get("uuid")?, request_type: r.try_get("request_type")?, payload: r.try_get("payload")?, queries: Vec::new(), correlation_id: r.try_get("correlation_id")? }))
        .transpose()
}

/// The command [`next`] would hand out, without writing anything: a read-only statement, so a device that has nothing
/// to do and a device that is handed a command both cost no commit. The caller records that the command was sent with
/// [`mark_sent`], in a batch, when it suits.
pub async fn peek_next(conn: &mut PgConnection, id: &EnrollmentId, include_not_now: bool) -> Result<Option<Command>> {
    let row = sqlx::query(
        "SELECT c.uuid, c.request_type, c.payload, c.correlation_id
         FROM (SELECT command_uuid FROM command_queue
               WHERE enrollment_id = $1 AND state IN ('queued', 'not_now') AND (state = 'queued' OR $2)
               ORDER BY (state = 'not_now'), seq LIMIT 1) n
         JOIN commands c ON c.uuid = n.command_uuid",
    )
    .bind(id.as_str())
    .bind(include_not_now)
    .fetch_optional(conn)
    .await?;
    row.map(|r| Ok(Command { uuid: r.try_get("uuid")?, request_type: r.try_get("request_type")?, payload: r.try_get("payload")?, queries: Vec::new(), correlation_id: r.try_get("correlation_id")? }))
        .transpose()
}

/// Sets `sent_at` on the queue rows `(enrollment, command)` that have none yet, in one statement. `sent_at` is
/// informational, so this never makes a device wait and never waits for one: rows are taken in key order with
/// `FOR UPDATE SKIP LOCKED`, and a row another transaction holds (a device report answering that very command, which
/// is about to delete it) is left alone. Returns the rows changed; a row answered and deleted meanwhile, locked or
/// already marked is simply not counted. A caller with many rows sends them in sorted chunks (see `App::flush_sent`),
/// so no statement holds many locks and a commit that waits for a replica holds few.
pub async fn mark_sent(conn: &mut PgConnection, sent: &[(EnrollmentId, String)]) -> Result<u64> {
    if sent.is_empty() {
        return Ok(0);
    }
    let ids: Vec<&str> = sent.iter().map(|(i, _)| i.as_str()).collect();
    let uuids: Vec<&str> = sent.iter().map(|(_, u)| u.as_str()).collect();
    let r = sqlx::query(
        "WITH t AS (SELECT DISTINCT e, u FROM unnest($1::text[], $2::text[]) AS t(e, u)),
              lk AS (
                  SELECT q.enrollment_id, q.command_uuid FROM command_queue q JOIN t ON q.enrollment_id = t.e AND q.command_uuid = t.u
                  WHERE q.sent_at IS NULL ORDER BY q.enrollment_id, q.command_uuid FOR UPDATE OF q SKIP LOCKED
              )
         UPDATE command_queue q SET sent_at = now() FROM lk
         WHERE q.enrollment_id = lk.enrollment_id AND q.command_uuid = lk.command_uuid",
    )
    .bind(ids)
    .bind(uuids)
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

/// Locks the queue row of a command and returns its state, request type and the caller's correlation id. Call inside a
/// transaction, then [`finish`].
pub async fn state_for_update(conn: &mut PgConnection, id: &EnrollmentId, command_uuid: &str) -> Result<Option<(QueueState, String, String)>> {
    let row = sqlx::query(
        "SELECT q.state, c.request_type, c.correlation_id FROM command_queue q JOIN commands c ON c.uuid = q.command_uuid
         WHERE q.enrollment_id = $1 AND q.command_uuid = $2 FOR UPDATE OF q",
    )
    .bind(id.as_str())
    .bind(command_uuid)
    .fetch_optional(conn)
    .await?;
    row.map(|r| {
        let s: String = r.try_get("state")?;
        Ok((state(&s)?, r.try_get("request_type")?, r.try_get("correlation_id")?))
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
    /// The caller's correlation id, as sent with the command.
    pub correlation_id: String,
}

/// Newest first. Page with `before`: the `seq` of the last entry of the previous page.
pub async fn list(conn: &mut PgConnection, id: &EnrollmentId, limit: i64, before: Option<i64>, include_results: bool) -> Result<Vec<QueueEntry>> {
    let rows = sqlx::query(
        "SELECT q.seq, q.command_uuid, COALESCE(c.request_type, '') AS request_type, COALESCE(c.correlation_id, '') AS correlation_id,
                q.state, q.queued_at, q.sent_at, q.answered_at, CASE WHEN $4 THEN q.result END AS result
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
                correlation_id: r.try_get("correlation_id")?,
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

// ---------------------------------------------------------------------------------------------------------------
// One command for many enrollments, in one statement
// ---------------------------------------------------------------------------------------------------------------

/// Where a command may go, as the columns of `enrollments` say: the platforms it exists on (empty: any) and those among
/// them where the device must also be supervised. A fact that is not known (`NULL`) never excludes an enrollment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Applicability {
    pub platforms: Vec<String>,
    pub supervised_on: Vec<String>,
}

/// What queuing one command for a set of enrollments did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BulkOutcome {
    /// Enrollments that exist among those asked for (all the members, for a group).
    pub known: i64,
    /// Of them, those the command may go to.
    pub applicable: i64,
    /// Queue rows added (an enrollment that already had this command adds none).
    pub queued: i64,
    /// Ids that are not enrollments (a sample of at most [`SAMPLE`], and how many).
    pub unknown: Vec<String>,
    pub unknown_total: i64,
    /// Enrollments the command may not go to (platform or supervision), a sample and how many.
    pub not_applicable: Vec<String>,
    pub not_applicable_total: i64,
}

/// How many ids a report names.
pub const SAMPLE: i64 = 20;

const BULK_SQL: &str = "
WITH c AS (
    INSERT INTO commands (uuid, request_type, payload, correlation_id) VALUES ($1, $2, $3, $9) ON CONFLICT DO NOTHING
), known AS (
    __KNOWN__
), ok AS (
    SELECT k.id FROM known k
    WHERE (cardinality($5::text[]) = 0 OR k.platform IS NULL OR k.platform = ANY($5::text[]))
      AND NOT (k.supervised IS FALSE AND k.platform = ANY($6::text[]))
), ins AS (
    INSERT INTO command_queue (enrollment_id, command_uuid)
    SELECT id, $1 FROM ok ORDER BY id
    ON CONFLICT DO NOTHING RETURNING enrollment_id
), woken AS (
    INSERT INTO push_queue (enrollment_id, not_before)
    SELECT enrollment_id, now() FROM ins WHERE $4 ORDER BY enrollment_id
    ON CONFLICT (enrollment_id) DO UPDATE SET not_before = LEAST(push_queue.not_before, EXCLUDED.not_before)
)
SELECT (SELECT count(*) FROM known) AS known, (SELECT count(*) FROM ok) AS applicable, (SELECT count(*) FROM ins) AS queued,
       ARRAY(SELECT k.id FROM known k WHERE NOT EXISTS (SELECT 1 FROM ok o WHERE o.id = k.id) ORDER BY k.id LIMIT $7) AS skipped,
       (SELECT count(*) FROM known) - (SELECT count(*) FROM ok) AS skipped_total
__EXTRA__";

fn outcome_of(row: &sqlx::postgres::PgRow, unknown: Vec<String>, unknown_total: i64) -> Result<BulkOutcome> {
    Ok(BulkOutcome {
        known: row.try_get("known")?,
        applicable: row.try_get("applicable")?,
        queued: row.try_get("queued")?,
        unknown,
        unknown_total,
        not_applicable: row.try_get("skipped")?,
        not_applicable_total: row.try_get("skipped_total")?,
    })
}

/// Queues `cmd` for the ids that are enrollments and that it may go to, and (when `wake`) queues their wake-ups, in one
/// statement however many ids there are. A repeat adds nothing.
pub async fn enqueue_bulk_ids(conn: &mut PgConnection, cmd: &Command, ids: &[EnrollmentId], app: &Applicability, wake: bool) -> Result<BulkOutcome> {
    let sql = BULK_SQL
        .replace("__KNOWN__", "SELECT e.id, e.platform, e.supervised FROM (SELECT DISTINCT id FROM unnest($8::text[]) AS id) w JOIN enrollments e ON e.id = w.id")
        .replace(
            "__EXTRA__",
            ", ARRAY(SELECT w.id FROM (SELECT DISTINCT id FROM unnest($8::text[]) AS id) w WHERE NOT EXISTS (SELECT 1 FROM enrollments e WHERE e.id = w.id) ORDER BY w.id LIMIT $7) AS unknown_ids,
              (SELECT count(*) FROM (SELECT DISTINCT id FROM unnest($8::text[]) AS id) w WHERE NOT EXISTS (SELECT 1 FROM enrollments e WHERE e.id = w.id)) AS unknown_total",
        );
    let row = sqlx::query(&sql)
        .bind(&cmd.uuid)
        .bind(&cmd.request_type)
        .bind(&cmd.payload)
        .bind(wake)
        .bind(&app.platforms)
        .bind(&app.supervised_on)
        .bind(SAMPLE)
        .bind(strs(ids))
        .bind(&cmd.correlation_id)
        .fetch_one(conn)
        .await?;
    let unknown: Vec<String> = row.try_get("unknown_ids")?;
    let total: i64 = row.try_get("unknown_total")?;
    outcome_of(&row, unknown, total)
}

/// The same for every member of a group, with the members read inside the statement (no list of ids crosses the wire).
pub async fn enqueue_bulk_group(conn: &mut PgConnection, cmd: &Command, group_id: &str, app: &Applicability, wake: bool) -> Result<BulkOutcome> {
    let sql = BULK_SQL
        .replace("__KNOWN__", "SELECT e.id, e.platform, e.supervised FROM group_members m JOIN enrollments e ON e.id = m.enrollment_id WHERE m.group_id = $8")
        .replace("__EXTRA__", "");
    let row = sqlx::query(&sql)
        .bind(&cmd.uuid)
        .bind(&cmd.request_type)
        .bind(&cmd.payload)
        .bind(wake)
        .bind(&app.platforms)
        .bind(&app.supervised_on)
        .bind(SAMPLE)
        .bind(group_id)
        .bind(&cmd.correlation_id)
        .fetch_one(conn)
        .await?;
    outcome_of(&row, Vec::new(), 0)
}

/// The enrollments of a group a command may not be sent to because they are a person's own device (a User Enrollment),
/// at most `limit`, with how many there are.
pub async fn restricted_in_group(conn: &mut PgConnection, group_id: &str, limit: i64) -> Result<(Vec<(EnrollmentId, fc_domain::EnrollmentKind)>, i64)> {
    let rows = sqlx::query(
        "SELECT e.id, e.kind, count(*) OVER () AS total FROM group_members m JOIN enrollments e ON e.id = m.enrollment_id
         WHERE m.group_id = $1 AND e.kind IN ('user_enrollment_device', 'user_enrollment') ORDER BY e.id LIMIT $2",
    )
    .bind(group_id)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    let mut total = 0;
    let mut out = Vec::new();
    for r in &rows {
        let kind: String = r.try_get("kind")?;
        total = r.try_get("total")?;
        out.push((EnrollmentId(r.try_get("id")?), fc_domain::EnrollmentKind::parse(&kind).ok_or_else(|| StoreError::Corrupt(format!("enrollment kind {kind:?}")))?));
    }
    Ok((out, total))
}

/// The answers to commands, for a set of `(enrollment, command)` pairs: `(enrollment, command, state, result)`. Only the pairs
/// that exist come back.
pub async fn results_of(conn: &mut PgConnection, pairs: &[(String, String)]) -> Result<Vec<(String, String, QueueState, Option<Vec<u8>>)>> {
    if pairs.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<&str> = pairs.iter().map(|p| p.0.as_str()).collect();
    let uuids: Vec<&str> = pairs.iter().map(|p| p.1.as_str()).collect();
    let rows = sqlx::query(
        "SELECT q.enrollment_id, q.command_uuid, q.state, q.result FROM command_queue q
         JOIN unnest($1::text[], $2::text[]) AS t(e, u) ON q.enrollment_id = t.e AND q.command_uuid = t.u",
    )
    .bind(ids)
    .bind(uuids)
    .fetch_all(conn)
    .await?;
    rows.iter().map(|r| Ok((r.try_get("enrollment_id")?, r.try_get("command_uuid")?, state(&r.try_get::<String, _>("state")?)?, r.try_get("result")?))).collect()
}

/// Takes pending commands back out of the queues (a workflow step that timed out or was canceled): only rows still waiting,
/// so a command a device is answering is left alone. Returns how many.
pub async fn withdraw(conn: &mut PgConnection, pairs: &[(String, String)]) -> Result<u64> {
    if pairs.is_empty() {
        return Ok(0);
    }
    let ids: Vec<&str> = pairs.iter().map(|p| p.0.as_str()).collect();
    let uuids: Vec<&str> = pairs.iter().map(|p| p.1.as_str()).collect();
    Ok(sqlx::query(
        "DELETE FROM command_queue q USING unnest($1::text[], $2::text[]) AS t(e, u)
         WHERE q.enrollment_id = t.e AND q.command_uuid = t.u AND q.state IN ('queued', 'not_now')",
    )
    .bind(ids)
    .bind(uuids)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Empties the stored payload of a command that held a secret, once no enrollment is still waiting for it. Returns whether
/// it was emptied.
pub async fn wipe_payload_if_unwaited(conn: &mut PgConnection, uuid: &str) -> Result<bool> {
    Ok(sqlx::query(
        "UPDATE commands SET payload = '\\x00' WHERE uuid = $1 AND payload <> '\\x00'
           AND NOT EXISTS (SELECT 1 FROM command_queue q WHERE q.command_uuid = $1 AND q.state IN ('queued', 'not_now'))",
    )
    .bind(uuid)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}
