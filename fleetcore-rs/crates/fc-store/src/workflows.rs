//! Workflows in the database: one row per workflow, advanced by two writers that never meet on a row for long: the device's
//! answer (a one-statement poke, on the request path) and a worker (claim, decide, write back with a check on `rev`). Every
//! statement over many workflows is one statement.

use crate::{secs, Result};
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use std::time::Duration;
use time::OffsetDateTime;

#[derive(Debug, Clone, PartialEq)]
pub struct WorkflowRow {
    pub id: String,
    pub kind: String,
    pub enrollment_id: String,
    pub state: String,
    pub steps: Value,
    pub step: i32,
    pub phase: String,
    pub step_uuid: Option<String>,
    pub answer: Option<String>,
    pub deadline_at: Option<OffsetDateTime>,
    pub due_at: OffsetDateTime,
    pub outcomes: Value,
    pub sealed: Option<Vec<u8>>,
    pub rev: i64,
    pub holder: Option<String>,
    pub lease_until: Option<OffsetDateTime>,
    pub requested_by: String,
    pub error: String,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub finished_at: Option<OffsetDateTime>,
}

const COLUMNS: &str = "id, kind, enrollment_id, state, steps, step, phase, step_uuid, answer, deadline_at, due_at, outcomes, sealed, rev, holder, lease_until, requested_by, error, created_at, updated_at, finished_at";

fn row(r: &PgRow) -> Result<WorkflowRow> {
    Ok(WorkflowRow {
        id: r.try_get("id")?,
        kind: r.try_get("kind")?,
        enrollment_id: r.try_get("enrollment_id")?,
        state: r.try_get("state")?,
        steps: r.try_get("steps")?,
        step: r.try_get("step")?,
        phase: r.try_get("phase")?,
        step_uuid: r.try_get("step_uuid")?,
        answer: r.try_get("answer")?,
        deadline_at: r.try_get("deadline_at")?,
        due_at: r.try_get("due_at")?,
        outcomes: r.try_get("outcomes")?,
        sealed: r.try_get("sealed")?,
        rev: r.try_get("rev")?,
        holder: r.try_get("holder")?,
        lease_until: r.try_get("lease_until")?,
        requested_by: r.try_get("requested_by")?,
        error: r.try_get("error")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
        finished_at: r.try_get("finished_at")?,
    })
}

/// What starting workflows did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Started {
    /// `(workflow id, enrollment id)` of those started.
    pub started: Vec<(String, String)>,
}

/// Starts `kind` with `steps` for each enrollment named (`ids`, with `sealed` holding each one's secrets at the same
/// position, or empty for none), or for every member of `group`. Only device channels get workflows. An enrollment that has a
/// workflow of this kind running, or that does not exist, is left out, and the caller finds it by what did not come back.
/// One statement.
pub async fn start(conn: &mut PgConnection, kind: &str, steps: &Value, ids: &[String], sealed: &[Option<Vec<u8>>], group: Option<&str>, requested_by: &str) -> Result<Started> {
    let sealed_col: Vec<Option<Vec<u8>>> = if sealed.is_empty() { vec![None; ids.len()] } else { sealed.to_vec() };
    let rows = sqlx::query(
        "INSERT INTO workflows (id, kind, enrollment_id, steps, sealed, requested_by)
         SELECT gen_random_uuid()::text, $1, t.id, $2, t.sealed, $3
         FROM (SELECT x.id, x.sealed FROM unnest($4::text[], $5::bytea[]) AS x(id, sealed) WHERE $6::text IS NULL
               UNION ALL
               SELECT m.enrollment_id, NULL FROM group_members m WHERE m.group_id = $6) t
         JOIN enrollments e ON e.id = t.id AND e.parent_id IS NULL
         ORDER BY t.id
         ON CONFLICT (enrollment_id, kind) WHERE state = 'running' DO NOTHING
         RETURNING id, enrollment_id",
    )
    .bind(kind)
    .bind(steps)
    .bind(requested_by)
    .bind(ids)
    .bind(sealed_col)
    .bind(group)
    .fetch_all(conn)
    .await?;
    Ok(Started { started: rows.iter().map(|r| Ok((r.try_get("id")?, r.try_get("enrollment_id")?))).collect::<Result<_>>()? })
}

pub async fn get(conn: &mut PgConnection, id: &str) -> Result<Option<WorkflowRow>> {
    let r = sqlx::query(&format!("SELECT {COLUMNS} FROM workflows WHERE id = $1")).bind(id).fetch_optional(conn).await?;
    r.as_ref().map(row).transpose()
}

/// Newest first; page with `before` (the `created_at, id` of the last row of the previous page).
pub async fn list(conn: &mut PgConnection, enrollment: Option<&str>, state: Option<&str>, kind: Option<&str>, before: Option<(OffsetDateTime, &str)>, limit: i64) -> Result<Vec<WorkflowRow>> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM workflows
         WHERE ($1::text IS NULL OR enrollment_id = $1) AND ($2::text IS NULL OR state = $2) AND ($3::text IS NULL OR kind = $3)
           AND ($4::timestamptz IS NULL OR (created_at, id) < ($4, $5))
         ORDER BY created_at DESC, id DESC LIMIT $6"
    ))
    .bind(enrollment)
    .bind(state)
    .bind(kind)
    .bind(before.map(|b| b.0))
    .bind(before.map(|b| b.1).unwrap_or_default())
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(row).collect()
}

/// Takes up to `limit` running workflows that are due and not held, for `lease`. Rows another instance holds or has locked
/// are skipped, never waited for.
pub async fn claim_due(conn: &mut PgConnection, holder: &str, lease: Duration, limit: i64) -> Result<Vec<WorkflowRow>> {
    let cols = COLUMNS.split(", ").map(|c| format!("w.{c}")).collect::<Vec<_>>().join(", ");
    let rows = sqlx::query(&format!(
        "WITH c AS (SELECT id FROM workflows WHERE state = 'running' AND due_at <= now() AND (lease_until IS NULL OR lease_until < now())
                    ORDER BY due_at LIMIT $3 FOR UPDATE SKIP LOCKED)
         UPDATE workflows w SET holder = $1, lease_until = now() + make_interval(secs => $2) FROM c WHERE w.id = c.id RETURNING {cols}"
    ))
    .bind(holder)
    .bind(secs(lease))
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(row).collect()
}

/// The new state of one workflow, to be written if its `rev` is still the one that was read.
#[derive(Debug, Clone, PartialEq)]
pub struct Update {
    pub id: String,
    pub rev: i64,
    pub state: String,
    pub step: i32,
    pub phase: String,
    pub step_uuid: Option<String>,
    pub answer: Option<String>,
    pub deadline_at: Option<OffsetDateTime>,
    pub due_at: OffsetDateTime,
    pub outcomes: Value,
    /// `Some` replaces the sealed secrets (with `Some(None)` clearing them); `None` leaves them.
    pub sealed: Option<Option<Vec<u8>>>,
    pub error: String,
}

/// Writes the updates, each only if the row is still held by `holder` at the `rev` that was read (a device's answer arrived
/// meanwhile, or the lease was lost), and releases the lease. Returns the ids written; the others are left for the next
/// round (see [`release`]). One statement.
pub async fn apply(conn: &mut PgConnection, holder: &str, updates: &[Update]) -> Result<Vec<String>> {
    if updates.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<&str> = updates.iter().map(|u| u.id.as_str()).collect();
    let revs: Vec<i64> = updates.iter().map(|u| u.rev).collect();
    let states: Vec<&str> = updates.iter().map(|u| u.state.as_str()).collect();
    let steps: Vec<i32> = updates.iter().map(|u| u.step).collect();
    let phases: Vec<&str> = updates.iter().map(|u| u.phase.as_str()).collect();
    let uuids: Vec<Option<&str>> = updates.iter().map(|u| u.step_uuid.as_deref()).collect();
    let answers: Vec<Option<&str>> = updates.iter().map(|u| u.answer.as_deref()).collect();
    let deadlines: Vec<Option<OffsetDateTime>> = updates.iter().map(|u| u.deadline_at).collect();
    let dues: Vec<OffsetDateTime> = updates.iter().map(|u| u.due_at).collect();
    let outcomes: Vec<&Value> = updates.iter().map(|u| &u.outcomes).collect();
    let set_sealed: Vec<bool> = updates.iter().map(|u| u.sealed.is_some()).collect();
    let sealed: Vec<Option<&[u8]>> = updates.iter().map(|u| u.sealed.as_ref().and_then(|s| s.as_deref())).collect();
    let errors: Vec<&str> = updates.iter().map(|u| u.error.as_str()).collect();
    let r = sqlx::query_scalar(
        "UPDATE workflows w SET state = u.state, step = u.step, phase = u.phase, step_uuid = u.step_uuid, answer = u.answer,
                deadline_at = u.deadline_at, due_at = u.due_at, outcomes = u.outcomes,
                sealed = CASE WHEN u.set_sealed THEN u.sealed ELSE w.sealed END, error = u.error,
                rev = w.rev + 1, holder = NULL, lease_until = NULL, updated_at = now(),
                finished_at = CASE WHEN u.state <> 'running' THEN now() END
         FROM unnest($2::text[], $3::bigint[], $4::text[], $5::int[], $6::text[], $7::text[], $8::text[], $9::timestamptz[], $10::timestamptz[], $11::jsonb[], $12::bool[], $13::bytea[], $14::text[])
              AS u(id, rev, state, step, phase, step_uuid, answer, deadline_at, due_at, outcomes, set_sealed, sealed, error)
         WHERE w.id = u.id AND w.rev = u.rev AND w.holder = $1 AND w.state = 'running'
         RETURNING w.id",
    )
    .bind(holder)
    .bind(ids)
    .bind(revs)
    .bind(states)
    .bind(steps)
    .bind(phases)
    .bind(uuids)
    .bind(answers)
    .bind(deadlines)
    .bind(dues)
    .bind(outcomes)
    .bind(set_sealed)
    .bind(sealed)
    .bind(errors)
    .fetch_all(conn)
    .await?;
    Ok(r)
}

/// Gives the lease back for rows whose write was skipped, so another round takes them at once.
pub async fn release(conn: &mut PgConnection, holder: &str, ids: &[String]) -> Result<u64> {
    if ids.is_empty() {
        return Ok(0);
    }
    Ok(sqlx::query("UPDATE workflows SET holder = NULL, lease_until = NULL, due_at = now() WHERE id = ANY($1) AND holder = $2")
        .bind(ids)
        .bind(holder)
        .execute(conn)
        .await?
        .rows_affected())
}

/// What a device's answer to a workflow's command finds.
#[derive(Debug, Clone, PartialEq)]
pub struct Answered {
    pub id: String,
    pub kind: String,
    pub steps: Value,
    pub step: i32,
    pub sealed: Option<Vec<u8>>,
    pub requested_by: String,
}

/// A device finished the command of a workflow's current step: records the answer and makes the workflow due. One statement,
/// and a row that is not waiting for this command (an old answer, a canceled workflow) is not touched. A worker that holds the
/// workflow is not waited for: its write finds the changed `rev` and is skipped.
pub async fn answered(conn: &mut PgConnection, enrollment_id: &str, command_uuid: &str, acknowledged: bool) -> Result<Option<Answered>> {
    let r = sqlx::query(
        "UPDATE workflows SET phase = 'answered', answer = $3, rev = rev + 1, due_at = now(), updated_at = now()
         WHERE enrollment_id = $1 AND step_uuid = $2 AND state = 'running' AND phase = 'sent'
         RETURNING id, kind, steps, step, sealed, requested_by",
    )
    .bind(enrollment_id)
    .bind(command_uuid)
    .bind(if acknowledged { "acknowledged" } else { "failed" })
    .fetch_optional(conn)
    .await?;
    r.map(|r| Ok(Answered { id: r.try_get("id")?, kind: r.try_get("kind")?, steps: r.try_get("steps")?, step: r.try_get("step")?, sealed: r.try_get("sealed")?, requested_by: r.try_get("requested_by")? })).transpose()
}

/// The answer turned out not to be usable (a secret in it could not be read): the step is recorded as failed.
pub async fn fail_answer(conn: &mut PgConnection, id: &str, error: &str) -> Result<()> {
    sqlx::query("UPDATE workflows SET answer = 'failed', error = $2 WHERE id = $1 AND state = 'running'").bind(id).bind(error).execute(conn).await?;
    Ok(())
}

/// Ends a workflow that is running (canceled by a person). Returns the row as it was before (with its secrets and the step's
/// command, so the caller can take the command back and keep what a device may have taken).
pub async fn cancel(conn: &mut PgConnection, id: &str, by: &str) -> Result<Option<WorkflowRow>> {
    let cols = COLUMNS.split(", ").map(|c| format!("old.{c}")).collect::<Vec<_>>().join(", ");
    let r = sqlx::query(&format!(
        "WITH old AS (SELECT {COLUMNS} FROM workflows WHERE id = $1 AND state = 'running' FOR UPDATE)
         UPDATE workflows w SET state = 'canceled', rev = w.rev + 1, holder = NULL, lease_until = NULL, sealed = NULL, updated_at = now(), finished_at = now(),
                error = 'canceled by ' || $2
         FROM old WHERE w.id = old.id RETURNING {cols}"
    ))
    .bind(id)
    .bind(by)
    .fetch_optional(conn)
    .await?;
    r.as_ref().map(row).transpose()
}

/// Deletes workflows that ended more than `older` ago, at most `limit`.
pub async fn prune(conn: &mut PgConnection, older: Duration, limit: i64) -> Result<u64> {
    Ok(sqlx::query(
        "DELETE FROM workflows WHERE id IN (SELECT id FROM workflows WHERE state <> 'running' AND finished_at < now() - make_interval(secs => $1) ORDER BY finished_at LIMIT $2)",
    )
    .bind(secs(older))
    .bind(limit)
    .execute(conn)
    .await?
    .rows_affected())
}

/// For the gauges: `(running, due now, oldest due age in seconds)`.
pub async fn stats(conn: &mut PgConnection) -> Result<(i64, i64, Option<f64>)> {
    let r = sqlx::query(
        "SELECT count(*) AS running, count(*) FILTER (WHERE due_at <= now()) AS due,
                extract(epoch FROM now() - min(due_at) FILTER (WHERE due_at <= now()))::float8 AS oldest
         FROM workflows WHERE state = 'running'",
    )
    .fetch_one(conn)
    .await?;
    Ok((r.try_get("running")?, r.try_get("due")?, r.try_get("oldest")?))
}
