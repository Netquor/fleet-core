//! Desired state in the database: what each device should have (precomputed), what it reported, and the reconciler's
//! work. Everything the reconciler does to many devices is one statement per step, whatever the number of devices.

use crate::{secs, Result, StoreError};
use fc_domain::platform::DeviceFacts;
use fc_domain::{Command, EnrollmentId, EnrollmentKind};
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use std::time::Duration;
use time::OffsetDateTime;

// ---------------------------------------------------------------------------------------------------------------
// Facts about a device
// ---------------------------------------------------------------------------------------------------------------

/// What is told about a device besides what Authenticate stored. `None` leaves a field as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FactsUpdate {
    pub platform: Option<String>,
    pub os_version: Option<String>,
    pub os_num: Option<i64>,
    pub model: Option<String>,
    pub supervised: Option<bool>,
}

/// Writes the facts that differ from what is stored. Returns whether anything changed.
pub async fn set_facts(conn: &mut PgConnection, id: &str, f: &FactsUpdate) -> Result<bool> {
    let changed: Option<i32> = sqlx::query_scalar(
        "UPDATE enrollments SET platform = COALESCE($2, platform), os_version = COALESCE($3, os_version), os_num = COALESCE($4, os_num),
                model = COALESCE($5, model), supervised = COALESCE($6, supervised), updated_at = now()
         WHERE id = $1 AND ($2::text IS NOT NULL AND platform IS DISTINCT FROM $2 OR $3::text IS NOT NULL AND os_version IS DISTINCT FROM $3
                            OR $4::bigint IS NOT NULL AND os_num IS DISTINCT FROM $4 OR $5::text IS NOT NULL AND model IS DISTINCT FROM $5
                            OR $6::boolean IS NOT NULL AND supervised IS DISTINCT FROM $6)
         RETURNING 1",
    )
    .bind(id)
    .bind(&f.platform)
    .bind(&f.os_version)
    .bind(f.os_num)
    .bind(&f.model)
    .bind(f.supervised)
    .fetch_optional(conn)
    .await?;
    Ok(changed.is_some())
}

// ---------------------------------------------------------------------------------------------------------------
// Dirty enrollments
// ---------------------------------------------------------------------------------------------------------------

/// A new generation number for a change of any input of the rules.
pub async fn next_epoch(conn: &mut PgConnection) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT nextval('desired_epoch')").fetch_one(conn).await?)
}

/// Marks enrollments to be looked at again, in one statement. Returns how many rows were written.
pub async fn mark_dirty(conn: &mut PgConnection, ids: &[String]) -> Result<u64> {
    if ids.is_empty() {
        return Ok(0);
    }
    Ok(sqlx::query(
        "INSERT INTO reconcile_dirty (enrollment_id, epoch)
         SELECT id, (SELECT nextval('desired_epoch')) FROM unnest($1::text[]) AS id GROUP BY id ORDER BY id
         ON CONFLICT (enrollment_id) DO UPDATE SET epoch = EXCLUDED.epoch, queued_at = now(), claimed_until = NULL",
    )
    .bind(ids)
    .execute(conn)
    .await?
    .rows_affected())
}

/// [`mark_dirty`] for the enrollments that something manages (a state, a membership, a direct assignment, or a blueprint
/// whose scope rule can reach any device): a device that is in no group and has no blueprint has nothing to reconcile, and
/// a new enrollment is exactly that.
pub async fn mark_dirty_if_managed(conn: &mut PgConnection, ids: &[String]) -> Result<u64> {
    if ids.is_empty() {
        return Ok(0);
    }
    Ok(sqlx::query(
        "INSERT INTO reconcile_dirty (enrollment_id, epoch)
         SELECT id, (SELECT nextval('desired_epoch')) FROM unnest($1::text[]) AS id
         WHERE EXISTS (SELECT 1 FROM device_state s WHERE s.enrollment_id = id)
            OR EXISTS (SELECT 1 FROM group_members m WHERE m.enrollment_id = id)
            OR EXISTS (SELECT 1 FROM assignments a WHERE a.target_kind = 'enrollment' AND a.target_id = id)
            OR EXISTS (SELECT 1 FROM blueprints b WHERE b.enabled AND b.scope IS NOT NULL)
         GROUP BY id ORDER BY id
         ON CONFLICT (enrollment_id) DO UPDATE SET epoch = EXCLUDED.epoch, queued_at = now(), claimed_until = NULL",
    )
    .bind(ids)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Marks enrollments to be looked at again when any blueprint has a scope rule, for a device whose facts are not known
/// yet (it may still match the rule). One statement; it writes nothing when no blueprint has a scope.
pub async fn mark_dirty_if_scoped(conn: &mut PgConnection, ids: &[String]) -> Result<u64> {
    if ids.is_empty() {
        return Ok(0);
    }
    Ok(sqlx::query(
        "INSERT INTO reconcile_dirty (enrollment_id, epoch)
         SELECT id, (SELECT nextval('desired_epoch')) FROM unnest($1::text[]) AS id
         WHERE EXISTS (SELECT 1 FROM blueprints b WHERE b.enabled AND b.scope IS NOT NULL)
         GROUP BY id ORDER BY id
         ON CONFLICT (enrollment_id) DO UPDATE SET epoch = EXCLUDED.epoch, queued_at = now(), claimed_until = NULL",
    )
    .bind(ids)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Marks the enrollments a blueprint is assigned to directly, in one statement (before the assignments are deleted).
pub async fn mark_dirty_from_assignments(conn: &mut PgConnection, blueprint: &str) -> Result<u64> {
    Ok(sqlx::query(
        "INSERT INTO reconcile_dirty (enrollment_id, epoch)
         SELECT target_id, (SELECT nextval('desired_epoch')) FROM assignments WHERE blueprint_id = $1 AND target_kind = 'enrollment' ORDER BY target_id
         ON CONFLICT (enrollment_id) DO UPDATE SET epoch = EXCLUDED.epoch, queued_at = now(), claimed_until = NULL",
    )
    .bind(blueprint)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Marks the device channels with these serial numbers to be looked at again, in one statement: what happens to a device when
/// Apple has assigned or taken back one of its licenses. Only enrollments something manages are marked.
pub async fn mark_dirty_by_serials(conn: &mut PgConnection, serials: &[String]) -> Result<u64> {
    if serials.is_empty() {
        return Ok(0);
    }
    Ok(sqlx::query(
        "INSERT INTO reconcile_dirty (enrollment_id, epoch)
         SELECT e.id, (SELECT nextval('desired_epoch')) FROM enrollments e
         WHERE e.serial_number = ANY($1) AND e.parent_id IS NULL
           AND (EXISTS (SELECT 1 FROM device_state s WHERE s.enrollment_id = e.id) OR EXISTS (SELECT 1 FROM group_members m WHERE m.enrollment_id = e.id)
                OR EXISTS (SELECT 1 FROM assignments a WHERE a.target_kind = 'enrollment' AND a.target_id = e.id)
                OR EXISTS (SELECT 1 FROM blueprints b WHERE b.enabled AND b.scope IS NOT NULL))
         ORDER BY e.id
         ON CONFLICT (enrollment_id) DO UPDATE SET epoch = EXCLUDED.epoch, queued_at = now(), claimed_until = NULL",
    )
    .bind(serials)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Takes up to `limit` unclaimed (or expired) dirty rows for `lease`. Instances never take the same row.
pub async fn claim_dirty(conn: &mut PgConnection, limit: i64, lease: Duration) -> Result<Vec<(String, i64)>> {
    let rows = sqlx::query(
        "WITH c AS (SELECT enrollment_id FROM reconcile_dirty WHERE claimed_until IS NULL OR claimed_until < now()
                    ORDER BY queued_at, enrollment_id LIMIT $1 FOR UPDATE SKIP LOCKED)
         UPDATE reconcile_dirty d SET claimed_until = now() + make_interval(secs => $2) FROM c
         WHERE d.enrollment_id = c.enrollment_id RETURNING d.enrollment_id, d.epoch",
    )
    .bind(limit)
    .bind(secs(lease))
    .fetch_all(conn)
    .await?;
    let mut out: Vec<(String, i64)> = rows.iter().map(|r| Ok((r.try_get("enrollment_id")?, r.try_get("epoch")?))).collect::<Result<_>>()?;
    out.sort();
    Ok(out)
}

/// Deletes claimed rows that were not marked again since (a newer epoch means a newer change: it stays).
pub async fn finish_dirty(conn: &mut PgConnection, done: &[(String, i64)]) -> Result<u64> {
    if done.is_empty() {
        return Ok(0);
    }
    let ids: Vec<&str> = done.iter().map(|(i, _)| i.as_str()).collect();
    let epochs: Vec<i64> = done.iter().map(|(_, e)| *e).collect();
    Ok(sqlx::query("DELETE FROM reconcile_dirty d USING unnest($1::text[], $2::bigint[]) AS t(id, epoch) WHERE d.enrollment_id = t.id AND d.epoch = t.epoch")
        .bind(ids)
        .bind(epochs)
        .execute(conn)
        .await?
        .rows_affected())
}

/// Rows this connection's statistics count as inserted, updated or deleted, over every table, including those of earlier
/// transactions whose statistics are not flushed yet: read it at the start and the end of a transaction and subtract. A
/// diagnostic for measuring how much a batch holds (the rows a transaction writes stay locked against other writers until
/// it commits).
pub async fn xact_writes(conn: &mut PgConnection) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT COALESCE(sum(n_tup_ins + n_tup_upd + n_tup_del), 0)::bigint FROM pg_stat_xact_user_tables").fetch_one(conn).await?)
}

pub async fn dirty_count(conn: &mut PgConnection) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM reconcile_dirty").fetch_one(conn).await?)
}

// ---------------------------------------------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct JobRow {
    pub id: i64,
    pub reason: String,
    pub requested_by: String,
    pub targets: Value,
    pub retry_failed: bool,
    pub epoch: i64,
    pub state: String,
    pub target_index: i32,
    pub cursor: String,
    pub estimate: Option<i64>,
    pub processed: i64,
    pub changed: i64,
    pub commands: i64,
    pub batches: i64,
    pub holder: Option<String>,
    pub lease_until: Option<OffsetDateTime>,
    pub error: String,
    pub created_at: OffsetDateTime,
    pub started_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
}

const JOB_COLUMNS: &str = "id, reason, requested_by, targets, retry_failed, epoch, state, target_index, cursor, estimate, processed, changed, commands, \
     batches, holder, lease_until, error, created_at, started_at, finished_at";

fn job(r: &PgRow) -> Result<JobRow> {
    Ok(JobRow {
        id: r.try_get("id")?,
        reason: r.try_get("reason")?,
        requested_by: r.try_get("requested_by")?,
        targets: r.try_get("targets")?,
        retry_failed: r.try_get("retry_failed")?,
        epoch: r.try_get("epoch")?,
        state: r.try_get("state")?,
        target_index: r.try_get("target_index")?,
        cursor: r.try_get("cursor")?,
        estimate: r.try_get("estimate")?,
        processed: r.try_get("processed")?,
        changed: r.try_get("changed")?,
        commands: r.try_get("commands")?,
        batches: r.try_get("batches")?,
        holder: r.try_get("holder")?,
        lease_until: r.try_get("lease_until")?,
        error: r.try_get("error")?,
        created_at: r.try_get("created_at")?,
        started_at: r.try_get("started_at")?,
        finished_at: r.try_get("finished_at")?,
    })
}

/// Queues a job under a new epoch.
pub async fn create_job(conn: &mut PgConnection, reason: &str, actor: &str, targets: &Value, retry_failed: bool, estimate: Option<i64>) -> Result<JobRow> {
    let row = sqlx::query(&format!(
        "INSERT INTO reconcile_jobs (reason, requested_by, targets, retry_failed, epoch, estimate)
         VALUES ($1, $2, $3, $4, (SELECT nextval('desired_epoch')), $5) RETURNING {JOB_COLUMNS}"
    ))
    .bind(reason)
    .bind(actor)
    .bind(targets)
    .bind(retry_failed)
    .bind(estimate)
    .fetch_one(conn)
    .await?;
    job(&row)
}

/// Takes the oldest job that is queued, or running with an expired lease, for `lease`. One statement; jobs another
/// instance holds are skipped, never waited for.
pub async fn claim_job(conn: &mut PgConnection, holder: &str, lease: Duration) -> Result<Option<JobRow>> {
    let row = sqlx::query(&format!(
        "WITH c AS (SELECT id FROM reconcile_jobs WHERE state = 'queued' OR (state = 'running' AND lease_until < now())
                    ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED)
         UPDATE reconcile_jobs j SET state = 'running', holder = $1, lease_until = now() + make_interval(secs => $2),
                started_at = COALESCE(j.started_at, now())
         FROM c WHERE j.id = c.id RETURNING {}",
        JOB_COLUMNS.split(", ").map(|c| format!("j.{c}")).collect::<Vec<_>>().join(", ")
    ))
    .bind(holder)
    .bind(secs(lease))
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(job).transpose()
}

/// Where a job stands after a batch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Progress {
    pub target_index: i32,
    pub cursor: String,
    pub processed: i64,
    pub changed: i64,
    pub commands: i64,
}

/// Records a batch's progress and renews the lease, if `holder` still holds it. `false` means it does not (another
/// instance took the job over): the caller rolls its batch back.
pub async fn job_progress(conn: &mut PgConnection, id: i64, holder: &str, lease: Duration, p: &Progress) -> Result<bool> {
    Ok(sqlx::query(
        "UPDATE reconcile_jobs SET target_index = $4, cursor = $5, processed = processed + $6, changed = changed + $7,
                commands = commands + $8, batches = batches + 1, lease_until = now() + make_interval(secs => $3)
         WHERE id = $1 AND holder = $2 AND state = 'running'",
    )
    .bind(id)
    .bind(holder)
    .bind(secs(lease))
    .bind(p.target_index)
    .bind(&p.cursor)
    .bind(p.processed)
    .bind(p.changed)
    .bind(p.commands)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Gives a job back (queued, no holder) if `holder` still holds it, so another instance takes it at once: for a graceful
/// stop, or a batch that failed.
pub async fn release_job(conn: &mut PgConnection, id: i64, holder: &str) -> Result<bool> {
    Ok(sqlx::query("UPDATE reconcile_jobs SET state = 'queued', holder = NULL, lease_until = NULL WHERE id = $1 AND holder = $2 AND state = 'running'")
        .bind(id)
        .bind(holder)
        .execute(conn)
        .await?
        .rows_affected()
        > 0)
}

/// Ends a job (`done` or `failed`) if `holder` still holds it.
pub async fn finish_job(conn: &mut PgConnection, id: i64, holder: &str, state: &str, error: &str) -> Result<bool> {
    Ok(sqlx::query("UPDATE reconcile_jobs SET state = $3, error = $4, finished_at = now(), lease_until = NULL, holder = NULL WHERE id = $1 AND holder = $2 AND state = 'running'")
        .bind(id)
        .bind(holder)
        .bind(state)
        .bind(error)
        .execute(conn)
        .await?
        .rows_affected()
        > 0)
}

pub async fn get_job(conn: &mut PgConnection, id: i64) -> Result<Option<JobRow>> {
    let row = sqlx::query(&format!("SELECT {JOB_COLUMNS} FROM reconcile_jobs WHERE id = $1")).bind(id).fetch_optional(conn).await?;
    row.as_ref().map(job).transpose()
}

/// Newest first; page with `before` (the id of the last job of the previous page). `open_only` lists queued and running.
pub async fn list_jobs(conn: &mut PgConnection, limit: i64, before: Option<i64>, open_only: bool) -> Result<Vec<JobRow>> {
    let rows = sqlx::query(&format!(
        "SELECT {JOB_COLUMNS} FROM reconcile_jobs WHERE ($2::bigint IS NULL OR id < $2) AND (NOT $3 OR state IN ('queued', 'running')) ORDER BY id DESC LIMIT $1"
    ))
    .bind(limit)
    .bind(before)
    .bind(open_only)
    .fetch_all(conn)
    .await?;
    rows.iter().map(job).collect()
}

/// Jobs by state, for the status call and the gauges: (queued, running, oldest queued age in seconds).
pub async fn job_summary(conn: &mut PgConnection) -> Result<(i64, i64, Option<f64>)> {
    let r = sqlx::query(
        "SELECT count(*) FILTER (WHERE state = 'queued') AS queued, count(*) FILTER (WHERE state = 'running') AS running,
                extract(epoch FROM now() - min(created_at) FILTER (WHERE state = 'queued'))::float8 AS oldest
         FROM reconcile_jobs WHERE state IN ('queued', 'running')",
    )
    .fetch_one(conn)
    .await?;
    Ok((r.try_get("queued")?, r.try_get("running")?, r.try_get("oldest")?))
}

/// Deletes finished jobs older than `older`, a bounded number at a time. Returns how many.
pub async fn prune_jobs(conn: &mut PgConnection, older: Duration, limit: i64) -> Result<u64> {
    Ok(sqlx::query(
        "DELETE FROM reconcile_jobs WHERE id IN (SELECT id FROM reconcile_jobs WHERE state IN ('done', 'failed')
             AND finished_at < now() - make_interval(secs => $1) ORDER BY id LIMIT $2)",
    )
    .bind(secs(older))
    .bind(limit)
    .execute(conn)
    .await?
    .rows_affected())
}

/// The next ids of a job's target after `after`, at most `limit`. `kind` is `group` (members), `blueprint_enrollments`
/// (the enrollments a blueprint is assigned to directly) or `all` (every device channel).
pub async fn expand(conn: &mut PgConnection, kind: &str, id: &str, after: &str, limit: i64) -> Result<Vec<String>> {
    let sql = match kind {
        "group" => "SELECT enrollment_id FROM group_members WHERE group_id = $1 AND enrollment_id > $2 ORDER BY enrollment_id LIMIT $3",
        "blueprint_enrollments" => "SELECT target_id FROM assignments WHERE blueprint_id = $1 AND target_kind = 'enrollment' AND target_id > $2 ORDER BY target_id LIMIT $3",
        "all" | "group_rules" => "SELECT id FROM enrollments WHERE parent_id IS NULL AND $1::text = $1::text AND id > $2 ORDER BY id LIMIT $3",
        other => return Err(StoreError::Corrupt(format!("reconcile target kind {other:?}"))),
    };
    Ok(sqlx::query_scalar(sql).bind(id).bind(after).bind(limit).fetch_all(conn).await?)
}

// ---------------------------------------------------------------------------------------------------------------
// One reconcile batch
// ---------------------------------------------------------------------------------------------------------------

/// What the stored state of a device says.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredState {
    pub token: String,
    pub manifest: Value,
    pub items: Value,
    pub applied: Value,
    pub blueprints: Value,
    pub epoch: i64,
}

/// Everything the rules need for one device: its facts, the blueprints in force (id and revision), and its stored state.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceInput {
    pub facts: DeviceFacts,
    /// The device's name, as Authenticate stored it (what a rule's `name` tests).
    pub device_name: String,
    /// The ids of the groups the device is in (what a rule's `group` tests).
    pub groups: Vec<String>,
    /// `(blueprint id, revision)` of the enabled blueprints assigned to it, through a group or directly.
    pub blueprints: Vec<(String, i64)>,
    /// `(blueprint id, revision)` of every enabled blueprint with a scope rule: the rules decide which of them reach it.
    pub scoped: Vec<(String, i64)>,
    pub state: Option<StoredState>,
}

/// What one read of a batch's inputs returned.
#[derive(Debug, Clone, PartialEq)]
pub struct Inputs {
    pub devices: Vec<DeviceInput>,
    /// The database's clock when the inputs were read, in unix seconds. Ring boundaries are stored with the database's
    /// clock (`rollout_at` is `now()`), so they are judged by it too: a process clock a fraction of a second ahead of the
    /// database must not hold a ring back.
    pub now: i64,
    /// The oldest transaction id still running when the inputs were read. Written with the result as a second line of
    /// defense (see [`write_states`]); it is **not** what orders two batches that touch one device. A long-running
    /// transaction (a `pg_dump`) holds this value still, so two batches that read minutes apart carry the same one. What
    /// orders them is [`lock_devices`].
    pub label: i64,
}

/// How many locks a reconcile batch can take at most. Devices are mapped to stripes by a hash of their id, and a batch
/// locks the stripes of its devices: two batches that share a device always share its stripe, so they exclude each other
/// exactly where it matters, and a batch takes at most this many locks whatever its size (the shared lock table of
/// PostgreSQL is sized by `max_locks_per_transaction` and an advisory lock costs one entry: a lock per device would need
/// 2,000 entries for a batch of 2,000). Changing it while instances run would break the exclusion between them, so it is a
/// constant and not a setting.
pub const LOCK_STRIPES: i64 = 512;

/// Namespace of the advisory locks below (`FCRC`), the first of the two integers of the lock key, so they cannot meet
/// the single-key advisory locks other code takes.
const LOCK_NAMESPACE: i32 = 0x4643_5243;

/// Takes, for the rest of the transaction, an advisory lock on every stripe the devices fall in, in stripe order, and
/// returns how many it took.
///
/// **Why.** A reconcile batch reads a device's inputs, computes its state and writes it. Two batches that overlap on a
/// device (a job batch and a dirty batch, or two jobs) must not interleave those three steps: if the batch that read the
/// older inputs writes last, it undoes the newer result, and nothing queues another reconcile (the change that made it
/// stale was already consumed by the batch it overwrote). Ordering the writes by `pg_snapshot_xmin` does not hold when a
/// long transaction freezes that value; a lock does, because the second batch cannot *read* until the first has
/// committed, so it always reads inputs at least as new as the result it finds. Call it before [`inputs`], in the
/// transaction that will write.
///
/// **What it does not lock.** No `enrollments` row and nothing the device request path touches: a request never takes an
/// advisory lock and never waits for one, so a device is not held up by a batch.
///
/// **Deadlocks.** Stripes are taken in ascending order by every batch, so batches wait for each other in one direction
/// only; a batch takes these locks before any other lock of its own transaction, and the request path takes none of
/// them.
pub async fn lock_devices(conn: &mut PgConnection, ids: &[String]) -> Result<usize> {
    if ids.is_empty() {
        return Ok(0);
    }
    let rows = sqlx::query(
        "SELECT pg_advisory_xact_lock($1, s::int4) FROM (SELECT DISTINCT hashtextextended(id, 0) & ($3 - 1) AS s FROM unnest($2::text[]) AS id ORDER BY 1) x",
    )
    .bind(LOCK_NAMESPACE)
    .bind(ids)
    .bind(LOCK_STRIPES)
    .fetch_all(conn)
    .await?;
    Ok(rows.len())
}

/// Reads the inputs of these device channels in one statement. Ids that are not device channels are left out.
pub async fn inputs(conn: &mut PgConnection, ids: &[String]) -> Result<Inputs> {
    let rows = sqlx::query(
        "SELECT pg_snapshot_xmin(pg_current_snapshot())::text::bigint AS label, extract(epoch FROM now())::bigint AS now,
                e.id, e.kind, e.platform, e.os_version, e.model, e.supervised, e.serial_number, e.device_name,
                COALESCE(a.refs, '{}') AS refs, COALESCE(sc.refs, '{}') AS scoped, COALESCE(g.groups, '{}') AS groups,
                COALESCE(l.adams, '{}') AS licensed,
                s.token, s.manifest, s.items, s.applied, s.blueprints, s.epoch
         FROM enrollments e
         LEFT JOIN device_state s ON s.enrollment_id = e.id
         LEFT JOIN LATERAL (
             SELECT array_agg(DISTINCT v.adam_id) AS adams FROM vpp_assignments v
             WHERE v.serial_number = upper(e.serial_number) AND v.state = 'assigned' AND v.desired = 'assigned'
         ) l ON e.serial_number IS NOT NULL
         LEFT JOIN LATERAL (
             SELECT array_agg(m.group_id ORDER BY m.group_id) AS groups FROM group_members m WHERE m.enrollment_id = e.id
         ) g ON true
         LEFT JOIN LATERAL (
             SELECT array_agg(b.id || '@' || b.revision::text ORDER BY b.id) AS refs
             FROM blueprints b
             WHERE b.enabled AND b.id IN (
                 SELECT x.blueprint_id FROM assignments x WHERE x.target_kind = 'enrollment' AND x.target_id = e.id
                 UNION
                 SELECT x.blueprint_id FROM group_members m JOIN assignments x ON x.target_kind = 'group' AND x.target_id = m.group_id
                 WHERE m.enrollment_id = e.id)
         ) a ON true
         CROSS JOIN (
             SELECT array_agg(b.id || '@' || b.revision::text ORDER BY b.id) AS refs
             FROM blueprints b WHERE b.enabled AND b.scope IS NOT NULL
         ) sc
         WHERE e.id = ANY($1) AND e.parent_id IS NULL
         ORDER BY e.id",
    )
    .bind(ids)
    .fetch_all(conn)
    .await?;
    let label = rows.first().map(|r| r.try_get::<i64, _>("label")).transpose()?.unwrap_or(0);
    let now = rows.first().map(|r| r.try_get::<i64, _>("now")).transpose()?.unwrap_or(0);
    let refs_of = |r: &PgRow, col: &str| -> Result<Vec<(String, i64)>> {
        let refs: Vec<String> = r.try_get(col)?;
        Ok(refs.iter().filter_map(|x| x.rsplit_once('@').and_then(|(id, rev)| Some((id.to_owned(), rev.parse::<i64>().ok()?)))).collect())
    };
    let devices = rows
        .iter()
        .map(|r| {
            let kind: String = r.try_get("kind")?;
            let platform: Option<String> = r.try_get("platform")?;
            let licensed: Vec<String> = r.try_get("licensed")?;
            let token: Option<String> = r.try_get("token")?;
            Ok(DeviceInput {
                facts: DeviceFacts {
                    id: r.try_get("id")?,
                    kind: EnrollmentKind::parse(&kind).ok_or_else(|| StoreError::Corrupt(format!("enrollment kind {kind:?}")))?,
                    platform: platform.as_deref().and_then(fc_domain::platform::Platform::parse),
                    os_version: r.try_get("os_version")?,
                    model: r.try_get("model")?,
                    supervised: r.try_get("supervised")?,
                    serial_number: r.try_get("serial_number")?,
                    licensed: licensed.into_iter().collect(),
                },
                device_name: r.try_get::<Option<String>, _>("device_name")?.unwrap_or_default(),
                groups: r.try_get("groups")?,
                blueprints: refs_of(r, "refs")?,
                scoped: refs_of(r, "scoped")?,
                state: match token {
                    Some(token) => Some(StoredState { token, manifest: r.try_get("manifest")?, items: r.try_get("items")?, applied: r.try_get("applied")?, blueprints: r.try_get("blueprints")?, epoch: r.try_get("epoch")? }),
                    None => None,
                },
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Inputs { devices, label, now })
}

/// A device's new state, to be written.
#[derive(Debug, Clone, PartialEq)]
pub struct StateWrite {
    pub id: String,
    pub token: String,
    pub manifest: Value,
    pub items: Value,
    pub applied: Value,
    pub blueprints: Value,
}

/// Writes states in one statement, in id order, only where the stored label is not newer than `label` (the one
/// [`inputs`] returned). Returns the ids written (the others were left alone). `token_at` moves only when the token does.
///
/// The label is a safety net, not the ordering: it is the oldest running transaction id, which stays the same for every
/// batch while a long transaction is open, so equal labels (the `<=`) let the later writer win. Two batches that overlap
/// on a device are kept apart by [`lock_devices`], taken before [`inputs`] in the same transaction.
pub async fn write_states(conn: &mut PgConnection, rows: &[StateWrite], label: i64) -> Result<Vec<String>> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
    let tokens: Vec<&str> = rows.iter().map(|r| r.token.as_str()).collect();
    let manifests: Vec<&Value> = rows.iter().map(|r| &r.manifest).collect();
    let items: Vec<&Value> = rows.iter().map(|r| &r.items).collect();
    let applied: Vec<&Value> = rows.iter().map(|r| &r.applied).collect();
    let blueprints: Vec<&Value> = rows.iter().map(|r| &r.blueprints).collect();
    Ok(sqlx::query_scalar(
        "INSERT INTO device_state AS d (enrollment_id, token, manifest, items, applied, blueprints, epoch)
         SELECT t.id, t.token, t.manifest, t.items, t.applied, t.blueprints, $7
         FROM unnest($1::text[], $2::text[], $3::jsonb[], $4::jsonb[], $5::jsonb[], $6::jsonb[]) AS t(id, token, manifest, items, applied, blueprints)
         JOIN enrollments e ON e.id = t.id
         ORDER BY t.id
         ON CONFLICT (enrollment_id) DO UPDATE SET
             token_at = CASE WHEN d.token <> EXCLUDED.token THEN now() ELSE d.token_at END,
             token = EXCLUDED.token, manifest = EXCLUDED.manifest, items = EXCLUDED.items, applied = EXCLUDED.applied,
             blueprints = EXCLUDED.blueprints, epoch = EXCLUDED.epoch, updated_at = now()
         WHERE d.epoch <= EXCLUDED.epoch
         RETURNING d.enrollment_id",
    )
    .bind(ids)
    .bind(tokens)
    .bind(manifests)
    .bind(items)
    .bind(applied)
    .bind(blueprints)
    .bind(label)
    .fetch_all(conn)
    .await?)
}

/// A declaration body to store under its server token.
#[derive(Debug, Clone, PartialEq)]
pub struct BodyWrite {
    pub token: String,
    pub kind: String,
    pub ty: String,
    pub identifier: String,
    pub body: Value,
}

/// Stores bodies in one statement; one that is already there is left alone (its token is its content).
pub async fn put_bodies(conn: &mut PgConnection, bodies: &[BodyWrite]) -> Result<u64> {
    if bodies.is_empty() {
        return Ok(0);
    }
    let tokens: Vec<&str> = bodies.iter().map(|b| b.token.as_str()).collect();
    let kinds: Vec<&str> = bodies.iter().map(|b| b.kind.as_str()).collect();
    let tys: Vec<&str> = bodies.iter().map(|b| b.ty.as_str()).collect();
    let ids: Vec<&str> = bodies.iter().map(|b| b.identifier.as_str()).collect();
    let docs: Vec<&Value> = bodies.iter().map(|b| &b.body).collect();
    Ok(sqlx::query(
        "INSERT INTO declaration_bodies (token, kind, ty, identifier, body)
         SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::jsonb[]) ORDER BY 1 ON CONFLICT (token) DO NOTHING",
    )
    .bind(tokens)
    .bind(kinds)
    .bind(tys)
    .bind(ids)
    .bind(docs)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Deletes the bodies of blueprints that no longer exist, once they are older than `older` (by then every device has been
/// reconciled and none names them). Old versions of a blueprint that still exists are kept: one small row per change.
/// A bounded number at a time.
pub async fn prune_bodies(conn: &mut PgConnection, older: Duration, limit: i64) -> Result<u64> {
    Ok(sqlx::query(
        "DELETE FROM declaration_bodies WHERE token IN (
             SELECT b.token FROM declaration_bodies b
             WHERE b.created_at < now() - make_interval(secs => $1)
               AND b.identifier NOT IN ('fc.status', 'fc.status.act', 'fc.capabilities', 'fc.org')
               AND NOT EXISTS (SELECT 1 FROM blueprints bp WHERE starts_with(b.identifier, 'fc.' || bp.id || '.'))
             ORDER BY b.created_at LIMIT $2)",
    )
    .bind(secs(older))
    .bind(limit)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Queues commands for enrollments in one statement: the commands (stored once each), then one queue row per pair. A
/// pair whose `coalesce` is set is skipped when that enrollment already has a `DeclarativeManagement` command waiting (it
/// will read the current tokens when it gets to it). Queuing a command again adds nothing. Returns the enrollments a row
/// was added for.
pub async fn enqueue_many(conn: &mut PgConnection, commands: &[Command], pairs: &[(String, String, bool)]) -> Result<Vec<EnrollmentId>> {
    if pairs.is_empty() {
        return Ok(Vec::new());
    }
    let uuids: Vec<&str> = commands.iter().map(|c| c.uuid.as_str()).collect();
    let types: Vec<&str> = commands.iter().map(|c| c.request_type.as_str()).collect();
    let payloads: Vec<&[u8]> = commands.iter().map(|c| c.payload.as_slice()).collect();
    let correlations: Vec<&str> = commands.iter().map(|c| c.correlation_id.as_str()).collect();
    let ids: Vec<&str> = pairs.iter().map(|p| p.0.as_str()).collect();
    let cmd: Vec<&str> = pairs.iter().map(|p| p.1.as_str()).collect();
    let coalesce: Vec<bool> = pairs.iter().map(|p| p.2).collect();
    let queued: Vec<String> = sqlx::query_scalar(
        "WITH c AS (INSERT INTO commands (uuid, request_type, payload, correlation_id)
                    SELECT * FROM unnest($1::text[], $2::text[], $3::bytea[], $7::text[]) ORDER BY 1 ON CONFLICT DO NOTHING),
              want AS (SELECT DISTINCT t.id, t.uuid, t.merge_dm FROM unnest($4::text[], $5::text[], $6::bool[]) AS t(id, uuid, merge_dm)),
              ins AS (INSERT INTO command_queue (enrollment_id, command_uuid)
                      SELECT w.id, w.uuid FROM want w JOIN enrollments e ON e.id = w.id
                      WHERE NOT (w.merge_dm AND EXISTS (
                          SELECT 1 FROM command_queue q JOIN commands c2 ON c2.uuid = q.command_uuid
                          WHERE q.enrollment_id = w.id AND q.state IN ('queued', 'not_now') AND c2.request_type = 'DeclarativeManagement'))
                      ORDER BY w.id, w.uuid
                      ON CONFLICT DO NOTHING RETURNING enrollment_id)
         SELECT DISTINCT enrollment_id FROM ins ORDER BY 1",
    )
    .bind(uuids)
    .bind(types)
    .bind(payloads)
    .bind(ids)
    .bind(cmd)
    .bind(coalesce)
    .bind(correlations)
    .fetch_all(conn)
    .await?;
    Ok(queued.into_iter().map(EnrollmentId).collect())
}

// ---------------------------------------------------------------------------------------------------------------
// The device endpoints: one indexed statement each
// ---------------------------------------------------------------------------------------------------------------

/// `tokens`: the declarations token and when it last changed. `None`: the device has no state.
pub async fn tokens(conn: &mut PgConnection, id: &str) -> Result<Option<(String, OffsetDateTime)>> {
    let row = sqlx::query("SELECT token, token_at FROM device_state WHERE enrollment_id = $1").bind(id).fetch_optional(conn).await?;
    row.map(|r| Ok((r.try_get("token")?, r.try_get("token_at")?))).transpose()
}

/// `declaration-items`: the token and the manifest.
pub async fn manifest(conn: &mut PgConnection, id: &str) -> Result<Option<(String, Value)>> {
    let row = sqlx::query("SELECT token, manifest FROM device_state WHERE enrollment_id = $1").bind(id).fetch_optional(conn).await?;
    row.map(|r| Ok((r.try_get("token")?, r.try_get("manifest")?))).transpose()
}

/// `declaration/<kind>/<identifier>`: the body the device's manifest names for it.
pub async fn declaration(conn: &mut PgConnection, id: &str, kind: &str, identifier: &str) -> Result<Option<Value>> {
    Ok(sqlx::query_scalar(
        "SELECT b.body FROM device_state s
         CROSS JOIN LATERAL jsonb_array_elements(s.manifest) AS m
         JOIN declaration_bodies b ON b.token = m ->> 't'
         WHERE s.enrollment_id = $1 AND m ->> 'k' = $2 AND m ->> 'i' = $3",
    )
    .bind(id)
    .bind(kind)
    .bind(identifier)
    .fetch_optional(conn)
    .await?)
}

// ---------------------------------------------------------------------------------------------------------------
// Status reports
// ---------------------------------------------------------------------------------------------------------------

/// What a status report adds to a device's record.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StatusWrite {
    /// Declaration statuses by identifier (`fc_domain::ddm::DeclarationStatus` as JSON).
    pub declarations: serde_json::Map<String, Value>,
    /// A full report replaces the declarations; a partial one updates them.
    pub full: bool,
    /// Status items other than `management.declarations`, by name.
    pub items: serde_json::Map<String, Value>,
    pub errors: Value,
    pub os_version: Option<String>,
    pub model: Option<String>,
    pub serial_number: Option<String>,
    pub update_state: Option<String>,
}

/// Merges a report into the device's record in one statement.
pub async fn record_status(conn: &mut PgConnection, id: &str, w: &StatusWrite) -> Result<()> {
    sqlx::query(
        "INSERT INTO device_status AS d (enrollment_id, reports, declarations, items, errors, os_version, model, serial_number, update_state)
         VALUES ($1, 1, $2, $3, $4, $6, $7, $8, $9)
         ON CONFLICT (enrollment_id) DO UPDATE SET
             reported_at = now(), reports = d.reports + 1,
             declarations = CASE WHEN $5 THEN EXCLUDED.declarations ELSE d.declarations || EXCLUDED.declarations END,
             items = d.items || EXCLUDED.items,
             errors = CASE WHEN $5 THEN EXCLUDED.errors ELSE d.errors END,
             os_version = COALESCE(EXCLUDED.os_version, d.os_version), model = COALESCE(EXCLUDED.model, d.model),
             serial_number = COALESCE(EXCLUDED.serial_number, d.serial_number), update_state = COALESCE(EXCLUDED.update_state, d.update_state)",
    )
    .bind(id)
    .bind(Value::Object(w.declarations.clone()))
    .bind(Value::Object(w.items.clone()))
    .bind(&w.errors)
    .bind(w.full)
    .bind(&w.os_version)
    .bind(&w.model)
    .bind(&w.serial_number)
    .bind(&w.update_state)
    .execute(conn)
    .await?;
    Ok(())
}

/// Records the answer to a `ProfileList` command.
pub async fn record_profile_list(conn: &mut PgConnection, id: &str, identifiers: &[String]) -> Result<()> {
    sqlx::query(
        "INSERT INTO device_status (enrollment_id, installed_profiles, installed_at) VALUES ($1, $2, now())
         ON CONFLICT (enrollment_id) DO UPDATE SET installed_profiles = EXCLUDED.installed_profiles, installed_at = now()",
    )
    .bind(id)
    .bind(serde_json::json!(identifiers))
    .execute(conn)
    .await?;
    Ok(())
}

/// The `applied` record of a device, locked, so an answer to a classic command is applied to the latest.
pub async fn applied_for_update(conn: &mut PgConnection, id: &str) -> Result<Option<Value>> {
    Ok(sqlx::query_scalar("SELECT applied FROM device_state WHERE enrollment_id = $1 FOR UPDATE").bind(id).fetch_optional(conn).await?)
}

pub async fn set_applied(conn: &mut PgConnection, id: &str, applied: &Value) -> Result<()> {
    sqlx::query("UPDATE device_state SET applied = $2, updated_at = now() WHERE enrollment_id = $1").bind(id).bind(applied).execute(conn).await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Reads for the management API and the roll-up
// ---------------------------------------------------------------------------------------------------------------

/// A device's desired state and what it reported.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceRecord {
    pub id: String,
    pub state: Option<StoredState>,
    pub token_at: Option<OffsetDateTime>,
    pub declarations: Value,
    pub items: Value,
    pub errors: Value,
    pub reported_at: Option<OffsetDateTime>,
    pub installed_profiles: Option<Value>,
    pub os_version: Option<String>,
    pub update_state: Option<String>,
}

fn record(r: &PgRow) -> Result<DeviceRecord> {
    let token: Option<String> = r.try_get("token")?;
    Ok(DeviceRecord {
        id: r.try_get("id")?,
        state: match token {
            Some(token) => Some(StoredState { token, manifest: r.try_get("manifest")?, items: r.try_get("s_items")?, applied: r.try_get("applied")?, blueprints: r.try_get("blueprints")?, epoch: r.try_get("epoch")? }),
            None => None,
        },
        token_at: r.try_get("token_at")?,
        declarations: r.try_get::<Option<Value>, _>("declarations")?.unwrap_or(Value::Null),
        items: r.try_get::<Option<Value>, _>("items")?.unwrap_or(Value::Null),
        errors: r.try_get::<Option<Value>, _>("errors")?.unwrap_or(Value::Null),
        reported_at: r.try_get("reported_at")?,
        installed_profiles: r.try_get("installed_profiles")?,
        os_version: r.try_get("os_version")?,
        update_state: r.try_get("update_state")?,
    })
}

const RECORD_SELECT: &str = "SELECT e.id, s.token, s.token_at, s.manifest, s.items AS s_items, s.applied, s.blueprints, s.epoch,
        st.declarations, st.items, st.errors, st.reported_at, st.installed_profiles, st.os_version, st.update_state
     FROM enrollments e LEFT JOIN device_state s ON s.enrollment_id = e.id LEFT JOIN device_status st ON st.enrollment_id = e.id";

pub async fn device_record(conn: &mut PgConnection, id: &str) -> Result<Option<DeviceRecord>> {
    let row = sqlx::query(&format!("{RECORD_SELECT} WHERE e.id = $1")).bind(id).fetch_optional(conn).await?;
    row.as_ref().map(record).transpose()
}

/// The devices that have state, after `after` in id order: what the roll-up walks.
pub async fn rollup_slice(conn: &mut PgConnection, after: &str, limit: i64) -> Result<Vec<DeviceRecord>> {
    let rows = sqlx::query(
        "SELECT s.enrollment_id AS id, s.token, s.token_at, s.manifest, s.items AS s_items, s.applied, s.blueprints, s.epoch,
                st.declarations, st.items, st.errors, st.reported_at, st.installed_profiles, st.os_version, st.update_state
         FROM device_state s LEFT JOIN device_status st ON st.enrollment_id = s.enrollment_id
         WHERE s.enrollment_id > $1 ORDER BY s.enrollment_id LIMIT $2",
    )
    .bind(after)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(record).collect()
}

/// The roll-up's bookkeeping row.
#[derive(Debug, Clone, PartialEq)]
pub struct RollupRow {
    pub as_of: Option<OffsetDateTime>,
    pub scanned: i64,
    pub duration_ms: i64,
    pub run_started_at: Option<OffsetDateTime>,
    pub run_cursor: String,
    pub run_scanned: i64,
    pub run_counts: Value,
    pub requested_at: Option<OffsetDateTime>,
}

pub async fn rollup_state(conn: &mut PgConnection) -> Result<RollupRow> {
    let r = sqlx::query("SELECT as_of, scanned, duration_ms, run_started_at, run_cursor, run_scanned, run_counts, requested_at FROM compliance_rollup WHERE id = 1").fetch_one(conn).await?;
    Ok(RollupRow {
        as_of: r.try_get("as_of")?,
        scanned: r.try_get("scanned")?,
        duration_ms: r.try_get("duration_ms")?,
        run_started_at: r.try_get("run_started_at")?,
        run_cursor: r.try_get("run_cursor")?,
        run_scanned: r.try_get("run_scanned")?,
        run_counts: r.try_get("run_counts")?,
        requested_at: r.try_get("requested_at")?,
    })
}

/// Asks for a roll-up now (the next round starts one).
pub async fn rollup_request(conn: &mut PgConnection) -> Result<()> {
    sqlx::query("UPDATE compliance_rollup SET requested_at = now() WHERE id = 1").execute(conn).await?;
    Ok(())
}

/// Starts a roll-up run (forgetting a half-finished one older than the caller decided to keep).
pub async fn rollup_begin(conn: &mut PgConnection) -> Result<()> {
    sqlx::query("UPDATE compliance_rollup SET run_started_at = now(), run_cursor = '', run_scanned = 0, run_counts = '{}' WHERE id = 1").execute(conn).await?;
    Ok(())
}

/// Records where the run got to, with the counts so far.
pub async fn rollup_progress(conn: &mut PgConnection, cursor: &str, scanned: i64, counts: &Value) -> Result<()> {
    sqlx::query("UPDATE compliance_rollup SET run_cursor = $1, run_scanned = $2, run_counts = $3 WHERE id = 1").bind(cursor).bind(scanned).bind(counts).execute(conn).await?;
    Ok(())
}

/// Ends the run: the counts become the answer, in one transaction with the caller's other statements.
pub async fn rollup_finish(conn: &mut PgConnection, counts: &[(String, String, i64)], scanned: i64, duration_ms: i64) -> Result<()> {
    sqlx::query("DELETE FROM compliance_counts").execute(&mut *conn).await?;
    if !counts.is_empty() {
        let bp: Vec<&str> = counts.iter().map(|c| c.0.as_str()).collect();
        let st: Vec<&str> = counts.iter().map(|c| c.1.as_str()).collect();
        let n: Vec<i64> = counts.iter().map(|c| c.2).collect();
        sqlx::query("INSERT INTO compliance_counts (blueprint_id, state, n) SELECT * FROM unnest($1::text[], $2::text[], $3::bigint[])").bind(bp).bind(st).bind(n).execute(&mut *conn).await?;
    }
    sqlx::query(
        "UPDATE compliance_rollup SET as_of = now(), scanned = $1, duration_ms = $2, run_started_at = NULL, run_cursor = '', run_scanned = 0,
                run_counts = '{}', requested_at = NULL WHERE id = 1",
    )
    .bind(scanned)
    .bind(duration_ms)
    .execute(conn)
    .await?;
    Ok(())
}

/// The counts of every blueprint, or of one.
pub async fn compliance_counts(conn: &mut PgConnection, blueprint: Option<&str>) -> Result<Vec<(String, String, i64)>> {
    let rows = sqlx::query("SELECT blueprint_id, state, n FROM compliance_counts WHERE $1::text IS NULL OR blueprint_id = $1 ORDER BY blueprint_id, state").bind(blueprint).fetch_all(conn).await?;
    rows.iter().map(|r| Ok((r.try_get("blueprint_id")?, r.try_get("state")?, r.try_get("n")?))).collect()
}

/// How many device channels have state, and how many of them have a blueprint (from the roll-up's inputs, an estimate
/// the planner keeps; exact only to the planner's statistics).
pub async fn state_estimate(conn: &mut PgConnection) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT COALESCE(reltuples, 0)::bigint FROM pg_class WHERE oid = 'device_state'::regclass").fetch_one(conn).await?)
}

// ---------------------------------------------------------------------------------------------------------------
// One blueprint item on one device: the application listings
// ---------------------------------------------------------------------------------------------------------------

/// One row of a blueprint application listing: an item as it stands on one device.
#[derive(Debug, Clone, PartialEq)]
pub struct ApplicationRow {
    pub device: String,
    pub blueprint: String,
    pub item: String,
    pub kind: String,
    pub identifier: String,
    pub delivery: String,
    pub state: String,
    pub note: String,
    pub error: String,
    pub attempts: i32,
    pub updated_at: OffsetDateTime,
    pub device_name: String,
    pub serial: String,
}

/// The CTE every listing reads: one row per item of one device's stored state, with the state the item's application is
/// in (the classic `applied` record for a profile, command or app; what was decided for a declaration) and the key that
/// record is stored under.
const APPLICATION_ROWS: &str = "
    SELECT s.enrollment_id AS device, e.device_name, e.serial_number,
           i->>'b' AS blueprint, i->>'i' AS item, i->>'k' AS kind,
           COALESCE(i->>'d', '') AS decl, COALESCE(i->>'n', '') AS note, i->>'s' AS outcome,
           s.applied, s.updated_at, COALESCE(st.declarations, '{}') AS declarations,
           CASE i->>'k'
               WHEN 'profile' THEN COALESCE(i->>'d', '')
               WHEN 'command' THEN 'c:' || (i->>'b') || '/' || (i->>'i')
               WHEN 'app' THEN 'a:' || (i->>'b') || '/' || (i->>'i')
               ELSE '' END AS applied_key
    FROM device_state s
    JOIN enrollments e ON e.id = s.enrollment_id AND e.parent_id IS NULL
    LEFT JOIN device_status st ON st.enrollment_id = s.enrollment_id
    CROSS JOIN LATERAL jsonb_array_elements(s.items) i";

/// The state and the rest of a listing row, from the CTE above.
const APPLICATION_SELECT: &str = "
    SELECT device, device_name, serial_number, blueprint, item, kind,
           CASE WHEN kind = 'profile' AND starts_with(decl, 'p:') THEN substr(decl, 3) ELSE '' END AS identifier,
           CASE WHEN kind IN ('declaration', 'asset') THEN 'declarative' WHEN kind = 'profile' THEN 'profile' ELSE '' END AS delivery,
           CASE WHEN outcome = 'not_applicable' THEN 'not_applicable'
                WHEN kind IN ('declaration', 'asset') AND declarations->decl->>'v' = 'invalid' THEN 'failed'
                WHEN applied_key <> '' AND applied->applied_key->>'s' = 'failed' THEN 'failed'
                WHEN applied_key <> '' AND applied->applied_key->>'s' = 'applied' THEN 'applied'
                WHEN applied_key <> '' AND applied->applied_key->>'s' = 'removing' THEN 'removing'
                WHEN applied_key <> '' AND applied->applied_key->>'s' = 'pending' THEN 'pending'
                WHEN outcome = 'satisfied' THEN 'applied'
                ELSE 'pending' END AS state,
           note, COALESCE(applied->applied_key->>'e', '') AS error,
           COALESCE((applied->applied_key->>'n')::int, 0) AS attempts,
           updated_at
    FROM rows";

fn application_row(r: &PgRow) -> Result<ApplicationRow> {
    Ok(ApplicationRow {
        device: r.try_get("device")?,
        blueprint: r.try_get("blueprint")?,
        item: r.try_get("item")?,
        kind: r.try_get("kind")?,
        identifier: r.try_get("identifier")?,
        delivery: r.try_get("delivery")?,
        state: r.try_get("state")?,
        note: r.try_get("note")?,
        error: r.try_get("error")?,
        attempts: r.try_get("attempts")?,
        updated_at: r.try_get("updated_at")?,
        device_name: r.try_get("device_name").unwrap_or_default(),
        serial: r.try_get("serial_number").unwrap_or_default(),
    })
}

fn text_filter() -> &'static str {
    "(strpos(lower(device), $3) > 0 OR strpos(lower(item), $3) > 0 OR strpos(lower(identifier), $3) > 0
      OR strpos(lower(error), $3) > 0 OR strpos(lower(note), $3) > 0)"
}

/// One blueprint's items on every device, ordered by device and item, after `(device, item)` for keyset paging.
pub async fn applications_of_blueprint(conn: &mut PgConnection, blueprint: &str, state: Option<&str>, q: Option<&str>, after: Option<(&str, &str)>, limit: i64) -> Result<Vec<ApplicationRow>> {
    let (ad, ai) = after.map_or((None, None), |(d, i)| (Some(d), Some(i)));
    let sql = format!(
        "WITH rows AS ({APPLICATION_ROWS} WHERE i->>'b' = $1), selected AS ({APPLICATION_SELECT})
         SELECT * FROM selected
         WHERE ($2::text IS NULL OR state = $2) AND ($3::text IS NULL OR {filter})
           AND ($4::text IS NULL OR (device, item) > ($4, $5))
         ORDER BY device, item LIMIT $6",
        filter = text_filter()
    );
    let rows = sqlx::query(&sql)
        .bind(blueprint)
        .bind(state)
        .bind(q.map(str::to_lowercase))
        .bind(ad)
        .bind(ai)
        .bind(limit)
        .fetch_all(conn)
        .await?;
    rows.iter().map(application_row).collect()
}

/// The items of every blueprint (or one) in one state, ordered by blueprint, device and item, after `(blueprint, device,
/// item)` for keyset paging.
pub async fn applications_across(conn: &mut PgConnection, state: &str, blueprint: Option<&str>, q: Option<&str>, after: Option<(&str, &str, &str)>, limit: i64) -> Result<Vec<ApplicationRow>> {
    let (ab, ad, ai) = after.map_or((None, None, None), |(b, d, i)| (Some(b), Some(d), Some(i)));
    let sql = format!(
        "WITH rows AS ({APPLICATION_ROWS}), selected AS ({APPLICATION_SELECT})
         SELECT * FROM selected
         WHERE state = $1 AND ($2::text IS NULL OR blueprint = $2) AND ($3::text IS NULL OR {filter})
           AND ($4::text IS NULL OR (blueprint, device, item) > ($4, $5, $6))
         ORDER BY blueprint, device, item LIMIT $7",
        filter = text_filter()
    );
    let rows = sqlx::query(&sql)
        .bind(state)
        .bind(blueprint)
        .bind(q.map(str::to_lowercase))
        .bind(ab)
        .bind(ad)
        .bind(ai)
        .bind(limit)
        .fetch_all(conn)
        .await?;
    rows.iter().map(application_row).collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Declarative management: coverage and one device's state
// ---------------------------------------------------------------------------------------------------------------

/// How many applications are in each state, by item kind and how it is delivered.
pub async fn applications_by_delivery(conn: &mut PgConnection) -> Result<Vec<(String, String, String, i64)>> {
    let sql = format!(
        "WITH rows AS ({APPLICATION_ROWS}), selected AS ({APPLICATION_SELECT})
         SELECT kind, delivery, state, count(*)::bigint AS n FROM selected GROUP BY kind, delivery, state ORDER BY kind, delivery, state"
    );
    let rows = sqlx::query(&sql).fetch_all(conn).await?;
    rows.iter().map(|r| Ok((r.try_get("kind")?, r.try_get("delivery")?, r.try_get("state")?, r.try_get("n")?))).collect()
}

/// What the declarative state of one device holds: its manifest, its token, and the latest report.
#[derive(Debug, Clone, PartialEq)]
pub struct DdmDeviceRow {
    pub token: String,
    pub token_at: OffsetDateTime,
    pub manifest: Value,
    pub declarations: Value,
    pub status_items: Value,
    pub reported_at: Option<OffsetDateTime>,
    /// When a `DeclarativeManagement` command was last handed to the device, if any.
    pub notified_at: Option<OffsetDateTime>,
}

pub async fn ddm_device(conn: &mut PgConnection, id: &str) -> Result<Option<DdmDeviceRow>> {
    let row = sqlx::query(
        "SELECT s.token, s.token_at, s.manifest, COALESCE(st.declarations, '{}') AS declarations,
                COALESCE(st.items, '{}') AS status_items, st.reported_at,
                (SELECT max(COALESCE(q.sent_at, q.queued_at)) FROM command_queue q JOIN commands c ON c.uuid = q.command_uuid
                 WHERE q.enrollment_id = s.enrollment_id AND c.request_type = 'DeclarativeManagement') AS notified_at
         FROM device_state s LEFT JOIN device_status st ON st.enrollment_id = s.enrollment_id
         WHERE s.enrollment_id = $1",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?;
    row.as_ref()
        .map(|r| {
            Ok(DdmDeviceRow {
                token: r.try_get("token")?,
                token_at: r.try_get("token_at")?,
                manifest: r.try_get("manifest")?,
                declarations: r.try_get("declarations")?,
                status_items: r.try_get("status_items")?,
                reported_at: r.try_get("reported_at")?,
                notified_at: r.try_get("notified_at")?,
            })
        })
        .transpose()
}

/// Unanswered commands per enrollment, in one statement over the pending rows' own index.
pub async fn pending_counts(conn: &mut PgConnection) -> Result<Vec<(String, i64)>> {
    let rows = sqlx::query("SELECT enrollment_id, count(*)::bigint AS n FROM command_queue WHERE state = 'queued' GROUP BY enrollment_id ORDER BY enrollment_id").fetch_all(conn).await?;
    rows.iter().map(|r| Ok((r.try_get("enrollment_id")?, r.try_get("n")?))).collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Who a blueprint reaches: the devices a scope rule or an assignment is judged against
// ---------------------------------------------------------------------------------------------------------------

/// One active device channel as a scope rule sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopeDevice {
    pub id: String,
    pub serial: String,
    pub name: String,
    pub platform: Option<String>,
    pub model: Option<String>,
    pub os_version: Option<String>,
    pub kind: String,
    pub groups: Vec<String>,
}

/// Every active device channel with what a rule tests, in id order. A preview reads this once; it is a management call,
/// not a device request.
pub async fn scope_devices(conn: &mut PgConnection) -> Result<Vec<ScopeDevice>> {
    let rows = sqlx::query(
        "SELECT e.id, COALESCE(e.serial_number, '') AS serial_number, COALESCE(e.device_name, '') AS device_name,
                e.platform, e.model, e.os_version, e.kind, COALESCE(g.groups, '{}') AS groups
         FROM enrollments e
         LEFT JOIN LATERAL (SELECT array_agg(m.group_id ORDER BY m.group_id) AS groups FROM group_members m WHERE m.enrollment_id = e.id) g ON true
         WHERE e.parent_id IS NULL AND e.enabled
         ORDER BY e.id",
    )
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(ScopeDevice {
                id: r.try_get("id")?,
                serial: r.try_get("serial_number")?,
                name: r.try_get("device_name")?,
                platform: r.try_get("platform")?,
                model: r.try_get("model")?,
                os_version: r.try_get("os_version")?,
                kind: r.try_get("kind")?,
                groups: r.try_get("groups")?,
            })
        })
        .collect()
}
