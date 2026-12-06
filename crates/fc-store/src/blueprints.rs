//! Blueprints, their revisions and their assignments.

use crate::error::conflict_if_unique;
use crate::{Result, StoreError};
use fc_domain::blueprint::{Blueprint, Item, Ring};
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;

/// A blueprint with what the database keeps about it.
#[derive(Debug, Clone, PartialEq)]
pub struct BlueprintRow {
    pub blueprint: Blueprint,
    pub created_at: OffsetDateTime,
    pub created_by: String,
    pub updated_at: OffsetDateTime,
    pub updated_by: String,
}

const COLUMNS: &str = "id, name, description, enabled, priority, revision, items, status_items, keep_on_leave, scope, rings, \
     extract(epoch FROM rollout_at)::bigint AS rollout_at, created_at, created_by, updated_at, updated_by";

fn from_row(r: &PgRow) -> Result<BlueprintRow> {
    let items: Value = r.try_get("items")?;
    let status: Value = r.try_get("status_items")?;
    let scope: Option<Value> = r.try_get("scope")?;
    let rings: Value = r.try_get("rings")?;
    let bad = |what: &str, e: serde_json::Error| StoreError::Corrupt(format!("blueprint {what}: {e}"));
    Ok(BlueprintRow {
        blueprint: Blueprint {
            id: r.try_get("id")?,
            name: r.try_get("name")?,
            description: r.try_get("description")?,
            enabled: r.try_get("enabled")?,
            priority: r.try_get("priority")?,
            revision: r.try_get("revision")?,
            items: serde_json::from_value::<Vec<Item>>(items).map_err(|e| bad("items", e))?,
            status_items: serde_json::from_value(status).map_err(|e| bad("status_items", e))?,
            keep_on_leave: r.try_get("keep_on_leave")?,
            rollout_at: r.try_get("rollout_at")?,
            scope,
            rings: serde_json::from_value::<Vec<Ring>>(rings).map_err(|e| bad("rings", e))?,
        },
        created_at: r.try_get("created_at")?,
        created_by: r.try_get("created_by")?,
        updated_at: r.try_get("updated_at")?,
        updated_by: r.try_get("updated_by")?,
    })
}

pub async fn create(conn: &mut PgConnection, b: &Blueprint, actor: &str) -> Result<BlueprintRow> {
    // A blueprint deleted and created again under its old id continues its history, so a revision number is never
    // handed out twice for one id.
    let row = sqlx::query(&format!(
        "INSERT INTO blueprints (id, name, description, enabled, priority, items, status_items, keep_on_leave, scope, rings, revision, created_by, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                 COALESCE((SELECT max(revision) FROM blueprint_revisions WHERE blueprint_id = $1), 0) + 1, $11, $11)
         RETURNING {COLUMNS}"
    ))
    .bind(&b.id)
    .bind(&b.name)
    .bind(&b.description)
    .bind(b.enabled)
    .bind(b.priority)
    .bind(serde_json::to_value(&b.items).unwrap_or_default())
    .bind(serde_json::to_value(&b.status_items).unwrap_or_default())
    .bind(b.keep_on_leave)
    .bind(b.scope.as_ref().map(|s| serde_json::to_value(s).unwrap_or_default()))
    .bind(serde_json::to_value(&b.rings).unwrap_or_default())
    .bind(actor)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| conflict_if_unique(e, || format!("a blueprint with the id {:?} already exists", b.id)))?;
    let out = from_row(&row)?;
    record_revision(conn, &out.blueprint, actor).await?;
    Ok(out)
}

/// Replaces the blueprint's definition and raises its revision. `rollout_at` moves only when the items changed. With
/// `expect_revision` the update is refused (`Conflict`) when someone changed the blueprint since the caller read it.
/// `Ok(None)`: no such blueprint.
pub async fn update(conn: &mut PgConnection, b: &Blueprint, expect_revision: Option<i64>, actor: &str) -> Result<Option<BlueprintRow>> {
    let items = serde_json::to_value(&b.items).unwrap_or_default();
    let row = sqlx::query(&format!(
        "UPDATE blueprints SET name = $2, description = $3, enabled = $4, priority = $5, status_items = $7, keep_on_leave = $8,
                rollout_at = CASE WHEN items IS DISTINCT FROM $6::jsonb THEN now() ELSE rollout_at END,
                items = $6, scope = $11, rings = $12, revision = revision + 1, updated_at = now(), updated_by = $9
         WHERE id = $1 AND ($10::bigint IS NULL OR revision = $10) RETURNING {COLUMNS}"
    ))
    .bind(&b.id)
    .bind(&b.name)
    .bind(&b.description)
    .bind(b.enabled)
    .bind(b.priority)
    .bind(&items)
    .bind(serde_json::to_value(&b.status_items).unwrap_or_default())
    .bind(b.keep_on_leave)
    .bind(actor)
    .bind(expect_revision)
    .bind(b.scope.as_ref().map(|s| serde_json::to_value(s).unwrap_or_default()))
    .bind(serde_json::to_value(&b.rings).unwrap_or_default())
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| conflict_if_unique(e, || format!("a blueprint named {:?} already exists", b.name)))?;
    match row {
        Some(r) => {
            let out = from_row(&r)?;
            record_revision(conn, &out.blueprint, actor).await?;
            Ok(Some(out))
        }
        None if expect_revision.is_some() => {
            let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM blueprints WHERE id = $1)").bind(&b.id).fetch_one(conn).await?;
            if exists {
                Err(StoreError::Conflict("the blueprint was changed by someone else since it was read: read it again and repeat the change".into()))
            } else {
                Ok(None)
            }
        }
        None => Ok(None),
    }
}

/// Keeps the document as it was saved, for the history and for rolling one back. A revision number is written once.
async fn record_revision(conn: &mut PgConnection, b: &Blueprint, actor: &str) -> Result<()> {
    let doc = serde_json::to_value(b).unwrap_or_default();
    sqlx::query("INSERT INTO blueprint_revisions (blueprint_id, revision, doc, created_by) VALUES ($1, $2, $3, $4) ON CONFLICT (blueprint_id, revision) DO NOTHING")
        .bind(&b.id)
        .bind(b.revision)
        .bind(doc)
        .bind(actor)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn get(conn: &mut PgConnection, id: &str) -> Result<Option<BlueprintRow>> {
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM blueprints WHERE id = $1")).bind(id).fetch_optional(conn).await?;
    row.as_ref().map(from_row).transpose()
}

/// The definitions of these blueprints (those that exist), in id order.
pub async fn get_many(conn: &mut PgConnection, ids: &[String]) -> Result<Vec<BlueprintRow>> {
    let rows = sqlx::query(&format!("SELECT {COLUMNS} FROM blueprints WHERE id = ANY($1) ORDER BY id")).bind(ids).fetch_all(conn).await?;
    rows.iter().map(from_row).collect()
}

/// Locks the row until the end of the transaction, so concurrent changes of one blueprint are serialized.
pub async fn get_for_update(conn: &mut PgConnection, id: &str) -> Result<Option<BlueprintRow>> {
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM blueprints WHERE id = $1 FOR UPDATE")).bind(id).fetch_optional(conn).await?;
    row.as_ref().map(from_row).transpose()
}

/// Keyset paging by id.
pub async fn list(conn: &mut PgConnection, limit: i64, after: Option<&str>) -> Result<Vec<BlueprintRow>> {
    let rows = sqlx::query(&format!("SELECT {COLUMNS} FROM blueprints WHERE ($2::text IS NULL OR id > $2) ORDER BY id LIMIT $1"))
        .bind(limit)
        .bind(after)
        .fetch_all(conn)
        .await?;
    rows.iter().map(from_row).collect()
}

/// Every enabled blueprint, in id order (for a preview or a coverage report).
pub async fn list_enabled(conn: &mut PgConnection) -> Result<Vec<BlueprintRow>> {
    let rows = sqlx::query(&format!("SELECT {COLUMNS} FROM blueprints WHERE enabled ORDER BY id")).fetch_all(conn).await?;
    rows.iter().map(from_row).collect()
}

/// Deletes the blueprint and (by cascade) its assignments. Returns whether it existed. Its revisions stay: the history
/// outlives the blueprint.
pub async fn delete(conn: &mut PgConnection, id: &str) -> Result<bool> {
    Ok(sqlx::query("DELETE FROM blueprints WHERE id = $1").bind(id).execute(conn).await?.rows_affected() > 0)
}

/// One saved revision, as the history lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct RevisionRow {
    pub revision: i64,
    pub created_at: OffsetDateTime,
    pub created_by: String,
    pub items: usize,
}

/// The saved revisions, newest first.
pub async fn list_revisions(conn: &mut PgConnection, id: &str, limit: i64) -> Result<Vec<RevisionRow>> {    let rows = sqlx::query(
        "SELECT revision, created_at, created_by, jsonb_array_length(doc -> 'items') AS items
         FROM blueprint_revisions WHERE blueprint_id = $1 ORDER BY revision DESC LIMIT $2",
    )
    .bind(id)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| Ok(RevisionRow { revision: r.try_get("revision")?, created_at: r.try_get("created_at")?, created_by: r.try_get("created_by")?, items: usize::try_from(r.try_get::<i32, _>("items")?).unwrap_or(0) }))
        .collect()
}

/// One saved revision's whole document, with who saved it and when.
#[derive(Debug, Clone, PartialEq)]
pub struct RevisionDoc {
    pub blueprint: Blueprint,
    pub created_at: OffsetDateTime,
    pub created_by: String,
}

/// One saved revision's whole document. Works after the blueprint was deleted.
pub async fn get_revision(conn: &mut PgConnection, id: &str, revision: i64) -> Result<Option<RevisionDoc>> {
    let row = sqlx::query("SELECT doc, created_at, created_by FROM blueprint_revisions WHERE blueprint_id = $1 AND revision = $2")
        .bind(id)
        .bind(revision)
        .fetch_optional(conn)
        .await?;
    match row {
        Some(r) => {
            let doc: Value = r.try_get("doc")?;
            let blueprint = serde_json::from_value(doc).map_err(|e| StoreError::Corrupt(format!("blueprint revision {id}@{revision}: {e}")))?;
            Ok(Some(RevisionDoc { blueprint, created_at: r.try_get("created_at")?, created_by: r.try_get("created_by")? }))
        }
        None => Ok(None),
    }
}

/// Records when the next ring becomes due, or `NULL` when every ring is already due. The database's clock decides, because
/// `rollout_at` was written with it; one statement, whatever the number of rings.
pub async fn schedule_next_ring(conn: &mut PgConnection, id: &str) -> Result<()> {
    sqlx::query(
        "UPDATE blueprints b SET ring_due_at = (
             SELECT min(b.rollout_at + make_interval(secs => (r->>'after_seconds')::double precision))
             FROM jsonb_array_elements(b.rings) r
             WHERE b.rollout_at + make_interval(secs => (r->>'after_seconds')::double precision) > now())
         WHERE b.id = $1",
    )
    .bind(id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Records when the next ring becomes due, or `None` when every ring is already due. One row, one statement.
pub async fn set_ring_due(conn: &mut PgConnection, id: &str, at: Option<i64>) -> Result<()> {
    sqlx::query("UPDATE blueprints SET ring_due_at = CASE WHEN $2::bigint IS NULL THEN NULL ELSE to_timestamp($2::double precision) END WHERE id = $1")
        .bind(id)
        .bind(at)
        .execute(conn)
        .await?;
    Ok(())
}

/// Claims up to `limit` blueprints whose next ring is due, clearing the marker so no instance fires it twice. Each row
/// comes with the database's clock, which the next boundary is counted from. The caller looks at every device again and
/// records the next boundary.
pub async fn due_rings(conn: &mut PgConnection, limit: i64) -> Result<Vec<(String, i64)>> {
    let rows = sqlx::query(
        "WITH d AS (SELECT id FROM blueprints WHERE ring_due_at IS NOT NULL AND ring_due_at <= now()
                    ORDER BY ring_due_at LIMIT $1 FOR UPDATE SKIP LOCKED),
              n AS (SELECT extract(epoch FROM now())::bigint AS now)
         UPDATE blueprints b SET ring_due_at = NULL FROM d, n WHERE b.id = d.id RETURNING b.id, n.now",
    )
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(|r| Ok((r.try_get("id")?, r.try_get("now")?))).collect()
}

/// An assignment of a blueprint to a group or to one enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    pub blueprint_id: String,
    pub target_kind: String,
    pub target_id: String,
    pub created_at: OffsetDateTime,
    pub created_by: String,
}

/// Assigns in one statement; returns the targets that were new.
pub async fn assign(conn: &mut PgConnection, blueprint: &str, kind: &str, targets: &[String], actor: &str) -> Result<Vec<String>> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    Ok(sqlx::query_scalar(
        "WITH i AS (INSERT INTO assignments (blueprint_id, target_kind, target_id, created_by)
                    SELECT $1, $2, t, $4 FROM (SELECT DISTINCT t FROM unnest($3::text[]) AS t ORDER BY t) x
                    ON CONFLICT DO NOTHING RETURNING target_id)
         SELECT target_id FROM i ORDER BY 1",
    )
    .bind(blueprint)
    .bind(kind)
    .bind(targets)
    .bind(actor)
    .fetch_all(conn)
    .await?)
}

/// Takes the assignments away in one statement; returns the targets that had one.
pub async fn unassign(conn: &mut PgConnection, blueprint: &str, kind: &str, targets: &[String]) -> Result<Vec<String>> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    Ok(sqlx::query_scalar(
        "WITH d AS (DELETE FROM assignments WHERE blueprint_id = $1 AND target_kind = $2 AND target_id = ANY($3) RETURNING target_id)
         SELECT target_id FROM d ORDER BY 1",
    )
    .bind(blueprint)
    .bind(kind)
    .bind(targets)
    .fetch_all(conn)
    .await?)
}

/// Keyset paging over a blueprint's assignments, by (kind, target).
pub async fn list_assignments(conn: &mut PgConnection, blueprint: &str, after: Option<(&str, &str)>, limit: i64) -> Result<Vec<Assignment>> {
    let (ak, at) = after.map_or((None, None), |(k, t)| (Some(k), Some(t)));
    let rows = sqlx::query(
        "SELECT blueprint_id, target_kind, target_id, created_at, created_by FROM assignments
         WHERE blueprint_id = $1 AND ($2::text IS NULL OR (target_kind, target_id) > ($2, $3))
         ORDER BY target_kind, target_id LIMIT $4",
    )
    .bind(blueprint)
    .bind(ak)
    .bind(at)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| Ok(Assignment { blueprint_id: r.try_get("blueprint_id")?, target_kind: r.try_get("target_kind")?, target_id: r.try_get("target_id")?, created_at: r.try_get("created_at")?, created_by: r.try_get("created_by")? }))
        .collect()
}

/// The groups a blueprint is assigned to.
pub async fn assigned_groups(conn: &mut PgConnection, blueprint: &str) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar("SELECT target_id FROM assignments WHERE blueprint_id = $1 AND target_kind = 'group' ORDER BY target_id").bind(blueprint).fetch_all(conn).await?)
}

/// The blueprints assigned to a group.
pub async fn assigned_to_group(conn: &mut PgConnection, group: &str) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar("SELECT blueprint_id FROM assignments WHERE target_kind = 'group' AND target_id = $1 ORDER BY blueprint_id").bind(group).fetch_all(conn).await?)
}

/// The groups and enrollments a blueprint is assigned to, in one statement.
pub async fn assignment_targets(conn: &mut PgConnection, blueprint: &str) -> Result<(Vec<String>, Vec<String>)> {
    let rows = sqlx::query("SELECT target_kind, target_id FROM assignments WHERE blueprint_id = $1 ORDER BY target_kind, target_id").bind(blueprint).fetch_all(conn).await?;
    let mut groups = Vec::new();
    let mut enrollments = Vec::new();
    for r in &rows {
        let kind: String = r.try_get("target_kind")?;
        let id: String = r.try_get("target_id")?;
        match kind.as_str() {
            "group" => groups.push(id),
            "enrollment" => enrollments.push(id),
            other => return Err(StoreError::Corrupt(format!("assignment target kind {other:?}"))),
        }
    }
    Ok((groups, enrollments))
}

/// How many enrollments a set of targets reaches, at most (the sum of the groups' member counts and the enrollments).
/// Instant: it reads the maintained counts. An enrollment in two groups is counted twice, so this is an upper bound.
pub async fn reach_upper_bound(conn: &mut PgConnection, groups: &[String], enrollments: i64) -> Result<i64> {
    let n: Option<i64> = sqlx::query_scalar("SELECT sum(member_count)::bigint FROM groups WHERE id = ANY($1)").bind(groups).fetch_one(conn).await?;
    Ok(n.unwrap_or(0) + enrollments)
}

/// The exact number of distinct device channels a set of targets reaches. It reads every membership row, so it is
/// bounded by `timeout`: `None` when it ran out of time.
pub async fn reach_exact(conn: &mut PgConnection, groups: &[String], enrollment_ids: &[String], blueprint_direct: Option<&str>, timeout: std::time::Duration) -> Result<Option<i64>> {
    sqlx::query(&format!("SET LOCAL statement_timeout = {}", timeout.as_millis().max(1))).execute(&mut *conn).await?;
    let res = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM (
             SELECT m.enrollment_id AS id FROM group_members m WHERE m.group_id = ANY($1)
             UNION SELECT e FROM unnest($2::text[]) AS e
             UNION SELECT a.target_id FROM assignments a WHERE a.blueprint_id = $3 AND a.target_kind = 'enrollment') u
         JOIN enrollments en ON en.id = u.id AND en.parent_id IS NULL",
    )
    .bind(groups)
    .bind(enrollment_ids)
    .bind(blueprint_direct)
    .fetch_one(&mut *conn)
    .await;
    match res {
        Ok(n) => Ok(Some(n)),
        Err(sqlx::Error::Database(d)) if d.code().as_deref() == Some("57014") => Ok(None),
        Err(e) => Err(e.into()),
    }
}
