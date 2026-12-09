//! Groups and their members. Membership changes are set-based: one statement for any number of ids.

use crate::error::conflict_if_unique;
use crate::{secs, Result, StoreError};
use fc_domain::group::GroupKind;
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use std::time::Duration;
use time::OffsetDateTime;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRow {
    pub id: String,
    pub name: String,
    pub description: String,
    pub kind: GroupKind,
    pub external_ref: String,
    /// The group's rule. fleetcore evaluates it for a dynamic group; for a computed group it is kept for the product that
    /// pushes the membership.
    pub rule: Option<Value>,
    /// Kept exact by triggers on `group_members`, whatever removes a member.
    pub member_count: i64,
    pub created_at: OffsetDateTime,
    pub created_by: String,
    pub updated_at: OffsetDateTime,
}

const COLUMNS: &str = "id, name, description, kind, external_ref, rule, member_count, created_at, created_by, updated_at";

fn from_row(r: &PgRow) -> Result<GroupRow> {
    let kind: String = r.try_get("kind")?;
    Ok(GroupRow {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        description: r.try_get("description")?,
        kind: GroupKind::parse(&kind).ok_or_else(|| StoreError::Corrupt(format!("group kind {kind:?}")))?,
        external_ref: r.try_get("external_ref")?,
        rule: r.try_get("rule")?,
        member_count: r.try_get("member_count")?,
        created_at: r.try_get("created_at")?,
        created_by: r.try_get("created_by")?,
        updated_at: r.try_get("updated_at")?,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn create(conn: &mut PgConnection, id: &str, name: &str, description: &str, kind: GroupKind, external_ref: &str, rule: Option<&Value>, actor: &str) -> Result<GroupRow> {
    let row = sqlx::query(&format!(
        "INSERT INTO groups (id, name, description, kind, external_ref, rule, created_by) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(name)
    .bind(description)
    .bind(kind.as_str())
    .bind(external_ref)
    .bind(rule)
    .bind(actor)
    .fetch_one(conn)
    .await
    .map_err(|e| conflict_if_unique(e, || format!("a group named {name:?} already exists")))?;
    from_row(&row)
}

pub async fn get(conn: &mut PgConnection, id: &str) -> Result<Option<GroupRow>> {
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM groups WHERE id = $1")).bind(id).fetch_optional(conn).await?;
    row.as_ref().map(from_row).transpose()
}

/// Locks the group row until the end of the transaction (so a change of its assignments or deletion does not race).
pub async fn get_for_update(conn: &mut PgConnection, id: &str) -> Result<Option<GroupRow>> {
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM groups WHERE id = $1 FOR UPDATE")).bind(id).fetch_optional(conn).await?;
    row.as_ref().map(from_row).transpose()
}

/// Keyset paging by id: pass the last id of the previous page as `after`. `name_prefix` narrows by name.
pub async fn list(conn: &mut PgConnection, limit: i64, after: Option<&str>, name_prefix: Option<&str>) -> Result<Vec<GroupRow>> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM groups WHERE ($2::text IS NULL OR id > $2) AND ($3::text IS NULL OR starts_with(name, $3)) ORDER BY id LIMIT $1"
    ))
    .bind(limit)
    .bind(after)
    .bind(name_prefix)
    .fetch_all(conn)
    .await?;
    rows.iter().map(from_row).collect()
}

pub async fn update(conn: &mut PgConnection, id: &str, name: &str, description: &str, external_ref: &str, rule: Option<&Value>) -> Result<Option<GroupRow>> {
    let row = sqlx::query(&format!(
        "UPDATE groups SET name = $2, description = $3, external_ref = $4, rule = $5, updated_at = now() WHERE id = $1 RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(name)
    .bind(description)
    .bind(external_ref)
    .bind(rule)
    .fetch_optional(conn)
    .await
    .map_err(|e| conflict_if_unique(e, || format!("a group named {name:?} already exists")))?;
    row.as_ref().map(from_row).transpose()
}

/// Deletes the group and (by cascade) its memberships. Returns whether it existed.
pub async fn delete(conn: &mut PgConnection, id: &str) -> Result<bool> {
    Ok(sqlx::query("DELETE FROM groups WHERE id = $1").bind(id).execute(conn).await?.rows_affected() > 0)
}

/// Whether any blueprint is assigned to the group.
pub async fn is_assigned(conn: &mut PgConnection, id: &str) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM assignments WHERE target_kind = 'group' AND target_id = $1)").bind(id).fetch_one(conn).await?)
}

/// What an add did: the ids that became members, and the ids that are not enrollments. An id already in the group is in
/// neither list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Added {
    pub added: Vec<String>,
    pub unknown: Vec<String>,
}

/// Adds enrollments in one statement. Rows are inserted in id order, so concurrent calls lock in the same order.
pub async fn add_members(conn: &mut PgConnection, group: &str, ids: &[String]) -> Result<Added> {
    if ids.is_empty() {
        return Ok(Added::default());
    }
    let row = sqlx::query(
        "WITH want AS (SELECT DISTINCT id FROM unnest($2::text[]) AS id),
              known AS (SELECT w.id FROM want w JOIN enrollments e ON e.id = w.id),
              ins AS (INSERT INTO group_members (group_id, enrollment_id) SELECT $1, id FROM known ORDER BY id
                      ON CONFLICT DO NOTHING RETURNING enrollment_id)
         SELECT ARRAY(SELECT enrollment_id FROM ins ORDER BY 1) AS added,
                ARRAY(SELECT w.id FROM want w WHERE NOT EXISTS (SELECT 1 FROM known k WHERE k.id = w.id) ORDER BY 1) AS unknown",
    )
    .bind(group)
    .bind(ids)
    .fetch_one(conn)
    .await?;
    Ok(Added { added: row.try_get("added")?, unknown: row.try_get("unknown")? })
}

/// Removes enrollments in one statement; returns the ids that were members.
pub async fn remove_members(conn: &mut PgConnection, group: &str, ids: &[String]) -> Result<Vec<String>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    Ok(sqlx::query_scalar(
        "WITH d AS (DELETE FROM group_members WHERE group_id = $1 AND enrollment_id = ANY($2) RETURNING enrollment_id)
         SELECT enrollment_id FROM d ORDER BY 1",
    )
    .bind(group)
    .bind(ids)
    .fetch_all(conn)
    .await?)
}

/// Keyset paging by enrollment id.
pub async fn list_members(conn: &mut PgConnection, group: &str, after: Option<&str>, limit: i64) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar("SELECT enrollment_id FROM group_members WHERE group_id = $1 AND ($2::text IS NULL OR enrollment_id > $2) ORDER BY enrollment_id LIMIT $3")
        .bind(group)
        .bind(after)
        .bind(limit)
        .fetch_all(conn)
        .await?)
}

// ---------------------------------------------------------------------------------------------------------------
// Dynamic groups: a rule fleetcore evaluates over the facts it holds
// ---------------------------------------------------------------------------------------------------------------

/// A group whose membership fleetcore computes from its rule.
#[derive(Debug, Clone, PartialEq)]
pub struct DynamicGroup {
    pub id: String,
    pub name: String,
    /// The rule, as stored (already checked when it was written).
    pub rule: Value,
}

/// Whether any group is computed by fleetcore (so a change is worth a full pass over the devices).
pub async fn any_dynamic(conn: &mut PgConnection) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM groups WHERE kind = 'dynamic')").fetch_one(conn).await?)
}

/// The groups fleetcore computes, in id order.
pub async fn dynamic(conn: &mut PgConnection) -> Result<Vec<DynamicGroup>> {
    let rows = sqlx::query("SELECT id, name, rule FROM groups WHERE kind = 'dynamic' AND rule IS NOT NULL ORDER BY id").fetch_all(conn).await?;
    rows.iter()
        .map(|r| Ok(DynamicGroup { id: r.try_get("id")?, name: r.try_get("name")?, rule: r.try_get("rule")? }))
        .collect()
}

/// What a dynamic group's rule is judged by, for one device channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactsRow {
    pub id: String,
    /// `fc_domain::EnrollmentKind::as_str`.
    pub kind: String,
    pub platform: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub name: String,
    pub os_version: Option<String>,
    /// The ids of the groups the device is in now.
    pub groups: Vec<String>,
}

/// The facts of these device channels, in id order. Ids that are not device channels are left out.
pub async fn facts_for(conn: &mut PgConnection, ids: &[String]) -> Result<Vec<FactsRow>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT e.id, e.kind, e.platform, e.model, e.serial_number, COALESCE(e.device_name, '') AS device_name, e.os_version,
                COALESCE(g.groups, '{}') AS groups
         FROM enrollments e
         LEFT JOIN LATERAL (SELECT array_agg(m.group_id ORDER BY m.group_id) AS groups FROM group_members m WHERE m.enrollment_id = e.id) g ON true
         WHERE e.id = ANY($1) AND e.parent_id IS NULL
         ORDER BY e.id",
    )
    .bind(ids)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(FactsRow {
                id: r.try_get("id")?,
                kind: r.try_get("kind")?,
                platform: r.try_get("platform")?,
                model: r.try_get("model")?,
                serial: r.try_get("serial_number")?,
                name: r.try_get("device_name")?,
                os_version: r.try_get("os_version")?,
                groups: r.try_get("groups")?,
            })
        })
        .collect()
}

/// Marks these enrollments to have their dynamic-group membership worked out again, in one statement.
pub async fn mark_recompute(conn: &mut PgConnection, ids: &[String]) -> Result<u64> {
    if ids.is_empty() {
        return Ok(0);
    }
    Ok(sqlx::query(
        "INSERT INTO group_recompute (enrollment_id) SELECT DISTINCT id FROM unnest($1::text[]) AS id ORDER BY id
         ON CONFLICT (enrollment_id) DO UPDATE SET queued_at = now(), claimed_until = NULL",
    )
    .bind(ids)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Claims up to `limit` enrollments to work out, for `lease`; a claim that is not finished expires and is taken again.
pub async fn claim_recompute(conn: &mut PgConnection, limit: i64, lease: Duration) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "WITH c AS (
             SELECT enrollment_id FROM group_recompute
             WHERE claimed_until IS NULL OR claimed_until < now()
             ORDER BY queued_at LIMIT $1 FOR UPDATE SKIP LOCKED
         ), u AS (
             UPDATE group_recompute g SET claimed_until = now() + make_interval(secs => $2::float8)
             FROM c WHERE g.enrollment_id = c.enrollment_id RETURNING g.enrollment_id
         )
         SELECT enrollment_id FROM u ORDER BY enrollment_id",
    )
    .bind(limit)
    .bind(secs(lease))
    .fetch_all(conn)
    .await?)
}

/// Removes the claims of enrollments a batch handled. Returns how many rows were removed.
pub async fn finish_recompute(conn: &mut PgConnection, ids: &[String]) -> Result<u64> {
    if ids.is_empty() {
        return Ok(0);
    }
    Ok(sqlx::query("DELETE FROM group_recompute WHERE enrollment_id = ANY($1)").bind(ids).execute(conn).await?.rows_affected())
}

/// How many enrollments wait to have their membership worked out.
pub async fn recompute_count(conn: &mut PgConnection) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM group_recompute").fetch_one(conn).await?)
}

/// The groups an enrollment is in.
pub async fn groups_of(conn: &mut PgConnection, enrollment: &str) -> Result<Vec<GroupRow>> {
    let rows = sqlx::query(&format!(
        "SELECT {} FROM group_members m JOIN groups g ON g.id = m.group_id WHERE m.enrollment_id = $1 ORDER BY g.id",
        COLUMNS.split(", ").map(|c| format!("g.{c}")).collect::<Vec<_>>().join(", ")
    ))
    .bind(enrollment)
    .fetch_all(conn)
    .await?;
    rows.iter().map(from_row).collect()
}
