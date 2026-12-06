//! Groups and their members. Membership changes are set-based: one statement for any number of ids.

use crate::error::conflict_if_unique;
use crate::{Result, StoreError};
use fc_domain::group::GroupKind;
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRow {
    pub id: String,
    pub name: String,
    pub description: String,
    pub kind: GroupKind,
    pub external_ref: String,
    /// A product's rule for a group it computes. fleetcore stores it and does not evaluate it: membership is pushed.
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
