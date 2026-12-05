//! Enrollments: one row per device channel or user channel.

use crate::notify::{device_of, invalidate_sql};
use crate::{strs, Result, StoreError};
use fc_domain::{EnrollmentId, EnrollmentKind, Resolved};
use sqlx::{postgres::PgRow, PgConnection, Row};
use time::OffsetDateTime;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrollment {
    pub id: EnrollmentId,
    pub kind: EnrollmentKind,
    pub parent: Option<EnrollmentId>,
    pub enabled: bool,
    pub serial_number: Option<String>,
    pub model: Option<String>,
    pub os_version: Option<String>,
    pub device_name: Option<String>,
    pub topic: Option<String>,
    pub push_token: Option<Vec<u8>>,
    pub push_magic: Option<String>,
    pub push_invalid: bool,
    pub token_update_tally: i32,
    pub authenticate_at: Option<OffsetDateTime>,
    pub last_seen_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// The fields of an Authenticate message that are stored.
#[derive(Debug, Clone, Copy)]
pub struct AuthenticateInfo<'a> {
    pub topic: &'a str,
    pub serial_number: Option<&'a str>,
    pub model: Option<&'a str>,
    pub os_version: Option<&'a str>,
    pub device_name: Option<&'a str>,
}

/// A TokenUpdate to store. `unlock_token` is already sealed.
#[derive(Debug, Clone, Copy)]
pub struct TokenInfo<'a> {
    pub topic: &'a str,
    pub token: &'a [u8],
    pub push_magic: &'a str,
    pub unlock_token: Option<&'a [u8]>,
}

const COLUMNS: &str = "id, kind, parent_id, enabled, serial_number, model, os_version, device_name, topic, push_token, \
     push_magic, push_invalid, token_update_tally, authenticate_at, last_seen_at, created_at, updated_at";

fn from_row(r: &PgRow) -> Result<Enrollment> {
    let kind: String = r.try_get("kind")?;
    Ok(Enrollment {
        id: EnrollmentId(r.try_get("id")?),
        kind: EnrollmentKind::parse(&kind).ok_or_else(|| StoreError::Corrupt(format!("enrollment kind {kind:?}")))?,
        parent: r.try_get::<Option<String>, _>("parent_id")?.map(EnrollmentId),
        enabled: r.try_get("enabled")?,
        serial_number: r.try_get("serial_number")?,
        model: r.try_get("model")?,
        os_version: r.try_get("os_version")?,
        device_name: r.try_get("device_name")?,
        topic: r.try_get("topic")?,
        push_token: r.try_get("push_token")?,
        push_magic: r.try_get("push_magic")?,
        push_invalid: r.try_get("push_invalid")?,
        token_update_tally: r.try_get("token_update_tally")?,
        authenticate_at: r.try_get("authenticate_at")?,
        last_seen_at: r.try_get("last_seen_at")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

/// A user channel can arrive before its device has been seen; the device row is then created as a stub so the
/// foreign key holds.
fn parent_of(r: &Resolved) -> (Option<&str>, &'static str) {
    let kind = match r.kind {
        EnrollmentKind::UserEnrollment => EnrollmentKind::UserEnrollmentDevice,
        _ => EnrollmentKind::Device,
    };
    (r.parent.as_ref().map(|p| p.as_str()), kind.as_str())
}

/// Authenticate: the enrollment is recorded and disabled, its push token, push magic, unlock
/// token, bootstrap token and tally are cleared, its user channels are disabled the same way, and the pending
/// commands of the device and its user channels are dropped (Apple starts a fresh enrollment). Sends
/// `fleetcore_invalidate` for the device when there was an enrollment (or user channels) to start afresh, and
/// nothing for a device that is new: nothing is cached for it anywhere, and a notification makes the transaction take
/// a lock that every notifying transaction in the database queues for until its commit is durable, which
/// with synchronous replication is one network round trip each. Recording the certificate is `cert_auth::replace`'s job.
pub async fn authenticate(conn: &mut PgConnection, who: &Resolved, info: &AuthenticateInfo<'_>) -> Result<()> {
    let (parent, parent_kind) = parent_of(who);
    sqlx::query(concat!(
        "WITH parent AS (
             INSERT INTO enrollments (id, kind) SELECT $2::text, $3::text WHERE $2::text IS NOT NULL
             ON CONFLICT (id) DO NOTHING
         ), me AS (
             INSERT INTO enrollments (id, kind, parent_id, topic, serial_number, model, os_version, device_name, authenticate_at)
             VALUES ($1, $4, $2, $5, $6, $7, $8, $9, now())
             ON CONFLICT (id) DO UPDATE SET
                 kind = EXCLUDED.kind, parent_id = EXCLUDED.parent_id, topic = EXCLUDED.topic,
                 serial_number = COALESCE(EXCLUDED.serial_number, enrollments.serial_number),
                 model = COALESCE(EXCLUDED.model, enrollments.model),
                 os_version = COALESCE(EXCLUDED.os_version, enrollments.os_version),
                 device_name = COALESCE(EXCLUDED.device_name, enrollments.device_name),
                 authenticate_at = now(), enabled = false, push_token = NULL, push_magic = NULL, push_invalid = false,
                 unlock_token = NULL, bootstrap_token = NULL, token_update_tally = 0, updated_at = now()
             RETURNING id, (xmax = 0) AS inserted
         ), kids AS (
             UPDATE enrollments SET enabled = false, push_token = NULL, push_magic = NULL, unlock_token = NULL,
                 token_update_tally = 0, updated_at = now()
             WHERE parent_id = $1 RETURNING id
         ), cleared AS (
             DELETE FROM command_queue
             WHERE enrollment_id IN (SELECT id FROM me UNION ALL SELECT id FROM kids) AND state IN ('queued', 'not_now')
         )
         SELECT CASE WHEN EXISTS (SELECT 1 FROM me WHERE NOT inserted) OR EXISTS (SELECT 1 FROM kids) THEN ",
        invalidate_sql!("$10::text"),
        " END"
    ))
    .bind(who.id.as_str())
    .bind(parent)
    .bind(parent_kind)
    .bind(who.kind.as_str())
    .bind(info.topic)
    .bind(info.serial_number)
    .bind(info.model)
    .bind(info.os_version)
    .bind(info.device_name)
    .bind(device_of(&who.id))
    .execute(conn)
    .await?;
    Ok(())
}

/// Stores a TokenUpdate and returns the tally after it: 1 means this completed an enrollment.
pub async fn token_update(conn: &mut PgConnection, who: &Resolved, t: &TokenInfo<'_>) -> Result<i32> {
    let (parent, parent_kind) = parent_of(who);
    let tally: i32 = sqlx::query_scalar(
        "WITH parent AS (
             INSERT INTO enrollments (id, kind) SELECT $2::text, $3::text WHERE $2::text IS NOT NULL
             ON CONFLICT (id) DO NOTHING
         ), me AS (
             INSERT INTO enrollments (id, kind, parent_id, enabled, topic, push_token, push_magic, unlock_token,
                                      push_invalid, token_update_tally, last_seen_at)
             VALUES ($1, $4, $2, true, $5, $6, $7, $8, false, 1, now())
             ON CONFLICT (id) DO UPDATE SET
                 kind = EXCLUDED.kind, parent_id = EXCLUDED.parent_id, enabled = true, topic = EXCLUDED.topic,
                 push_token = EXCLUDED.push_token, push_magic = EXCLUDED.push_magic,
                 unlock_token = COALESCE(EXCLUDED.unlock_token, enrollments.unlock_token),
                 push_invalid = false, token_update_tally = enrollments.token_update_tally + 1,
                 last_seen_at = now(), updated_at = now()
             RETURNING token_update_tally
         )
         SELECT token_update_tally FROM me",
    )
    .bind(who.id.as_str())
    .bind(parent)
    .bind(parent_kind)
    .bind(who.kind.as_str())
    .bind(t.topic)
    .bind(t.token)
    .bind(t.push_magic)
    .bind(t.unlock_token)
    .fetch_one(conn)
    .await?;
    Ok(tally)
}

/// CheckOut: disables the enrollment and its user channels, drops their pending commands and deletes the
/// certificates on record for the device: it has left management, and speaks again only after a new Authenticate.
/// Sends `fleetcore_invalidate`. Returns whether the enrollment existed.
pub async fn checkout(conn: &mut PgConnection, id: &EnrollmentId) -> Result<bool> {
    let existed: bool = sqlx::query_scalar(concat!(
        "WITH t AS (
             UPDATE enrollments SET enabled = false, token_update_tally = 0, updated_at = now()
             WHERE id = $1 OR parent_id = $1 RETURNING id
         ), cleared AS (
             DELETE FROM command_queue WHERE enrollment_id IN (SELECT id FROM t) AND state IN ('queued', 'not_now')
         ), certs AS (
             DELETE FROM cert_auth WHERE enrollment_id IN (SELECT id FROM t)
         )
         SELECT EXISTS (SELECT 1 FROM t WHERE id = $1), ",
        invalidate_sql!("$2::text")
    ))
    .bind(id.as_str())
    .bind(device_of(id))
    .fetch_one(conn)
    .await?;
    Ok(existed)
}

pub async fn get(conn: &mut PgConnection, id: &EnrollmentId) -> Result<Option<Enrollment>> {
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM enrollments WHERE id = $1"))
        .bind(id.as_str())
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(from_row).transpose()
}

/// Keyset paging on id: pass the last id of the previous page as `after`.
pub async fn list(
    conn: &mut PgConnection,
    limit: i64,
    after: Option<&EnrollmentId>,
    enabled_only: bool,
    devices_only: bool,
) -> Result<Vec<Enrollment>> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM enrollments
         WHERE ($2::text IS NULL OR id > $2) AND (NOT $3 OR enabled) AND (NOT $4 OR parent_id IS NULL)
         ORDER BY id LIMIT $1"
    ))
    .bind(limit)
    .bind(after.map(|a| a.as_str()))
    .bind(enabled_only)
    .bind(devices_only)
    .fetch_all(conn)
    .await?;
    rows.iter().map(from_row).collect()
}

/// Deletes the enrollment, its user channels, certificate records and exceptions, queue rows and wake-ups, and
/// sends `fleetcore_invalidate`. Returns whether it existed.
pub async fn forget(conn: &mut PgConnection, id: &EnrollmentId) -> Result<bool> {
    let n: i64 = sqlx::query_scalar(concat!(
        "WITH ids AS (SELECT id FROM enrollments WHERE id = $1 OR parent_id = $1),
              q AS (DELETE FROM command_queue WHERE enrollment_id IN (SELECT id FROM ids)),
              p AS (DELETE FROM push_queue WHERE enrollment_id IN (SELECT id FROM ids)),
              x AS (DELETE FROM cert_exceptions WHERE enrollment_id IN (SELECT id FROM ids)),
              b AS (UPDATE issued_certs SET enrollment_id = NULL WHERE enrollment_id IN (SELECT id FROM ids)),
              e AS (DELETE FROM enrollments WHERE id = $1 RETURNING id)
         SELECT (SELECT count(*) FROM e), ",
        invalidate_sql!("$2::text")
    ))
    .bind(id.as_str())
    .bind(device_of(id))
    .fetch_one(conn)
    .await?;
    Ok(n > 0)
}

/// Stores the sealed bootstrap token. Returns whether the enrollment exists.
pub async fn set_bootstrap_token(conn: &mut PgConnection, id: &EnrollmentId, sealed: &[u8]) -> Result<bool> {
    let r = sqlx::query("UPDATE enrollments SET bootstrap_token = $2, updated_at = now() WHERE id = $1")
        .bind(id.as_str())
        .bind(sealed)
        .execute(conn)
        .await?;
    Ok(r.rows_affected() > 0)
}

pub async fn get_bootstrap_token(conn: &mut PgConnection, id: &EnrollmentId) -> Result<Option<Vec<u8>>> {
    let t: Option<Option<Vec<u8>>> = sqlx::query_scalar("SELECT bootstrap_token FROM enrollments WHERE id = $1")
        .bind(id.as_str())
        .fetch_optional(conn)
        .await?;
    Ok(t.flatten())
}

/// The sealed unlock token.
pub async fn get_unlock_token(conn: &mut PgConnection, id: &EnrollmentId) -> Result<Option<Vec<u8>>> {
    let t: Option<Option<Vec<u8>>> = sqlx::query_scalar("SELECT unlock_token FROM enrollments WHERE id = $1")
        .bind(id.as_str())
        .fetch_optional(conn)
        .await?;
    Ok(t.flatten())
}

/// The sealed unlock tokens of many enrollments: `(id, token)` for each id that is an enrollment (the token is `None` when the
/// device never sent one).
pub async fn unlock_tokens(conn: &mut PgConnection, ids: &[EnrollmentId]) -> Result<Vec<(EnrollmentId, Option<Vec<u8>>)>> {
    let rows = sqlx::query("SELECT id, unlock_token FROM enrollments WHERE id = ANY($1) ORDER BY id").bind(strs(ids)).fetch_all(conn).await?;
    rows.iter().map(|r| Ok((EnrollmentId(r.try_get("id")?), r.try_get("unlock_token")?))).collect()
}

/// Sets `last_seen_at` for many enrollments in one statement and returns how many rows changed. Rows another
/// writer holds are skipped rather than waited for, so concurrent flushes from several instances cannot deadlock
/// or queue up; a timestamp that is a moment stale is harmless.
pub async fn touch_last_seen(conn: &mut PgConnection, ids: &[EnrollmentId], at: OffsetDateTime) -> Result<u64> {
    if ids.is_empty() {
        return Ok(0);
    }
    let r = sqlx::query(
        "WITH t AS (
             SELECT id FROM enrollments
             WHERE id = ANY($1) AND (last_seen_at IS NULL OR last_seen_at < $2)
             ORDER BY id FOR UPDATE SKIP LOCKED
         )
         UPDATE enrollments e SET last_seen_at = $2 FROM t WHERE e.id = t.id",
    )
    .bind(strs(ids))
    .bind(at)
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

/// The kinds of the enrollments among `ids` that exist and are of a kind with restricted commands (a User Enrollment, its
/// device or user channel), in one statement. Others, and ids that are no enrollment, are not returned.
pub async fn restricted_kinds(conn: &mut PgConnection, ids: &[EnrollmentId]) -> Result<Vec<(EnrollmentId, EnrollmentKind)>> {
    let rows = sqlx::query("SELECT id, kind FROM enrollments WHERE id = ANY($1) AND kind IN ('user_enrollment_device', 'user_enrollment') ORDER BY id")
        .bind(strs(ids))
        .fetch_all(conn)
        .await?;
    rows.iter()
        .map(|r| {
            let kind: String = r.try_get("kind")?;
            Ok((EnrollmentId(r.try_get("id")?), EnrollmentKind::parse(&kind).ok_or_else(|| StoreError::Corrupt(format!("enrollment kind {kind:?}")))?))
        })
        .collect()
}
