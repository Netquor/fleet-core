//! Loading what another system exported (`fc_domain::migrate`): enrollments, the hashes of the certificates they authenticate with,
//! commands and the pending queue. Every function is one statement for the batch it is given, and none overwrites what is
//! already here: loading a file twice changes nothing the second time.

use crate::Result;
use sqlx::PgConnection;
use time::OffsetDateTime;

/// An enrollment as it is stored, with its secrets already sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentRow {
    pub id: String,
    pub kind: String,
    pub parent: Option<String>,
    pub enabled: bool,
    pub serial_number: Option<String>,
    pub model: Option<String>,
    pub os_version: Option<String>,
    pub device_name: Option<String>,
    pub topic: Option<String>,
    pub push_token: Option<Vec<u8>>,
    pub push_magic: Option<String>,
    pub unlock_token_sealed: Option<Vec<u8>>,
    pub bootstrap_token_sealed: Option<Vec<u8>>,
    pub authenticate_at: Option<OffsetDateTime>,
    pub last_seen_at: Option<OffsetDateTime>,
    /// What the desired-state rules know (from the model identifier and the version).
    pub platform: Option<String>,
    pub os_num: Option<i64>,
}

/// What a batch did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Loaded {
    pub inserted: u64,
    /// Already here (left as they are), or naming something that is not here (a child of an enrollment that was not loaded).
    pub skipped: u64,
}

fn loaded(offered: usize, inserted: u64) -> Loaded {
    Loaded { inserted, skipped: (offered as u64).saturating_sub(inserted) }
}

/// Enrollments, in one statement. A device that is already here is left alone (whatever it holds is newer than the export). A user
/// channel whose device is neither here nor in the batch is skipped. An imported enrollment counts as having had its first
/// token update, so the device's next one is not taken for an enrollment.
pub async fn enrollments(conn: &mut PgConnection, rows: &[EnrollmentRow]) -> Result<Loaded> {
    if rows.is_empty() {
        return Ok(Loaded::default());
    }
    let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
    let r = sqlx::query(
        "INSERT INTO enrollments (id, kind, parent_id, enabled, serial_number, model, os_version, device_name, topic, push_token, push_magic,
                                  unlock_token, bootstrap_token, authenticate_at, last_seen_at, platform, os_num, token_update_tally)
         SELECT t.id, t.kind, t.parent, t.enabled, t.serial, t.model, t.os, t.name, t.topic, t.push_token, t.push_magic, t.unlock, t.bootstrap,
                t.auth_at, t.seen_at, t.platform, t.os_num, CASE WHEN t.enabled THEN 1 ELSE 0 END
         FROM unnest($1::text[], $2::text[], $3::text[], $4::bool[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::bytea[], $11::text[],
                     $12::bytea[], $13::bytea[], $14::timestamptz[], $15::timestamptz[], $16::text[], $17::bigint[])
              AS t(id, kind, parent, enabled, serial, model, os, name, topic, push_token, push_magic, unlock, bootstrap, auth_at, seen_at, platform, os_num)
         WHERE t.parent IS NULL OR t.parent = ANY($1::text[]) OR EXISTS (SELECT 1 FROM enrollments p WHERE p.id = t.parent)
         ORDER BY (t.parent IS NOT NULL), t.id
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(&ids)
    .bind(rows.iter().map(|r| r.kind.as_str()).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.parent.as_deref()).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.enabled).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.serial_number.as_deref()).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.model.as_deref()).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.os_version.as_deref()).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.device_name.as_deref()).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.topic.as_deref()).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.push_token.as_deref()).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.push_magic.as_deref()).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.unlock_token_sealed.as_deref()).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.bootstrap_token_sealed.as_deref()).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.authenticate_at).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.last_seen_at).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.platform.as_deref()).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.os_num).collect::<Vec<_>>())
    .execute(conn)
    .await?;
    Ok(loaded(rows.len(), r.rows_affected()))
}

/// The hashes of the certificates enrollments authenticate with, for the enrollments that are here.
pub async fn certificates(conn: &mut PgConnection, pairs: &[(String, Vec<u8>)]) -> Result<Loaded> {
    if pairs.is_empty() {
        return Ok(Loaded::default());
    }
    let r = sqlx::query(
        "INSERT INTO cert_auth (enrollment_id, cert_sha256)
         SELECT t.id, t.hash FROM unnest($1::text[], $2::bytea[]) AS t(id, hash) JOIN enrollments e ON e.id = t.id
         ORDER BY 1, 2 ON CONFLICT DO NOTHING",
    )
    .bind(pairs.iter().map(|p| p.0.as_str()).collect::<Vec<_>>())
    .bind(pairs.iter().map(|p| p.1.as_slice()).collect::<Vec<_>>())
    .execute(conn)
    .await?;
    Ok(loaded(pairs.len(), r.rows_affected()))
}

/// Commands, stored once each; one already here is left alone.
pub async fn commands(conn: &mut PgConnection, rows: &[(String, String, Vec<u8>)]) -> Result<Loaded> {
    if rows.is_empty() {
        return Ok(Loaded::default());
    }
    let r = sqlx::query("INSERT INTO commands (uuid, request_type, payload) SELECT * FROM unnest($1::text[], $2::text[], $3::bytea[]) ORDER BY 1 ON CONFLICT DO NOTHING")
        .bind(rows.iter().map(|r| r.0.as_str()).collect::<Vec<_>>())
        .bind(rows.iter().map(|r| r.1.as_str()).collect::<Vec<_>>())
        .bind(rows.iter().map(|r| r.2.as_slice()).collect::<Vec<_>>())
        .execute(conn)
        .await?;
    Ok(loaded(rows.len(), r.rows_affected()))
}

/// A pending command of an enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueRow {
    pub enrollment_id: String,
    pub command_uuid: String,
    pub state: String,
    pub queued_at: Option<OffsetDateTime>,
}

/// Queue rows for enrollments and commands that are both here, in the order given (the queue's order is the order they are
/// inserted in), and, when `wake`, a wake-up for each enrollment that got one. Returns the rows added.
pub async fn queue(conn: &mut PgConnection, rows: &[QueueRow], wake: bool) -> Result<Loaded> {
    if rows.is_empty() {
        return Ok(Loaded::default());
    }
    let r = sqlx::query(
        "WITH t AS (SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::timestamptz[]) WITH ORDINALITY AS t(e, u, state, at, ord)),
              ins AS (INSERT INTO command_queue (enrollment_id, command_uuid, state, queued_at)
                      SELECT t.e, t.u, t.state, COALESCE(t.at, now()) FROM t
                      JOIN enrollments en ON en.id = t.e JOIN commands c ON c.uuid = t.u
                      ORDER BY t.ord ON CONFLICT DO NOTHING RETURNING enrollment_id),
              w AS (INSERT INTO push_queue (enrollment_id) SELECT DISTINCT enrollment_id FROM ins WHERE $5 ORDER BY 1 ON CONFLICT DO NOTHING)
         SELECT count(*) FROM ins",
    )
    .bind(rows.iter().map(|r| r.enrollment_id.as_str()).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.command_uuid.as_str()).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.state.as_str()).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.queued_at).collect::<Vec<_>>())
    .bind(wake)
    .fetch_one(conn)
    .await?;
    let n: i64 = sqlx::Row::try_get(&r, 0)?;
    Ok(loaded(rows.len(), n.max(0) as u64))
}
