//! Apple Business: server tokens, the devices listed for them, enrollment profiles and what was assigned.
//!
//! Every write of devices is set-based (`unnest`): a page of a thousand is one statement, whatever its size.

use crate::{Result, StoreError};
use fc_domain::ade::{AdeDevice, AdeOp, AdeProfileSettings, DefineState, SyncState};
use serde_json::Value;
use sqlx::{postgres::PgRow, PgConnection, Row};
use time::OffsetDateTime;

fn unique(e: sqlx::Error, what: &str) -> StoreError {
    match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => StoreError::Ambiguous(format!("{what} exists already")),
        _ => StoreError::Db(e),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub id: String,
    pub name: String,
    pub cert_der: Vec<u8>,
    pub key_sealed: Vec<u8>,
    pub next_cert_der: Option<Vec<u8>>,
    pub next_key_sealed: Option<Vec<u8>>,
    pub token_sealed: Option<Vec<u8>>,
    pub token_version: i64,
    pub token_expires_at: Option<OffsetDateTime>,
    pub account: Value,
    pub account_checked_at: Option<OffsetDateTime>,
    pub default_profile_id: Option<String>,
    pub auto_assign: bool,
    pub cursor: Option<String>,
    pub epoch: i64,
    pub sweep_pending: bool,
    pub sync_state: SyncState,
    pub sync_message: String,
    pub last_sync_started_at: Option<OffsetDateTime>,
    pub last_sync_at: Option<OffsetDateTime>,
    pub last_sync_ok_at: Option<OffsetDateTime>,
    pub last_sync_changes: i64,
    pub sync_requested_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub created_by: String,
}

const TOKEN_COLUMNS: &str = "id, name, cert_der, key_sealed, next_cert_der, next_key_sealed, token_sealed, token_version, token_expires_at, account,
    account_checked_at, default_profile_id, auto_assign, cursor, epoch, sweep_pending, sync_state, sync_message, last_sync_started_at,
    last_sync_at, last_sync_ok_at, last_sync_changes, sync_requested_at, created_at, created_by";

fn token_from(r: &PgRow) -> Result<Token> {
    let state: String = r.try_get("sync_state")?;
    Ok(Token {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        cert_der: r.try_get("cert_der")?,
        key_sealed: r.try_get("key_sealed")?,
        next_cert_der: r.try_get("next_cert_der")?,
        next_key_sealed: r.try_get("next_key_sealed")?,
        token_sealed: r.try_get("token_sealed")?,
        token_version: r.try_get("token_version")?,
        token_expires_at: r.try_get("token_expires_at")?,
        account: r.try_get("account")?,
        account_checked_at: r.try_get("account_checked_at")?,
        default_profile_id: r.try_get("default_profile_id")?,
        auto_assign: r.try_get("auto_assign")?,
        cursor: r.try_get("cursor")?,
        epoch: r.try_get("epoch")?,
        sweep_pending: r.try_get("sweep_pending")?,
        sync_state: SyncState::parse(&state).ok_or_else(|| StoreError::Corrupt(format!("sync state {state:?}")))?,
        sync_message: r.try_get("sync_message")?,
        last_sync_started_at: r.try_get("last_sync_started_at")?,
        last_sync_at: r.try_get("last_sync_at")?,
        last_sync_ok_at: r.try_get("last_sync_ok_at")?,
        last_sync_changes: r.try_get("last_sync_changes")?,
        sync_requested_at: r.try_get("sync_requested_at")?,
        created_at: r.try_get("created_at")?,
        created_by: r.try_get("created_by")?,
    })
}

pub async fn create_token(conn: &mut PgConnection, id: &str, name: &str, cert_der: &[u8], key_sealed: &[u8], by: &str) -> Result<Token> {
    let row = sqlx::query(&format!("INSERT INTO ade_tokens (id, name, cert_der, key_sealed, created_by) VALUES ($1, $2, $3, $4, $5) RETURNING {TOKEN_COLUMNS}"))
        .bind(id)
        .bind(name)
        .bind(cert_der)
        .bind(key_sealed)
        .bind(by)
        .fetch_one(conn)
        .await
        .map_err(|e| unique(e, &format!("a token named {name:?}")))?;
    token_from(&row)
}

pub async fn get_token(conn: &mut PgConnection, id: &str) -> Result<Option<Token>> {
    let row = sqlx::query(&format!("SELECT {TOKEN_COLUMNS} FROM ade_tokens WHERE id = $1")).bind(id).fetch_optional(conn).await?;
    row.as_ref().map(token_from).transpose()
}

pub async fn list_tokens(conn: &mut PgConnection) -> Result<Vec<Token>> {
    let rows = sqlx::query(&format!("SELECT {TOKEN_COLUMNS} FROM ade_tokens ORDER BY name")).fetch_all(conn).await?;
    rows.iter().map(token_from).collect()
}

/// Deletes the token and, by cascade, its profiles and devices. Returns whether it existed.
pub async fn delete_token(conn: &mut PgConnection, id: &str) -> Result<bool> {
    Ok(sqlx::query("DELETE FROM ade_tokens WHERE id = $1").bind(id).execute(conn).await?.rows_affected() > 0)
}

/// Stores a decrypted server token (sealed). With `promote` the replacement key pair becomes the token's key (the token
/// was encrypted to it). The version grows, the sync starts over from "never" and a sync is requested.
pub async fn store_token(conn: &mut PgConnection, id: &str, token_sealed: &[u8], expires_at: Option<OffsetDateTime>, promote: Option<(&[u8], &[u8])>) -> Result<bool> {
    let (cert, key) = promote.unzip();
    let r = sqlx::query(
        "UPDATE ade_tokens SET token_sealed = $2, token_expires_at = $3, token_version = token_version + 1,
             cert_der = COALESCE($4, cert_der), key_sealed = COALESCE($5, key_sealed),
             next_cert_der = CASE WHEN $4 IS NULL THEN next_cert_der END, next_key_sealed = CASE WHEN $4 IS NULL THEN next_key_sealed END,
             sync_state = 'never', sync_message = '', sync_requested_at = now(), expiry_notified_at = NULL, updated_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .bind(token_sealed)
    .bind(expires_at)
    .bind(cert)
    .bind(key)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() > 0)
}

pub async fn set_next_key(conn: &mut PgConnection, id: &str, cert_der: &[u8], key_sealed: &[u8]) -> Result<bool> {
    let r = sqlx::query("UPDATE ade_tokens SET next_cert_der = $2, next_key_sealed = $3, updated_at = now() WHERE id = $1").bind(id).bind(cert_der).bind(key_sealed).execute(conn).await?;
    Ok(r.rows_affected() > 0)
}

pub async fn set_account(conn: &mut PgConnection, id: &str, account: &Value) -> Result<()> {
    sqlx::query("UPDATE ade_tokens SET account = $2, account_checked_at = now(), updated_at = now() WHERE id = $1").bind(id).bind(account).execute(conn).await?;
    Ok(())
}

pub async fn set_default_profile(conn: &mut PgConnection, id: &str, profile_id: Option<&str>, auto_assign: bool) -> Result<bool> {
    let r = sqlx::query("UPDATE ade_tokens SET default_profile_id = $2, auto_assign = $3, updated_at = now() WHERE id = $1").bind(id).bind(profile_id).bind(auto_assign).execute(conn).await?;
    Ok(r.rows_affected() > 0)
}

pub async fn record_sync_start(conn: &mut PgConnection, id: &str) -> Result<()> {
    sqlx::query("UPDATE ade_tokens SET last_sync_started_at = now() WHERE id = $1").bind(id).execute(conn).await?;
    Ok(())
}

/// Records how a sync run ended. Returns the state the token was in before, for telling a change of state from a repeat.
pub async fn record_sync_end(conn: &mut PgConnection, id: &str, state: SyncState, message: &str, changes: i64) -> Result<Option<SyncState>> {
    let row = sqlx::query(
        "WITH old AS (SELECT sync_state FROM ade_tokens WHERE id = $1 FOR UPDATE)
         UPDATE ade_tokens t SET sync_state = $2, sync_message = $3, last_sync_at = now(),
             last_sync_ok_at = CASE WHEN $2 = 'ok' THEN now() ELSE t.last_sync_ok_at END,
             last_sync_changes = CASE WHEN $2 = 'ok' THEN $4 ELSE t.last_sync_changes END
         FROM old WHERE t.id = $1 RETURNING old.sync_state AS previous",
    )
    .bind(id)
    .bind(state.as_str())
    .bind(message)
    .bind(changes)
    .fetch_optional(conn)
    .await?;
    row.map(|r| {
        let s: String = r.try_get("previous")?;
        Ok(SyncState::parse(&s).unwrap_or(SyncState::Never))
    })
    .transpose()
}

/// Asks for a sync as soon as some instance can run one. Returns whether the token exists.
pub async fn request_sync(conn: &mut PgConnection, id: &str) -> Result<bool> {
    Ok(sqlx::query("UPDATE ade_tokens SET sync_requested_at = now() WHERE id = $1 AND token_sealed IS NOT NULL").bind(id).execute(conn).await?.rows_affected() > 0)
}

/// Tokens whose sync is due: none ran for `interval_secs`, or one was requested since the last started.
pub async fn due_tokens(conn: &mut PgConnection, interval_secs: f64) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM ade_tokens WHERE token_sealed IS NOT NULL
           AND (last_sync_started_at IS NULL OR last_sync_started_at < now() - make_interval(secs => $1)
                OR sync_requested_at > last_sync_started_at)
         ORDER BY last_sync_started_at NULLS FIRST, id",
    )
    .bind(interval_secs)
    .fetch_all(conn)
    .await?)
}

/// Seconds until the soonest token expiry (negative once one has passed), and how many tokens hold a token at all.
pub async fn expiry_stats(conn: &mut PgConnection) -> Result<(Option<f64>, i64)> {
    let row = sqlx::query(
        "SELECT min(extract(epoch FROM token_expires_at - now()))::float8 AS soonest, count(*) FILTER (WHERE token_sealed IS NOT NULL) AS tokens FROM ade_tokens",
    )
    .fetch_one(conn)
    .await?;
    Ok((row.try_get("soonest")?, row.try_get("tokens")?))
}

#[derive(Debug, Clone, PartialEq)]
pub struct Expiring {
    pub id: String,
    pub name: String,
    pub expires_at: OffsetDateTime,
}

/// Claims the tokens that expire within `within_secs` and were not announced in the last `repeat_secs`, so the caller
/// announces each once however many instances ask.
pub async fn claim_expiring(conn: &mut PgConnection, within_secs: f64, repeat_secs: f64) -> Result<Vec<Expiring>> {
    let rows = sqlx::query(
        "UPDATE ade_tokens SET expiry_notified_at = now()
         WHERE token_expires_at IS NOT NULL AND token_expires_at < now() + make_interval(secs => $1)
           AND (expiry_notified_at IS NULL OR expiry_notified_at < now() - make_interval(secs => $2))
         RETURNING id, name, token_expires_at",
    )
    .bind(within_secs)
    .bind(repeat_secs)
    .fetch_all(conn)
    .await?;
    rows.iter().map(|r| Ok(Expiring { id: r.try_get("id")?, name: r.try_get("name")?, expires_at: r.try_get("token_expires_at")? })).collect()
}

/// Stores the cursor of a page. Called in the transaction that wrote the page's devices.
pub async fn store_cursor(conn: &mut PgConnection, id: &str, cursor: &str) -> Result<()> {
    sqlx::query("UPDATE ade_tokens SET cursor = $2 WHERE id = $1").bind(id).bind(cursor).execute(conn).await?;
    Ok(())
}

/// The stored cursor is useless (expired or invalid): forget it and begin a full fetch under a new epoch, whose end
/// removes the devices it did not list. Returns the new epoch.
pub async fn restart_fetch(conn: &mut PgConnection, id: &str) -> Result<i64> {
    Ok(sqlx::query_scalar("UPDATE ade_tokens SET cursor = NULL, epoch = epoch + 1, sweep_pending = true WHERE id = $1 RETURNING epoch").bind(id).fetch_one(conn).await?)
}

// ---------------------------------------------------------------------------------------------------------------
// Devices
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Added,
    Modified,
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changed {
    pub serial: String,
    pub change: Change,
    /// The device has no profile on Apple's side (a default profile may be assigned).
    pub lacks_profile: bool,
}

/// Writes a page of devices (unique serials: see `fc_domain::ade::dedupe_latest`) in one statement and says which ones
/// changed. A record older than what is stored (by `op_date`) is dropped; a record identical to what is stored is
/// written (it carries the epoch) but not reported.
pub async fn apply_page(conn: &mut PgConnection, token_id: &str, epoch: i64, devices: &[AdeDevice]) -> Result<Vec<Changed>> {
    if devices.is_empty() {
        return Ok(Vec::new());
    }
    fn col<'a, T>(d: &'a [AdeDevice], f: impl Fn(&'a AdeDevice) -> T) -> Vec<T> {
        d.iter().map(f).collect()
    }
    let rows = sqlx::query(
        "WITH incoming AS (
             SELECT * FROM unnest($3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[],
                                  $12::timestamptz[], $13::timestamptz[], $14::timestamptz[], $15::text[], $16::text[], $17::timestamptz[])
                  AS t(serial, model, description, color, asset_tag, device_family, os, profile_status, profile_uuid,
                       profile_assigned_at, profile_pushed_at, device_assigned_at, device_assigned_by, op_type, op_date)
         ), old AS (
             SELECT d.serial, d.model, d.description, d.color, d.asset_tag, d.device_family, d.os, d.profile_status, d.profile_uuid,
                    d.profile_assigned_at, d.profile_pushed_at, d.device_assigned_at, d.device_assigned_by, d.op_type
             FROM ade_devices d JOIN incoming i ON i.serial = d.serial WHERE d.token_id = $1
         ), up AS (
             INSERT INTO ade_devices AS d (token_id, serial, model, description, color, asset_tag, device_family, os, profile_status, profile_uuid,
                                           profile_assigned_at, profile_pushed_at, device_assigned_at, device_assigned_by, op_type, op_date, epoch)
             SELECT $1::text, serial, model, description, color, asset_tag, device_family, os, profile_status, profile_uuid,
                    profile_assigned_at, profile_pushed_at, device_assigned_at, device_assigned_by, op_type, op_date, $2::bigint
             FROM incoming
             ON CONFLICT (token_id, serial) DO UPDATE SET
                 model = EXCLUDED.model, description = EXCLUDED.description, color = EXCLUDED.color, asset_tag = EXCLUDED.asset_tag,
                 device_family = EXCLUDED.device_family, os = EXCLUDED.os, profile_status = EXCLUDED.profile_status,
                 profile_uuid = EXCLUDED.profile_uuid, profile_assigned_at = EXCLUDED.profile_assigned_at,
                 profile_pushed_at = EXCLUDED.profile_pushed_at, device_assigned_at = EXCLUDED.device_assigned_at,
                 device_assigned_by = EXCLUDED.device_assigned_by, op_type = EXCLUDED.op_type, op_date = EXCLUDED.op_date,
                 epoch = EXCLUDED.epoch, updated_at = now(),
                 desired_profile_id = CASE WHEN EXCLUDED.op_type = 'deleted' THEN NULL ELSE d.desired_profile_id END,
                 assign_state = CASE WHEN EXCLUDED.op_type = 'deleted' THEN '' ELSE d.assign_state END
             WHERE d.op_date IS NULL OR EXCLUDED.op_date IS NULL OR EXCLUDED.op_date >= d.op_date
             RETURNING d.serial, d.model, d.description, d.color, d.asset_tag, d.device_family, d.os, d.profile_status, d.profile_uuid,
                       d.profile_assigned_at, d.profile_pushed_at, d.device_assigned_at, d.device_assigned_by, d.op_type
         )
         SELECT up.serial,
                CASE
                    WHEN up.op_type = 'deleted' THEN CASE WHEN old.op_type = 'deleted' THEN NULL ELSE 'deleted' END
                    WHEN old.serial IS NULL OR old.op_type = 'deleted' THEN 'added'
                    WHEN ROW(old.model, old.description, old.color, old.asset_tag, old.device_family, old.os, old.profile_status, old.profile_uuid,
                             old.profile_assigned_at, old.profile_pushed_at, old.device_assigned_at, old.device_assigned_by, old.op_type)
                         IS DISTINCT FROM
                         ROW(up.model, up.description, up.color, up.asset_tag, up.device_family, up.os, up.profile_status, up.profile_uuid,
                             up.profile_assigned_at, up.profile_pushed_at, up.device_assigned_at, up.device_assigned_by, up.op_type)
                    THEN 'modified'
                END AS change,
                (up.profile_uuid IS NULL AND COALESCE(up.profile_status, 'empty') IN ('empty', '')) AS lacks_profile
         FROM up LEFT JOIN old ON old.serial = up.serial",
    )
    .bind(token_id)
    .bind(epoch)
    .bind(col(devices, |d| d.serial.as_str()))
    .bind(col(devices, |d| d.model.as_deref()))
    .bind(col(devices, |d| d.description.as_deref()))
    .bind(col(devices, |d| d.color.as_deref()))
    .bind(col(devices, |d| d.asset_tag.as_deref()))
    .bind(col(devices, |d| d.device_family.as_deref()))
    .bind(col(devices, |d| d.os.as_deref()))
    .bind(col(devices, |d| d.profile_status.as_deref()))
    .bind(col(devices, |d| d.profile_uuid.as_deref()))
    .bind(col(devices, |d| d.profile_assign_time))
    .bind(col(devices, |d| d.profile_push_time))
    .bind(col(devices, |d| d.device_assigned_date))
    .bind(col(devices, |d| d.device_assigned_by.as_deref()))
    .bind(col(devices, |d| d.op.map(AdeOp::as_str)))
    .bind(col(devices, |d| d.op_date))
    .fetch_all(conn)
    .await?;
    let mut out = Vec::new();
    for r in &rows {
        let change: Option<String> = r.try_get("change")?;
        let change = match change.as_deref() {
            Some("added") => Change::Added,
            Some("modified") => Change::Modified,
            Some("deleted") => Change::Deleted,
            _ => continue,
        };
        out.push(Changed { serial: r.try_get("serial")?, change, lacks_profile: r.try_get("lacks_profile")? });
    }
    Ok(out)
}

/// At the end of a full fetch that began after a restart: the devices it did not list (older epoch) are no longer
/// Apple's. They are marked deleted; returns their serials. Clears the token's pending sweep in the same statement.
pub async fn sweep_unseen(conn: &mut PgConnection, token_id: &str, epoch: i64) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "WITH t AS (UPDATE ade_tokens SET sweep_pending = false WHERE id = $1)
         UPDATE ade_devices SET op_type = 'deleted', op_date = now(), updated_at = now(), desired_profile_id = NULL, assign_state = ''
         WHERE token_id = $1 AND epoch < $2 AND op_type IS DISTINCT FROM 'deleted'
         RETURNING serial",
    )
    .bind(token_id)
    .bind(epoch)
    .fetch_all(conn)
    .await?)
}

#[derive(Debug, Clone, PartialEq)]
pub struct DeviceRow {
    pub token_id: String,
    pub device: AdeDevice,
    pub desired_profile_id: Option<String>,
    pub assign_state: String,
    pub assign_message: String,
    pub assign_at: Option<OffsetDateTime>,
    pub assign_retry_at: Option<OffsetDateTime>,
    pub first_seen_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

const DEVICE_COLUMNS: &str = "token_id, serial, model, description, color, asset_tag, device_family, os, profile_status, profile_uuid, profile_assigned_at,
    profile_pushed_at, device_assigned_at, device_assigned_by, op_type, op_date, desired_profile_id, assign_state, assign_message, assign_at,
    assign_retry_at, first_seen_at, updated_at";

fn device_from(r: &PgRow) -> Result<DeviceRow> {
    let op: Option<String> = r.try_get("op_type")?;
    Ok(DeviceRow {
        token_id: r.try_get("token_id")?,
        device: AdeDevice {
            serial: r.try_get("serial")?,
            model: r.try_get("model")?,
            description: r.try_get("description")?,
            color: r.try_get("color")?,
            asset_tag: r.try_get("asset_tag")?,
            device_family: r.try_get("device_family")?,
            os: r.try_get("os")?,
            profile_status: r.try_get("profile_status")?,
            profile_uuid: r.try_get("profile_uuid")?,
            profile_assign_time: r.try_get("profile_assigned_at")?,
            profile_push_time: r.try_get("profile_pushed_at")?,
            device_assigned_date: r.try_get("device_assigned_at")?,
            device_assigned_by: r.try_get("device_assigned_by")?,
            op: op.as_deref().and_then(AdeOp::parse),
            op_date: r.try_get("op_date")?,
        },
        desired_profile_id: r.try_get("desired_profile_id")?,
        assign_state: r.try_get("assign_state")?,
        assign_message: r.try_get("assign_message")?,
        assign_at: r.try_get("assign_at")?,
        assign_retry_at: r.try_get("assign_retry_at")?,
        first_seen_at: r.try_get("first_seen_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

#[derive(Debug, Clone, Default)]
pub struct DeviceFilter<'a> {
    pub token_id: Option<&'a str>,
    pub profile_status: Option<&'a str>,
    /// Matches serials that start with it (upper case).
    pub serial_prefix: Option<&'a str>,
    pub include_deleted: bool,
}

/// Devices in `(token, serial)` order, after the keyset `after` (a token id and a serial). A serial prefix is a range
/// on the bytewise-sorted serial, so it uses the index.
pub async fn list_devices(conn: &mut PgConnection, f: &DeviceFilter<'_>, limit: i64, after: Option<(&str, &str)>) -> Result<Vec<DeviceRow>> {
    let (lo, hi) = match f.serial_prefix.filter(|p| !p.is_empty()) {
        Some(p) => (Some(p.to_owned()), Some(format!("{p}{}", char::MAX))),
        None => (None, None),
    };
    let rows = sqlx::query(&format!(
        "SELECT {DEVICE_COLUMNS} FROM ade_devices
         WHERE ($1::text IS NULL OR token_id = $1)
           AND ($2::text IS NULL OR profile_status = $2)
           AND ($3::text IS NULL OR (serial >= $3 AND serial < $4))
           AND ($5 OR op_type IS DISTINCT FROM 'deleted')
           AND ($6::text IS NULL OR (token_id, serial) > ($6, $7))
         ORDER BY token_id, serial LIMIT $8"
    ))
    .bind(f.token_id)
    .bind(f.profile_status)
    .bind(lo)
    .bind(hi)
    .bind(f.include_deleted)
    .bind(after.map(|a| a.0))
    .bind(after.map(|a| a.1))
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(device_from).collect()
}

/// A device by serial: in one token, or in any (up to two rows, so the caller can tell it is ambiguous).
pub async fn get_device(conn: &mut PgConnection, token_id: Option<&str>, serial: &str) -> Result<Vec<DeviceRow>> {
    let rows = sqlx::query(&format!("SELECT {DEVICE_COLUMNS} FROM ade_devices WHERE serial = $1 AND ($2::text IS NULL OR token_id = $2) ORDER BY token_id LIMIT 2"))
        .bind(serial)
        .bind(token_id)
        .fetch_all(conn)
        .await?;
    rows.iter().map(device_from).collect()
}

/// Whether Apple lists the serial for the token (a deleted record does not count).
pub async fn is_known(conn: &mut PgConnection, token_id: &str, serial: &str) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM ade_devices WHERE token_id = $1 AND serial = $2 AND op_type IS DISTINCT FROM 'deleted')")
        .bind(token_id)
        .bind(serial)
        .fetch_one(conn)
        .await?)
}

/// Which of `serials` the token lists (deleted ones left out).
pub async fn known_of(conn: &mut PgConnection, token_id: &str, serials: &[String]) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar("SELECT serial FROM ade_devices WHERE token_id = $1 AND serial = ANY($2) AND op_type IS DISTINCT FROM 'deleted'").bind(token_id).bind(serials).fetch_all(conn).await?)
}

/// Says fleetcore wants `profile_id` on these devices. Returns the serials that were marked (listed, not deleted).
pub async fn mark_pending(conn: &mut PgConnection, token_id: &str, profile_id: &str, serials: &[String]) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "UPDATE ade_devices SET desired_profile_id = $2, assign_state = 'pending', assign_message = '', assign_retry_at = NULL, updated_at = now()
         WHERE token_id = $1 AND serial = ANY($3) AND op_type IS DISTINCT FROM 'deleted' RETURNING serial",
    )
    .bind(token_id)
    .bind(profile_id)
    .bind(serials)
    .fetch_all(conn)
    .await?)
}

/// The same for devices that have no profile yet and were just listed: at most the serials given.
pub async fn mark_pending_if_unassigned(conn: &mut PgConnection, token_id: &str, profile_id: &str, serials: &[String]) -> Result<u64> {
    Ok(sqlx::query(
        "UPDATE ade_devices SET desired_profile_id = $2, assign_state = 'pending', assign_message = '', assign_retry_at = NULL, updated_at = now()
         WHERE token_id = $1 AND serial = ANY($3) AND op_type IS DISTINCT FROM 'deleted' AND desired_profile_id IS NULL
           AND profile_uuid IS NULL AND COALESCE(profile_status, 'empty') IN ('empty', '')",
    )
    .bind(token_id)
    .bind(profile_id)
    .bind(serials)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Devices waiting for an assignment (new, or throttled and due again): `(serial, profile id)`, grouped by profile.
pub async fn pending_assignments(conn: &mut PgConnection, token_id: &str, limit: i64) -> Result<Vec<(String, String)>> {
    let rows = sqlx::query(
        "SELECT serial, desired_profile_id FROM ade_devices
         WHERE token_id = $1 AND desired_profile_id IS NOT NULL
           AND (assign_state = 'pending' OR (assign_state = 'throttled' AND assign_retry_at <= now()))
         ORDER BY desired_profile_id, serial LIMIT $2",
    )
    .bind(token_id)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(|r| Ok((r.try_get("serial")?, r.try_get("desired_profile_id")?))).collect()
}

/// Records what Apple said for each serial of an assign call (`results` and `messages` run parallel to `serials`).
pub async fn record_assign(conn: &mut PgConnection, token_id: &str, serials: &[String], results: &[String], messages: &[String], retry_after_secs: f64) -> Result<()> {
    sqlx::query(
        "UPDATE ade_devices d SET assign_state = r.result, assign_message = r.message, assign_at = now(), updated_at = now(),
             assign_retry_at = CASE WHEN r.result = 'throttled' THEN now() + make_interval(secs => $5) END
         FROM unnest($2::text[], $3::text[], $4::text[]) AS r(serial, result, message)
         WHERE d.token_id = $1 AND d.serial = r.serial",
    )
    .bind(token_id)
    .bind(serials)
    .bind(results)
    .bind(messages)
    .bind(retry_after_secs)
    .execute(conn)
    .await?;
    Ok(())
}

/// Records the answer of a remove call: the devices Apple cleared have no desired profile any more.
pub async fn record_removed(conn: &mut PgConnection, token_id: &str, serials: &[String], results: &[String], messages: &[String]) -> Result<()> {
    sqlx::query(
        "UPDATE ade_devices d SET assign_state = CASE WHEN r.result = 'success' THEN 'removed' ELSE r.result END, assign_message = r.message,
             assign_at = now(), assign_retry_at = NULL, updated_at = now(),
             desired_profile_id = CASE WHEN r.result = 'success' THEN NULL ELSE d.desired_profile_id END
         FROM unnest($2::text[], $3::text[], $4::text[]) AS r(serial, result, message)
         WHERE d.token_id = $1 AND d.serial = r.serial",
    )
    .bind(token_id)
    .bind(serials)
    .bind(results)
    .bind(messages)
    .execute(conn)
    .await?;
    Ok(())
}

/// Devices that want this profile.
pub async fn count_wanting(conn: &mut PgConnection, profile_id: &str) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM ade_devices WHERE desired_profile_id = $1").bind(profile_id).fetch_one(conn).await?)
}

pub async fn count_devices(conn: &mut PgConnection, token_id: &str) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM ade_devices WHERE token_id = $1 AND op_type IS DISTINCT FROM 'deleted'").bind(token_id).fetch_one(conn).await?)
}

// ---------------------------------------------------------------------------------------------------------------
// Profiles
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct Profile {
    pub id: String,
    pub token_id: String,
    pub name: String,
    pub settings: AdeProfileSettings,
    pub apple_uuid: Option<String>,
    pub define_state: DefineState,
    pub define_attempts: i32,
    pub define_attempted_at: Option<OffsetDateTime>,
    pub define_message: String,
    pub created_at: OffsetDateTime,
    pub created_by: String,
    pub updated_at: OffsetDateTime,
    /// How devices of this profile get their identity certificate; `None`: the `enroll.identity_source` setting.
    pub identity_source: Option<fc_domain::IdentityKind>,
}

const PROFILE_COLUMNS: &str = "id, token_id, name, settings, apple_uuid, define_state, define_attempts, define_attempted_at, define_message, created_at, created_by, updated_at, identity_source";

fn profile_from(r: &PgRow) -> Result<Profile> {
    let state: String = r.try_get("define_state")?;
    let settings: Value = r.try_get("settings")?;
    Ok(Profile {
        id: r.try_get("id")?,
        token_id: r.try_get("token_id")?,
        name: r.try_get("name")?,
        settings: serde_json::from_value(settings).map_err(|e| StoreError::Corrupt(format!("profile settings: {e}")))?,
        apple_uuid: r.try_get("apple_uuid")?,
        define_state: DefineState::parse(&state).ok_or_else(|| StoreError::Corrupt(format!("define state {state:?}")))?,
        define_attempts: r.try_get("define_attempts")?,
        define_attempted_at: r.try_get("define_attempted_at")?,
        define_message: r.try_get("define_message")?,
        created_at: r.try_get("created_at")?,
        created_by: r.try_get("created_by")?,
        updated_at: r.try_get("updated_at")?,
        identity_source: r
            .try_get::<Option<String>, _>("identity_source")?
            .map(|s| fc_domain::IdentityKind::parse(&s).ok_or_else(|| StoreError::Corrupt(format!("identity source {s:?}"))))
            .transpose()?,
    })
}

/// Sets how devices of the profile get their identity certificate (`None`: follow the setting).
pub async fn set_profile_identity(conn: &mut PgConnection, id: &str, source: Option<fc_domain::IdentityKind>) -> Result<()> {
    sqlx::query("UPDATE ade_profiles SET identity_source = $2, updated_at = now() WHERE id = $1").bind(id).bind(source.map(fc_domain::IdentityKind::as_str)).execute(conn).await?;
    Ok(())
}

pub async fn create_profile(conn: &mut PgConnection, id: &str, token_id: &str, name: &str, settings: &AdeProfileSettings, by: &str) -> Result<Profile> {
    let settings = serde_json::to_value(settings).map_err(|e| StoreError::Corrupt(e.to_string()))?;
    let row = sqlx::query(&format!("INSERT INTO ade_profiles (id, token_id, name, settings, created_by) VALUES ($1, $2, $3, $4, $5) RETURNING {PROFILE_COLUMNS}"))
        .bind(id)
        .bind(token_id)
        .bind(name)
        .bind(settings)
        .bind(by)
        .fetch_one(conn)
        .await
        .map_err(|e| unique(e, &format!("a profile named {name:?} for this token")))?;
    profile_from(&row)
}

pub async fn get_profile(conn: &mut PgConnection, id: &str) -> Result<Option<Profile>> {
    let row = sqlx::query(&format!("SELECT {PROFILE_COLUMNS} FROM ade_profiles WHERE id = $1")).bind(id).fetch_optional(conn).await?;
    row.as_ref().map(profile_from).transpose()
}

/// Oldest first (ids are UUIDs version 7); `after` is the last id of the previous page.
pub async fn list_profiles(conn: &mut PgConnection, token_id: Option<&str>, limit: i64, after: Option<&str>) -> Result<Vec<Profile>> {
    let rows = sqlx::query(&format!("SELECT {PROFILE_COLUMNS} FROM ade_profiles WHERE ($1::text IS NULL OR token_id = $1) AND ($2::text IS NULL OR id > $2) ORDER BY id LIMIT $3"))
        .bind(token_id)
        .bind(after)
        .bind(limit)
        .fetch_all(conn)
        .await?;
    rows.iter().map(profile_from).collect()
}

/// Changes a profile's settings: it must be defined with Apple again (Apple has no call to change a profile).
pub async fn update_profile(conn: &mut PgConnection, id: &str, settings: &AdeProfileSettings) -> Result<Option<Profile>> {
    let settings = serde_json::to_value(settings).map_err(|e| StoreError::Corrupt(e.to_string()))?;
    let row = sqlx::query(&format!("UPDATE ade_profiles SET settings = $2, define_state = 'pending', updated_at = now() WHERE id = $1 RETURNING {PROFILE_COLUMNS}"))
        .bind(id)
        .bind(settings)
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(profile_from).transpose()
}

/// Records one attempt to define the profile with Apple. A new uuid replaces the old one; none keeps it.
pub async fn record_define(conn: &mut PgConnection, id: &str, state: DefineState, apple_uuid: Option<&str>, message: &str) -> Result<()> {
    sqlx::query(
        "UPDATE ade_profiles SET define_state = $2, apple_uuid = COALESCE($3, apple_uuid), define_message = $4,
             define_attempts = define_attempts + 1, define_attempted_at = now(), updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(state.as_str())
    .bind(apple_uuid)
    .bind(message)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn delete_profile(conn: &mut PgConnection, id: &str) -> Result<bool> {
    // A token's default profile pointer goes with it.
    sqlx::query("UPDATE ade_tokens SET default_profile_id = NULL, auto_assign = false WHERE default_profile_id = $1").bind(id).execute(&mut *conn).await?;
    Ok(sqlx::query("DELETE FROM ade_profiles WHERE id = $1").bind(id).execute(conn).await?.rows_affected() > 0)
}
