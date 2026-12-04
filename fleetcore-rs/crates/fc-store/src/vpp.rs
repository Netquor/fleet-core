//! Apps and Books in the database: service tokens (sealed), the assets and license counts last read from Apple, and one row
//! for every license wanted. Every statement over many licenses is one statement; the workers that call Apple claim rows
//! with `FOR UPDATE SKIP LOCKED`, so instances share the work.

use crate::{secs, Result};
use fc_domain::vpp::{Asset, LicenseState, Want};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use std::time::Duration;
use time::OffsetDateTime;

#[derive(Debug, Clone, PartialEq)]
pub struct TokenRow {
    pub id: String,
    pub name: String,
    pub org_name: String,
    pub location_name: String,
    pub country: String,
    pub expires_at: Option<OffsetDateTime>,
    pub max_batch: i32,
    pub sync_state: String,
    pub sync_message: String,
    pub sync_requested_at: Option<OffsetDateTime>,
    pub sync_started_at: Option<OffsetDateTime>,
    pub synced_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

const TOKEN_COLUMNS: &str = "id, name, org_name, location_name, country, expires_at, max_batch, sync_state, sync_message, sync_requested_at, sync_started_at, synced_at, created_at, updated_at";

fn token(r: &PgRow) -> Result<TokenRow> {
    Ok(TokenRow {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        org_name: r.try_get("org_name")?,
        location_name: r.try_get("location_name")?,
        country: r.try_get("country")?,
        expires_at: r.try_get("expires_at")?,
        max_batch: r.try_get("max_batch")?,
        sync_state: r.try_get("sync_state")?,
        sync_message: r.try_get("sync_message")?,
        sync_requested_at: r.try_get("sync_requested_at")?,
        sync_started_at: r.try_get("sync_started_at")?,
        synced_at: r.try_get("synced_at")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

/// What a token is stored with.
#[derive(Debug, Clone)]
pub struct NewToken<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub sealed: &'a [u8],
    pub org_name: &'a str,
    pub location_name: &'a str,
    pub country: &'a str,
    pub expires_at: Option<OffsetDateTime>,
    pub max_batch: i32,
}

/// Stores a token under its name; a token of that name is replaced (keeping its id and its licenses) and its next sync is
/// asked for.
pub async fn put_token(conn: &mut PgConnection, t: &NewToken<'_>) -> Result<TokenRow> {
    let r = sqlx::query(&format!(
        "INSERT INTO vpp_tokens (id, name, token_sealed, org_name, location_name, country, expires_at, max_batch, sync_requested_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
         ON CONFLICT (name) DO UPDATE SET token_sealed = EXCLUDED.token_sealed, org_name = EXCLUDED.org_name, location_name = EXCLUDED.location_name,
                country = EXCLUDED.country, expires_at = EXCLUDED.expires_at, max_batch = EXCLUDED.max_batch, sync_state = 'never', sync_message = '',
                sync_requested_at = now(), updated_at = now()
         RETURNING {TOKEN_COLUMNS}"
    ))
    .bind(t.id)
    .bind(t.name)
    .bind(t.sealed)
    .bind(t.org_name)
    .bind(t.location_name)
    .bind(t.country)
    .bind(t.expires_at)
    .bind(t.max_batch)
    .fetch_one(conn)
    .await?;
    token(&r)
}

/// A token by id or by name.
pub async fn get_token(conn: &mut PgConnection, id_or_name: &str) -> Result<Option<TokenRow>> {
    let r = sqlx::query(&format!("SELECT {TOKEN_COLUMNS} FROM vpp_tokens WHERE id = $1 OR name = $1")).bind(id_or_name).fetch_optional(conn).await?;
    r.as_ref().map(token).transpose()
}

pub async fn list_tokens(conn: &mut PgConnection) -> Result<Vec<TokenRow>> {
    let rows = sqlx::query(&format!("SELECT {TOKEN_COLUMNS} FROM vpp_tokens ORDER BY name")).fetch_all(conn).await?;
    rows.iter().map(token).collect()
}

/// The sealed token, for calling Apple.
pub async fn token_secret(conn: &mut PgConnection, id: &str) -> Result<Option<Vec<u8>>> {
    Ok(sqlx::query_scalar("SELECT token_sealed FROM vpp_tokens WHERE id = $1").bind(id).fetch_optional(conn).await?)
}

pub async fn delete_token(conn: &mut PgConnection, id: &str) -> Result<bool> {
    Ok(sqlx::query("DELETE FROM vpp_tokens WHERE id = $1").bind(id).execute(conn).await?.rows_affected() > 0)
}

/// Asks for a sync as soon as a worker looks.
pub async fn request_sync(conn: &mut PgConnection, id: &str) -> Result<bool> {
    Ok(sqlx::query("UPDATE vpp_tokens SET sync_requested_at = now() WHERE id = $1").bind(id).execute(conn).await?.rows_affected() > 0)
}

/// The tokens whose sync is due: asked for, never done, or older than `interval`. A sync that started and never ended counts
/// as due once it is older than `interval` too (the instance that ran it is gone).
pub async fn due_tokens(conn: &mut PgConnection, interval: Duration) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM vpp_tokens
         WHERE sync_requested_at IS NOT NULL OR synced_at IS NULL OR synced_at < now() - make_interval(secs => $1)
         ORDER BY COALESCE(synced_at, 'epoch') LIMIT 100",
    )
    .bind(secs(interval))
    .fetch_all(conn)
    .await?)
}

/// Marks a sync started and returns its start time (what `seen` marks are compared with). Clears the request.
pub async fn begin_sync(conn: &mut PgConnection, id: &str) -> Result<OffsetDateTime> {
    Ok(sqlx::query_scalar("UPDATE vpp_tokens SET sync_started_at = now(), sync_requested_at = NULL WHERE id = $1 RETURNING sync_started_at").bind(id).fetch_one(conn).await?)
}

/// Records how a sync ended. Returns the state it had before, so a change can be announced.
pub async fn end_sync(conn: &mut PgConnection, id: &str, state: &str, message: &str, ok: bool) -> Result<Option<String>> {
    let old: Option<String> = sqlx::query_scalar(
        "WITH o AS (SELECT sync_state FROM vpp_tokens WHERE id = $1 FOR UPDATE),
              u AS (UPDATE vpp_tokens SET sync_state = $2, sync_message = $3, synced_at = CASE WHEN $4 THEN now() ELSE synced_at END, updated_at = now() WHERE id = $1 RETURNING 1)
         SELECT sync_state FROM o",
    )
    .bind(id)
    .bind(state)
    .bind(message)
    .bind(ok)
    .fetch_optional(conn)
    .await?;
    Ok(old)
}

/// Updates what the token's location says (from Apple's client config).
pub async fn set_location(conn: &mut PgConnection, id: &str, location_name: &str, country: &str, max_batch: i32) -> Result<()> {
    sqlx::query("UPDATE vpp_tokens SET location_name = $2, country = $3, max_batch = $4, updated_at = now() WHERE id = $1").bind(id).bind(location_name).bind(country).bind(max_batch).execute(conn).await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Assets
// ---------------------------------------------------------------------------------------------------------------

/// Stores a page of assets (replacing the counts of those already there), marked seen at `seen_at`. One statement.
pub async fn upsert_assets(conn: &mut PgConnection, token_id: &str, assets: &[Asset], seen_at: OffsetDateTime) -> Result<u64> {
    if assets.is_empty() {
        return Ok(0);
    }
    let platforms: Vec<String> = assets.iter().map(|a| a.supported_platforms.join(",")).collect();
    Ok(sqlx::query(
        "INSERT INTO vpp_assets (token_id, adam_id, pricing_param, product_type, device_assignable, revocable, supported_platforms, total, assigned, retired, available, seen_at)
         SELECT $1, t.adam, t.pricing, t.ptype, t.dev, t.rev, CASE WHEN t.platforms = '' THEN '{}'::text[] ELSE string_to_array(t.platforms, ',') END, t.total, t.assigned, t.retired, t.available, $12
         FROM unnest($2::text[], $3::text[], $4::text[], $5::bool[], $6::bool[], $7::text[], $8::bigint[], $9::bigint[], $10::bigint[], $11::bigint[])
              AS t(adam, pricing, ptype, dev, rev, platforms, total, assigned, retired, available)
         ORDER BY t.adam
         ON CONFLICT (token_id, adam_id) DO UPDATE SET pricing_param = EXCLUDED.pricing_param, product_type = EXCLUDED.product_type,
                device_assignable = EXCLUDED.device_assignable, revocable = EXCLUDED.revocable, supported_platforms = EXCLUDED.supported_platforms,
                total = EXCLUDED.total, assigned = EXCLUDED.assigned, retired = EXCLUDED.retired, available = EXCLUDED.available, seen_at = EXCLUDED.seen_at",
    )
    .bind(token_id)
    .bind(assets.iter().map(|a| a.adam_id.as_str()).collect::<Vec<_>>())
    .bind(assets.iter().map(|a| a.pricing_param.as_str()).collect::<Vec<_>>())
    .bind(assets.iter().map(|a| a.product_type.as_str()).collect::<Vec<_>>())
    .bind(assets.iter().map(|a| a.device_assignable).collect::<Vec<_>>())
    .bind(assets.iter().map(|a| a.revocable).collect::<Vec<_>>())
    .bind(platforms)
    .bind(assets.iter().map(|a| a.total).collect::<Vec<_>>())
    .bind(assets.iter().map(|a| a.assigned).collect::<Vec<_>>())
    .bind(assets.iter().map(|a| a.retired).collect::<Vec<_>>())
    .bind(assets.iter().map(|a| a.available).collect::<Vec<_>>())
    .bind(seen_at)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Forgets assets Apple no longer lists (not seen by the sync that began at `before`).
pub async fn drop_unseen_assets(conn: &mut PgConnection, token_id: &str, before: OffsetDateTime) -> Result<u64> {
    Ok(sqlx::query("DELETE FROM vpp_assets WHERE token_id = $1 AND seen_at < $2").bind(token_id).bind(before).execute(conn).await?.rows_affected())
}

fn asset(r: &PgRow) -> Result<Asset> {
    Ok(Asset {
        adam_id: r.try_get("adam_id")?,
        pricing_param: r.try_get("pricing_param")?,
        product_type: r.try_get("product_type")?,
        device_assignable: r.try_get("device_assignable")?,
        revocable: r.try_get("revocable")?,
        supported_platforms: r.try_get("supported_platforms")?,
        total: r.try_get("total")?,
        assigned: r.try_get("assigned")?,
        retired: r.try_get("retired")?,
        available: r.try_get("available")?,
    })
}

/// Assets of a token after `after` (an App Store id), at most `limit`.
pub async fn list_assets(conn: &mut PgConnection, token_id: &str, after: &str, limit: i64) -> Result<Vec<Asset>> {
    let rows = sqlx::query("SELECT adam_id, pricing_param, product_type, device_assignable, revocable, supported_platforms, total, assigned, retired, available FROM vpp_assets WHERE token_id = $1 AND adam_id > $2 ORDER BY adam_id LIMIT $3")
        .bind(token_id)
        .bind(after)
        .bind(limit)
        .fetch_all(conn)
        .await?;
    rows.iter().map(asset).collect()
}

/// The assets of a token among these App Store ids.
pub async fn assets_of(conn: &mut PgConnection, token_id: &str, adam_ids: &[String]) -> Result<Vec<Asset>> {
    let rows = sqlx::query("SELECT adam_id, pricing_param, product_type, device_assignable, revocable, supported_platforms, total, assigned, retired, available FROM vpp_assets WHERE token_id = $1 AND adam_id = ANY($2)")
        .bind(token_id)
        .bind(adam_ids)
        .fetch_all(conn)
        .await?;
    rows.iter().map(asset).collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Licenses
// ---------------------------------------------------------------------------------------------------------------

/// A license somebody wants: which token (by name; empty means the only token there is), which app, which device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseWant {
    pub token: String,
    pub adam_id: String,
    pub serial: String,
}

/// What asking for licenses did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Requested {
    /// Rows written (new, or changed: a row already asking for this is left alone).
    pub written: u64,
    /// Wants no token matched (the name is unknown, or the name is empty and there is not exactly one token).
    pub unmatched: i64,
}

/// Records that these licenses are wanted (`Want::Assigned`) or no longer wanted (`Want::Revoked`), in one statement. A row
/// that already wants it is left alone; one that failed is asked again; one that wanted the other thing is turned round and its
/// attempts start over.
pub async fn request(conn: &mut PgConnection, wants: &[LicenseWant], desired: Want, by: &str) -> Result<Requested> {
    if wants.is_empty() {
        return Ok(Requested::default());
    }
    let r = sqlx::query(
        "WITH w AS (SELECT DISTINCT x.token, x.adam, x.serial FROM unnest($1::text[], $2::text[], $3::text[]) AS x(token, adam, serial)),
              m AS (SELECT t.id AS token_id, w.adam, w.serial FROM w
                    JOIN vpp_tokens t ON t.name = w.token OR (w.token = '' AND (SELECT count(*) FROM vpp_tokens) = 1)),
              ins AS (INSERT INTO vpp_assignments AS v (token_id, adam_id, serial_number, desired, requested_by)
                      SELECT token_id, adam, serial, $4, $5 FROM m ORDER BY 1, 2, 3
                      ON CONFLICT (token_id, adam_id, serial_number) DO UPDATE SET
                          desired = EXCLUDED.desired,
                          state = CASE WHEN v.state = 'failed' THEN 'requested' ELSE v.state END,
                          attempts = 0, next_attempt_at = now(), error = '', updated_at = now(), requested_by = EXCLUDED.requested_by
                      WHERE v.desired <> EXCLUDED.desired OR v.state = 'failed'
                      RETURNING 1)
         SELECT (SELECT count(*) FROM ins) AS written, (SELECT count(*) FROM w) - (SELECT count(*) FROM m) AS unmatched",
    )
    .bind(wants.iter().map(|w| w.token.as_str()).collect::<Vec<_>>())
    .bind(wants.iter().map(|w| w.adam_id.as_str()).collect::<Vec<_>>())
    .bind(wants.iter().map(|w| w.serial.as_str()).collect::<Vec<_>>())
    .bind(desired.as_str())
    .bind(by)
    .fetch_one(conn)
    .await?;
    Ok(Requested { written: r.try_get::<i64, _>("written")?.max(0) as u64, unmatched: r.try_get("unmatched")? })
}

/// Records the same for every member of a group and one app, without listing them.
pub async fn request_group(conn: &mut PgConnection, token: &str, adam_id: &str, group_id: &str, desired: Want, by: &str) -> Result<Requested> {
    let r = sqlx::query(
        "WITH t AS (SELECT id FROM vpp_tokens WHERE name = $1 OR ($1 = '' AND (SELECT count(*) FROM vpp_tokens) = 1)),
              s AS (SELECT DISTINCT e.serial_number AS serial FROM group_members m JOIN enrollments e ON e.id = m.enrollment_id
                    WHERE m.group_id = $3 AND e.parent_id IS NULL AND e.serial_number IS NOT NULL),
              ins AS (INSERT INTO vpp_assignments AS v (token_id, adam_id, serial_number, desired, requested_by)
                      SELECT t.id, $2, s.serial, $4, $5 FROM t, s ORDER BY 1, 3
                      ON CONFLICT (token_id, adam_id, serial_number) DO UPDATE SET
                          desired = EXCLUDED.desired, state = CASE WHEN v.state = 'failed' THEN 'requested' ELSE v.state END,
                          attempts = 0, next_attempt_at = now(), error = '', updated_at = now(), requested_by = EXCLUDED.requested_by
                      WHERE v.desired <> EXCLUDED.desired OR v.state = 'failed'
                      RETURNING 1)
         SELECT (SELECT count(*) FROM ins) AS written, (SELECT count(*) FROM t) AS tokens",
    )
    .bind(token)
    .bind(adam_id)
    .bind(group_id)
    .bind(desired.as_str())
    .bind(by)
    .fetch_one(conn)
    .await?;
    let tokens: i64 = r.try_get("tokens")?;
    Ok(Requested { written: r.try_get::<i64, _>("written")?.max(0) as u64, unmatched: i64::from(tokens == 0) })
}

/// A license row a worker works on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Work {
    pub token_id: String,
    pub adam_id: String,
    pub serial: String,
    pub desired: Want,
    pub attempts: i32,
}

/// Takes up to `limit` license rows that are not in step and are due (not waiting for an event), for `lease`.
pub async fn claim_work(conn: &mut PgConnection, limit: i64, lease: Duration, max_attempts: i32) -> Result<Vec<Work>> {
    let rows = sqlx::query(
        "WITH c AS (SELECT token_id, adam_id, serial_number FROM vpp_assignments
                    WHERE state <> desired AND state <> 'pending' AND attempts < $3 AND next_attempt_at <= now() AND (claimed_until IS NULL OR claimed_until < now())
                    ORDER BY token_id, adam_id, desired, serial_number LIMIT $1 FOR UPDATE SKIP LOCKED)
         UPDATE vpp_assignments v SET claimed_until = now() + make_interval(secs => $2)
         FROM c WHERE v.token_id = c.token_id AND v.adam_id = c.adam_id AND v.serial_number = c.serial_number
         RETURNING v.token_id, v.adam_id, v.serial_number, v.desired, v.attempts",
    )
    .bind(limit)
    .bind(secs(lease))
    .bind(max_attempts)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            let d: String = r.try_get("desired")?;
            Ok(Work { token_id: r.try_get("token_id")?, adam_id: r.try_get("adam_id")?, serial: r.try_get("serial_number")?, desired: Want::parse(&d).unwrap_or(Want::Assigned), attempts: r.try_get("attempts")? })
        })
        .collect()
}

/// Apple accepted a request for these serials (one app, one direction): they now wait for `event_id`, polled again in `poll`.
pub async fn mark_sent(conn: &mut PgConnection, token_id: &str, adam_id: &str, desired: Want, serials: &[String], event_id: &str, poll: Duration) -> Result<u64> {
    Ok(sqlx::query(
        "UPDATE vpp_assignments SET state = 'pending', event_id = $5, claimed_until = NULL, next_attempt_at = now() + make_interval(secs => $6), updated_at = now()
         WHERE token_id = $1 AND adam_id = $2 AND desired = $3 AND serial_number = ANY($4) AND state <> 'pending'",
    )
    .bind(token_id)
    .bind(adam_id)
    .bind(desired.as_str())
    .bind(serials)
    .bind(event_id)
    .bind(secs(poll))
    .execute(conn)
    .await?
    .rows_affected())
}

/// A request for these serials was refused (or could not be made): they are failed with `error` and tried again after a
/// backoff that grows with their attempts, until they run out of attempts.
pub async fn mark_failed(conn: &mut PgConnection, token_id: &str, adam_id: &str, desired: Want, serials: &[String], error: &str, retry: bool) -> Result<u64> {
    Ok(sqlx::query(
        "UPDATE vpp_assignments SET state = 'failed', error = $5, attempts = attempts + 1, claimed_until = NULL, updated_at = now(),
                next_attempt_at = now() + make_interval(secs => CASE WHEN $6 THEN least(60 * (1 << least(attempts, 6)), 3600) ELSE 86400 END)
         WHERE token_id = $1 AND adam_id = $2 AND desired = $3 AND serial_number = ANY($4)",
    )
    .bind(token_id)
    .bind(adam_id)
    .bind(desired.as_str())
    .bind(serials)
    .bind(error)
    .bind(retry)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Puts claimed rows back to be tried at once (a call that never reached Apple, a rate limit).
pub async fn unclaim(conn: &mut PgConnection, token_id: &str, adam_id: &str, desired: Want, serials: &[String], wait: Duration) -> Result<u64> {
    Ok(sqlx::query(
        "UPDATE vpp_assignments SET claimed_until = NULL, next_attempt_at = now() + make_interval(secs => $5)
         WHERE token_id = $1 AND adam_id = $2 AND desired = $3 AND serial_number = ANY($4) AND state <> 'pending'",
    )
    .bind(token_id)
    .bind(adam_id)
    .bind(desired.as_str())
    .bind(serials)
    .bind(secs(wait))
    .execute(conn)
    .await?
    .rows_affected())
}

/// Takes up to `limit` rows that wait for an event and are due, for `lease`, and returns the distinct events among them
/// `(token id, event id)`.
pub async fn claim_events(conn: &mut PgConnection, limit: i64, lease: Duration) -> Result<Vec<(String, String)>> {
    let rows = sqlx::query(
        "WITH c AS (SELECT token_id, adam_id, serial_number FROM vpp_assignments
                    WHERE state = 'pending' AND next_attempt_at <= now() AND (claimed_until IS NULL OR claimed_until < now())
                    ORDER BY next_attempt_at LIMIT $1 FOR UPDATE SKIP LOCKED),
              u AS (UPDATE vpp_assignments v SET claimed_until = now() + make_interval(secs => $2)
                    FROM c WHERE v.token_id = c.token_id AND v.adam_id = c.adam_id AND v.serial_number = c.serial_number
                    RETURNING v.token_id, v.event_id)
         SELECT DISTINCT token_id, event_id FROM u WHERE event_id IS NOT NULL ORDER BY 1, 2",
    )
    .bind(limit)
    .bind(secs(lease))
    .fetch_all(conn)
    .await?;
    rows.iter().map(|r| Ok((r.try_get("token_id")?, r.try_get("event_id")?))).collect()
}

/// An event is not finished at Apple: asked again after `wait`.
pub async fn defer_event(conn: &mut PgConnection, token_id: &str, event_id: &str, wait: Duration) -> Result<u64> {
    Ok(sqlx::query("UPDATE vpp_assignments SET claimed_until = NULL, next_attempt_at = now() + make_interval(secs => $3) WHERE token_id = $1 AND event_id = $2 AND state = 'pending'")
        .bind(token_id)
        .bind(event_id)
        .bind(secs(wait))
        .execute(conn)
        .await?
        .rows_affected())
}

/// An event ended. Complete: its rows are in step (`state = desired`). Failed: they are failed, with Apple's word for it.
/// Returns `(adam id, serial number, desired)` of every row that changed, for the caller to look at the devices again.
pub async fn settle_event(conn: &mut PgConnection, token_id: &str, event_id: &str, complete: bool, error: &str) -> Result<Vec<(String, String, Want)>> {
    let rows = sqlx::query(
        "UPDATE vpp_assignments SET
                state = CASE WHEN $3 THEN desired ELSE 'failed' END,
                error = CASE WHEN $3 THEN '' ELSE $4 END,
                attempts = CASE WHEN $3 THEN 0 ELSE attempts + 1 END,
                next_attempt_at = CASE WHEN $3 THEN now() ELSE now() + make_interval(secs => least(60 * (1 << least(attempts, 6)), 3600)) END,
                claimed_until = NULL, updated_at = now()
         WHERE token_id = $1 AND event_id = $2 AND state = 'pending'
         RETURNING adam_id, serial_number, desired",
    )
    .bind(token_id)
    .bind(event_id)
    .bind(complete)
    .bind(error)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            let d: String = r.try_get("desired")?;
            Ok((r.try_get("adam_id")?, r.try_get("serial_number")?, Want::parse(&d).unwrap_or(Want::Assigned)))
        })
        .collect()
}

/// A page of what Apple says is assigned: `(adam id, serial number)`. A license assigned outside fleetcore is recorded as wanted
/// and held (so fleetcore never takes it away on its own, and a device that has it is not asked for another); one a row
/// already says is held is not written at all, so a sync of a million licenses that have not changed writes nothing. Returns
/// the serial numbers whose row changed, for the caller to look at those devices again.
///
/// This only adds: a license revoked at Apple's end by someone else is not noticed here, because noticing needs a mark on every
/// row for every sync. The next request for it that Apple refuses, or a sync after the row is asked for again, finds out.
pub async fn sync_assignments_page(conn: &mut PgConnection, token_id: &str, held: &[(String, String)]) -> Result<Vec<String>> {
    if held.is_empty() {
        return Ok(Vec::new());
    }
    let adams: Vec<&str> = held.iter().map(|h| h.0.as_str()).collect();
    let serials: Vec<&str> = held.iter().map(|h| h.1.as_str()).collect();
    Ok(sqlx::query_scalar(
        "INSERT INTO vpp_assignments AS v (token_id, adam_id, serial_number, desired, state, requested_by)
         SELECT DISTINCT $1, t.a, t.s, 'assigned', 'assigned', 'apple' FROM unnest($2::text[], $3::text[]) AS t(a, s) ORDER BY 2, 3
         ON CONFLICT (token_id, adam_id, serial_number) DO UPDATE SET
             state = CASE WHEN v.state = 'pending' AND v.desired = 'revoked' THEN v.state ELSE 'assigned' END, error = '', updated_at = now()
         WHERE v.state <> 'assigned' AND NOT (v.state = 'pending' AND v.desired = 'revoked')
         RETURNING serial_number",
    )
    .bind(token_id)
    .bind(adams)
    .bind(serials)
    .fetch_all(conn)
    .await?)
}

/// One license row, as the management API shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseRow {
    pub token_id: String,
    pub adam_id: String,
    pub serial_number: String,
    pub desired: Want,
    pub state: LicenseState,
    pub error: String,
    pub attempts: i32,
    pub updated_at: OffsetDateTime,
}

/// Licenses by app and/or serial number, keyset-paged by `(adam id, serial number)`.
pub async fn list_licenses(conn: &mut PgConnection, token_id: &str, adam_id: Option<&str>, serial: Option<&str>, state: Option<&str>, after: Option<(&str, &str)>, limit: i64) -> Result<Vec<LicenseRow>> {
    let rows = sqlx::query(
        "SELECT token_id, adam_id, serial_number, desired, state, error, attempts, updated_at FROM vpp_assignments
         WHERE token_id = $1 AND ($2::text IS NULL OR adam_id = $2) AND ($3::text IS NULL OR serial_number = $3) AND ($4::text IS NULL OR state = $4)
           AND ($5::text IS NULL OR (adam_id, serial_number) > ($5, $6))
         ORDER BY adam_id, serial_number LIMIT $7",
    )
    .bind(token_id)
    .bind(adam_id)
    .bind(serial)
    .bind(state)
    .bind(after.map(|a| a.0))
    .bind(after.map(|a| a.1).unwrap_or_default())
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            let (d, s): (String, String) = (r.try_get("desired")?, r.try_get("state")?);
            Ok(LicenseRow {
                token_id: r.try_get("token_id")?,
                adam_id: r.try_get("adam_id")?,
                serial_number: r.try_get("serial_number")?,
                desired: Want::parse(&d).unwrap_or(Want::Assigned),
                state: LicenseState::parse(&s).unwrap_or(LicenseState::Failed),
                error: r.try_get("error")?,
                attempts: r.try_get("attempts")?,
                updated_at: r.try_get("updated_at")?,
            })
        })
        .collect()
}

/// Counts of license rows by state, for the gauges and the status call.
pub async fn license_counts(conn: &mut PgConnection) -> Result<Vec<(String, i64)>> {
    let rows = sqlx::query("SELECT state, count(*) AS n FROM vpp_assignments GROUP BY state ORDER BY state").fetch_all(conn).await?;
    rows.iter().map(|r| Ok((r.try_get("state")?, r.try_get("n")?))).collect()
}

/// Deletes license rows that were revoked more than `older` ago, at most `limit`.
pub async fn prune_revoked(conn: &mut PgConnection, older: Duration, limit: i64) -> Result<u64> {
    Ok(sqlx::query(
        "DELETE FROM vpp_assignments WHERE (token_id, adam_id, serial_number) IN
            (SELECT token_id, adam_id, serial_number FROM vpp_assignments WHERE state = 'revoked' AND desired = 'revoked' AND updated_at < now() - make_interval(secs => $1) LIMIT $2)",
    )
    .bind(secs(older))
    .bind(limit)
    .execute(conn)
    .await?
    .rows_affected())
}
