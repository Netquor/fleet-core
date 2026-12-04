//! ACME state: accounts, the nonces that were used, the one-use grants orders are opened with, and the orders.
//!
//! Everything a device-facing ACME request writes is a single small statement, and what spends something (a nonce, a
//! grant, an order's one finalization) decides and spends in one statement, so two requests racing for it cannot both win.

use crate::{Result, StoreError};
use fc_domain::acme::{Expected, OrderStatus};
use fc_domain::link::Params;
use serde_json::Value;
use sqlx::{postgres::PgRow, PgConnection, Row};
use time::OffsetDateTime;

/// Hash expression for a grant (the profile's `ClientIdentifier`). The prefix keeps a grant from being usable as a code or
/// a SCEP challenge, or the reverse.
macro_rules! grant_hash {
    ($p:literal) => {
        concat!("sha256(convert_to('fleetcore-acme-grant:' || ", $p, "::text, 'UTF8'))")
    };
}
pub(crate) use grant_hash as grant_hash_sql;

fn json<T: serde::Serialize>(v: &T) -> Result<Value> {
    serde_json::to_value(v).map_err(|e| StoreError::Corrupt(e.to_string()))
}

fn from_json<T: serde::de::DeserializeOwned>(v: Value, what: &str) -> Result<T> {
    serde_json::from_value(v).map_err(|e| StoreError::Corrupt(format!("{what}: {e}")))
}

// ---------------------------------------------------------------------------------------------------------------
// Nonces
// ---------------------------------------------------------------------------------------------------------------

/// Records that the nonce with this id was used. `false` when it was used before (on any instance): the request is
/// refused with `badNonce`.
pub async fn use_nonce(conn: &mut PgConnection, id: &[u8], expires_at: OffsetDateTime) -> Result<bool> {
    let r = sqlx::query("INSERT INTO acme_nonces (id, expires_at) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING").bind(id).bind(expires_at).execute(conn).await?;
    Ok(r.rows_affected() == 1)
}

// ---------------------------------------------------------------------------------------------------------------
// Accounts
// ---------------------------------------------------------------------------------------------------------------

/// Stores the account for a key. `true` when it is new, `false` when the key had an account already.
pub async fn put_account(conn: &mut PgConnection, id: &str, jwk: &str) -> Result<bool> {
    let r = sqlx::query("INSERT INTO acme_accounts (id, jwk) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING").bind(id).bind(jwk).execute(conn).await?;
    Ok(r.rows_affected() == 1)
}

/// The account's key, canonical JSON.
pub async fn get_account(conn: &mut PgConnection, id: &str) -> Result<Option<String>> {
    Ok(sqlx::query_scalar("SELECT jwk FROM acme_accounts WHERE id = $1").bind(id).fetch_optional(conn).await?)
}

// ---------------------------------------------------------------------------------------------------------------
// Grants
// ---------------------------------------------------------------------------------------------------------------

/// What an ACME grant was made for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub link_id: Option<String>,
    /// `device` or `user_enrollment`.
    pub mode: String,
    pub params: Params,
    pub origin: Value,
    pub expected: Expected,
}

/// Stores a grant: only its hash is kept.
pub async fn put_grant(conn: &mut PgConnection, secret: &str, secs: f64, g: &Grant) -> Result<()> {
    sqlx::query(&format!(
        "INSERT INTO acme_grants (hash, link_id, expires_at, mode, params, origin, expected)
         VALUES ({}, $2, now() + make_interval(secs => $3), $4, $5, $6, $7)",
        grant_hash!("$1")
    ))
    .bind(secret)
    .bind(g.link_id.as_deref())
    .bind(secs)
    .bind(&g.mode)
    .bind(json(&g.params)?)
    .bind(&g.origin)
    .bind(json(&g.expected)?)
    .execute(conn)
    .await?;
    Ok(())
}

/// Spends the grant if it exists and has not expired: one `DELETE ... RETURNING`, so of two orders opened with one grant
/// the second finds nothing. A grant of a revoked link was deleted with it.
pub async fn take_grant(conn: &mut PgConnection, secret: &str) -> Result<Option<Grant>> {
    let row = sqlx::query(&format!("DELETE FROM acme_grants WHERE hash = {} AND expires_at > now() RETURNING link_id, mode, params, origin, expected", grant_hash!("$1")))
        .bind(secret)
        .fetch_optional(conn)
        .await?;
    row.map(|r| {
        Ok(Grant {
            link_id: r.try_get("link_id")?,
            mode: r.try_get("mode")?,
            params: from_json(r.try_get("params")?, "grant params")?,
            origin: r.try_get("origin")?,
            expected: from_json(r.try_get("expected")?, "grant expectations")?,
        })
    })
    .transpose()
}

// ---------------------------------------------------------------------------------------------------------------
// Orders
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct Order {
    pub id: String,
    pub account_id: String,
    pub identifier: String,
    /// What it stands at now: an order whose time ran out while it was pending or ready is `Invalid`.
    pub status: OrderStatus,
    pub expired: bool,
    /// `require`, `prefer` or `off`, as when the order was opened.
    pub policy: String,
    pub mode: String,
    pub token: String,
    pub link_id: Option<String>,
    pub params: Params,
    pub origin: Value,
    pub expected: Expected,
    /// `none`, `verified`, `absent` or `refused`.
    pub attestation: String,
    pub attested: Option<Value>,
    pub attested_key: Option<Vec<u8>>,
    pub error: String,
    pub cert_sha256: Option<Vec<u8>>,
    pub cert_der: Option<Vec<u8>>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

const ORDER_COLUMNS: &str = "id, account_id, identifier, (expires_at <= now() AND status IN ('pending', 'ready')) AS expired, status, policy, mode, token, link_id, params,
    origin, expected, attestation, attested, attested_key, error, cert_sha256, cert_der, created_at, expires_at";

fn order_from(r: &PgRow) -> Result<Order> {
    let status: String = r.try_get("status")?;
    let expired: bool = r.try_get("expired")?;
    let status = OrderStatus::parse(&status).ok_or_else(|| StoreError::Corrupt(format!("order status {status:?}")))?;
    Ok(Order {
        id: r.try_get("id")?,
        account_id: r.try_get("account_id")?,
        identifier: r.try_get("identifier")?,
        status: if expired { OrderStatus::Invalid } else { status },
        expired,
        policy: r.try_get("policy")?,
        mode: r.try_get("mode")?,
        token: r.try_get("token")?,
        link_id: r.try_get("link_id")?,
        params: from_json(r.try_get("params")?, "order params")?,
        origin: r.try_get("origin")?,
        expected: from_json(r.try_get("expected")?, "order expectations")?,
        attestation: r.try_get("attestation")?,
        attested: r.try_get("attested")?,
        attested_key: r.try_get("attested_key")?,
        error: r.try_get("error")?,
        cert_sha256: r.try_get("cert_sha256")?,
        cert_der: r.try_get("cert_der")?,
        created_at: r.try_get("created_at")?,
        expires_at: r.try_get("expires_at")?,
    })
}

#[derive(Debug, Clone)]
pub struct NewOrder<'a> {
    pub id: &'a str,
    pub account_id: &'a str,
    pub identifier: &'a str,
    pub status: OrderStatus,
    pub policy: &'a str,
    pub token: &'a str,
    pub ttl_secs: f64,
    pub grant: &'a Grant,
}

/// The order the account already opened with this identifier, if any (the device repeated its new-order request).
pub async fn find_by_identifier(conn: &mut PgConnection, account_id: &str, identifier: &str) -> Result<Option<Order>> {
    let row = sqlx::query(&format!("SELECT {ORDER_COLUMNS} FROM acme_orders WHERE account_id = $1 AND identifier_hash = {}", grant_hash!("$2")))
        .bind(account_id)
        .bind(identifier)
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(order_from).transpose()
}

pub async fn create_order(conn: &mut PgConnection, o: &NewOrder<'_>) -> Result<Order> {
    let row = sqlx::query(&format!(
        "INSERT INTO acme_orders (id, account_id, identifier, identifier_hash, status, policy, mode, token, link_id, params, origin, expected, expires_at)
         VALUES ($1, $2, $3, {}, $4, $5, $6, $7, $8, $9, $10, $11, now() + make_interval(secs => $12))
         RETURNING {ORDER_COLUMNS}",
        grant_hash!("$3")
    ))
    .bind(o.id)
    .bind(o.account_id)
    .bind(o.identifier)
    .bind(o.status.as_str())
    .bind(o.policy)
    .bind(&o.grant.mode)
    .bind(o.token)
    .bind(o.grant.link_id.as_deref())
    .bind(json(&o.grant.params)?)
    .bind(&o.grant.origin)
    .bind(json(&o.grant.expected)?)
    .bind(o.ttl_secs)
    .fetch_one(conn)
    .await?;
    order_from(&row)
}

pub async fn get_order(conn: &mut PgConnection, id: &str) -> Result<Option<Order>> {
    let row = sqlx::query(&format!("SELECT {ORDER_COLUMNS} FROM acme_orders WHERE id = $1")).bind(id).fetch_optional(conn).await?;
    row.as_ref().map(order_from).transpose()
}

/// Records the outcome of the device-attest-01 challenge for a pending order (still pending and not expired), and moves
/// it to `status`. `false` when the order was no longer pending: someone answered first.
pub async fn record_attestation(conn: &mut PgConnection, id: &str, status: OrderStatus, attestation: &str, attested: Option<&Value>, attested_key: Option<&[u8]>, error: &str) -> Result<bool> {
    let r = sqlx::query(
        "UPDATE acme_orders SET status = $2, attestation = $3, attested = $4, attested_key = $5, error = $6,
             done_at = CASE WHEN $2 = 'invalid' THEN now() ELSE done_at END
         WHERE id = $1 AND status = 'pending' AND expires_at > now()",
    )
    .bind(id)
    .bind(status.as_str())
    .bind(attestation)
    .bind(attested)
    .bind(attested_key)
    .bind(error)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Takes the one finalization of a ready order: marks it valid with its certificate. `false` when the order was not
/// ready (or ran out of time). Called inside the transaction that issues the certificate: a second `finalize` waits on the
/// row, then finds the order valid and gets `false`; a failure rolls this back and the order is ready again.
pub async fn finish_order(conn: &mut PgConnection, id: &str, cert_sha256: &[u8], cert_der: &[u8]) -> Result<bool> {
    let r = sqlx::query("UPDATE acme_orders SET status = 'valid', cert_sha256 = $2, cert_der = $3, done_at = now() WHERE id = $1 AND status = 'ready' AND expires_at > now()")
        .bind(id)
        .bind(cert_sha256)
        .bind(cert_der)
        .execute(conn)
        .await?;
    Ok(r.rows_affected() == 1)
}

/// Marks a pending or ready order invalid (a refused CSR is not that: the device may send another).
pub async fn invalidate_order(conn: &mut PgConnection, id: &str, error: &str) -> Result<()> {
    sqlx::query("UPDATE acme_orders SET status = 'invalid', error = $2, done_at = now() WHERE id = $1 AND status IN ('pending', 'ready')").bind(id).bind(error).execute(conn).await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Housekeeping
// ---------------------------------------------------------------------------------------------------------------

/// What one pass deleted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pruned {
    pub nonces: u64,
    pub grants: u64,
    pub orders: u64,
    pub accounts: u64,
}

/// Deletes up to `batch` rows from each table, so a pass over a million dead orders is many short statements and never one
/// long lock. Returns what it deleted; a caller that got `batch` of something runs again.
///
/// * nonces whose time has passed (an expired nonce is refused before its row is consulted);
/// * grants that expired;
/// * orders that finished (valid or invalid) more than `retention_secs` ago, and orders that ran out of time that long ago;
/// * accounts older than `retention_secs` that have no order left (an order keeps its account until it is pruned).
pub async fn prune(conn: &mut PgConnection, retention_secs: f64, batch: i64) -> Result<Pruned> {
    let row = sqlx::query(
        "WITH n AS (DELETE FROM acme_nonces WHERE ctid IN (SELECT ctid FROM acme_nonces WHERE expires_at < now() LIMIT $2) RETURNING 1),
              g AS (DELETE FROM acme_grants WHERE ctid IN (SELECT ctid FROM acme_grants WHERE expires_at < now() LIMIT $2) RETURNING 1),
              d AS (DELETE FROM acme_orders WHERE ctid IN (SELECT ctid FROM acme_orders WHERE done_at < now() - make_interval(secs => $1) LIMIT $2) RETURNING 1),
              x AS (DELETE FROM acme_orders WHERE ctid IN (SELECT ctid FROM acme_orders WHERE done_at IS NULL AND expires_at < now() - make_interval(secs => $1) LIMIT $2) RETURNING 1),
              a AS (DELETE FROM acme_accounts WHERE ctid IN (
                        SELECT a.ctid FROM acme_accounts a
                        WHERE a.created_at < now() - make_interval(secs => $1)
                          AND NOT EXISTS (SELECT 1 FROM acme_orders o WHERE o.account_id = a.id) LIMIT $2) RETURNING 1)
         SELECT (SELECT count(*) FROM n) AS nonces, (SELECT count(*) FROM g) AS grants,
                (SELECT count(*) FROM d) + (SELECT count(*) FROM x) AS orders, (SELECT count(*) FROM a) AS accounts",
    )
    .bind(retention_secs)
    .bind(batch)
    .fetch_one(conn)
    .await?;
    let n = |k: &str| -> Result<u64> { Ok(u64::try_from(row.try_get::<i64, _>(k)?).unwrap_or(0)) };
    Ok(Pruned { nonces: n("nonces")?, grants: n("grants")?, orders: n("orders")?, accounts: n("accounts")? })
}

/// Counts for the metrics: orders by status, grants waiting, and how many accounts exist.
pub async fn counts(conn: &mut PgConnection) -> Result<(i64, i64, i64)> {
    let r = sqlx::query("SELECT (SELECT count(*) FROM acme_orders) AS orders, (SELECT count(*) FROM acme_grants) AS grants, (SELECT count(*) FROM acme_accounts) AS accounts").fetch_one(conn).await?;
    Ok((r.try_get("orders")?, r.try_get("grants")?, r.try_get("accounts")?))
}
