//! All of fleetcore's SQL, on PostgreSQL 16.
//!
//! Functions take and return `fc-domain` types and decide nothing. Those that write take a `&mut PgConnection`, so a
//! caller can pass a transaction (`&mut *tx`) or a pooled connection (`&mut *pool.acquire().await?`) and compose
//! several of them in one transaction. Statements are set-based (arrays through `unnest`) and a device request
//! costs one round trip per function.

pub mod account;
pub mod acme;
pub mod ade;
pub mod authority;
pub mod cert_auth;
pub mod certs;
pub mod cert_exceptions;
pub mod blueprints;
pub mod catalog;
pub mod commands;
pub mod desired;
mod error;
pub mod enrollments;
pub mod events;
pub mod groups;
pub mod health;
pub mod idempotency;
pub mod import;
pub mod instances;
pub mod inventory;
pub mod leases;
pub mod links;
pub mod notify;
pub mod push;
pub mod push_certs;
pub mod settings;
pub mod vault;
pub mod vpp;
pub mod workflows;

pub use error::{Result, StoreError};
pub use sqlx::{PgConnection, PgPool};

use std::time::Duration;

/// Runs the embedded migrations. Several instances may start at once: sqlx serializes them with an advisory lock.
/// Runs the migrations, then makes sure today's event partition exists (and the next two days'), so the first
/// event an instance writes at start has a day partition to land in rather than `events_default`.
pub async fn migrate(pool: &PgPool) -> Result<()> {
    sqlx::migrate!("./migrations").run(pool).await?;
    let mut c = pool.acquire().await?;
    events::ensure_partitions(&mut c, time::OffsetDateTime::now_utc(), 2).await?;
    Ok(())
}

pub(crate) fn strs(ids: &[fc_domain::EnrollmentId]) -> Vec<&str> {
    ids.iter().map(|i| i.as_str()).collect()
}

pub(crate) fn secs(d: Duration) -> f64 {
    d.as_secs_f64()
}
