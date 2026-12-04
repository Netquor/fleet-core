//! The APNs certificate per topic. The private key arrives already sealed.

use crate::{Result, StoreError};
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushCert {
    pub topic: String,
    pub cert_pem: String,
    pub key_sealed: Vec<u8>,
    pub not_after: OffsetDateTime,
}

pub async fn put(conn: &mut PgConnection, c: &PushCert) -> Result<()> {
    sqlx::query(
        "INSERT INTO push_certs (topic, cert_pem, key_sealed, not_after) VALUES ($1, $2, $3, $4)
         ON CONFLICT (topic) DO UPDATE SET cert_pem = EXCLUDED.cert_pem, key_sealed = EXCLUDED.key_sealed,
             not_after = EXCLUDED.not_after, updated_at = now()",
    )
    .bind(&c.topic)
    .bind(&c.cert_pem)
    .bind(&c.key_sealed)
    .bind(c.not_after)
    .execute(conn)
    .await?;
    Ok(())
}

/// The certificate of `topic`, or with `None` the only one there is. `None` with several stored is an error: the
/// caller has to say which.
pub async fn get(conn: &mut PgConnection, topic: Option<&str>) -> Result<Option<PushCert>> {
    let rows = sqlx::query(
        "SELECT topic, cert_pem, key_sealed, not_after FROM push_certs WHERE ($1::text IS NULL OR topic = $1) ORDER BY topic LIMIT 2",
    )
    .bind(topic)
    .fetch_all(conn)
    .await?;
    if rows.len() > 1 {
        return Err(StoreError::Ambiguous("more than one push certificate is stored; name the topic".into()));
    }
    rows.first()
        .map(|r| {
            Ok(PushCert {
                topic: r.try_get("topic")?,
                cert_pem: r.try_get("cert_pem")?,
                key_sealed: r.try_get("key_sealed")?,
                not_after: r.try_get("not_after")?,
            })
        })
        .transpose()
}

pub async fn delete(conn: &mut PgConnection, topic: &str) -> Result<bool> {
    let r = sqlx::query("DELETE FROM push_certs WHERE topic = $1").bind(topic).execute(conn).await?;
    Ok(r.rows_affected() > 0)
}
