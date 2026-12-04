use crate::ports::{PushCertSource, PushIdentity, Sealer};
use async_trait::async_trait;
use fc_store::{push_certs, PgPool};
use std::sync::Arc;

/// Hands the APNs client the push certificate of a topic, key opened. Build it in `main` over the pool and sealer.
pub struct StoredPushCertSource {
    pool: PgPool,
    sealer: Arc<dyn Sealer>,
}

impl StoredPushCertSource {
    pub fn new(pool: PgPool, sealer: Arc<dyn Sealer>) -> Self {
        Self { pool, sealer }
    }
}

#[async_trait]
impl PushCertSource for StoredPushCertSource {
    async fn identity(&self, topic: &str) -> Option<PushIdentity> {
        let cert = {
            let mut c = self.pool.acquire().await.map_err(|e| tracing::warn!(error = %e, "push cert: no connection")).ok()?;
            push_certs::get(&mut c, Some(topic)).await.map_err(|e| tracing::warn!(error = %e, topic, "push cert: read failed")).ok()??
        };
        let key = self.sealer.open(&cert.key_sealed).map_err(|e| tracing::error!(error = %e, topic, "push cert: key cannot be opened")).ok()?;
        let key_pem = String::from_utf8(key).map_err(|_| tracing::error!(topic, "push cert: key is not PEM text")).ok()?;
        Some(PushIdentity { cert_pem: cert.cert_pem, key_pem })
    }
}
