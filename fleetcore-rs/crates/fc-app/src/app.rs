use crate::ports::{Clock, Pusher, Sealer};
use crate::rules::{self, CertDecision};
use crate::{AppError, Config, Result};
use fc_domain::{EnrollmentId, Resolved};
use fc_store::{cert_auth, enrollments, PgConnection, PgPool};
use moka::future::Cache;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

pub(crate) struct Inner {
    pub pool: PgPool,
    pub pusher: Arc<dyn Pusher>,
    pub clock: Arc<dyn Clock>,
    pub sealer: Arc<dyn Sealer>,
    pub cfg: Config,
    /// Certificate hash to the device channel it is on record for. A certificate serves one device, so the hash
    /// alone is the key and a lookup allocates nothing.
    auth_cache: Cache<[u8; 32], Arc<str>>,
    pub idle_seen: Cache<EnrollmentId, ()>,
    seen: Mutex<HashSet<EnrollmentId>>,
    pub push_failures: Cache<EnrollmentId, u32>,
    pub push_wake: Notify,
}

/// The use cases. Cheap to clone; every clone shares the pool and the in-process caches.
#[derive(Clone)]
pub struct App {
    pub(crate) inner: Arc<Inner>,
}

impl App {
    pub fn new(pool: PgPool, pusher: Arc<dyn Pusher>, clock: Arc<dyn Clock>, sealer: Arc<dyn Sealer>, cfg: Config) -> Self {
        let auth_cache = Cache::builder()
            .max_capacity(cfg.auth_cache_capacity)
            .time_to_live(cfg.auth_cache_ttl)
            .support_invalidation_closures()
            .build();
        let idle_seen = Cache::builder().max_capacity(cfg.idle_cache_capacity).time_to_live(cfg.idle_event_interval).build();
        let push_failures = Cache::builder()
            .max_capacity(100_000)
            .time_to_live(std::time::Duration::from_secs(3600))
            .build();
        Self {
            inner: Arc::new(Inner {
                pool,
                pusher,
                clock,
                sealer,
                cfg,
                auth_cache,
                idle_seen,
                seen: Mutex::new(HashSet::new()),
                push_failures,
                push_wake: Notify::new(),
            }),
        }
    }

    pub fn pool(&self) -> &PgPool {
        &self.inner.pool
    }

    pub fn config(&self) -> &Config {
        &self.inner.cfg
    }

    /// Remembers that the enrollment was heard from; [`App::flush_last_seen`] writes it.
    pub(crate) fn touch(&self, id: &EnrollmentId) {
        let mut s = self.inner.seen.lock().unwrap_or_else(|p| p.into_inner());
        if !s.contains(id) {
            s.insert(id.clone());
        }
    }

    fn requeue(&self, ids: &[EnrollmentId]) {
        let mut s = self.inner.seen.lock().unwrap_or_else(|p| p.into_inner());
        s.extend(ids.iter().cloned());
    }

    /// Writes `last_seen_at` for everything seen since the last flush, in chunks. On failure the enrollments that
    /// were not written are kept for the next flush. Returns how many rows changed.
    pub async fn flush_last_seen(&self) -> Result<u64> {
        let batch: Vec<EnrollmentId> = {
            let mut s = self.inner.seen.lock().unwrap_or_else(|p| p.into_inner());
            if s.is_empty() {
                return Ok(0);
            }
            s.drain().collect()
        };
        let now = self.inner.clock.now();
        let size = self.inner.cfg.last_seen_chunk.max(1);
        let mut changed = 0;
        for (i, chunk) in batch.chunks(size).enumerate() {
            let res = async {
                let mut c = self.inner.pool.acquire().await?;
                Ok::<_, AppError>(enrollments::touch_last_seen(&mut c, chunk, now).await?)
            }
            .await;
            match res {
                Ok(n) => changed += n,
                Err(e) => {
                    self.requeue(&batch[i * size..]);
                    return Err(e);
                }
            }
        }
        Ok(changed)
    }

    /// Whether the certificate may speak for this enrollment.
    ///
    /// `is_authenticate` is true for an Authenticate check-in on a device channel: the certificate is then
    /// checked against the reuse rule (see [`rules::cert_on_authenticate`]) and recorded for the enrollment if it
    /// exists. (`check_in` does the same inside its own transaction, which also creates the enrollment, so the
    /// edge does not call this for check-ins; it is for other device endpoints.) Every other request needs a
    /// certificate on record for the enrollment's device channel: a user channel is accepted with its device's
    /// certificate.
    ///
    /// Successful checks are cached in this process for `auth_cache_ttl` (60 s). An enrollment forgotten through
    /// this instance stops being accepted here at once; through another instance it may still be accepted here for
    /// up to that long. A re-Authenticate never revokes earlier certificates, so a stale entry cannot grant more
    /// than the database did a moment ago.
    pub async fn authorize(&self, who: &Resolved, cert_sha256: &[u8; 32], is_authenticate: bool) -> Result<()> {
        let device = who.parent.as_ref().unwrap_or(&who.id);
        if is_authenticate && who.kind.is_device_channel() {
            let mut tx = self.inner.pool.begin().await?;
            lock_cert(&mut tx, cert_sha256).await?;
            let owners = cert_auth::enrollments_for_hash(&mut tx, cert_sha256).await?;
            match rules::cert_on_authenticate(&owners, device) {
                CertDecision::Refuse => return Err(reuse_refused()),
                CertDecision::AlreadyAssociated => {}
                CertDecision::Associate => {
                    if enrollments::get(&mut tx, device).await?.is_some() {
                        cert_auth::associate(&mut tx, device, cert_sha256).await?;
                    }
                }
            }
            tx.commit().await?;
            return Ok(());
        }
        self.authorize_known(device, cert_sha256).await
    }

    /// The request path: cache, then one query.
    pub(crate) async fn authorize_known(&self, device: &EnrollmentId, cert: &[u8; 32]) -> Result<()> {
        if let Some(d) = self.inner.auth_cache.get(cert).await {
            if &*d == device.as_str() {
                return Ok(());
            }
        }
        let on_record = {
            let mut c = self.inner.pool.acquire().await?;
            cert_auth::is_associated(&mut c, device, cert).await?
        };
        if on_record || (self.inner.cfg.allow_retroactive && self.associate_retroactively(device, cert).await?) {
            self.remember(device, cert).await;
            return Ok(());
        }
        Err(AppError::Unauthorized("no such certificate is on record for this enrollment".into()))
    }

    /// Records the certificate for an existing enrollment that has none and whose certificate nobody else uses.
    async fn associate_retroactively(&self, device: &EnrollmentId, cert: &[u8; 32]) -> Result<bool> {
        let mut tx = self.inner.pool.begin().await?;
        lock_cert(&mut tx, cert).await?;
        if enrollments::get(&mut tx, device).await?.is_none()
            || cert_auth::has_any(&mut tx, device).await?
            || !cert_auth::enrollments_for_hash(&mut tx, cert).await?.is_empty()
        {
            return Ok(false);
        }
        cert_auth::associate(&mut tx, device, cert).await?;
        tx.commit().await?;
        Ok(true)
    }

    pub(crate) async fn remember(&self, device: &EnrollmentId, cert: &[u8; 32]) {
        self.inner.auth_cache.insert(*cert, Arc::from(device.as_str())).await;
    }

    /// Stops accepting cached certificates of this device channel on this instance.
    pub(crate) fn forget_cached(&self, device: &EnrollmentId) {
        let d = device.as_str().to_owned();
        let _ = self.inner.auth_cache.invalidate_entries_if(move |_, v| **v == *d);
    }
}

pub(crate) fn reuse_refused() -> AppError {
    AppError::Unauthorized("this certificate is already used by another device".into())
}

/// Serializes Authenticate check-ins that carry the same certificate, so two devices cannot both pass the reuse
/// check before either records it. Held until the transaction ends.
pub(crate) async fn lock_cert(conn: &mut PgConnection, cert: &[u8; 32]) -> Result<()> {
    let key = i64::from_be_bytes(cert[..8].try_into().expect("8 bytes"));
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(key).execute(conn).await?;
    Ok(())
}
