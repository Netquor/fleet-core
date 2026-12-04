//! Ports: what the use cases need from the outside, defined here and implemented in outer crates.
//! Only things that are volatile or need a fake in tests get a port: Apple's services, time and secrets.
//! Postgres does not (see ARCHITECTURE.md).

use async_trait::async_trait;
use fc_domain::{EnrollmentId, PushInfo};
use time::OffsetDateTime;

/// The outcome of one wake-up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushOutcome {
    Sent,
    /// APNs says the token is no longer valid (410, or 400 BadDeviceToken): stop pushing until a new TokenUpdate.
    TokenInvalid,
    /// Anything else: worth another try later.
    Failed(String),
}

/// Wakes devices through APNs.
#[async_trait]
pub trait Pusher: Send + Sync {
    /// Sends one wake-up per entry, concurrently, and answers in the same order.
    async fn push(&self, targets: &[(EnrollmentId, PushInfo)]) -> Vec<PushOutcome>;
}

pub trait Clock: Send + Sync {
    fn now(&self) -> OffsetDateTime;
}

/// The wall clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

#[derive(Debug, thiserror::Error)]
#[error("sealed value could not be opened")]
pub struct SealError;

/// Seals secrets before they are stored (push certificate keys, unlock tokens, bootstrap tokens).
pub trait Sealer: Send + Sync {
    fn seal(&self, plain: &[u8]) -> Vec<u8>;
    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, SealError>;
}

/// An APNs certificate and its key, opened, as PEM.
#[derive(Clone)]
pub struct PushIdentity {
    pub cert_pem: String,
    pub key_pem: String,
}

/// Where the pusher gets the certificate for a topic. Implemented over the store (and the sealer) by the binary.
#[async_trait]
pub trait PushCertSource: Send + Sync {
    async fn identity(&self, topic: &str) -> Option<PushIdentity>;
}
