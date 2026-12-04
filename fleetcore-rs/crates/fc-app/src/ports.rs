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

// ---------------------------------------------------------------------------------------------------------------
// The certificate authority's cryptography. Everything crosses this port as plain data (DER bytes, text, numbers);
// the adapter (in the binary crate) implements it with `fc-pki`. Every method is CPU-bound and synchronous: the
// use cases call them on a blocking thread, never on the async runtime.
// ---------------------------------------------------------------------------------------------------------------

use std::any::Any;
use std::sync::Arc;
use zeroize::Zeroizing;

/// The name a new authority is given (`ca.common_name`, `ca.organization`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaSubject {
    pub common_name: String,
    pub organization: String,
}

/// A freshly generated authority: its certificate and its private key (PKCS#8 DER, zeroized when dropped).
pub struct NewAuthority {
    pub cert_der: Vec<u8>,
    pub key_der: Zeroizing<Vec<u8>>,
}

/// Makes and opens authorities.
pub trait AuthorityFactory: Send + Sync {
    /// Generates an authority. The key size is the implementation's, not the caller's: production authorities are
    /// RSA 4096 and nothing in the settings or the API changes that. Takes up to several seconds.
    fn generate(&self, subject: &CaSubject, now: OffsetDateTime) -> Result<NewAuthority, String>;
    /// Parses a stored authority once, so it can serve many requests. It refuses a key that is too weak.
    fn open(&self, cert_der: &[u8], key_der: &[u8]) -> Result<Arc<dyn Authority>, String>;
}

/// What a SCEP message asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScepKind {
    /// A first enrollment (PKCSReq): needs a challenge.
    Enrollment,
    /// A renewal (RenewalReq): signed with the certificate being renewed.
    Renewal,
}

/// Why a SCEP request is refused: the failInfo the answer carries (RFC 8894).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScepFail {
    BadAlg,
    BadMessageCheck,
    BadRequest,
    BadTime,
    BadCertId,
}

/// A SCEP message that was opened: parsed, its signature checked, its request decrypted. Not yet decided on.
pub struct ScepRequest {
    pub kind: ScepKind,
    pub transaction_id: String,
    /// The challengePassword of the request. A secret: `Debug` hides it.
    pub challenge: Option<String>,
    pub common_name: Option<String>,
    /// The requested subject, RFC 4514 text.
    pub subject: String,
    pub csr_der: Vec<u8>,
    /// The certificate the message was signed with, DER.
    pub signer_cert_der: Vec<u8>,
    pub signer_sha256: [u8; 32],
    /// What the adapter needs to answer this request (nonces, cipher): opaque to the use cases.
    pub opaque: Arc<dyn Any + Send + Sync>,
}

impl std::fmt::Debug for ScepRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScepRequest")
            .field("kind", &self.kind)
            .field("transaction_id", &self.transaction_id)
            .field("common_name", &self.common_name)
            .field("challenge", &self.challenge.as_ref().map(|_| "[redacted]"))
            .finish_non_exhaustive()
    }
}

/// A message that could not be opened, and the failInfo to answer with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScepRefusal {
    pub fail: ScepFail,
    pub reason: String,
}

/// A certificate the authority issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedCertificate {
    pub cert_der: Vec<u8>,
    /// Uppercase hex.
    pub serial_hex: String,
    pub sha256: [u8; 32],
    pub subject: String,
    pub not_after: OffsetDateTime,
}

/// An opened authority: signs, decrypts and verifies. Cheap to share.
pub trait Authority: Send + Sync {
    fn certificate_der(&self) -> &[u8];
    fn subject(&self) -> String;
    fn not_after(&self) -> OffsetDateTime;
    fn fingerprint_sha256(&self) -> [u8; 32];
    /// SHA-1 of the certificate: what a profile's `CAFingerprint` carries.
    fn fingerprint_sha1(&self) -> Vec<u8>;
    /// The GetCACaps answer.
    fn scep_capabilities(&self) -> &'static str;
    fn open_request(&self, message: &[u8]) -> Result<ScepRequest, ScepRefusal>;
    /// A failure answer for a message that could not be opened. `Err` when the message names no transaction at all.
    fn refusal_reply(&self, message: &[u8], refusal: &ScepRefusal) -> Result<Vec<u8>, String>;
    fn failure_reply(&self, req: &ScepRequest, fail: ScepFail) -> Result<Vec<u8>, String>;
    fn success_reply(&self, req: &ScepRequest, cert: &IssuedCertificate) -> Result<Vec<u8>, String>;
    /// Issues a device certificate for the request's key, valid `valid_days` days from `now`.
    fn issue(&self, req: &ScepRequest, valid_days: u32, now: OffsetDateTime) -> Result<IssuedCertificate, String>;
    /// Whether this authority issued `cert_der` and both are valid at `now`.
    fn issued_by_us(&self, cert_der: &[u8], now: OffsetDateTime) -> Result<(), String>;
    /// Wraps `content` (a profile) in a CMS signature made with the authority's key.
    fn sign(&self, content: &[u8]) -> Result<Vec<u8>, String>;
}
