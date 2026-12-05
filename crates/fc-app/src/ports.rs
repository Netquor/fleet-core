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
    /// Issues a device certificate for a PKCS#10 request that did not come through SCEP (ACME's finalize): its subject and
    /// key, nothing else copied from it. The key may be RSA or an EC key on P-256 or P-384.
    fn issue_for_csr(&self, csr_der: &[u8], valid_days: u32, now: OffsetDateTime) -> Result<IssuedCertificate, String>;
    /// Whether this authority issued `cert_der` and both are valid at `now`.
    fn issued_by_us(&self, cert_der: &[u8], now: OffsetDateTime) -> Result<(), String>;
    /// Wraps `content` (a profile) in a CMS signature made with the authority's key.
    fn sign(&self, content: &[u8]) -> Result<Vec<u8>, String>;
}

// ---------------------------------------------------------------------------------------------------------------
// Apple Business (Automated Device Enrollment). The HTTP client to Apple is volatile and outside, so it is a port: the
// binary implements it with `fc-dep`, tests with a fake. The cryptography of the server token (the key pair Apple
// encrypts it to, and opening the file Apple Business hands out) sits here too, since it is CPU-bound and needs no
// fake of its own beyond what the tests make.
// ---------------------------------------------------------------------------------------------------------------

use fc_domain::ade::{AbError, AdePage, AdeProfileSettings, AssignResult};

/// The organization and MDM server a token belongs to, from Apple's account call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AbAccount {
    pub server_name: Option<String>,
    pub server_uuid: Option<String>,
    pub admin_id: Option<String>,
    pub org_name: Option<String>,
    pub org_email: Option<String>,
    pub org_phone: Option<String>,
    pub org_address: Option<String>,
    pub org_id: Option<String>,
    /// `edu`, `org` or `tvprovider`.
    pub org_type: Option<String>,
}

/// What a profile is defined with: its name, the URL a device in Setup Assistant posts to, and the settings.
#[derive(Debug, Clone)]
pub struct AbProfileDefinition<'a> {
    pub name: &'a str,
    pub url: &'a str,
    pub settings: &'a AdeProfileSettings,
}

/// The answer of an assign or remove call: a result per serial Apple named, and when it asked to wait.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AbAssignOutcome {
    pub results: Vec<(String, AssignResult)>,
    pub retry_after_seconds: Option<u64>,
}

/// One Apple Business account (one server token), opened. Cheap to share; it keeps its own session with Apple.
#[async_trait]
pub trait AppleBusiness: Send + Sync {
    async fn account(&self) -> Result<AbAccount, AbError>;
    /// A page of the full device list, from nothing or from the cursor of the previous page.
    async fn fetch(&self, cursor: Option<&str>, limit: u32) -> Result<AdePage, AbError>;
    /// The devices that changed since a cursor.
    async fn sync(&self, cursor: &str, limit: u32) -> Result<AdePage, AbError>;
    /// Defines a profile with Apple and returns its uuid. Not repeatable: after a failure whose outcome is unknown it
    /// answers [`AbError::OutcomeUnknown`] and does not try again.
    async fn define_profile(&self, p: &AbProfileDefinition<'_>) -> Result<String, AbError>;
    /// At most 1000 serials.
    async fn assign(&self, profile_uuid: &str, serials: &[String]) -> Result<AbAssignOutcome, AbError>;
    /// At most 1000 serials.
    async fn remove(&self, serials: &[String]) -> Result<AbAssignOutcome, AbError>;
}

/// How an account is reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbOptions {
    /// `ade.api_url`.
    pub base_url: String,
    /// `ade.rate_limit_per_second`: calls per second to Apple for one token.
    pub requests_per_second: u32,
}

/// A key pair for a server token: the certificate to upload to Apple Business and its private key (PKCS#8 DER).
pub struct NewTokenKeys {
    pub cert_der: Vec<u8>,
    pub key_der: Zeroizing<Vec<u8>>,
}

/// What can be read from a decrypted server token without calling Apple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenFacts {
    pub expires_at: Option<OffsetDateTime>,
}

/// Makes key pairs, opens the server token files Apple Business hands out, and opens accounts.
pub trait AppleBusinessFactory: Send + Sync {
    /// A key pair and a self-signed certificate to upload to Apple Business. CPU-bound (RSA).
    fn generate_keys(&self, common_name: &str, now: OffsetDateTime) -> Result<NewTokenKeys, String>;
    /// Opens the `.p7m` file Apple Business hands out (S/MIME text or DER) with the key it was encrypted to. The result is
    /// the token's text (JSON in Apple's wrapper), which holds secrets.
    fn decrypt_token(&self, cert_der: &[u8], key_der: &[u8], file: &[u8]) -> Result<Zeroizing<Vec<u8>>, String>;
    /// Reads a decrypted token. `Err` when it is not a server token.
    fn inspect_token(&self, decrypted: &[u8]) -> Result<TokenFacts, String>;
    /// An account client for a decrypted token.
    fn open(&self, decrypted: &[u8], opts: &AbOptions) -> Result<Arc<dyn AppleBusiness>, AbError>;
}

// ---------------------------------------------------------------------------------------------------------------
// ACME's cryptography: JSON Web Signatures, certificate requests and Apple's device attestation. Pure and CPU-bound, like
// the authority's: the use cases call these on a blocking thread and decide what the answers mean.
// ---------------------------------------------------------------------------------------------------------------

/// An ACME request, parsed: its protected header and payload, not yet verified.
pub struct JwsRequest {
    /// `ES256`, `ES384` or `RS256`.
    pub alg: String,
    pub nonce: Option<String>,
    pub url: Option<String>,
    /// The account URL, for a request from an account.
    pub kid: Option<String>,
    /// The key the request carries (a new account), as the canonical JSON its thumbprint is the hash of.
    pub jwk: Option<String>,
    pub payload: Vec<u8>,
    /// The payload member was the empty string: a POST-as-GET.
    pub payload_empty: bool,
    /// What the adapter needs to verify the signature: opaque to the use cases.
    pub opaque: Arc<dyn Any + Send + Sync>,
}

impl std::fmt::Debug for JwsRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwsRequest").field("alg", &self.alg).field("url", &self.url).field("kid", &self.kid).finish_non_exhaustive()
    }
}

/// What a certificate request says, once its signature has been checked with its own key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsrFacts {
    /// The requested key, a DER SubjectPublicKeyInfo.
    pub public_key_spki_der: Vec<u8>,
    pub common_name: Option<String>,
}

/// What a verified attestation says about the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestedDevice {
    /// The attested key, a DER SubjectPublicKeyInfo.
    pub public_key_spki_der: Vec<u8>,
    pub serial_number: Option<String>,
    pub udid: Option<String>,
    /// Every property of the leaf, by name (`sepos_version`, `os_version`, ...).
    pub properties: std::collections::BTreeMap<String, String>,
}

/// Why evidence was not accepted. The use cases map these to what the device is told and to a metric label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestFailure {
    /// Not an attestation object in a format fleetcore knows.
    Malformed,
    /// Does not chain to a trusted root, or a certificate in it is not valid now.
    Chain,
    /// The freshness code is missing or is not the hash of this challenge's token.
    Freshness,
    /// The attested key is not one a Secure Enclave makes.
    Key,
}

pub trait AcmeCrypto: Send + Sync {
    /// Reads a request's structure (the flattened JWS of RFC 8555 section 6.2). It does not verify the signature.
    fn parse_jws(&self, body: &[u8]) -> Result<JwsRequest, String>;
    /// The RFC 7638 thumbprint of a key in the canonical JSON [`JwsRequest::jwk`] has: the name of its account.
    fn thumbprint(&self, jwk: &str) -> Result<String, String>;
    /// Whether the request is signed by `jwk` (canonical JSON).
    fn verify_jws(&self, req: &JwsRequest, jwk: &str) -> Result<(), String>;
    /// Reads a PKCS#10 request and verifies its signature.
    fn inspect_csr(&self, csr_der: &[u8]) -> Result<CsrFacts, String>;
    /// Verifies an attestation object for the challenge `token`. `roots_pem` are the roots to chain to; empty means
    /// Apple's Enterprise Attestation Root CA.
    fn verify_attestation(&self, att_obj: &[u8], token: &str, roots_pem: &str, now: OffsetDateTime) -> Result<AttestedDevice, AttestFailure>;
}

/// Writes a property list as Apple's XML plist: the one thing the desired-state rules need from the plist format, to make
/// a profile's bytes and a command's payload. The binary adapts `fc-apple`.
pub trait PlistEncoder: Send + Sync {
    fn encode(&self, v: &fc_domain::plist_value::Value) -> Result<Vec<u8>, String>;

    /// Reads a property list (XML or binary) into a tree: what the use cases need to read a device's answer to the common
    /// commands. An adapter that cannot read answers says so, and answers are then kept as the device sent them.
    fn decode(&self, _bytes: &[u8]) -> Result<fc_domain::plist_value::Value, String> {
        Err("this instance cannot read property lists".into())
    }
}

/// The cryptography of secrets a device sends back encrypted: FileVault's new recovery key arrives as a CMS message
/// encrypted to a certificate whose key only this server holds. CPU-bound and synchronous, like the authority's: the use cases
/// call it on a blocking thread, except where one decryption is cheaper than the hop.
pub trait EscrowCrypto: Send + Sync {
    /// A one-time key pair for one answer: a self-signed certificate to put in the command, and the private key (PKCS#8 DER,
    /// zeroized when dropped) to keep sealed until the answer arrives. RSA, because that is what the device encrypts to.
    fn new_reply_key(&self, now: OffsetDateTime) -> Result<ReplyKey, String>;
    /// Opens the CMS message the device sent with the key made by [`new_reply_key`](Self::new_reply_key).
    fn open_reply(&self, cert_der: &[u8], key_der: &[u8], message: &[u8]) -> Result<Zeroizing<Vec<u8>>, String>;
}

pub struct ReplyKey {
    pub cert_der: Vec<u8>,
    pub key_der: Zeroizing<Vec<u8>>,
}

/// Why a call to Apps and Books did not give an answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VppError {
    /// Apple refused the token (expired, revoked, not for this location).
    #[error("Apple did not accept the token: {0}")]
    Rejected(String),
    /// Too many calls: try again after this many seconds.
    #[error("Apple asked to wait {0} seconds")]
    RateLimited(u64),
    /// Apple could not be reached, or answered with a server error. Worth another try.
    #[error("Apple's service is not available: {0}")]
    Unavailable(String),
    /// Apple answered no to this request, with its words for it.
    #[error("{message} (error {number})")]
    Refused { number: i64, message: String },
    /// The answer was not what the service documents.
    #[error("the answer of Apps and Books was not understood: {0}")]
    Malformed(String),
}

/// What Apple says about the location a token belongs to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VppLocation {
    pub location_name: String,
    pub country: String,
    /// The most serial numbers one assignment call may name.
    pub max_batch: i64,
}

/// A page of a list: what is on it, and where the next one starts (empty on the last).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VppPage<T> {
    pub items: Vec<T>,
    pub next: String,
}

/// An asynchronous request Apple accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VppEvent {
    pub event_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VppEventStatus {
    Processing,
    Complete,
    Failed,
}

/// One license held: an app and a device's serial number.
pub type VppHeld = (String, String);

/// One Apps and Books location (one service token), opened. Cheap to share.
#[async_trait]
pub trait AppsAndBooks: Send + Sync {
    /// Checks the token and says which location it belongs to.
    async fn location(&self) -> Result<VppLocation, VppError>;
    /// The assets the organization owns, with their license counts.
    async fn assets(&self, page: &str) -> Result<VppPage<fc_domain::vpp::Asset>, VppError>;
    /// The licenses held by devices, as `(adam id, serial number)`.
    async fn assignments(&self, page: &str) -> Result<VppPage<VppHeld>, VppError>;
    /// Assigns the app's license to these devices (at most the location's batch size).
    async fn associate(&self, adam_id: &str, pricing_param: &str, serials: &[String]) -> Result<VppEvent, VppError>;
    async fn disassociate(&self, adam_id: &str, pricing_param: &str, serials: &[String]) -> Result<VppEvent, VppError>;
    async fn event_status(&self, event_id: &str) -> Result<(VppEventStatus, String), VppError>;
}

/// Opens locations from the service token as downloaded. The HTTP client is in the binary.
pub trait AppsAndBooksFactory: Send + Sync {
    /// `base_url` is `apps.api_url`; `requests_per_second` is `apps.rate_limit_per_second`.
    fn open(&self, service_token: &str, base_url: &str, requests_per_second: u32) -> Result<Arc<dyn AppsAndBooks>, VppError>;
}

/// Where Apple's catalogs come from. Each call is one fetch and nothing else: parsing the feeds is `fc-domain`'s, deciding
/// what to do with them is the use case's. Tests inject a fake that answers from fixtures; no fetch ever happens at start-up.
#[async_trait]
pub trait CatalogSource: Send + Sync {
    /// The commit `reference` (a branch, tag or commit of apple/device-management) points at now.
    async fn schemas_commit(&self, api_url: &str, reference: &str) -> Result<String, String>;
    /// Downloads and parses the repository at that commit into a schema set.
    async fn fetch_schemas(&self, download_url: &str, commit: &str) -> Result<fc_domain::schema::SchemaSet, String>;
    /// The body of Apple's releases RSS feed.
    async fn release_feed(&self, url: &str) -> Result<String, String>;
    /// The body of GDMF's answer.
    async fn gdmf(&self, url: &str) -> Result<String, String>;
}
