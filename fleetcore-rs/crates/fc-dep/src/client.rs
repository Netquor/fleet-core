use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::header::HeaderValue;
use reqwest::{Method, Url};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::sync::{Mutex, Semaphore};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::clock::{Clock, SystemClock};
use crate::error::{classify, is_session_forbidden, parse_retry_after, transport, DepError};
use crate::oauth1;
use crate::retry::{Limiter, RateLimit, RetryPolicy};
use crate::token::ServerToken;
use crate::types::{AccountDetail, DeviceDetails, DevicePage, FetchRequest, Profile, ProfileResult, SerialsRequest, SyncRequest};

/// Apple's production endpoint for Apple Business Manager and Apple School Manager.
pub const PRODUCTION_URL: &str = "https://mdmenrollment.apple.com";

/// What Apple accepts in one call: serial numbers for details, assign and remove, and the `limit` of a page.
pub const MAX_PER_CALL: usize = 1000;

const SESSION_HEADER: &str = "X-ADM-Auth-Session";
const PROTOCOL_HEADER: &str = "X-Server-Protocol-Version";
/// The newest `X-Server-Protocol-Version` Apple's pages describe (the page for each key says "valid in X-Server-Protocol-Version
/// N and later"; 10 is the highest N). Version 9 and later may throttle assignment per device, which the client handles;
/// 10 adds device identifiers and `retry_after_seconds`. Lower it with [`DepConfig::protocol_version`] to get older shapes.
pub const DEFAULT_PROTOCOL_VERSION: &str = "10";
/// The media type of Apple's own example `/session` answer (`application/json;charset=UTF8`), sent on requests with a body.
const JSON_TYPE: &str = "application/json;charset=UTF8";
/// Larger answers than this are refused rather than buffered (a 1000-device page is about a megabyte).
const MAX_BODY: usize = 64 * 1024 * 1024;
/// A sign-in refused while the local clock differs from Apple's `Date` by more than this is repeated once with the
/// clock corrected. RFC 5849 leaves the allowed skew to the server and Apple does not state it.
const SKEW_TOLERANCE_SECS: i64 = 60;

/// Which HTTP method assigns a profile (`/profile/devices`).
///
/// Apple's page "Assign a Profile" documents `POST`. `PUT` is what older clients sent and what Apple accepted for years.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AssignMethod {
    /// Start with the documented `POST`. If Apple answers 405 Method Not Allowed, repeat once with `PUT`, remember which
    /// worked for the life of the client and log the switch at warn level. A 404 never causes a switch: Apple documents it
    /// as "profile not found".
    #[default]
    Auto,
    /// Always `POST`.
    Post,
    /// Always `PUT`.
    Put,
}

/// Knobs of the DEP client.
#[derive(Debug, Clone)]
pub struct DepConfig {
    /// Endpoint without a trailing slash. Tests and mocks use `http://127.0.0.1:<port>`.
    pub base_url: String,
    /// Total time one HTTP request may take, connect included.
    pub request_timeout: Duration,
    pub connect_timeout: Duration,
    /// Apple's pages list `USER_AGENT_MISSING` and `USER_AGENT_INVALID` as 400 errors, so this is never empty.
    pub user_agent: String,
    /// Calls in flight at once for this account.
    pub max_concurrent: usize,
    /// Sent as `X-Server-Protocol-Version`. See [`DEFAULT_PROTOCOL_VERSION`].
    pub protocol_version: String,
    /// How profiles are assigned. Replaces the earlier `assign_with_post` switch, which an automatic choice makes
    /// pointless: `Post` and `Put` remain for pinning one.
    pub assign_method: AssignMethod,
    /// Extra trusted roots (PEM) for the server certificate, on top of the system roots. For tests and private mocks.
    pub root_certs_pem: Vec<String>,
    /// Retries, backoff and the per-call deadline.
    pub retry: RetryPolicy,
    /// The token bucket in front of every request to Apple.
    pub rate_limit: RateLimit,
    /// Time, sleeping and jitter. Leave the default outside tests.
    pub clock: Arc<dyn Clock>,
    /// Seconds added to this host's clock for the OAuth timestamp. 0 unless the host's clock is known to be wrong. A
    /// sign-in that fails while Apple's `Date` header disagrees with the timestamp sent corrects it by itself.
    pub clock_offset_secs: i64,
}

impl Default for DepConfig {
    fn default() -> Self {
        Self {
            base_url: PRODUCTION_URL.to_owned(),
            request_timeout: Duration::from_secs(60),
            connect_timeout: Duration::from_secs(10),
            user_agent: concat!("fleetcore-dep/", env!("CARGO_PKG_VERSION")).to_owned(),
            max_concurrent: 4,
            protocol_version: DEFAULT_PROTOCOL_VERSION.to_owned(),
            assign_method: AssignMethod::Auto,
            root_certs_pem: Vec::new(),
            retry: RetryPolicy::default(),
            rate_limit: RateLimit::default(),
            clock: Arc::new(SystemClock),
            clock_offset_secs: 0,
        }
    }
}

/// A session token. Overwritten when the last holder lets go.
struct Session(Zeroizing<String>);

impl Session {
    fn new(s: &str) -> Arc<Self> {
        Arc::new(Self(Zeroizing::new(s.to_owned())))
    }
    fn as_str(&self) -> &str {
        &self.0
    }
}

struct Inner {
    cfg: DepConfig,
    base: Url,
    http: reqwest::Client,
    token: ServerToken,
    clock: Arc<dyn Clock>,
    /// The newest session token Apple gave us. Never held across an await.
    session: RwLock<Option<Arc<Session>>>,
    /// Makes concurrent callers share one `/session` call instead of making one each.
    auth: Mutex<()>,
    permits: Semaphore,
    limiter: Limiter,
    clock_offset: AtomicI64,
    /// The assign method that last worked when [`AssignMethod::Auto`] had to switch.
    assign_with_put: AtomicBool,
}

/// A client for one DEP account (one server token). Cheap to clone; clones share the session, the rate limiter and the
/// call bound.
///
/// The session token is cached inside and replaced when Apple sends a newer one in `X-ADM-Auth-Session` on any answer.
/// A call that finds the session unknown (401, or 403 with `FORBIDDEN`) signs in again once and repeats itself.
///
/// Transient failures are retried inside the client under [`DepConfig::retry`]: 429 (honoring `Retry-After`), 5xx, timeouts and
/// connection errors, with exponential backoff and full jitter, never past the per-call deadline. Fetch, sync, details,
/// account, get, assign and remove are safe to repeat. `define_profile` creates a new profile on every call, so it is
/// repeated only when the request was surely not applied (429, or a failure to connect); after a timeout or a 5xx it
/// returns [`DepError::OutcomeUnknown`]. When retries run out the error is [`DepError::RetriesExhausted`] (the bare error when
/// [`RetryPolicy::max_attempts`] is 1) or
/// [`DepError::DeadlineExceeded`], with how long the call waited. Every request, retries included, first takes a slot in a
/// token bucket ([`DepConfig::rate_limit`]), and a 429 holds back all callers of the client.
///
/// Dropping the future of any call stops it at once: no request is sent after the drop and no wait continues.
///
/// `disown` (`POST /devices/disown`) is deliberately not offered. It permanently removes devices from the organization in
/// Apple Business Manager and cannot be undone.
#[derive(Clone)]
pub struct DepClient {
    inner: Arc<Inner>,
}

impl fmt::Debug for DepClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DepClient").field("base_url", &self.inner.cfg.base_url).finish_non_exhaustive()
    }
}

/// Whether a call may be sent twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Replay {
    /// Same effect however often it is applied.
    Safe,
    /// Each application has its own effect; repeat only what surely was not applied.
    Once,
}

/// One failed attempt, with what the retry loop needs to know that the error alone does not say.
struct Failure {
    err: DepError,
    /// A `Retry-After` Apple sent with a 429 or 503.
    retry_after: Option<Duration>,
    /// The request may have reached Apple and been acted on.
    maybe_applied: bool,
    /// The local rate limiter could not fit this call before its deadline.
    deadline: bool,
}

impl Failure {
    fn surely_not_applied(err: DepError) -> Self {
        Self { err, retry_after: None, maybe_applied: false, deadline: false }
    }
}

/// What one call may still spend.
struct Budget {
    deadline: Instant,
    waited_nanos: AtomicU64,
}

impl Budget {
    fn add_wait(&self, d: Duration) {
        self.waited_nanos.fetch_add(u64::try_from(d.as_nanos()).unwrap_or(u64::MAX), Ordering::Relaxed);
    }
    fn waited(&self) -> Duration {
        Duration::from_nanos(self.waited_nanos.load(Ordering::Relaxed))
    }
}

struct Raw {
    status: u16,
    session: Option<String>,
    retry_after: Option<String>,
    date: Option<String>,
    body: Vec<u8>,
}

impl DepClient {
    pub fn new(cfg: DepConfig, token: ServerToken) -> Result<Self, DepError> {
        let base = Url::parse(cfg.base_url.trim_end_matches('/')).map_err(|_| DepError::Config("base_url is not a URL".into()))?;
        if !matches!(base.scheme(), "http" | "https") || base.host_str().is_none() {
            return Err(DepError::Config("base_url must be an http or https URL".into()));
        }
        if cfg.user_agent.is_empty() {
            return Err(DepError::Config("user_agent must not be empty (Apple answers USER_AGENT_MISSING)".into()));
        }
        let mut b = reqwest::Client::builder().timeout(cfg.request_timeout).connect_timeout(cfg.connect_timeout).user_agent(cfg.user_agent.clone());
        for root in &cfg.root_certs_pem {
            let cert = reqwest::Certificate::from_pem(root.as_bytes()).map_err(|_| DepError::Config("root certificate unusable".into()))?;
            b = b.add_root_certificate(cert);
        }
        let http = b.build().map_err(|e| DepError::Config(format!("http client: {}", e.without_url())))?;
        let permits = Semaphore::new(cfg.max_concurrent.max(1));
        let clock = cfg.clock.clone();
        let limiter = Limiter::new(clock.clone(), cfg.rate_limit.clone());
        let clock_offset = AtomicI64::new(cfg.clock_offset_secs);
        Ok(Self {
            inner: Arc::new(Inner {
                cfg,
                base,
                http,
                token,
                clock,
                session: RwLock::new(None),
                auth: Mutex::new(()),
                permits,
                limiter,
                clock_offset,
                assign_with_put: AtomicBool::new(false),
            }),
        })
    }

    /// The token this client signs in with (for expiry checks by the caller).
    pub fn token(&self) -> &ServerToken {
        &self.inner.token
    }

    /// Seconds the client currently adds to this host's clock when it signs a sign-in request. 0 unless the host's clock
    /// disagreed with Apple's.
    pub fn clock_offset_secs(&self) -> i64 {
        self.inner.clock_offset.load(Ordering::Relaxed)
    }

    /// The method [`DepClient::assign_profile`] will use next.
    pub fn assign_method_in_use(&self) -> Method {
        match self.inner.cfg.assign_method {
            AssignMethod::Post => Method::POST,
            AssignMethod::Put => Method::PUT,
            AssignMethod::Auto if self.inner.assign_with_put.load(Ordering::Relaxed) => Method::PUT,
            AssignMethod::Auto => Method::POST,
        }
    }

    // ----- API calls -------------------------------------------------------------------------------------------

    /// `GET /account`: the organization and MDM server this token belongs to. A cheap way to prove a token works.
    pub async fn account_detail(&self) -> Result<AccountDetail, DepError> {
        self.call(Method::GET, "/account", &[], None::<&()>, Replay::Safe).await
    }

    /// `POST /server/devices`: walks the whole device list. Start with `cursor: None`, then pass back each page's cursor
    /// while `more_to_follow`. `limit` is up to 1000 (Apple's default is 100).
    pub async fn fetch_devices(&self, cursor: Option<&str>, limit: Option<u32>) -> Result<DevicePage, DepError> {
        check_limit(limit)?;
        let body = FetchRequest { cursor: cursor.filter(|c| !c.is_empty()).map(str::to_owned), limit };
        self.call(Method::POST, "/server/devices", &[], Some(&body), Replay::Safe).await
    }

    /// `POST /devices/sync`: devices added, modified or deleted since `cursor` (from a fetch or an earlier sync).
    pub async fn sync_devices(&self, cursor: &str, limit: Option<u32>) -> Result<DevicePage, DepError> {
        check_limit(limit)?;
        if cursor.is_empty() {
            return Err(DepError::InvalidArgument("a sync needs a cursor".into()));
        }
        self.call(Method::POST, "/devices/sync", &[], Some(&SyncRequest { cursor: cursor.to_owned(), limit }), Replay::Safe).await
    }

    /// `POST /devices`: details of up to 1000 serial numbers, keyed by serial.
    pub async fn device_details(&self, serials: &[String]) -> Result<DeviceDetails, DepError> {
        check_serials(serials)?;
        self.call(Method::POST, "/devices", &[], Some(&SerialsRequest { devices: serials.to_vec(), profile_uuid: None }), Replay::Safe).await
    }

    /// `POST /profile`: defines a profile and returns its uuid. The profile needs `profile_name` and `url`.
    ///
    /// Every successful call creates a new profile, so this call is not repeated after a failure whose outcome is unknown
    /// (see [`DepError::OutcomeUnknown`]). Nothing in Apple's API lists profiles; after such an error the caller can
    /// define again and accept a possible duplicate, or give up.
    pub async fn define_profile(&self, profile: &Profile) -> Result<ProfileResult, DepError> {
        if profile.profile_name.as_deref().is_none_or(str::is_empty) || profile.url.as_deref().is_none_or(str::is_empty) {
            return Err(DepError::InvalidArgument("a profile needs profile_name and url".into()));
        }
        if profile.devices.len() > MAX_PER_CALL {
            return Err(DepError::InvalidArgument(format!("at most {MAX_PER_CALL} devices per call")));
        }
        self.call(Method::POST, "/profile", &[], Some(profile), Replay::Once).await
    }

    /// Assigns the profile to up to 1000 serials (`POST /profile/devices`, as documented; see [`AssignMethod`] for the
    /// fallback to `PUT`). Apple's answer says per serial whether it worked; a serial that failed is not an error of the call.
    ///
    /// With `X-Server-Protocol-Version` 9 and later Apple may answer `THROTTLED` for some serials (and with version 10,
    /// `retry_after_seconds`). The client waits as long as Apple says and assigns the throttled serials again, up to
    /// [`RetryPolicy::max_attempts`] rounds and the call deadline. The returned result holds the latest status of every
    /// serial; any still `THROTTLED` in it were not assigned, and [`ProfileResult::retry_after_seconds`] is Apple's last hint.
    pub async fn assign_profile(&self, profile_uuid: &str, serials: &[String]) -> Result<ProfileResult, DepError> {
        if profile_uuid.is_empty() {
            return Err(DepError::InvalidArgument("profile_uuid is empty".into()));
        }
        check_serials(serials)?;
        let policy = &self.inner.cfg.retry;
        let deadline = self.inner.clock.now() + policy.deadline;
        let mut pending = serials.to_vec();
        let mut merged = ProfileResult::default();
        let mut round = 0u32;
        loop {
            round += 1;
            let r = self.assign_once(profile_uuid, &pending).await?;
            let throttled: Vec<String> = r.throttled().into_iter().map(str::to_owned).collect();
            merged.devices.extend(r.devices);
            merged.profile_uuid = r.profile_uuid.or(merged.profile_uuid);
            merged.retry_after_seconds = r.retry_after_seconds;
            merged.extra = r.extra;
            if throttled.is_empty() || round >= policy.max_attempts.max(1) {
                return Ok(merged);
            }
            let wait = match merged.retry_after_seconds {
                Some(s) => Duration::from_secs(s),
                None => self.inner.cfg.retry.backoff_cap(round).mul_f64(self.inner.clock.random().clamp(0.0, 1.0)),
            };
            if self.inner.clock.now() + wait > deadline {
                return Ok(merged);
            }
            tracing::warn!(throttled = throttled.len(), wait_secs = wait.as_secs_f64(), round, "Apple throttled profile assignment for some devices; waiting before assigning them again");
            self.inner.limiter.pause_for(wait);
            self.inner.clock.sleep(wait).await;
            pending = throttled;
        }
    }

    async fn assign_once(&self, profile_uuid: &str, serials: &[String]) -> Result<ProfileResult, DepError> {
        let body = SerialsRequest { devices: serials.to_vec(), profile_uuid: Some(profile_uuid.to_owned()) };
        let first = self.assign_method_in_use();
        match self.call(first.clone(), "/profile/devices", &[], Some(&body), Replay::Safe).await {
            Err(DepError::Http { status: 405, .. }) if self.inner.cfg.assign_method == AssignMethod::Auto => {
                let other = if first == Method::POST { Method::PUT } else { Method::POST };
                let r = self.call(other.clone(), "/profile/devices", &[], Some(&body), Replay::Safe).await?;
                self.inner.assign_with_put.store(other == Method::PUT, Ordering::Relaxed);
                tracing::warn!(refused = %first, using = %other, "Apple refused the assign method with 405 Method Not Allowed; using the other one from now on");
                Ok(r)
            }
            r => r,
        }
    }

    /// `DELETE /profile/devices`: unassigns whatever profile each of up to 1000 serials has. Apple's request type lists a
    /// `profile_uuid` too, but its page says nothing of what it does and the call has always worked without it, so none is sent.
    pub async fn remove_profile(&self, serials: &[String]) -> Result<ProfileResult, DepError> {
        check_serials(serials)?;
        self.call(Method::DELETE, "/profile/devices", &[], Some(&SerialsRequest { devices: serials.to_vec(), profile_uuid: None }), Replay::Safe).await
    }

    /// `GET /profile?profile_uuid=`: the profile as Apple holds it.
    pub async fn get_profile(&self, profile_uuid: &str) -> Result<Profile, DepError> {
        if profile_uuid.is_empty() {
            return Err(DepError::InvalidArgument("profile_uuid is empty".into()));
        }
        self.call(Method::GET, "/profile", &[("profile_uuid", profile_uuid)], None::<&()>, Replay::Safe).await
    }

    // ----- plumbing --------------------------------------------------------------------------------------------

    fn url(&self, path: &str, query: &[(&str, &str)]) -> Url {
        let mut u = self.inner.base.clone();
        let base_path = u.path().trim_end_matches('/').to_owned();
        u.set_path(&format!("{base_path}{path}"));
        if !query.is_empty() {
            u.query_pairs_mut().extend_pairs(query.iter().copied());
        }
        u
    }

    fn current_session(&self) -> Option<Arc<Session>> {
        self.inner.session.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn set_session(&self, s: Arc<Session>) {
        *self.inner.session.write().unwrap_or_else(|p| p.into_inner()) = Some(s);
    }

    fn budget(&self) -> Budget {
        Budget { deadline: self.inner.clock.now() + self.inner.cfg.retry.deadline, waited_nanos: AtomicU64::new(0) }
    }

    /// Takes a slot in the rate limiter, then sends. A failure to connect is the only transport failure after which the
    /// request surely was not applied.
    async fn send(&self, req: reqwest::RequestBuilder, budget: &Budget) -> Result<Raw, Failure> {
        match self.inner.limiter.acquire(budget.deadline).await {
            Ok(w) => budget.add_wait(w),
            Err(needed) => {
                return Err(Failure { err: DepError::RateLimited { retry_after: Some(needed) }, retry_after: None, maybe_applied: false, deadline: true });
            }
        }
        let resp = req.send().await.map_err(|e| {
            let maybe_applied = !e.is_connect();
            Failure { err: transport(e), retry_after: None, maybe_applied, deadline: false }
        })?;
        let status = resp.status().as_u16();
        let header = |name: &str| resp.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_owned);
        let (session, retry_after, date) = (header(SESSION_HEADER), header("retry-after"), header("date"));
        let body = read_body(resp).await.map_err(|err| Failure { err, retry_after: None, maybe_applied: true, deadline: false })?;
        Ok(Raw { status, session, retry_after, date, body })
    }

    fn failure(&self, raw: &Raw) -> Failure {
        let now = self.inner.clock.unix_now();
        let err = classify(raw.status, raw.retry_after.as_deref(), &raw.body, now);
        let retry_after = matches!(raw.status, 429 | 503).then(|| raw.retry_after.as_deref().and_then(|v| parse_retry_after(v, now))).flatten();
        // A 429 refuses the request before acting on it; a 5xx says nothing about whether it was acted on.
        let maybe_applied = raw.status >= 500;
        Failure { err, retry_after, maybe_applied, deadline: false }
    }

    /// `GET /session`, signed. Concurrent callers that saw the same stale (or no) session share one sign-in.
    async fn authenticate(&self, stale: Option<&Arc<Session>>, budget: &Budget) -> Result<Arc<Session>, Failure> {
        let _one_at_a_time = self.inner.auth.lock().await;
        if let Some(now) = self.current_session() {
            if stale.is_none_or(|s| s.as_str() != now.as_str()) {
                return Ok(now);
            }
        }
        self.retrying(Replay::Safe, budget, || self.session_once(budget)).await.map_err(Failure::surely_not_applied)
    }

    /// One signed `GET /session`. Apple's page says the signature covers a timestamp in seconds since the epoch; it does not
    /// say how a timestamp outside the allowed skew is refused, so any 4xx is taken for a refusal and the `Date` header
    /// of the answer is compared with the timestamp sent. When they disagree by more than a minute the offset is
    /// corrected and the request repeated once.
    async fn session_once(&self, budget: &Budget) -> Result<Arc<Session>, Failure> {
        let url = self.url("/session", &[]);
        let mut corrected = false;
        loop {
            let offset = self.inner.clock_offset.load(Ordering::Relaxed);
            let local = unix_secs(self.inner.clock.unix_now());
            let ts = u64::try_from(local.saturating_add(offset)).unwrap_or(0);
            let header = Zeroizing::new(oauth1::authorization_header(&self.inner.token.credentials(), "GET", &url, &oauth1::new_nonce(), ts));
            let req = self
                .inner
                .http
                .get(url.clone())
                .header("Authorization", secret_header(&header).map_err(Failure::surely_not_applied)?)
                .header(PROTOCOL_HEADER, &self.inner.cfg.protocol_version)
                .header("Content-Type", JSON_TYPE);
            let raw = self.send(req, budget).await?;
            if (200..300).contains(&raw.status) {
                #[derive(serde::Deserialize)]
                struct Body {
                    auth_session_token: Option<String>,
                }
                let b: Body = serde_json::from_slice(&raw.body).map_err(|_| Failure::surely_not_applied(DepError::Decode("the session answer is not JSON".into())))?;
                let token = Zeroizing::new(b.auth_session_token.unwrap_or_default());
                if token.is_empty() {
                    return Err(Failure::surely_not_applied(DepError::Decode("empty auth session token".into())));
                }
                let s = Session::new(&token);
                self.set_session(s.clone());
                return Ok(s);
            }
            if !corrected && (400..500).contains(&raw.status) {
                if let Some(server) = raw.date.as_deref().and_then(|d| httpdate::parse_http_date(d).ok()) {
                    let wanted = unix_secs(server) - local;
                    if (wanted - offset).abs() > SKEW_TOLERANCE_SECS {
                        self.inner.clock_offset.store(wanted, Ordering::Relaxed);
                        tracing::warn!(sent_offset_secs = offset, apple_minus_local_secs = wanted, "sign-in refused while this host's clock disagrees with Apple's; repeating once with the clock corrected");
                        corrected = true;
                        continue;
                    }
                }
            }
            let mut f = self.failure(&raw);
            // Any refusal of the signature is the token's problem; the terms-and-conditions case keeps its own name.
            if matches!(f.err, DepError::Http { status: 400..=499, .. }) {
                f.err = DepError::Unauthorized;
            }
            return Err(f);
        }
    }

    /// One attempt of an API call: sign in when there is no session, and once more if Apple rejects the session. Returns
    /// the body of a 2xx answer.
    async fn attempt(&self, method: &Method, url: &Url, payload: Option<&[u8]>, budget: &Budget) -> Result<Vec<u8>, Failure> {
        let _permit = self.inner.permits.acquire().await.map_err(|_| Failure::surely_not_applied(DepError::Config("client closed".into())))?;
        // A session this attempt just obtained that Apple rejects at once means the token is bad: no second sign-in.
        let (mut session, mut signed_in_here) = match self.current_session() {
            Some(s) => (s, false),
            None => (self.authenticate(None, budget).await?, true),
        };
        loop {
            let mut req = self
                .inner
                .http
                .request(method.clone(), url.clone())
                .header(SESSION_HEADER, secret_header(session.as_str()).map_err(Failure::surely_not_applied)?)
                .header(PROTOCOL_HEADER, &self.inner.cfg.protocol_version)
                .header("Accept", JSON_TYPE);
            if let Some(p) = payload {
                req = req.header("Content-Type", JSON_TYPE).body(p.to_vec());
            }
            let raw = self.send(req, budget).await?;
            let session_rejected = raw.status == 401 || is_session_forbidden(raw.status, &raw.body);
            // Apple sends the current session token on every answer; a rejected session's header is not worth keeping.
            if !session_rejected {
                if let Some(n) = raw.session.as_deref().filter(|n| !n.is_empty() && *n != session.as_str()) {
                    self.set_session(Session::new(n));
                }
            }
            if (200..300).contains(&raw.status) {
                return Ok(raw.body);
            }
            if session_rejected && !signed_in_here {
                signed_in_here = true;
                session = self.authenticate(Some(&session), budget).await?;
                continue;
            }
            return Err(self.failure(&raw));
        }
    }

    /// Runs `f` until it succeeds or the policy says stop.
    ///
    /// Retried: 429, 5xx, timeouts and connection errors, when the call is [`Replay::Safe`]; only 429 and a failed connect
    /// when it is [`Replay::Once`] (anything else may have been applied, and is returned as [`DepError::OutcomeUnknown`]).
    /// The wait is Apple's `Retry-After` when it sent one (429 or 503), else exponential backoff from the policy's base,
    /// capped, with full jitter (half to full for a 429 with no hint, so a refused call does not come straight back). A wait
    /// that would end after the deadline is not started. Each wait is a [`Clock::sleep`], so dropping the returned future
    /// ends it.
    async fn retrying<T, F, Fut>(&self, replay: Replay, budget: &Budget, mut f: F) -> Result<T, DepError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, Failure>>,
    {
        let policy = &self.inner.cfg.retry;
        let clock = &self.inner.clock;
        let max_attempts = policy.max_attempts.max(1);
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let Failure { err, retry_after, maybe_applied, deadline } = match f().await {
                Ok(v) => return Ok(v),
                Err(failure) => failure,
            };
            if deadline {
                return Err(DepError::DeadlineExceeded { last: Box::new(err), attempts: attempt, waited: budget.waited() });
            }
            let transient = matches!(err, DepError::RateLimited { .. } | DepError::Server { .. } | DepError::Timeout | DepError::Network(_));
            let surely_not_applied = matches!(err, DepError::RateLimited { .. }) || (matches!(err, DepError::Network(_)) && !maybe_applied);
            if !transient || (replay == Replay::Once && !surely_not_applied) {
                return Err(if transient { DepError::OutcomeUnknown { cause: Box::new(err) } } else { err });
            }
            if attempt >= max_attempts {
                // With retries switched off nothing was exhausted: the caller gets the failure as it came.
                if max_attempts == 1 {
                    return Err(err);
                }
                return Err(DepError::RetriesExhausted { last: Box::new(err), attempts: attempt, waited: budget.waited() });
            }
            let cap = policy.backoff_cap(attempt);
            let delay = match (&err, retry_after) {
                (_, Some(d)) => d,
                (DepError::RateLimited { retry_after: Some(d) }, None) => *d,
                (DepError::RateLimited { retry_after: None }, None) => cap / 2 + (cap / 2).mul_f64(clock.random().clamp(0.0, 1.0)),
                _ => cap.mul_f64(clock.random().clamp(0.0, 1.0)),
            };
            if delay > budget.deadline.saturating_duration_since(clock.now()) {
                return Err(DepError::DeadlineExceeded { last: Box::new(err), attempts: attempt, waited: budget.waited() });
            }
            if matches!(err, DepError::RateLimited { .. }) || retry_after.is_some() {
                self.inner.limiter.pause_for(delay);
            }
            tracing::debug!(attempt, delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX), "retrying after a transient failure");
            clock.sleep(delay).await;
            budget.add_wait(delay);
        }
    }

    /// One API call with authentication, rate limiting and retries.
    async fn call<B: Serialize, R: DeserializeOwned>(&self, method: Method, path: &str, query: &[(&str, &str)], body: Option<&B>, replay: Replay) -> Result<R, DepError> {
        let payload = match body {
            Some(b) => Some(serde_json::to_vec(b).map_err(|e| DepError::InvalidArgument(format!("request is not serializable: {}", e.classify_str())))?),
            None => None,
        };
        let url = self.url(path, query);
        let budget = self.budget();
        let bytes = self.retrying(replay, &budget, || self.attempt(&method, &url, payload.as_deref(), &budget)).await?;
        serde_json::from_slice(&bytes).map_err(|_| DepError::Decode(format!("the answer to {method} {path} is not the expected JSON")))
    }
}

trait ClassifyStr {
    fn classify_str(&self) -> &'static str;
}
impl ClassifyStr for serde_json::Error {
    fn classify_str(&self) -> &'static str {
        match self.classify() {
            serde_json::error::Category::Data => "data",
            serde_json::error::Category::Syntax => "syntax",
            serde_json::error::Category::Eof => "eof",
            serde_json::error::Category::Io => "io",
        }
    }
}

/// A header value that never shows in `Debug` output.
fn secret_header(v: &str) -> Result<HeaderValue, DepError> {
    let mut h = HeaderValue::from_str(v).map_err(|_| DepError::Decode("a header value is not valid".into()))?;
    h.set_sensitive(true);
    Ok(h)
}

fn unix_secs(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

async fn read_body(resp: reqwest::Response) -> Result<Vec<u8>, DepError> {
    if resp.content_length().is_some_and(|n| n > MAX_BODY as u64) {
        return Err(DepError::Decode("the answer is too large".into()));
    }
    let b = resp.bytes().await.map_err(transport)?;
    if b.len() > MAX_BODY {
        return Err(DepError::Decode("the answer is too large".into()));
    }
    Ok(b.to_vec())
}

fn check_limit(limit: Option<u32>) -> Result<(), DepError> {
    match limit {
        Some(0) => Err(DepError::InvalidArgument("limit must be at least 1".into())),
        Some(n) if n as usize > MAX_PER_CALL => Err(DepError::InvalidArgument(format!("limit is at most {MAX_PER_CALL}"))),
        _ => Ok(()),
    }
}

fn check_serials(serials: &[String]) -> Result<(), DepError> {
    if serials.is_empty() {
        return Err(DepError::InvalidArgument("no serial numbers given".into()));
    }
    if serials.len() > MAX_PER_CALL {
        return Err(DepError::InvalidArgument(format!("at most {MAX_PER_CALL} serial numbers per call")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! The retry loop on its own, with no network: scripted failures and tokio's paused clock, so every wait is exact.

    use std::sync::atomic::AtomicU32;

    use super::*;
    use crate::clock::Sleep;

    /// tokio's timer (so `start_paused` drives it) with a jitter value the test picks.
    #[derive(Debug)]
    struct Paused(f64);
    impl Clock for Paused {
        fn now(&self) -> Instant {
            Instant::now()
        }
        fn unix_now(&self) -> SystemTime {
            UNIX_EPOCH + Duration::from_secs(1_800_000_000)
        }
        fn sleep(&self, d: Duration) -> Sleep<'_> {
            Box::pin(tokio::time::sleep(d))
        }
        fn random(&self) -> f64 {
            self.0
        }
    }

    fn client(retry: RetryPolicy, jitter: f64) -> DepClient {
        let token = ServerToken::parse(br#"{"consumer_key":"a","consumer_secret":"b","access_token":"c","access_secret":"d"}"#).unwrap();
        let cfg = DepConfig { base_url: "http://127.0.0.1:9".into(), retry, rate_limit: RateLimit::unlimited(), clock: Arc::new(Paused(jitter)), ..DepConfig::default() };
        DepClient::new(cfg, token).unwrap()
    }

    fn server(status: u16) -> Failure {
        Failure { err: DepError::Server { status, body: String::new() }, retry_after: None, maybe_applied: true, deadline: false }
    }
    fn limited(retry_after: Option<u64>) -> Failure {
        let d = retry_after.map(Duration::from_secs);
        Failure { err: DepError::RateLimited { retry_after: d }, retry_after: d, maybe_applied: false, deadline: false }
    }

    /// Runs the loop against a script: each call to the closure pops the next outcome.
    async fn run(c: &DepClient, replay: Replay, script: Vec<Result<u8, Failure>>) -> (Result<u8, DepError>, u32, Duration) {
        let calls = AtomicU32::new(0);
        let script = std::sync::Mutex::new(script.into_iter());
        let budget = c.budget();
        let t0 = Instant::now();
        let r = c
            .retrying(replay, &budget, || {
                calls.fetch_add(1, Ordering::Relaxed);
                let next = script.lock().unwrap().next().expect("the script ran out");
                async move { next }
            })
            .await;
        (r, calls.load(Ordering::Relaxed), Instant::now() - t0)
    }

    #[tokio::test(start_paused = true)]
    async fn backoff_doubles_from_the_base_and_jitter_scales_it() {
        let c = client(RetryPolicy::default(), 1.0);
        let (r, calls, took) = run(&c, Replay::Safe, vec![Err(server(503)), Err(server(500)), Err(server(502)), Ok(7)]).await;
        assert_eq!((r.unwrap(), calls), (7, 4));
        assert_eq!(took, Duration::from_secs(1 + 2 + 4));
        let c = client(RetryPolicy::default(), 0.5);
        let (_, _, took) = run(&c, Replay::Safe, vec![Err(server(503)), Err(server(500)), Ok(1)]).await;
        assert_eq!(took, Duration::from_millis(500 + 1000));
    }

    #[tokio::test(start_paused = true)]
    async fn retry_after_is_honored_even_past_the_backoff_cap() {
        let c = client(RetryPolicy::default(), 0.0);
        let (r, calls, took) = run(&c, Replay::Safe, vec![Err(limited(Some(90))), Ok(1)]).await;
        assert_eq!((r.unwrap(), calls), (1, 2));
        assert_eq!(took, Duration::from_secs(90));
    }

    #[tokio::test(start_paused = true)]
    async fn a_429_without_a_hint_waits_half_to_full_of_the_backoff() {
        let (_, _, took) = run(&client(RetryPolicy::default(), 0.0), Replay::Safe, vec![Err(limited(None)), Ok(1)]).await;
        assert_eq!(took, Duration::from_millis(500));
        let (_, _, took) = run(&client(RetryPolicy::default(), 1.0), Replay::Safe, vec![Err(limited(None)), Err(limited(None)), Ok(1)]).await;
        assert_eq!(took, Duration::from_secs(1 + 2));
    }

    #[tokio::test(start_paused = true)]
    async fn exhaustion_reports_attempts_and_the_time_waited() {
        let c = client(RetryPolicy { max_attempts: 3, ..RetryPolicy::default() }, 1.0);
        let (r, calls, took) = run(&c, Replay::Safe, vec![Err(server(503)), Err(server(503)), Err(server(503))]).await;
        assert_eq!(calls, 3);
        match r.unwrap_err() {
            DepError::RetriesExhausted { last, attempts: 3, waited } => {
                assert!(matches!(*last, DepError::Server { status: 503, .. }));
                assert_eq!(waited, Duration::from_secs(3));
                assert_eq!(took, waited);
            }
            e => panic!("{e:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_that_would_cross_the_deadline_is_not_started() {
        let c = client(RetryPolicy { deadline: Duration::from_secs(10), max_attempts: 50, ..RetryPolicy::default() }, 1.0);
        // Waits of 1, 2 and 4 seconds fit in ten; the next, 8, would end at 15.
        let (r, calls, took) = run(&c, Replay::Safe, (0..10).map(|_| Err(server(503))).collect()).await;
        assert_eq!(calls, 4);
        assert_eq!(took, Duration::from_secs(7));
        assert!(matches!(r.unwrap_err(), DepError::DeadlineExceeded { attempts: 4, waited, .. } if waited == Duration::from_secs(7)));
        // A Retry-After longer than the whole deadline fails at once.
        let (r, calls, took) = run(&c, Replay::Safe, vec![Err(limited(Some(3600)))]).await;
        assert_eq!((calls, took), (1, Duration::ZERO));
        assert!(matches!(r.unwrap_err(), DepError::DeadlineExceeded { attempts: 1, .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_call_stops_the_wait_and_the_retries() {
        let c = client(RetryPolicy::default(), 1.0);
        let calls = AtomicU32::new(0);
        let budget = c.budget();
        let fut = c.retrying(Replay::Safe, &budget, || {
            calls.fetch_add(1, Ordering::Relaxed);
            async { Err::<(), _>(limited(Some(30))) }
        });
        let t0 = Instant::now();
        assert!(tokio::time::timeout(Duration::from_secs(5), fut).await.is_err(), "still waiting when the caller gave up");
        assert_eq!(Instant::now() - t0, Duration::from_secs(5));
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert_eq!(calls.load(Ordering::Relaxed), 1, "nothing was sent after the drop");
    }

    #[tokio::test(start_paused = true)]
    async fn a_call_that_must_not_repeat_is_repeated_only_when_surely_not_applied() {
        let c = client(RetryPolicy::default(), 0.0);
        // 429 and a failed connect: nothing was applied, so retrying is safe.
        let refused = Failure { err: DepError::Network("connect: refused".into()), retry_after: None, maybe_applied: false, deadline: false };
        let (r, calls, _) = run(&c, Replay::Once, vec![Err(limited(Some(1))), Err(refused), Ok(1)]).await;
        assert_eq!((r.unwrap(), calls), (1, 3));
        // A timeout, a broken connection and a 5xx may have been applied.
        for f in [
            Failure { err: DepError::Timeout, retry_after: None, maybe_applied: true, deadline: false },
            Failure { err: DepError::Network("request: reset".into()), retry_after: None, maybe_applied: true, deadline: false },
            server(503),
        ] {
            let cause = f.err.clone();
            let (r, calls, took) = run(&c, Replay::Once, vec![Err(f)]).await;
            assert_eq!((calls, took), (1, Duration::ZERO), "{cause:?}");
            assert_eq!(r.unwrap_err(), DepError::OutcomeUnknown { cause: Box::new(cause) });
        }
        // The same failures are retried for a safe call.
        let (r, calls, _) = run(&c, Replay::Safe, vec![Err(Failure { err: DepError::Timeout, retry_after: None, maybe_applied: true, deadline: false }), Ok(2)]).await;
        assert_eq!((r.unwrap(), calls), (2, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn errors_that_a_retry_cannot_fix_come_back_at_once() {
        let c = client(RetryPolicy::default(), 1.0);
        for e in [DepError::Unauthorized, DepError::TermsNotSigned, DepError::InvalidCursor, DepError::Decode("x".into())] {
            let (r, calls, took) = run(&c, Replay::Safe, vec![Err(Failure::surely_not_applied(e.clone()))]).await;
            assert_eq!((r.unwrap_err(), calls, took), (e, 1, Duration::ZERO));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_429_holds_back_the_other_callers_too() {
        let c = client(RetryPolicy::default(), 1.0);
        let t0 = Instant::now();
        let (_, _, _) = run(&c, Replay::Safe, vec![Err(limited(Some(20))), Ok(1)]).await;
        // The first call slept its 20 seconds; a second caller arriving at once after a fresh 429 would wait for the pause.
        c.inner.limiter.pause_for(Duration::from_secs(15));
        let far = Instant::now() + Duration::from_secs(3600);
        assert_eq!(c.inner.limiter.acquire(far).await, Ok(Duration::from_secs(15)));
        assert_eq!(Instant::now() - t0, Duration::from_secs(35));
    }

    #[test]
    fn bad_configuration_is_refused() {
        let token = ServerToken::parse(br#"{"consumer_key":"a","consumer_secret":"b","access_token":"c","access_secret":"d"}"#).unwrap();
        let e = DepClient::new(DepConfig { user_agent: String::new(), ..DepConfig::default() }, token).unwrap_err();
        assert!(matches!(e, DepError::Config(_)));
    }
}
