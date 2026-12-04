use std::sync::{Arc, RwLock};
use std::time::Duration;

use reqwest::{Method, StatusCode, Url};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::sync::{Mutex, Semaphore};

use crate::error::{classify, is_session_forbidden, transport, DepError};
use crate::oauth1;
use crate::token::ServerToken;
use crate::types::{AccountDetail, DeviceDetails, DevicePage, FetchRequest, Profile, ProfileResult, SerialsRequest, SyncRequest};

/// Apple's production endpoint for Apple Business Manager and Apple School Manager.
pub const PRODUCTION_URL: &str = "https://mdmenrollment.apple.com";

/// What Apple accepts in one call: serial numbers for details, assign and remove, and the `limit` of a page.
pub const MAX_PER_CALL: usize = 1000;

const SESSION_HEADER: &str = "X-ADM-Auth-Session";
const PROTOCOL_HEADER: &str = "X-Server-Protocol-Version";
/// NanoDEP's `DefaultServerProtocolVersion`: "the latest protocol version mentioned in the docs" when it was written.
pub const DEFAULT_PROTOCOL_VERSION: &str = "7";
/// The exact media type NanoDEP sends and Apple's simulator requires.
const JSON_TYPE: &str = "application/json;charset=UTF8";
/// Larger answers than this are refused rather than buffered (a 1000-device page is about a megabyte).
const MAX_BODY: usize = 64 * 1024 * 1024;

/// Knobs of the DEP client.
#[derive(Debug, Clone)]
pub struct DepConfig {
    /// Endpoint without a trailing slash. Tests and mocks use `http://127.0.0.1:<port>`.
    pub base_url: String,
    /// Total time one HTTP request may take, connect included.
    pub request_timeout: Duration,
    pub connect_timeout: Duration,
    pub user_agent: String,
    /// Calls in flight at once for this account. Apple rate limits per server token, so this stays small.
    pub max_concurrent: usize,
    /// Sent as `X-Server-Protocol-Version`. Newer versions add fields (8 adds `mdm_migration_deadline`).
    pub protocol_version: String,
    /// Assign profiles with POST instead of PUT. Apple's current documentation says POST; NanoDEP still sends PUT, which
    /// Apple accepts and Apple's simulator requires, so PUT is the default here too.
    pub assign_with_post: bool,
    /// Extra trusted roots (PEM) for the server certificate, on top of the system roots. For tests and private mocks.
    pub root_certs_pem: Vec<String>,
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
            assign_with_post: false,
            root_certs_pem: Vec::new(),
        }
    }
}

struct Inner {
    cfg: DepConfig,
    base: Url,
    http: reqwest::Client,
    token: ServerToken,
    /// The newest session token Apple gave us. Never held across an await.
    session: RwLock<Option<Arc<str>>>,
    /// Makes concurrent callers share one `/session` call instead of making one each.
    auth: Mutex<()>,
    permits: Semaphore,
}

/// A client for one DEP account (one server token). Cheap to clone; clones share the session and the call bound.
///
/// The session token is cached inside and replaced when Apple sends a newer one in `X-ADM-Auth-Session` on any answer.
/// A call that finds the session unknown (401, or 403 with `FORBIDDEN`) signs in again once and repeats itself. Calls are
/// never retried for any other reason, 429 and 5xx included: the caller decides how long to wait.
///
/// `disown` (`POST /devices/disown`) is deliberately not offered. It permanently removes devices from the organization in
/// Apple Business Manager and cannot be undone.
#[derive(Clone)]
pub struct DepClient {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for DepClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DepClient").field("base_url", &self.inner.cfg.base_url).finish_non_exhaustive()
    }
}

impl DepClient {
    pub fn new(cfg: DepConfig, token: ServerToken) -> Result<Self, DepError> {
        let base = Url::parse(cfg.base_url.trim_end_matches('/')).map_err(|_| DepError::Config("base_url is not a URL".into()))?;
        if !matches!(base.scheme(), "http" | "https") || base.host_str().is_none() {
            return Err(DepError::Config("base_url must be an http or https URL".into()));
        }
        let mut b = reqwest::Client::builder().timeout(cfg.request_timeout).connect_timeout(cfg.connect_timeout).user_agent(cfg.user_agent.clone());
        for root in &cfg.root_certs_pem {
            let cert = reqwest::Certificate::from_pem(root.as_bytes()).map_err(|_| DepError::Config("root certificate unusable".into()))?;
            b = b.add_root_certificate(cert);
        }
        let http = b.build().map_err(|e| DepError::Config(format!("http client: {}", e.without_url())))?;
        let permits = Semaphore::new(cfg.max_concurrent.max(1));
        Ok(Self { inner: Arc::new(Inner { cfg, base, http, token, session: RwLock::new(None), auth: Mutex::new(()), permits }) })
    }

    /// The token this client signs in with (for expiry checks by the caller).
    pub fn token(&self) -> &ServerToken {
        &self.inner.token
    }

    // ----- API calls -------------------------------------------------------------------------------------------

    /// `GET /account`: the organization and MDM server this token belongs to. A cheap way to prove a token works.
    pub async fn account_detail(&self) -> Result<AccountDetail, DepError> {
        self.call(Method::GET, "/account", &[], None::<&()>).await
    }

    /// `POST /server/devices`: walks the whole device list. Start with `cursor: None`, then pass back each page's cursor
    /// while `more_to_follow`. `limit` is up to 1000 (Apple's default is 100).
    pub async fn fetch_devices(&self, cursor: Option<&str>, limit: Option<u32>) -> Result<DevicePage, DepError> {
        check_limit(limit)?;
        let body = FetchRequest { cursor: cursor.filter(|c| !c.is_empty()).map(str::to_owned), limit };
        self.call(Method::POST, "/server/devices", &[], Some(&body)).await
    }

    /// `POST /devices/sync`: devices added, modified or deleted since `cursor` (from a fetch or an earlier sync).
    pub async fn sync_devices(&self, cursor: &str, limit: Option<u32>) -> Result<DevicePage, DepError> {
        check_limit(limit)?;
        if cursor.is_empty() {
            return Err(DepError::InvalidArgument("a sync needs a cursor".into()));
        }
        self.call(Method::POST, "/devices/sync", &[], Some(&SyncRequest { cursor: cursor.to_owned(), limit })).await
    }

    /// `POST /devices`: details of up to 1000 serial numbers, keyed by serial.
    pub async fn device_details(&self, serials: &[String]) -> Result<DeviceDetails, DepError> {
        check_serials(serials)?;
        self.call(Method::POST, "/devices", &[], Some(&SerialsRequest { devices: serials.to_vec(), profile_uuid: None })).await
    }

    /// `POST /profile`: defines a profile and returns its uuid. The profile needs `profile_name` and `url`.
    pub async fn define_profile(&self, profile: &Profile) -> Result<ProfileResult, DepError> {
        if profile.profile_name.as_deref().is_none_or(str::is_empty) || profile.url.as_deref().is_none_or(str::is_empty) {
            return Err(DepError::InvalidArgument("a profile needs profile_name and url".into()));
        }
        if profile.devices.len() > MAX_PER_CALL {
            return Err(DepError::InvalidArgument(format!("at most {MAX_PER_CALL} devices per call")));
        }
        self.call(Method::POST, "/profile", &[], Some(profile)).await
    }

    /// `PUT /profile/devices` (or POST, see [`DepConfig::assign_with_post`]): assigns the profile to up to 1000 serials.
    /// Apple's answer says per serial whether it worked; a serial that failed is not an error of the call.
    pub async fn assign_profile(&self, profile_uuid: &str, serials: &[String]) -> Result<ProfileResult, DepError> {
        if profile_uuid.is_empty() {
            return Err(DepError::InvalidArgument("profile_uuid is empty".into()));
        }
        check_serials(serials)?;
        let method = if self.inner.cfg.assign_with_post { Method::POST } else { Method::PUT };
        self.call(method, "/profile/devices", &[], Some(&SerialsRequest { devices: serials.to_vec(), profile_uuid: Some(profile_uuid.to_owned()) })).await
    }

    /// `DELETE /profile/devices`: unassigns whatever profile each of up to 1000 serials has. Like NanoDEP, it sends no
    /// `profile_uuid` (documented, but the server does not use it).
    pub async fn remove_profile(&self, serials: &[String]) -> Result<ProfileResult, DepError> {
        check_serials(serials)?;
        self.call(Method::DELETE, "/profile/devices", &[], Some(&SerialsRequest { devices: serials.to_vec(), profile_uuid: None })).await
    }

    /// `GET /profile?profile_uuid=`: the profile as Apple holds it.
    pub async fn get_profile(&self, profile_uuid: &str) -> Result<Profile, DepError> {
        if profile_uuid.is_empty() {
            return Err(DepError::InvalidArgument("profile_uuid is empty".into()));
        }
        self.call(Method::GET, "/profile", &[("profile_uuid", profile_uuid)], None::<&()>).await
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

    fn current_session(&self) -> Option<Arc<str>> {
        self.inner.session.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn set_session(&self, s: Arc<str>) {
        *self.inner.session.write().unwrap_or_else(|p| p.into_inner()) = Some(s);
    }

    /// `GET /session`, signed. Concurrent callers that saw the same stale (or no) session share one sign-in.
    async fn authenticate(&self, stale: Option<&Arc<str>>) -> Result<Arc<str>, DepError> {
        let _one_at_a_time = self.inner.auth.lock().await;
        if let Some(now) = self.current_session() {
            if stale.is_none_or(|s| *s != now) {
                return Ok(now);
            }
        }
        let url = self.url("/session", &[]);
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let header = oauth1::authorization_header(&self.inner.token.credentials(), "GET", &url, &oauth1::new_nonce(), ts);
        let resp = self
            .inner
            .http
            .get(url)
            .header("Authorization", header)
            .header(PROTOCOL_HEADER, &self.inner.cfg.protocol_version)
            .header("Content-Type", JSON_TYPE)
            .send()
            .await
            .map_err(transport)?;
        let status = resp.status();
        let retry_after = header_str(&resp, "retry-after");
        let body = read_body(resp).await?;
        if !status.is_success() {
            // Any refusal of the signature is the token's problem; the terms-and-conditions case keeps its own name.
            return Err(match classify(status.as_u16(), retry_after.as_deref(), &body) {
                DepError::Http { status: 400..=499, .. } => DepError::Unauthorized,
                e => e,
            });
        }
        #[derive(serde::Deserialize)]
        struct Session {
            auth_session_token: Option<String>,
        }
        let s: Session = serde_json::from_slice(&body).map_err(|_| DepError::Decode("the session answer is not JSON".into()))?;
        let token = s.auth_session_token.filter(|t| !t.is_empty()).ok_or_else(|| DepError::Decode("empty auth session token".into()))?;
        let token: Arc<str> = Arc::from(token);
        self.set_session(token.clone());
        Ok(token)
    }

    /// One API call with authentication: sign in when there is no session, and once more if Apple rejects the session.
    async fn call<B: Serialize, R: DeserializeOwned>(&self, method: Method, path: &str, query: &[(&str, &str)], body: Option<&B>) -> Result<R, DepError> {
        let payload = match body {
            Some(b) => Some(serde_json::to_vec(b).map_err(|e| DepError::InvalidArgument(format!("request is not serializable: {}", e.classify_str())))?),
            None => None,
        };
        let _permit = self.inner.permits.acquire().await.map_err(|_| DepError::Config("client closed".into()))?;
        let url = self.url(path, query);
        // A session this call just obtained that Apple rejects at once means the token is bad: no second sign-in.
        let (mut session, mut signed_in_here) = match self.current_session() {
            Some(s) => (s, false),
            None => (self.authenticate(None).await?, true),
        };
        loop {
            let mut req = self
                .inner
                .http
                .request(method.clone(), url.clone())
                .header(SESSION_HEADER, &*session)
                .header(PROTOCOL_HEADER, &self.inner.cfg.protocol_version)
                .header("Accept", JSON_TYPE);
            if let Some(p) = &payload {
                req = req.header("Content-Type", JSON_TYPE).body(p.clone());
            }
            let resp = req.send().await.map_err(transport)?;
            let status = resp.status();
            let newer = header_str(&resp, SESSION_HEADER);
            let retry_after = header_str(&resp, "retry-after");
            let bytes = read_body(resp).await?;
            let session_rejected = status == StatusCode::UNAUTHORIZED || is_session_forbidden(status.as_u16(), &bytes);
            // Apple sends the current session token on every answer; a rejected session's header is not worth keeping.
            if !session_rejected {
                if let Some(n) = newer.filter(|n| !n.is_empty() && **n != *session) {
                    self.set_session(Arc::from(n));
                }
            }
            if status.is_success() {
                return serde_json::from_slice(&bytes).map_err(|_| DepError::Decode(format!("the answer to {method} {path} is not the expected JSON")));
            }
            if session_rejected && !signed_in_here {
                signed_in_here = true;
                session = self.authenticate(Some(&session)).await?;
                continue;
            }
            return Err(classify(status.as_u16(), retry_after.as_deref(), &bytes));
        }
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

fn header_str(resp: &reqwest::Response, name: &str) -> Option<String> {
    resp.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_owned)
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
