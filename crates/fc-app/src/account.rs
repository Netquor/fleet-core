//! Account-driven enrollment (Apple: "Onboarding users with account-driven enrollment"): a person signs in with their
//! Managed Apple Account in Settings, and the device finds this server, authenticates the person through a web sign-in
//! and receives an enrollment profile with its Managed Apple Account in it. `mdm-byod` is a User Enrollment, `mdm-adde` an
//! account-driven device enrollment.
//!
//! fleetcore does not own user identity, so the sign-in step is a port, [`AccountAuthenticator`]. The adapter that ships,
//! [`GrantAuthenticator`], leaves the signing in to the product on top: the device's web sign-in is sent to the product's
//! page (`account.login_url`); the product authenticates the person its own way and mints a one-use, short-lived *grant*
//! through the management API (`AccountEnrollmentService/MintGrant`, for a named person); the browser comes back to
//! fleetcore with the grant; fleetcore exchanges it once for the *access token* the device keeps, and sends the browser to
//! Apple's callback scheme with it. The device then asks for its profile with the token as a bearer credential.
//!
//! An OIDC adapter would implement the same port: `authenticate` sends the browser to the identity provider's
//! authorization endpoint and, on the redirect back, exchanges the code and returns the access token (or one of its own);
//! `authorize` validates the bearer token (signature or introspection) and returns who it stands for. See ARCHITECTURE.md.

use crate::identity::{random_token, Proof};
use crate::{App, AppError, ProfileHandout, Result};
use async_trait::async_trait;
use fc_domain::link::{self, Params};
use fc_domain::{EnrollmentId, EnrollmentMode, Event, EventKind, IdentityKind};
use fc_store::account as store;
use fc_store::acme as acme_store;
use fc_store::links;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

pub use fc_store::account::{Authorized, Grant as AccountGrant, GrantState};

/// The most times one access token may fetch an enrollment profile. Apple's client asks again when something fails after
/// the first answer, so one is too few; each fetch makes a fresh one-use credential, so the number is kept small.
pub const MAX_PROFILE_FETCHES: i32 = 5;
const MAX_NOTE: usize = 500;
const MAX_IDENTIFIER: usize = 320;
const MAX_GRANT_SECS: u64 = 3600;

/// Which account-driven enrollment: Apple's `mdm-byod` or `mdm-adde`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountMode {
    /// User Enrollment: a person's own device.
    Byod,
    /// Account-driven device enrollment: an organization's device.
    Adde,
}

impl AccountMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Byod => "byod",
            Self::Adde => "adde",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "byod" => Self::Byod,
            "adde" => Self::Adde,
            _ => return None,
        })
    }

    /// The `Version` of the service discovery document.
    pub fn wire(self) -> &'static str {
        match self {
            Self::Byod => "mdm-byod",
            Self::Adde => "mdm-adde",
        }
    }
}

/// A grant to mint.
#[derive(Debug, Clone)]
pub struct NewAccountGrant {
    /// What the person typed at sign-in (`user@domain`).
    pub user_identifier: String,
    /// The Managed Apple Account the profile assigns the device to. For a federated account it is the same as the
    /// identifier.
    pub managed_apple_id: String,
    pub mode: AccountMode,
    pub params: Params,
    /// `None`: `account.grant_seconds`.
    pub expires_in: Option<Duration>,
    pub identity_source: Option<IdentityKind>,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct MintedGrant {
    pub grant: AccountGrant,
    /// The grant. Not stored: this is the only time it exists.
    pub secret: String,
    /// Where the product sends the person's browser to hand the grant to fleetcore: the sign-in address with `grant`, when
    /// `server.public_url` is set.
    pub authenticate_url: Option<String>,
}

/// What the service discovery document says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    /// `mdm-byod` or `mdm-adde`.
    pub version: &'static str,
    /// Where the device posts to enroll.
    pub base_url: String,
}

/// What the device said when it asked for its profile: Apple's `LANGUAGE`, `PRODUCT` and `VERSION`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountDevice {
    pub language: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
}

/// The answer to a device's request for its profile.
#[derive(Debug, Clone)]
pub enum AccountHandout {
    /// The device is not authenticated (no token, or one that is no longer good): answer 401 with the address of the web
    /// sign-in in `WWW-Authenticate`.
    Challenge { authenticate_url: String },
    Profile(Box<ProfileHandout>),
}

/// What the sign-in step is asked.
#[derive(Debug, Clone)]
pub struct AuthStart<'a> {
    /// The address of the sign-in step itself (without its query): what a product sends the browser back to.
    pub self_url: &'a str,
    /// The query of the request the device's web sign-in made.
    pub query: &'a BTreeMap<String, String>,
}

/// What the sign-in step decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthStep {
    /// Send the browser here (the product's, or an identity provider's, sign-in page).
    Redirect(String),
    /// The person is authenticated: send the browser to Apple's callback scheme with this access token, and the device
    /// keeps it.
    Complete { access_token: String },
}

/// Who authenticates the person. The shipped adapter is [`GrantAuthenticator`].
#[async_trait]
pub trait AccountAuthenticator: Send + Sync {
    /// The web sign-in request (`GET`, from the device's `ASWebAuthenticationSession`): where to send the browser, or the
    /// access token when it has come back authenticated. A refusal is an `Unauthorized`, which ends the enrollment on the
    /// device.
    async fn authenticate(&self, app: &App, start: &AuthStart<'_>) -> Result<AuthStep>;
    /// Whether the bearer token is a good one for this kind of enrollment, and who it stands for. `None` is a token that is
    /// absent-in-effect (unknown, expired, revoked, used up): the device is challenged again. It runs in the transaction
    /// that makes the profile, so what it spends is given back if the profile cannot be made.
    async fn authorize(&self, app: &App, tx: &mut fc_store::PgConnection, bearer: &str, mode: AccountMode) -> Result<Option<Authorized>>;
}

/// The grant adapter: a product that authenticates people mints grants; see the module documentation.
pub struct GrantAuthenticator;

fn append_query(url: &str, pairs: &[(&str, &str)]) -> String {
    let mut p = Params::new();
    for (k, v) in pairs {
        p.insert((*k).to_owned(), (*v).to_owned());
    }
    let with = link::with_query("", &p);
    // `with_query` begins with `?`; a URL that has a query already takes `&`.
    match url.contains('?') {
        true => format!("{url}&{}", &with[1..]),
        false => format!("{url}{with}"),
    }
}

#[async_trait]
impl AccountAuthenticator for GrantAuthenticator {
    async fn authenticate(&self, app: &App, start: &AuthStart<'_>) -> Result<AuthStep> {
        if let Some(grant) = start.query.get("grant").filter(|g| !g.is_empty()) {
            let token = random_token(2);
            let secs = app.settings().get_i64("account.token_seconds").unwrap_or(900) as f64;
            let mut c = app.acquire().await?;
            return match store::redeem(&mut c, grant, &token, secs).await? {
                Some(r) => {
                    app.inner.metrics.account_grant("redeemed");
                    tracing::info!(grant = %r.id, mode = %r.mode, "an account-driven enrollment grant was redeemed");
                    Ok(AuthStep::Complete { access_token: token })
                }
                None => {
                    app.inner.metrics.account_grant("refused");
                    Err(AppError::Unauthorized("this grant is not valid: it is unknown, used, expired or revoked".into()))
                }
            };
        }
        let login = app.settings().text("account.login_url").to_owned();
        if login.is_empty() {
            return Err(AppError::NotConfigured("account-driven enrollment is not set up: set account.login_url to the product's sign-in page".into()));
        }
        let user = start.query.get("user-identifier").map(String::as_str).unwrap_or_default();
        Ok(AuthStep::Redirect(append_query(&login, &[("user-identifier", user), ("return_url", start.self_url)])))
    }

    async fn authorize(&self, _app: &App, tx: &mut fc_store::PgConnection, bearer: &str, mode: AccountMode) -> Result<Option<Authorized>> {
        Ok(store::take_profile_use(tx, bearer, mode.as_str(), MAX_PROFILE_FETCHES).await?)
    }
}

impl App {
    /// Replaces the sign-in step (default: [`GrantAuthenticator`]). Call once, before serving.
    pub fn set_account_authenticator(&self, a: Arc<dyn AccountAuthenticator>) {
        let _ = self.inner.account_auth.set(a);
    }

    fn account_authenticator(&self) -> Arc<dyn AccountAuthenticator> {
        self.inner.account_auth.get().cloned().unwrap_or_else(|| Arc::new(GrantAuthenticator))
    }

    // -----------------------------------------------------------------------------------------------------------
    // Management: grants
    // -----------------------------------------------------------------------------------------------------------

    /// Mints a grant for a named person. Only a hash of it is stored.
    pub async fn mint_account_grant(&self, n: NewAccountGrant, actor: &str) -> Result<MintedGrant> {
        self.ensure_settings().await?;
        let user = n.user_identifier.trim();
        let managed = n.managed_apple_id.trim();
        if user.is_empty() || user.len() > MAX_IDENTIFIER || user.chars().any(char::is_control) {
            return Err(AppError::Invalid("a grant names the person who signed in (user_identifier)".into()));
        }
        if managed.is_empty() || managed.len() > MAX_IDENTIFIER || managed.chars().any(char::is_control) {
            return Err(AppError::Invalid("a grant names the person's Managed Apple Account (managed_apple_id): the profile assigns the device to it".into()));
        }
        if n.note.len() > MAX_NOTE {
            return Err(AppError::Invalid(format!("the note is longer than {MAX_NOTE} characters")));
        }
        let default = Duration::from_secs(self.settings().get_i64("account.grant_seconds").unwrap_or(300) as u64);
        let ttl = n.expires_in.unwrap_or(default);
        if ttl.is_zero() || ttl.as_secs() > MAX_GRANT_SECS {
            return Err(AppError::Invalid(format!("a grant lasts from 1 second to {} minutes", MAX_GRANT_SECS / 60)));
        }
        let id = uuid::Uuid::now_v7().to_string();
        let secret = random_token(2);
        let mut tx = self.begin().await?;
        let g = store::create(
            &mut tx,
            &store::NewGrant {
                id: &id,
                secret: &secret,
                user_identifier: user,
                managed_apple_id: managed,
                mode: n.mode.as_str(),
                identity_source: n.identity_source.map(IdentityKind::as_str),
                params: &n.params,
                note: &n.note,
                created_by: actor,
                expires_in_secs: ttl.as_secs_f64(),
            },
        )
        .await?;
        let payload = json!({ "grant_id": g.id, "user_identifier": g.user_identifier, "managed_apple_id": g.managed_apple_id, "mode": g.mode, "identity_source": g.identity_source, "expires_at": g.expires_at.unix_timestamp(), "actor": actor });
        self.append_event(&mut tx, &Event { kind: EventKind::AccountGrantMinted, enrollment_id: EnrollmentId(String::new()), payload, raw: None }).await?;
        tx.commit().await?;
        self.inner.metrics.account_grant("minted");
        let authenticate_url = self.account_url("/enroll/account/authenticate").ok().map(|u| append_query(&u, &[("grant", &secret)]));
        Ok(MintedGrant { grant: g, secret, authenticate_url })
    }

    pub async fn list_account_grants(&self, state: Option<GrantState>, user: Option<&str>, limit: i64, after: Option<&str>) -> Result<Vec<AccountGrant>> {
        let limit = if limit <= 0 { 100 } else { crate::rules::clamp_limit(limit, 1001) };
        let mut c = self.acquire().await?;
        Ok(store::list(&mut c, state, user, limit, after).await?)
    }

    /// Revokes a grant, and the access token it became. `false` when it was revoked before; `NotFound` when there is none.
    pub async fn revoke_account_grant(&self, id: &str, actor: &str) -> Result<bool> {
        let mut tx = self.begin().await?;
        let fresh = store::revoke(&mut tx, id, actor).await?.ok_or_else(|| AppError::NotFound(format!("grant {id}")))?;
        if fresh {
            let payload = json!({ "grant_id": id, "actor": actor });
            self.append_event(&mut tx, &Event { kind: EventKind::AccountGrantRevoked, enrollment_id: EnrollmentId(String::new()), payload, raw: None }).await?;
        }
        tx.commit().await?;
        if fresh {
            self.inner.metrics.account_grant("revoked");
        }
        Ok(fresh)
    }

    // -----------------------------------------------------------------------------------------------------------
    // The device
    // -----------------------------------------------------------------------------------------------------------

    /// The base address of the account-driven endpoints: `account.base_url`, else `server.public_url`.
    pub fn account_url(&self, path: &str) -> Result<String> {
        let s = self.settings();
        let base = match s.text("account.base_url") {
            "" => s.public_url(),
            b => b,
        };
        if base.is_empty() {
            return Err(AppError::NotConfigured("account-driven enrollment is not set up: set server.public_url (or account.base_url) to the address devices use".into()));
        }
        Ok(format!("{base}{path}"))
    }

    fn offered(&self, mode: AccountMode) -> bool {
        matches!((self.settings().text("account.enrollment_types"), mode), ("both", _) | ("byod", AccountMode::Byod) | ("adde", AccountMode::Adde))
    }

    /// Service discovery (`GET /.well-known/com.apple.remotemanagement`): the one enrollment type this server answers with
    /// and where to post. `requested` is the optional `type` query (`byod` or `adde`) a product that decides per person puts
    /// on the redirect it answers the discovery URL with. `NotFound` when account-driven enrollment is off (or the requested
    /// type is not offered), so a device falls back to Apple's own discovery.
    pub async fn account_discovery(&self, requested: Option<&str>) -> Result<Discovery> {
        self.ensure_settings().await?;
        let types = self.settings().text("account.enrollment_types").to_owned();
        let mode = match (requested.and_then(AccountMode::parse), types.as_str()) {
            (_, "off") => None,
            (Some(m), _) if self.offered(m) => Some(m),
            (Some(_), _) => None,
            (None, "adde") => Some(AccountMode::Adde),
            (None, _) => Some(AccountMode::Byod),
        };
        let Some(mode) = mode else {
            self.inner.metrics.account_enrollment("not_offered");
            return Err(AppError::NotFound("account-driven enrollment".into()));
        };
        Ok(Discovery { version: mode.wire(), base_url: self.account_url(&format!("/enroll/account/{}", mode.as_str()))? })
    }

    /// The web sign-in step: the browser the device opened asks where to go (see [`AccountAuthenticator`]).
    pub async fn account_authenticate(&self, query: &BTreeMap<String, String>) -> Result<AuthStep> {
        self.ensure_settings().await?;
        let self_url = self.account_url("/enroll/account/authenticate")?;
        self.account_authenticator().authenticate(self, &AuthStart { self_url: &self_url, query }).await
    }

    /// The device asks for its enrollment profile. Without a good access token it is challenged (401 with the sign-in
    /// address); with one it gets a profile with its Managed Apple Account in it, and a one-use credential for the identity
    /// certificate (a SCEP challenge, or an ACME grant), made in the same transaction that counts the fetch.
    pub async fn account_handout(&self, bearer: Option<&str>, mode: AccountMode, device: &AccountDevice) -> Result<AccountHandout> {
        self.ensure_settings().await?;
        if !self.offered(mode) {
            self.inner.metrics.account_enrollment("not_offered");
            return Err(AppError::NotFound("account-driven enrollment".into()));
        }
        // What the server still lacks is checked first, and spends nothing.
        let ctx = self.handout_context().await?;
        let challenge = || -> Result<AccountHandout> {
            self.inner.metrics.account_enrollment("challenged");
            Ok(AccountHandout::Challenge { authenticate_url: self.account_url("/enroll/account/authenticate")? })
        };
        let Some(bearer) = bearer.filter(|b| !b.is_empty()) else { return challenge() };
        let auth = self.account_authenticator();
        let mut tx = self.begin().await?;
        let Some(who) = auth.authorize(self, &mut tx, bearer, mode).await? else {
            drop(tx);
            return challenge();
        };
        let default = ctx.default_source();
        let source = who.identity_source.as_deref().and_then(IdentityKind::parse).unwrap_or(default);
        let secret = random_token(2);
        let secs = ctx.settings.get_i64("enroll.challenge_seconds").unwrap_or(86_400) as f64;
        let enrollment_mode = match mode {
            AccountMode::Byod => EnrollmentMode::UserEnrollment { managed_apple_id: who.managed_apple_id.clone() },
            AccountMode::Adde => EnrollmentMode::AccountDrivenDevice { managed_apple_id: who.managed_apple_id.clone() },
        };
        // What every request of the device then carries: the product's own parameters, and which grant it came from.
        let mut params = who.params.clone();
        params.insert("account_grant".into(), who.id.clone());
        params.insert("account_mode".into(), mode.as_str().into());
        let origin = json!({ "source": "account", "grant_id": who.id, "mode": mode.as_str(), "identity_source": source.as_str() });
        match source {
            IdentityKind::Scep => links::put_challenge(&mut tx, &secret, secs, &params, &origin).await?,
            IdentityKind::Acme => {
                let grant = acme_store::Grant {
                    link_id: None,
                    mode: if mode == AccountMode::Byod { "user_enrollment".into() } else { "device".into() },
                    params: params.clone(),
                    origin: origin.clone(),
                    expected: Default::default(),
                };
                acme_store::put_grant(&mut tx, &secret, secs, &grant).await?;
            }
        }
        // A User Enrollment has no UDID to put in the certificate's name, so it is named for its grant.
        let cn = (mode == AccountMode::Byod).then(|| format!("ue-{}", who.id));
        let profile = ctx.profile_for(&Proof::new(source, secret), enrollment_mode, cn.as_deref(), &params)?;
        let payload = json!({
            "grant_id": who.id, "user_identifier": who.user_identifier, "mode": mode.as_str(), "identity_source": source.as_str(),
            "language": device.language, "product": device.product, "version": device.version,
        });
        self.append_event(&mut tx, &Event { kind: EventKind::AccountEnrollmentStarted, enrollment_id: EnrollmentId(String::new()), payload, raw: None }).await?;
        tx.commit().await?;
        self.inner.metrics.account_enrollment("issued");
        Ok(AccountHandout::Profile(Box::new(ProfileHandout { profile, sign: ctx.settings.get_bool("enroll.sign_profiles").unwrap_or(true), link_id: None })))
    }
}
