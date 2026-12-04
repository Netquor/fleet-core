//! ACME (RFC 8555) as Apple's client uses it to get a device identity certificate, with `device-attest-01`.
//!
//! The protocol's cryptography (JWS, certificate requests, Apple's attestation) is behind the [`AcmeCrypto`] port and runs
//! on blocking threads. What this module decides:
//!
//! * **Who may open an order.** Only a request that names a one-use grant, the profile's `ClientIdentifier`, which is spent
//!   by opening the order (`DELETE ... RETURNING` inside the transaction that creates it), exactly as a SCEP challenge is
//!   spent by the request that buys a certificate. An account is free; an order is not.
//! * **Replay protection.** A nonce is the authenticated encryption (under the master key, through the [`Sealer`]) of a
//!   random id and an expiry, so issuing one costs no write and any instance can check one. Using one inserts its id; the
//!   primary key refuses the second use, on any instance. See `ACME-NOTES.md` for why this and not a table of issued nonces.
//! * **What counts as proof of the device.** The policy (`acme.attestation`) and what the attestation says against what the
//!   grant says the device must be (`fc_domain::acme`).
//! * **One finalization.** `finalize` locks the order row, issues, and marks the order valid in one transaction.

use crate::identity::{blocking, random_token, Issuance};
use crate::ports::{AcmeCrypto, AttestFailure, AttestedDevice, JwsRequest};
use crate::{App, AppError};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use fc_domain::acme::{check_expected, AcmeProblem, AttestationPolicy, AttestedFacts, OrderStatus};
use fc_domain::{EnrollmentId, Event, EventKind};
use fc_store::acme as store;
use serde_json::{json, Value};
use std::sync::Arc;
use time::OffsetDateTime;

/// The longest attestation object or CSR a request may carry once decoded.
const MAX_BLOB: usize = 48 * 1024;
const MAX_IDENTIFIER: usize = 256;
/// Orders one account lists.
const LIST_ORDERS: i64 = 50;

/// Why an ACME request failed, in the terms the edge needs: a problem document, or one of the server's own troubles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeError {
    /// An RFC 8555 problem the client can act on.
    Problem { problem: AcmeProblem, detail: String },
    /// The server is not set up for ACME (no public URL, no authority, no cryptography): 503.
    NotConfigured(String),
    /// The database is busy or down: 503 with a `Retry-After`.
    Unavailable(String),
    Internal(String),
}

impl AcmeError {
    pub(crate) fn problem(problem: AcmeProblem, detail: impl Into<String>) -> Self {
        Self::Problem { problem, detail: detail.into() }
    }
}

impl From<AppError> for AcmeError {
    fn from(e: AppError) -> Self {
        match e {
            AppError::Unavailable(m) => Self::Unavailable(m),
            AppError::NotConfigured(m) => Self::NotConfigured(m),
            other => Self::Internal(other.to_string()),
        }
    }
}

impl From<fc_store::StoreError> for AcmeError {
    fn from(e: fc_store::StoreError) -> Self {
        AppError::from(e).into()
    }
}

impl From<sqlx::Error> for AcmeError {
    fn from(e: sqlx::Error) -> Self {
        AppError::from(e).into()
    }
}

type AcmeResult<T> = std::result::Result<T, AcmeError>;

/// The directory (RFC 8555 section 7.1.1): where each operation is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeDirectory {
    pub new_nonce: String,
    pub new_account: String,
    pub new_order: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeAccount {
    /// The account URL: the `kid` of its requests and the `Location` of the answer.
    pub url: String,
    pub orders_url: String,
    /// False when the key had an account already.
    pub created: bool,
}

/// An order, as the edge writes it as JSON.
#[derive(Debug, Clone, PartialEq)]
pub struct AcmeOrder {
    pub url: String,
    pub status: OrderStatus,
    pub expires: OffsetDateTime,
    pub identifier: String,
    pub authorization_url: String,
    pub finalize_url: String,
    /// Set once the order is valid.
    pub certificate_url: Option<String>,
    /// Why it is invalid.
    pub error: Option<String>,
    /// False when the device repeated its new-order request and got its order back.
    pub created: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AcmeChallenge {
    pub url: String,
    /// The authorization this challenge belongs to (the `Link: rel="up"` of its answer).
    pub authorization_url: String,
    pub status: OrderStatus,
    pub token: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AcmeAuthorization {
    pub url: String,
    pub status: OrderStatus,
    pub expires: OffsetDateTime,
    pub identifier: String,
    pub challenge: AcmeChallenge,
}

/// How a request proves who sends it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Auth {
    /// The key is in the request (new-account).
    Key,
    /// The account's URL is in the request.
    Account,
}

struct Opened {
    jws: Arc<JwsRequest>,
    account_id: String,
}

fn b64(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok().filter(|b| b.len() <= MAX_BLOB)
}

impl App {
    /// Gives the instance the means to check ACME requests. Without it ACME is not served (the endpoints answer 503).
    pub fn set_acme_crypto(&self, crypto: Arc<dyn AcmeCrypto>) {
        let _ = self.inner.acme_crypto.set(crypto);
    }

    fn acme_crypto(&self) -> AcmeResult<Arc<dyn AcmeCrypto>> {
        self.inner.acme_crypto.get().cloned().ok_or_else(|| AcmeError::NotConfigured("this server has no ACME cryptography".into()))
    }

    /// The address of an ACME resource: `server.public_url`, `/acme` and `suffix`. `NotConfigured` until the public URL is
    /// set (a client's `url` header must name this address, so it is not guessed from the request).
    pub fn acme_url(&self, suffix: &str) -> AcmeResult<String> {
        let public = self.settings().public_url().to_owned();
        if public.is_empty() {
            return Err(AcmeError::NotConfigured("ACME is not set up: set server.public_url to the address devices use to reach this server".into()));
        }
        Ok(format!("{public}/acme{suffix}"))
    }

    /// Whether ACME can be served now: the authority is loaded and the public URL is set.
    fn acme_ready(&self) -> AcmeResult<()> {
        self.acme_crypto()?;
        self.acme_url("")?;
        if !self.authority_ready() {
            return Err(AcmeError::NotConfigured("this server has no certificate authority loaded yet".into()));
        }
        Ok(())
    }

    pub fn acme_directory(&self) -> AcmeResult<AcmeDirectory> {
        self.acme_ready()?;
        Ok(AcmeDirectory { new_nonce: self.acme_url("/new-nonce")?, new_account: self.acme_url("/new-account")?, new_order: self.acme_url("/new-order")? })
    }

    /// A fresh replay nonce (RFC 8555 section 6.5). No database: it is the sealed pair (expiry, random id).
    pub fn acme_new_nonce(&self) -> String {
        let s = self.settings();
        let ttl = s.get_i64("acme.nonce_seconds").unwrap_or(600);
        let expires = self.inner.clock.now().unix_timestamp().saturating_add(ttl);
        let mut plain = Vec::with_capacity(24);
        plain.extend_from_slice(&expires.to_be_bytes());
        plain.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
        self.inner.metrics.acme_nonce("issued");
        URL_SAFE_NO_PAD.encode(self.inner.sealer.seal(&plain))
    }

    /// The id and expiry a nonce carries, when it is one this deployment issued and has not expired.
    fn open_nonce(&self, nonce: &str) -> std::result::Result<([u8; 16], OffsetDateTime), &'static str> {
        let sealed = URL_SAFE_NO_PAD.decode(nonce).map_err(|_| "invalid")?;
        let plain = self.inner.sealer.open(&sealed).map_err(|_| "invalid")?;
        let (exp, id) = (plain.get(..8).ok_or("invalid")?, plain.get(8..).ok_or("invalid")?);
        let exp = OffsetDateTime::from_unix_timestamp(i64::from_be_bytes(exp.try_into().map_err(|_| "invalid")?)).map_err(|_| "invalid")?;
        let id: [u8; 16] = id.try_into().map_err(|_| "invalid")?;
        if exp <= self.inner.clock.now() {
            return Err("expired");
        }
        Ok((id, exp))
    }

    /// Reads and checks a request: the JWS parses, names this URL, is signed by the account it names (or, for new-account,
    /// by the key it carries), and carries a nonce nobody used. The nonce is spent here, whatever the request then asks:
    /// a request that fails later cannot be sent again.
    async fn acme_open(&self, body: &[u8], url: &str, auth: Auth) -> AcmeResult<Opened> {
        use AcmeProblem::*;
        self.ensure_settings().await?;
        self.acme_ready()?;
        let crypto = self.acme_crypto()?;
        let jws = Arc::new(crypto.parse_jws(body).map_err(|e| AcmeError::problem(Malformed, format!("the request is not a valid JWS: {e}")))?);
        if jws.alg == "none" {
            return Err(AcmeError::problem(BadSignatureAlgorithm, "the alg is not accepted (use ES256, ES384 or RS256)"));
        }
        if jws.url.as_deref() != Some(url) {
            return Err(AcmeError::problem(Unauthorized, "the url in the protected header is not the address this request was sent to"));
        }
        let (nonce_id, nonce_exp) = match jws.nonce.as_deref() {
            None => return Err(AcmeError::problem(BadNonce, "the request carries no nonce")),
            Some(n) => match self.open_nonce(n) {
                Ok(v) => v,
                Err(why) => {
                    self.inner.metrics.acme_nonce(why);
                    return Err(AcmeError::problem(BadNonce, "the nonce is not one this server issued, or it expired"));
                }
            },
        };
        let mut c = self.acquire().await?;
        let (account_id, jwk) = match auth {
            Auth::Key => {
                let jwk = jws.jwk.clone().ok_or_else(|| AcmeError::problem(Malformed, "a new-account request carries the key it signs with (jwk)"))?;
                let id = crypto.thumbprint(&jwk).map_err(|e| AcmeError::problem(BadPublicKey, e))?;
                (id, jwk)
            }
            Auth::Account => {
                let kid = jws.kid.as_deref().ok_or_else(|| AcmeError::problem(Malformed, "the request names its account (kid)"))?;
                let prefix = self.acme_url("/account/")?;
                let id = kid.strip_prefix(&prefix).filter(|id| !id.is_empty() && !id.contains('/')).ok_or_else(|| AcmeError::problem(AccountDoesNotExist, "the kid is not an account of this server"))?;
                let jwk = store::get_account(&mut c, id).await?.ok_or_else(|| AcmeError::problem(AccountDoesNotExist, "no such account"))?;
                (id.to_owned(), jwk)
            }
        };
        let (cr, j, key) = (crypto.clone(), jws.clone(), jwk);
        blocking(move || cr.verify_jws(&j, &key)).await?.map_err(|e| AcmeError::problem(Malformed, format!("the signature does not verify: {e}")))?;
        // Spent on its own, outside any later transaction, so a request that fails after this cannot be replayed.
        if !store::use_nonce(&mut c, &nonce_id, nonce_exp).await? {
            self.inner.metrics.acme_nonce("replayed");
            return Err(AcmeError::problem(BadNonce, "this nonce was used already"));
        }
        self.inner.metrics.acme_nonce("used");
        drop(c);
        Ok(Opened { jws, account_id })
    }

    fn payload_json(opened: &Opened) -> AcmeResult<Value> {
        if opened.jws.payload.is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_slice(&opened.jws.payload).map_err(|e| AcmeError::problem(AcmeProblem::Malformed, format!("the payload is not JSON: {e}")))
    }

    fn require_post_as_get(opened: &Opened) -> AcmeResult<()> {
        if opened.jws.payload_empty {
            Ok(())
        } else {
            Err(AcmeError::problem(AcmeProblem::Malformed, "this resource is fetched with an empty payload (POST-as-GET)"))
        }
    }

    // -----------------------------------------------------------------------------------------------------------
    // Accounts
    // -----------------------------------------------------------------------------------------------------------

    /// `new-account` (RFC 8555 section 7.3): an account for the key in the request, or the one it has.
    pub async fn acme_new_account(&self, body: &[u8], url: &str) -> AcmeResult<AcmeAccount> {
        let opened = self.acme_open(body, url, Auth::Key).await?;
        let payload = Self::payload_json(&opened)?;
        let jwk = opened.jws.jwk.clone().unwrap_or_default();
        let only_existing = payload.get("onlyReturnExisting").and_then(Value::as_bool).unwrap_or(false);
        let mut c = self.acquire().await?;
        let created = if only_existing {
            if store::get_account(&mut c, &opened.account_id).await?.is_none() {
                return Err(AcmeError::problem(AcmeProblem::AccountDoesNotExist, "no account exists for this key"));
            }
            false
        } else {
            store::put_account(&mut c, &opened.account_id, &jwk).await?
        };
        Ok(AcmeAccount { url: self.acme_url(&format!("/account/{}", opened.account_id))?, orders_url: self.acme_url(&format!("/account/{}/orders", opened.account_id))?, created })
    }

    /// POST-as-GET of the account URL.
    pub async fn acme_account(&self, body: &[u8], url: &str, id: &str) -> AcmeResult<AcmeAccount> {
        let opened = self.acme_open(body, url, Auth::Account).await?;
        Self::require_post_as_get(&opened)?;
        self.acme_own_account(&opened, id)?;
        Ok(AcmeAccount { url: self.acme_url(&format!("/account/{id}"))?, orders_url: self.acme_url(&format!("/account/{id}/orders"))?, created: false })
    }

    fn acme_own_account(&self, opened: &Opened, id: &str) -> AcmeResult<()> {
        if opened.account_id == id {
            Ok(())
        } else {
            Err(AcmeError::problem(AcmeProblem::Unauthorized, "this account may not read another account"))
        }
    }

    /// The URLs of the account's orders (RFC 8555 section 7.1.2.1).
    pub async fn acme_account_orders(&self, body: &[u8], url: &str, id: &str) -> AcmeResult<Vec<String>> {
        let opened = self.acme_open(body, url, Auth::Account).await?;
        Self::require_post_as_get(&opened)?;
        self.acme_own_account(&opened, id)?;
        let mut c = self.acquire().await?;
        let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM acme_orders WHERE account_id = $1 ORDER BY id LIMIT $2").bind(id).bind(LIST_ORDERS).fetch_all(&mut *c).await?;
        ids.iter().map(|o| self.acme_url(&format!("/order/{o}"))).collect()
    }

    // -----------------------------------------------------------------------------------------------------------
    // Orders
    // -----------------------------------------------------------------------------------------------------------

    fn order_view(&self, o: &store::Order, created: bool) -> AcmeResult<AcmeOrder> {
        Ok(AcmeOrder {
            url: self.acme_url(&format!("/order/{}", o.id))?,
            status: o.status,
            expires: o.expires_at,
            identifier: o.identifier.clone(),
            authorization_url: self.acme_url(&format!("/authz/{}", o.id))?,
            finalize_url: self.acme_url(&format!("/order/{}/finalize", o.id))?,
            certificate_url: (o.status == OrderStatus::Valid).then(|| self.acme_url(&format!("/cert/{}", o.id))).transpose()?,
            error: (o.status == OrderStatus::Invalid).then(|| if o.error.is_empty() && o.expired { "the order expired".to_owned() } else { o.error.clone() }),
            created,
        })
    }

    /// `new-order` (RFC 8555 section 7.4). The one identifier is the grant the profile carried as `ClientIdentifier`.
    pub async fn acme_new_order(&self, body: &[u8], url: &str) -> AcmeResult<AcmeOrder> {
        use AcmeProblem::*;
        let opened = self.acme_open(body, url, Auth::Account).await?;
        let payload = Self::payload_json(&opened)?;
        let ids = payload.get("identifiers").and_then(Value::as_array).ok_or_else(|| AcmeError::problem(Malformed, "an order names its identifiers"))?;
        let [id] = ids.as_slice() else { return Err(AcmeError::problem(RejectedIdentifier, "an order has exactly one identifier")) };
        if id.get("type").and_then(Value::as_str) != Some("permanent-identifier") {
            return Err(AcmeError::problem(UnsupportedIdentifier, "the identifier type is permanent-identifier (the profile's ClientIdentifier)"));
        }
        let grant = id.get("value").and_then(Value::as_str).filter(|v| !v.is_empty() && v.len() <= MAX_IDENTIFIER).ok_or_else(|| AcmeError::problem(Malformed, "the identifier has a value"))?;

        // A device that sends new-order again (the answer was lost) gets its order back; it does not spend another grant.
        {
            let mut c = self.acquire().await?;
            if let Some(o) = store::find_by_identifier(&mut c, &opened.account_id, grant).await? {
                self.inner.metrics.acme_order("repeated");
                return self.order_view(&o, false);
            }
        }
        let s = self.settings();
        let ttl = s.get_i64("acme.order_seconds").unwrap_or(3600) as f64;
        let mut tx = self.begin().await?;
        let Some(g) = store::take_grant(&mut tx, grant).await? else {
            self.inner.metrics.acme_order("refused");
            return Err(AcmeError::problem(RejectedIdentifier, "the identifier is not an open enrollment grant: it is unknown, used, expired or revoked"));
        };
        let mode = if g.mode == "user_enrollment" { fc_domain::EnrollmentMode::UserEnrollment { managed_apple_id: String::new() } } else { fc_domain::EnrollmentMode::Device };
        let policy = crate::identity::attestation_policy(&s, &mode);
        let order_id = random_token(1);
        let token = random_token(2);
        let o = store::create_order(
            &mut tx,
            &store::NewOrder {
                id: &order_id,
                account_id: &opened.account_id,
                identifier: grant,
                status: if policy.challenge_required() { OrderStatus::Pending } else { OrderStatus::Ready },
                policy: policy.as_str(),
                token: &token,
                ttl_secs: ttl,
                grant: &g,
            },
        )
        .await?;
        let payload = json!({ "order_id": o.id, "mode": g.mode, "policy": policy.as_str(), "link_id": g.link_id, "params": g.params, "origin": g.origin, "expected": g.expected });
        self.append_event(&mut tx, &Event { kind: EventKind::AcmeOrderCreated, enrollment_id: EnrollmentId(String::new()), payload, raw: None }).await?;
        tx.commit().await?;
        self.inner.metrics.acme_order("opened");
        self.order_view(&o, true)
    }

    async fn acme_order_of(&self, opened: &Opened, id: &str) -> AcmeResult<store::Order> {
        let mut c = self.acquire().await?;
        let o = store::get_order(&mut c, id).await?;
        // The same answer for an order that is not there and one that is another account's: nothing to learn from it.
        o.filter(|o| o.account_id == opened.account_id).ok_or_else(|| AcmeError::problem(AcmeProblem::Unauthorized, "no such order for this account"))
    }

    /// POST-as-GET of an order.
    pub async fn acme_order(&self, body: &[u8], url: &str, id: &str) -> AcmeResult<AcmeOrder> {
        let opened = self.acme_open(body, url, Auth::Account).await?;
        Self::require_post_as_get(&opened)?;
        let o = self.acme_order_of(&opened, id).await?;
        self.order_view(&o, false)
    }

    fn challenge_view(&self, o: &store::Order) -> AcmeResult<AcmeChallenge> {
        Ok(AcmeChallenge {
            url: self.acme_url(&format!("/chall/{}", o.id))?,
            authorization_url: self.acme_url(&format!("/authz/{}", o.id))?,
            // An order that is ready or valid has had its challenge answered (or never needed one).
            status: match o.status {
                OrderStatus::Pending => OrderStatus::Pending,
                OrderStatus::Invalid => OrderStatus::Invalid,
                _ => OrderStatus::Valid,
            },
            token: o.token.clone(),
            error: (o.status == OrderStatus::Invalid).then(|| if o.error.is_empty() { "the order expired".to_owned() } else { o.error.clone() }),
        })
    }

    /// POST-as-GET of the authorization (RFC 8555 section 7.5): one challenge, `device-attest-01`.
    pub async fn acme_authorization(&self, body: &[u8], url: &str, id: &str) -> AcmeResult<AcmeAuthorization> {
        let opened = self.acme_open(body, url, Auth::Account).await?;
        Self::require_post_as_get(&opened)?;
        let o = self.acme_order_of(&opened, id).await?;
        let challenge = self.challenge_view(&o)?;
        Ok(AcmeAuthorization { url: self.acme_url(&format!("/authz/{}", o.id))?, status: challenge.status, expires: o.expires_at, identifier: o.identifier.clone(), challenge })
    }

    // -----------------------------------------------------------------------------------------------------------
    // The challenge
    // -----------------------------------------------------------------------------------------------------------

    /// The answer to the `device-attest-01` challenge (draft-ietf-acme-device-attest): `{"attObj": <base64url>}`.
    ///
    /// Under `require` the evidence must verify and must say the device is the one the order was opened for; under
    /// `prefer` a device that sends none is let through, unattested; a device that sends evidence that does not verify is
    /// refused under both. The answer is decided here and now: the challenge is `valid` or `invalid` when this returns.
    pub async fn acme_respond(&self, body: &[u8], url: &str, id: &str) -> AcmeResult<AcmeChallenge> {
        let opened = self.acme_open(body, url, Auth::Account).await?;
        let order = self.acme_order_of(&opened, id).await?;
        if order.status != OrderStatus::Pending {
            // Answered already (or expired): the challenge says how it went, and nothing is decided twice.
            return self.challenge_view(&order);
        }
        let policy = AttestationPolicy::parse(&order.policy).unwrap_or(AttestationPolicy::Require);
        let payload = Self::payload_json(&opened)?;
        let att_obj = match payload.get("attObj") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(b64(s).ok_or_else(|| AcmeError::problem(AcmeProblem::Malformed, "attObj is base64url of at most 48 KiB"))?),
            Some(_) => return Err(AcmeError::problem(AcmeProblem::Malformed, "attObj is a string")),
        };
        let Some(att_obj) = att_obj else {
            // Nothing sent. A device that cannot attest may say so under `prefer`; under `require` it is a request that
            // is not an answer, and the order stays open for one.
            if policy != AttestationPolicy::Prefer {
                return Err(AcmeError::problem(AcmeProblem::Malformed, "the response to device-attest-01 carries attObj, the attestation object"));
            }
            return self.acme_record(&order, OrderStatus::Ready, "absent", None, None, "", json!({"outcome": "absent"})).await;
        };

        let s = self.settings();
        let roots = s.text("acme.trust_roots_pem").to_owned();
        let (crypto, now, token) = (self.acme_crypto()?, self.inner.clock.now(), order.token.clone());
        let verdict = blocking(move || crypto.verify_attestation(&att_obj, &token, &roots, now)).await?;
        let attested = match verdict {
            Ok(a) => a,
            Err(f) => {
                let (label, why) = match f {
                    AttestFailure::Malformed => ("refused_malformed", "the attestation object is not one fleetcore understands"),
                    AttestFailure::Chain => ("refused_chain", "the attestation does not chain to a trusted root"),
                    AttestFailure::Freshness => ("refused_freshness", "the attestation was not made for this challenge"),
                    AttestFailure::Key => ("refused_key", "the attested key is not a hardware-bound EC key"),
                };
                return self.acme_record(&order, OrderStatus::Invalid, "refused", None, None, why, json!({"outcome": label})).await;
            }
        };

        // Is it the device this order is for?
        let facts = AttestedFacts { serial_number: attested.serial_number.clone(), udid: attested.udid.clone() };
        let strict = policy == AttestationPolicy::Require;
        if s.get_str("acme.match") == Some("enforce") {
            if let Err(m) = check_expected(&order.expected, &facts, strict) {
                tracing::info!(order = %order.id, reason = %m, "an attestation does not match the enrollment it was sent for");
                return self.acme_record(&order, OrderStatus::Invalid, "refused", None, None, &m.to_string(), json!({"outcome": "refused_mismatch", "reason": m.to_string()})).await;
            }
            // An Apple Business device must still be listed for its token now, as when the profile was handed out.
            if let (Some("ade"), Some(serial), Some(token_id)) = (order.origin.get("source").and_then(Value::as_str), facts.serial_number.as_deref().or(order.expected.serial.as_deref()), order.origin.get("token_id").and_then(Value::as_str)) {
                if s.text("ade.unknown_serials") != "allow" {
                    let known = {
                        let mut c = self.acquire().await?;
                        fc_store::ade::is_known(&mut c, token_id, &fc_domain::ade::normalize_serial(serial)).await?
                    };
                    if !known {
                        return self.acme_record(&order, OrderStatus::Invalid, "refused", None, None, "the device is not listed for its Apple Business token", json!({"outcome": "refused_mismatch", "reason": "not listed"})).await;
                    }
                }
            }
        }
        let record = attested_json(&attested);
        self.acme_record(&order, OrderStatus::Ready, "verified", Some(&record), Some(&attested.public_key_spki_der), "", json!({"outcome": "verified", "serial_number": facts.serial_number, "udid": facts.udid, "properties": attested.properties})).await
    }

    /// Writes the outcome of a challenge with its event, in one transaction, and answers with the challenge as it stands.
    #[allow(clippy::too_many_arguments)]
    async fn acme_record(&self, order: &store::Order, status: OrderStatus, attestation: &str, attested: Option<&Value>, key: Option<&[u8]>, error: &str, mut event: Value) -> AcmeResult<AcmeChallenge> {
        let mut tx = self.begin().await?;
        if !store::record_attestation(&mut tx, &order.id, status, attestation, attested, key, error).await? {
            // Someone answered first, or the order ran out of time: say how it stands.
            drop(tx);
            let mut c = self.acquire().await?;
            let now = store::get_order(&mut c, &order.id).await?.ok_or_else(|| AcmeError::problem(AcmeProblem::Unauthorized, "no such order"))?;
            return self.challenge_view(&now);
        }
        let label = match event.get("outcome").and_then(Value::as_str) {
            Some("verified") => "verified",
            Some("absent") => "absent",
            Some("refused_chain") => "refused_chain",
            Some("refused_freshness") => "refused_freshness",
            Some("refused_key") => "refused_key",
            Some("refused_mismatch") => "refused_mismatch",
            _ => "refused_malformed",
        };
        if let Some(o) = event.as_object_mut() {
            o.insert("order_id".into(), json!(order.id));
            o.insert("policy".into(), json!(order.policy));
            o.insert("link_id".into(), json!(order.link_id));
            o.insert("origin".into(), order.origin.clone());
        }
        self.append_event(&mut tx, &Event { kind: EventKind::AcmeAttestation, enrollment_id: EnrollmentId(String::new()), payload: event, raw: None }).await?;
        let after = store::get_order(&mut tx, &order.id).await?.ok_or_else(|| AcmeError::Internal("the order vanished".into()))?;
        tx.commit().await?;
        self.inner.metrics.acme_attestation(label);
        self.challenge_view(&after)
    }

    // -----------------------------------------------------------------------------------------------------------
    // Finalize and the certificate
    // -----------------------------------------------------------------------------------------------------------

    /// `finalize` (RFC 8555 section 7.4): the CSR for an order that is ready. The CSR's key must be the attested one (Apple:
    /// "the public key of the CSR and the public key in the leaf certificate must have the same type, size, and raw
    /// bytes"); a request that is not is `badCSR` and the order stays ready for another. Once only: the order is locked,
    /// the certificate issued and the order marked valid in one transaction.
    pub async fn acme_finalize(&self, body: &[u8], url: &str, id: &str) -> AcmeResult<AcmeOrder> {
        use AcmeProblem::*;
        let opened = self.acme_open(body, url, Auth::Account).await?;
        let order = self.acme_order_of(&opened, id).await?;
        if !order.status.may_finalize() {
            return Err(AcmeError::problem(OrderNotReady, format!("the order is {}", order.status.as_str())));
        }
        let payload = Self::payload_json(&opened)?;
        let csr = payload.get("csr").and_then(Value::as_str).and_then(b64).ok_or_else(|| AcmeError::problem(BadCsr, "the request carries csr, base64url of the DER request"))?;
        let crypto = self.acme_crypto()?;
        let (cr, bytes) = (crypto.clone(), csr.clone());
        let facts = blocking(move || cr.inspect_csr(&bytes)).await?.map_err(|e| AcmeError::problem(BadCsr, e))?;
        if let Some(key) = &order.attested_key {
            if *key != facts.public_key_spki_der {
                return Err(AcmeError::problem(BadCsr, "the key in the request is not the attested key"));
            }
        }

        let ca = self.authority_port()?;
        let days = u32::try_from(self.settings().get_i64("ca.device_cert_days").unwrap_or(365)).unwrap_or(365);
        let now = self.inner.clock.now();
        let mut tx = self.begin().await?;
        // The lock that makes a second finalize wait, and then find the order valid.
        let locked: Option<i32> = sqlx::query_scalar("SELECT 1 FROM acme_orders WHERE id = $1 AND status = 'ready' AND expires_at > now() FOR UPDATE").bind(&order.id).fetch_optional(&mut *tx).await?;
        if locked.is_none() {
            return Err(AcmeError::problem(OrderNotReady, "the order is not ready (it was finalized, or ran out of time)"));
        }
        let (c, der) = (ca.clone(), csr);
        let cert = match blocking(move || c.issue_for_csr(&der, days, now)).await? {
            Ok(c) => c,
            Err(e) => {
                tracing::info!(order = %order.id, error = %e, "a certificate request was refused by the authority");
                return Err(AcmeError::problem(BadCsr, "the authority cannot certify this request (use RSA of 2048 to 8192 bits, or EC on P-256 or P-384)"));
            }
        };
        let cn = facts.common_name.clone().unwrap_or_default();
        let attested = order.attested.clone();
        let issuance = Issuance { common_name: &cn, link_id: order.link_id.as_deref(), enrollment_id: None, renewed_from: None, params: &order.params, origin: &order.origin, via: "acme", attested: attested.as_ref() };
        self.record_issued(&mut tx, &cert, &issuance).await?;
        if !store::finish_order(&mut tx, &order.id, &cert.sha256, &cert.cert_der).await? {
            return Err(AcmeError::problem(OrderNotReady, "the order is not ready"));
        }
        let done = store::get_order(&mut tx, &order.id).await?.ok_or_else(|| AcmeError::Internal("the order vanished".into()))?;
        tx.commit().await?;
        self.inner.metrics.acme_certificate(attested.is_some());
        tracing::info!(order = %order.id, serial = %cert.serial_hex, attested = attested.is_some(), "certificate issued over ACME");
        self.order_view(&done, false)
    }

    /// POST-as-GET of the certificate of a valid order: the certificate and the authority's, DER, leaf first.
    pub async fn acme_certificate(&self, body: &[u8], url: &str, id: &str) -> AcmeResult<Vec<Vec<u8>>> {
        let opened = self.acme_open(body, url, Auth::Account).await?;
        Self::require_post_as_get(&opened)?;
        let o = self.acme_order_of(&opened, id).await?;
        if o.status != OrderStatus::Valid {
            return Err(AcmeError::problem(AcmeProblem::OrderNotReady, "the order has no certificate"));
        }
        let leaf = o.cert_der.ok_or_else(|| AcmeError::Internal("a valid order has no certificate".into()))?;
        Ok(vec![leaf, self.authority_port()?.certificate_der().to_vec()])
    }
}

/// What is stored of an attestation: the facts, by name.
fn attested_json(a: &AttestedDevice) -> Value {
    json!({ "serial_number": a.serial_number, "udid": a.udid, "properties": a.properties })
}
