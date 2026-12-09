//! ACME and account-driven enrollment as `fc-app` decides them, with fakes behind the cryptography ports: a "JWS" here is
//! JSON whose signature is the text `signed-by:<key>`, a "CSR" is JSON naming a key, and an "attestation" is JSON saying what
//! a chain and a freshness code would. What is under test is what the use cases decide and spend: the nonce rules, who may open
//! an order, what a device must be, one finalization, the restricted command set, the grant exchange and the housekeeping. The
//! real cryptography is exercised end to end in the fleetcore crate. Needs `DATABASE_URL`.

use async_trait::async_trait;
use fc_app::ports::{
    AcmeCrypto, AttestFailure, AttestedDevice, Authority, AuthorityFactory, CaSubject, Clock, CsrFacts, IssuedCertificate, JwsRequest, NewAuthority, PushOutcome, Pusher, ScepFail, ScepRefusal, ScepRequest, SealError, Sealer,
};
use fc_app::{AccountHandout, AccountMode, AcmeError, App, AppError, AuthStep, Config, NewAccountGrant};
use fc_domain::acme::AcmeProblem;
use fc_domain::{Command, EnrollmentId, IdentitySource, PushInfo};
use fc_store::PgPool;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;
use zeroize::Zeroizing;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const PUBLIC: &str = "https://mdm.example.com";

struct NoPush;

#[async_trait]
impl Pusher for NoPush {
    async fn push(&self, t: &[(EnrollmentId, PushInfo)]) -> Vec<PushOutcome> {
        vec![PushOutcome::Sent; t.len()]
    }
}

struct PlainSealer;

impl Sealer for PlainSealer {
    fn seal(&self, plain: &[u8]) -> Vec<u8> {
        [b"sealed:".as_slice(), plain].concat()
    }
    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, SealError> {
        sealed.strip_prefix(b"sealed:").map(<[u8]>::to_vec).ok_or(SealError)
    }
}

/// A clock a test moves.
struct TestClock(Mutex<OffsetDateTime>);

impl Clock for TestClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The fakes
// ---------------------------------------------------------------------------------------------------------------

struct FakeFactory;

impl AuthorityFactory for FakeFactory {
    fn generate(&self, _s: &CaSubject, _n: OffsetDateTime) -> Result<NewAuthority, String> {
        Ok(NewAuthority { cert_der: b"ca-cert".to_vec(), key_der: Zeroizing::new(b"ca-key".to_vec()) })
    }
    fn open(&self, cert_der: &[u8], _key: &[u8]) -> Result<Arc<dyn Authority>, String> {
        Ok(Arc::new(FakeAuthority(cert_der.to_vec())))
    }
}

struct FakeAuthority(Vec<u8>);

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

impl Authority for FakeAuthority {
    fn certificate_der(&self) -> &[u8] {
        &self.0
    }
    fn subject(&self) -> String {
        "CN=Fake CA".into()
    }
    fn not_after(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc() + time::Duration::days(3650)
    }
    fn fingerprint_sha256(&self) -> [u8; 32] {
        [7; 32]
    }
    fn fingerprint_sha1(&self) -> Vec<u8> {
        vec![0xAB; 20]
    }
    fn scep_capabilities(&self) -> &'static str {
        ""
    }
    fn open_request(&self, _m: &[u8]) -> Result<ScepRequest, ScepRefusal> {
        Err(ScepRefusal { fail: ScepFail::BadRequest, reason: "not used here".into() })
    }
    fn refusal_reply(&self, _m: &[u8], _r: &ScepRefusal) -> Result<Vec<u8>, String> {
        Err("not used here".into())
    }
    fn failure_reply(&self, _r: &ScepRequest, _f: ScepFail) -> Result<Vec<u8>, String> {
        Err("not used here".into())
    }
    fn success_reply(&self, _r: &ScepRequest, _c: &IssuedCertificate) -> Result<Vec<u8>, String> {
        Err("not used here".into())
    }
    fn issue(&self, _r: &ScepRequest, _d: u32, _n: OffsetDateTime) -> Result<IssuedCertificate, String> {
        Err("not used here".into())
    }
    /// A "CSR" is JSON `{"cn", "key"}`; `{"key": "refused"}` is one the authority will not certify.
    fn issue_for_csr(&self, csr: &[u8], days: u32, now: OffsetDateTime) -> Result<IssuedCertificate, String> {
        let v: Value = serde_json::from_slice(csr).map_err(|e| e.to_string())?;
        if v["key"] == "refused" {
            return Err("this key is not certified here".into());
        }
        let der = format!("cert-{}-{}", v["cn"].as_str().unwrap_or_default(), uuid::Uuid::new_v4().simple()).into_bytes();
        Ok(IssuedCertificate { sha256: sha(&der), serial_hex: uuid::Uuid::new_v4().simple().to_string().to_uppercase(), subject: format!("CN={}", v["cn"].as_str().unwrap_or_default()), not_after: now + time::Duration::days(i64::from(days)), cert_der: der })
    }
    fn issued_by_us(&self, _c: &[u8], _n: OffsetDateTime) -> Result<(), String> {
        Ok(())
    }
    fn sign(&self, content: &[u8]) -> Result<Vec<u8>, String> {
        Ok(content.to_vec())
    }
}

struct FakeCrypto;

fn sig_of(jwk: &str) -> String {
    format!("signed-by:{jwk}")
}

impl AcmeCrypto for FakeCrypto {
    fn parse_jws(&self, body: &[u8]) -> Result<JwsRequest, String> {
        let v: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
        let s = |k: &str| v[k].as_str().map(str::to_owned);
        let payload = s("payload").unwrap_or_default();
        Ok(JwsRequest {
            alg: s("alg").unwrap_or_default(),
            nonce: s("nonce"),
            url: s("url"),
            kid: s("kid"),
            jwk: s("jwk"),
            payload_empty: payload.is_empty(),
            payload: payload.into_bytes(),
            opaque: Arc::new(s("sig").unwrap_or_default()),
        })
    }
    fn thumbprint(&self, jwk: &str) -> Result<String, String> {
        Ok(format!("tp-{}", &hex(&sha(jwk.as_bytes()))[..16]))
    }
    fn verify_jws(&self, req: &JwsRequest, jwk: &str) -> Result<(), String> {
        let sig = req.opaque.downcast_ref::<String>().cloned().unwrap_or_default();
        if sig == sig_of(jwk) {
            Ok(())
        } else {
            Err("bad signature".into())
        }
    }
    fn inspect_csr(&self, csr: &[u8]) -> Result<CsrFacts, String> {
        let v: Value = serde_json::from_slice(csr).map_err(|e| e.to_string())?;
        Ok(CsrFacts { public_key_spki_der: v["key"].as_str().ok_or("no key")?.as_bytes().to_vec(), common_name: v["cn"].as_str().map(str::to_owned) })
    }
    /// An "attestation" is JSON: `{"token", "root": "trusted", "fmt": "ok", "key", "serial", "udid"}`.
    fn verify_attestation(&self, att: &[u8], token: &str, _roots: &str, _now: OffsetDateTime) -> Result<AttestedDevice, AttestFailure> {
        let v: Value = serde_json::from_slice(att).map_err(|_| AttestFailure::Malformed)?;
        if v["fmt"] != "ok" {
            return Err(AttestFailure::Malformed);
        }
        if v["root"] != "trusted" {
            return Err(AttestFailure::Chain);
        }
        if v["token"] != token {
            return Err(AttestFailure::Freshness);
        }
        if v["key"] == "rsa" {
            return Err(AttestFailure::Key);
        }
        let s = |k: &str| v[k].as_str().map(str::to_owned);
        Ok(AttestedDevice { public_key_spki_der: s("key").unwrap_or_default().into_bytes(), serial_number: s("serial"), udid: s("udid"), properties: BTreeMap::new() })
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------------------------------------------------------
// The rig
// ---------------------------------------------------------------------------------------------------------------

struct Rig {
    app: App,
    pool: PgPool,
    clock: Arc<TestClock>,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

async fn rig() -> Rig {
    let guard = SERIAL.lock().await;
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(30).connect(&url).await.unwrap();
    fc_store::migrate(&pool).await.unwrap();
    for sql in ["DELETE FROM settings", "DELETE FROM authority", "DELETE FROM push_certs", "DELETE FROM acme_orders", "DELETE FROM acme_grants", "DELETE FROM acme_accounts", "DELETE FROM account_grants"] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    let clock = Arc::new(TestClock(Mutex::new(OffsetDateTime::now_utc())));
    let app = App::new(pool.clone(), Arc::new(NoPush), clock.clone(), Arc::new(PlainSealer), Config::default());
    app.set_authority_factory(Arc::new(FakeFactory));
    app.set_acme_crypto(Arc::new(FakeCrypto));
    app.reload_settings().await.unwrap();
    app.update_settings(&[("server.public_url".into(), json!(PUBLIC))], "test").await.unwrap();
    app.ensure_authority().await.unwrap();
    app.put_push_cert("com.apple.mgmt.External.fake", "CERT", "KEY", OffsetDateTime::now_utc() + time::Duration::days(300)).await.unwrap();
    Rig { app, pool, clock, _guard: guard }
}

impl Rig {
    async fn set(&self, key: &str, value: Value) {
        self.app.update_settings(&[(key.to_owned(), value)], "test").await.unwrap();
    }

    /// A signed request from the account `key` (`None` payload is POST-as-GET).
    fn request(&self, key: &str, url: &str, nonce: &str, kid: Option<&str>, payload: Option<Value>) -> Vec<u8> {
        let mut v = json!({"alg": "ES256", "nonce": nonce, "url": url, "payload": payload.map(|p| p.to_string()).unwrap_or_default()});
        match kid {
            Some(k) => v["kid"] = json!(k),
            None => v["jwk"] = json!(key),
        }
        v["sig"] = json!(sig_of(key));
        v.to_string().into_bytes()
    }

    async fn account(&self, key: &str) -> String {
        let url = self.app.acme_url("/new-account").unwrap();
        let body = self.request(key, &url, &self.app.acme_new_nonce(), None, Some(json!({})));
        self.app.acme_new_account(&body, &url).await.unwrap().url
    }

    async fn grant(&self, g: fc_store::acme::Grant) -> String {
        let secret = uuid::Uuid::new_v4().simple().to_string();
        fc_store::acme::put_grant(&mut self.pool.acquire().await.unwrap(), &secret, 600.0, &g).await.unwrap();
        secret
    }

    async fn order(&self, key: &str, kid: &str, identifier: &str) -> Result<fc_app::AcmeOrder, AcmeError> {
        let url = self.app.acme_url("/new-order").unwrap();
        let body = self.request(key, &url, &self.app.acme_new_nonce(), Some(kid), Some(json!({"identifiers": [{"type": "permanent-identifier", "value": identifier}]})));
        self.app.acme_new_order(&body, &url).await
    }

    fn order_id(o: &fc_app::AcmeOrder) -> String {
        o.url.rsplit('/').next().unwrap().to_owned()
    }

    async fn token_of(&self, key: &str, kid: &str, id: &str) -> String {
        let url = self.app.acme_url(&format!("/authz/{id}")).unwrap();
        let body = self.request(key, &url, &self.app.acme_new_nonce(), Some(kid), None);
        self.app.acme_authorization(&body, &url, id).await.unwrap().challenge.token
    }

    async fn respond(&self, key: &str, kid: &str, id: &str, att: Option<Value>) -> Result<fc_app::AcmeChallenge, AcmeError> {
        let url = self.app.acme_url(&format!("/chall/{id}")).unwrap();
        let payload = att.map(|a| json!({"attObj": b64(a.to_string().as_bytes())})).unwrap_or_else(|| json!({}));
        let body = self.request(key, &url, &self.app.acme_new_nonce(), Some(kid), Some(payload));
        self.app.acme_respond(&body, &url, id).await
    }

    async fn finalize(&self, key: &str, kid: &str, id: &str, csr: Value) -> Result<fc_app::AcmeOrder, AcmeError> {
        let url = self.app.acme_url(&format!("/order/{id}/finalize")).unwrap();
        let body = self.request(key, &url, &self.app.acme_new_nonce(), Some(kid), Some(json!({"csr": b64(csr.to_string().as_bytes())})));
        self.app.acme_finalize(&body, &url, id).await
    }

    async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(&self.pool).await.unwrap()
    }
}

fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn grant(serial: Option<&str>) -> fc_store::acme::Grant {
    fc_store::acme::Grant {
        link_id: None,
        mode: "device".into(),
        params: Default::default(),
        origin: json!({"source": "open"}),
        expected: fc_domain::acme::Expected { serial: serial.map(str::to_owned), udid: None },
    }
}

fn is_problem(r: &Result<impl std::fmt::Debug, AcmeError>, want: AcmeProblem) -> bool {
    matches!(r, Err(AcmeError::Problem { problem, .. }) if *problem == want)
}

fn good(token: &str, key: &str, serial: &str) -> Value {
    json!({"fmt": "ok", "root": "trusted", "token": token, "key": key, "serial": serial, "udid": "UDID-1"})
}

// ---------------------------------------------------------------------------------------------------------------
// Nonces
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_nonce_is_sealed_needs_no_write_to_issue_and_works_once_until_it_expires() {
    let r = rig().await;
    let before = r.count("SELECT count(*) FROM acme_nonces").await;
    let nonces: Vec<String> = (0..50).map(|_| r.app.acme_new_nonce()).collect();
    assert_eq!(r.count("SELECT count(*) FROM acme_nonces").await, before, "issuing a nonce writes nothing");
    assert_eq!(nonces.iter().collect::<std::collections::HashSet<_>>().len(), 50, "each is new");

    let url = r.app.acme_url("/new-account").unwrap();
    let nonce = r.app.acme_new_nonce();
    let body = r.request("key-1", &url, &nonce, None, Some(json!({})));
    assert!(r.app.acme_new_account(&body, &url).await.unwrap().created);
    assert_eq!(r.count("SELECT count(*) FROM acme_nonces").await, before + 1, "using one writes its id");
    // The same request again, and another request with the same nonce: refused.
    assert!(is_problem(&r.app.acme_new_account(&body, &url).await, AcmeProblem::BadNonce));
    let other = r.request("key-2", &url, &nonce, None, Some(json!({})));
    assert!(is_problem(&r.app.acme_new_account(&other, &url).await, AcmeProblem::BadNonce));
    // Not a nonce this deployment issued, none at all.
    for bad in ["", "AAAA", "not base64!", &b64(b"sealed:short")] {
        let b = r.request("key-3", &url, bad, None, Some(json!({})));
        assert!(is_problem(&r.app.acme_new_account(&b, &url).await, AcmeProblem::BadNonce), "{bad:?}");
    }
    // An expired one.
    let old = r.app.acme_new_nonce();
    *r.clock.0.lock().unwrap() += time::Duration::seconds(601);
    let b = r.request("key-4", &url, &old, None, Some(json!({})));
    assert!(is_problem(&r.app.acme_new_account(&b, &url).await, AcmeProblem::BadNonce), "past acme.nonce_seconds");
    let text = r.app.render_metrics();
    for want in ["outcome=\"issued\"", "outcome=\"used\"", "outcome=\"replayed\"", "outcome=\"expired\"", "outcome=\"invalid\""] {
        assert!(text.contains(&format!("fleetcore_acme_nonces_total{{{want}}}")), "{want}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_must_name_its_url_be_signed_by_its_account_and_name_an_account_that_exists() {
    let r = rig().await;
    let url = r.app.acme_url("/new-account").unwrap();
    // The wrong url.
    let b = r.request("k", &r.app.acme_url("/new-order").unwrap(), &r.app.acme_new_nonce(), None, Some(json!({})));
    assert!(is_problem(&r.app.acme_new_account(&b, &url).await, AcmeProblem::Unauthorized));
    // A signature by another key than the one in the request.
    let mut v: Value = serde_json::from_slice(&r.request("k", &url, &r.app.acme_new_nonce(), None, Some(json!({})))).unwrap();
    v["sig"] = json!("signed-by:other");
    assert!(is_problem(&r.app.acme_new_account(v.to_string().as_bytes(), &url).await, AcmeProblem::Malformed));
    // Not a request.
    assert!(is_problem(&r.app.acme_new_account(b"nonsense", &url).await, AcmeProblem::Malformed));
    // An account that is not there, and one that is not of this server.
    let order_url = r.app.acme_url("/new-order").unwrap();
    for kid in [format!("{PUBLIC}/acme/account/nobody"), "https://elsewhere.example/acme/account/x".into(), format!("{PUBLIC}/acme/account/")] {
        let b = r.request("k", &order_url, &r.app.acme_new_nonce(), Some(&kid), Some(json!({"identifiers": []})));
        assert!(is_problem(&r.app.acme_new_order(&b, &order_url).await, AcmeProblem::AccountDoesNotExist), "{kid}");
    }
    // `onlyReturnExisting` for a key without an account, then with one.
    let mk = |key: &str| r.request(key, &url, &r.app.acme_new_nonce(), None, Some(json!({"onlyReturnExisting": true})));
    assert!(is_problem(&r.app.acme_new_account(&mk("fresh-key"), &url).await, AcmeProblem::AccountDoesNotExist));
    r.account("fresh-key").await;
    assert!(!r.app.acme_new_account(&mk("fresh-key"), &url).await.unwrap().created);
    // Not set up: no public URL.
    r.set("server.public_url", json!("")).await;
    assert!(matches!(r.app.acme_directory(), Err(AcmeError::NotConfigured(_))));
    let b = r.request("k", &url, &r.app.acme_new_nonce(), None, Some(json!({})));
    assert!(matches!(r.app.acme_new_account(&b, &url).await, Err(AcmeError::NotConfigured(_))));
}

// ---------------------------------------------------------------------------------------------------------------
// Orders, the challenge, finalize
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_grant_opens_an_order_and_it_opens_one() {
    let r = rig().await;
    let kid = r.account("acct").await;
    let secret = r.grant(grant(None)).await;
    assert!(is_problem(&r.order("acct", &kid, "guess").await, AcmeProblem::RejectedIdentifier));
    let o = r.order("acct", &kid, &secret).await.unwrap();
    assert!(o.created && o.status.as_str() == "pending" && o.identifier == secret);
    // The device asks again (its answer was lost): its order, with no second grant spent.
    let again = r.order("acct", &kid, &secret).await.unwrap();
    assert!(!again.created && again.url == o.url);
    // Another account does not get it.
    let kid2 = r.account("acct-2").await;
    assert!(is_problem(&r.order("acct-2", &kid2, &secret).await, AcmeProblem::RejectedIdentifier));
    assert_eq!(r.count("SELECT count(*) FROM events WHERE kind = 'acme_order_created'").await.min(1), 1);
    // The order's state is that account's alone.
    let id = Rig::order_id(&o);
    let url = r.app.acme_url(&format!("/order/{id}")).unwrap();
    let b = r.request("acct-2", &url, &r.app.acme_new_nonce(), Some(&kid2), None);
    assert!(is_problem(&r.app.acme_order(&b, &url, &id).await, AcmeProblem::Unauthorized));
    // An order's request is a POST-as-GET: a payload is refused.
    let b = r.request("acct", &url, &r.app.acme_new_nonce(), Some(&kid), Some(json!({"x": 1})));
    assert!(is_problem(&r.app.acme_order(&b, &url, &id).await, AcmeProblem::Malformed));
    // An expired grant opens nothing.
    let old = r.grant(grant(None)).await;
    sqlx::query("UPDATE acme_grants SET expires_at = now() - interval '1 second'").execute(&r.pool).await.unwrap();
    assert!(is_problem(&r.order("acct", &kid, &old).await, AcmeProblem::RejectedIdentifier));
    let text = r.app.render_metrics();
    assert!(text.contains("fleetcore_acme_orders_total{outcome=\"opened\"}") && text.contains("outcome=\"repeated\"") && text.contains("outcome=\"refused\""));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_challenge_is_decided_by_the_policy_and_by_what_the_attestation_says() {
    let r = rig().await;
    let kid = r.account("acct").await;
    let new = |serial: Option<&'static str>| {
        let r = &r;
        let kid = kid.clone();
        async move {
            let secret = r.grant(grant(serial)).await;
            let o = r.order("acct", &kid, &secret).await.unwrap();
            let id = Rig::order_id(&o);
            let token = r.token_of("acct", &kid, &id).await;
            (id, token)
        }
    };
    // Verified.
    let (id, token) = new(Some("C02ASSIGNED")).await;
    let c = r.respond("acct", &kid, &id, Some(good(&token, "key-a", "C02ASSIGNED"))).await.unwrap();
    assert_eq!(c.status.as_str(), "valid");
    let row = fc_store::acme::get_order(&mut r.pool.acquire().await.unwrap(), &id).await.unwrap().unwrap();
    assert_eq!((row.status.as_str(), row.attestation.as_str(), row.attested_key.as_deref()), ("ready", "verified", Some(b"key-a".as_slice())));
    // Answered once: asking again says how it went and decides nothing.
    let c = r.respond("acct", &kid, &id, Some(good(&token, "key-b", "C02ASSIGNED"))).await.unwrap();
    assert_eq!(c.status.as_str(), "valid");
    let row = fc_store::acme::get_order(&mut r.pool.acquire().await.unwrap(), &id).await.unwrap().unwrap();
    assert_eq!(row.attested_key.as_deref(), Some(b"key-a".as_slice()));
    // Each way to fail, and the metric that says which.
    type Attestation = fn(&str) -> Value;
    let cases: [(&str, Attestation); 5] = [
        ("refused_chain", |t| json!({"fmt": "ok", "root": "other", "token": t})),
        ("refused_freshness", |t| json!({"fmt": "ok", "root": "trusted", "token": format!("{t}-old")})),
        ("refused_malformed", |_| json!({"fmt": "packed"})),
        ("refused_key", |t| json!({"fmt": "ok", "root": "trusted", "token": t, "key": "rsa"})),
        ("refused_mismatch", |t| good(t, "k", "C02SOMEONEELSE")),
    ];
    for (label, att) in cases {
        let (id, token) = new(Some("C02ASSIGNED")).await;
        let c = r.respond("acct", &kid, &id, Some(att(&token))).await.unwrap();
        assert_eq!(c.status.as_str(), "invalid", "{label}");
        assert!(c.error.is_some());
        let row = fc_store::acme::get_order(&mut r.pool.acquire().await.unwrap(), &id).await.unwrap().unwrap();
        assert_eq!((row.status.as_str(), row.attestation.as_str()), ("invalid", "refused"), "{label}");
        assert!(row.done_at_is_set(), "{label}");
        let text = r.app.render_metrics();
        assert!(text.contains(&format!("fleetcore_acme_attestations_total{{outcome=\"{label}\"}}")), "{label}");
        // A finished order is not finalized.
        assert!(is_problem(&r.finalize("acct", &kid, &id, json!({"cn": "x", "key": "k"})).await, AcmeProblem::OrderNotReady), "{label}");
    }
    // Nothing sent: under require that is not an answer, and the order stays pending.
    let (id, _) = new(None).await;
    assert!(is_problem(&r.respond("acct", &kid, &id, None).await, AcmeProblem::Malformed));
    assert_eq!(fc_store::acme::get_order(&mut r.pool.acquire().await.unwrap(), &id).await.unwrap().unwrap().status.as_str(), "pending");
    // Under prefer it is accepted, unattested.
    r.set("acme.attestation", json!("prefer")).await;
    let (id, _) = new(None).await;
    assert_eq!(r.respond("acct", &kid, &id, None).await.unwrap().status.as_str(), "valid");
    assert_eq!(fc_store::acme::get_order(&mut r.pool.acquire().await.unwrap(), &id).await.unwrap().unwrap().attestation, "absent");
    // ... and evidence that is sent must still hold.
    let (id, token) = new(None).await;
    assert_eq!(r.respond("acct", &kid, &id, Some(json!({"fmt": "ok", "root": "other", "token": token}))).await.unwrap().status.as_str(), "invalid");
    // ... with a serial that is expected but not carried, prefer lets it pass (it cannot compare), require does not.
    let (id, token) = new(Some("C02ASSIGNED")).await;
    let no_serial = json!({"fmt": "ok", "root": "trusted", "token": token, "key": "k"});
    assert_eq!(r.respond("acct", &kid, &id, Some(no_serial)).await.unwrap().status.as_str(), "valid");
    // Off: the order is ready at once.
    r.set("acme.attestation", json!("off")).await;
    let secret = r.grant(grant(None)).await;
    assert_eq!(r.order("acct", &kid, &secret).await.unwrap().status.as_str(), "ready");
    // acme.match off: the serial is recorded, not compared.
    r.set("acme.attestation", json!("require")).await;
    r.set("acme.match", json!("off")).await;
    let (id, token) = new(Some("C02ASSIGNED")).await;
    assert_eq!(r.respond("acct", &kid, &id, Some(good(&token, "k", "C02SOMEONEELSE"))).await.unwrap().status.as_str(), "valid");
}

trait DoneAt {
    fn done_at_is_set(&self) -> bool;
}

impl DoneAt for fc_store::acme::Order {
    /// An invalid order is finished: housekeeping can age it out.
    fn done_at_is_set(&self) -> bool {
        self.status.as_str() == "invalid"
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_apple_business_device_must_still_be_listed_when_it_attests() {
    let r = rig().await;
    let kid = r.account("acct").await;
    sqlx::query("DELETE FROM ade_tokens").execute(&r.pool).await.unwrap();
    sqlx::query("INSERT INTO ade_tokens (id, name, cert_der, key_sealed) VALUES ('tok-1', 'tok', 'c', 'k')").execute(&r.pool).await.unwrap();
    sqlx::query("INSERT INTO ade_devices (token_id, serial) VALUES ('tok-1', 'C02LISTED01')").execute(&r.pool).await.unwrap();
    let ade = |serial: &str| fc_store::acme::Grant { origin: json!({"source": "ade", "token_id": "tok-1", "serial": serial}), ..grant(Some(serial)) };
    for (serial, listed) in [("C02LISTED01", true), ("C02MISSING01", false)] {
        let secret = r.grant(ade(serial)).await;
        let o = r.order("acct", &kid, &secret).await.unwrap();
        let id = Rig::order_id(&o);
        let token = r.token_of("acct", &kid, &id).await;
        let c = r.respond("acct", &kid, &id, Some(good(&token, "k", serial))).await.unwrap();
        assert_eq!(c.status.as_str() == "valid", listed, "{serial}");
    }
    // The setting lets an unlisted device through (the sync may be behind Apple).
    r.set("ade.unknown_serials", json!("allow")).await;
    let secret = r.grant(ade("C02MISSING02")).await;
    let id = Rig::order_id(&r.order("acct", &kid, &secret).await.unwrap());
    let token = r.token_of("acct", &kid, &id).await;
    assert_eq!(r.respond("acct", &kid, &id, Some(good(&token, "k", "C02MISSING02"))).await.unwrap().status.as_str(), "valid");
    sqlx::query("DELETE FROM ade_tokens").execute(&r.pool).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_certificate_is_issued_for_the_attested_key_once_and_is_recorded_with_how_it_was_issued() {
    let r = rig().await;
    let kid = r.account("acct").await;
    let secret = r.grant(grant(Some("C02FINAL001"))).await;
    let o = r.order("acct", &kid, &secret).await.unwrap();
    let id = Rig::order_id(&o);
    let token = r.token_of("acct", &kid, &id).await;
    // Not ready: not finalized.
    assert!(is_problem(&r.finalize("acct", &kid, &id, json!({"cn": "dev", "key": "key-a"})).await, AcmeProblem::OrderNotReady));
    assert_eq!(r.respond("acct", &kid, &id, Some(good(&token, "key-a", "C02FINAL001"))).await.unwrap().status.as_str(), "valid");
    // A request that is not a CSR, one for another key, one the authority will not certify: the order stays ready.
    let url = r.app.acme_url(&format!("/order/{id}/finalize")).unwrap();
    let junk = r.request("acct", &url, &r.app.acme_new_nonce(), Some(&kid), Some(json!({"csr": "!!!"})));
    assert!(is_problem(&r.app.acme_finalize(&junk, &url, &id).await, AcmeProblem::BadCsr));
    assert!(is_problem(&r.finalize("acct", &kid, &id, json!({"cn": "dev", "key": "key-b"})).await, AcmeProblem::BadCsr), "not the attested key");
    let mut row = fc_store::acme::get_order(&mut r.pool.acquire().await.unwrap(), &id).await.unwrap().unwrap();
    assert_eq!(row.status.as_str(), "ready");
    let done = r.finalize("acct", &kid, &id, json!({"cn": "dev-1", "key": "key-a"})).await.unwrap();
    assert_eq!((done.status.as_str(), done.certificate_url.is_some()), ("valid", true));
    // Once.
    assert!(is_problem(&r.finalize("acct", &kid, &id, json!({"cn": "dev-1", "key": "key-a"})).await, AcmeProblem::OrderNotReady));
    // What was recorded.
    row = fc_store::acme::get_order(&mut r.pool.acquire().await.unwrap(), &id).await.unwrap().unwrap();
    let cert = row.cert_der.clone().unwrap();
    let rec = fc_store::certs::get_by_sha(&mut r.pool.acquire().await.unwrap(), &sha(&cert)).await.unwrap().unwrap();
    assert_eq!((rec.issued_via.as_str(), rec.common_name.as_str()), ("acme", "dev-1"));
    assert_eq!(rec.attested.as_ref().unwrap()["serial_number"], "C02FINAL001");
    assert_eq!(rec.origin["source"], "open");
    let ev: Value = sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'certificate_issued' AND enrollment_id = 'dev-1'").fetch_one(&r.pool).await.unwrap();
    assert_eq!((ev["issued_via"].as_str(), ev["attested"]["serial_number"].as_str()), (Some("acme"), Some("C02FINAL001")));
    // The certificate is served to its account, as the chain.
    let curl = r.app.acme_url(&format!("/cert/{id}")).unwrap();
    let b = r.request("acct", &curl, &r.app.acme_new_nonce(), Some(&kid), None);
    let chain = r.app.acme_certificate(&b, &curl, &id).await.unwrap();
    assert_eq!((chain.len(), chain[0].as_slice(), chain[1].as_slice()), (2, cert.as_slice(), b"ca-cert".as_slice()));
    let kid2 = r.account("acct-2").await;
    let b = r.request("acct-2", &curl, &r.app.acme_new_nonce(), Some(&kid2), None);
    assert!(is_problem(&r.app.acme_certificate(&b, &curl, &id).await, AcmeProblem::Unauthorized));
    // A revoked certificate is revoked like any other the authority issued.
    let serials = r.app.revoke_certificates(fc_app::RevokeTarget::Serial(&rec.serial), "test", "test").await.unwrap();
    assert_eq!(serials, vec![rec.serial.clone()]);
    // An unattested order (off) has no key to compare: any key the authority certifies.
    r.set("acme.attestation", json!("off")).await;
    let secret = r.grant(grant(None)).await;
    let id2 = Rig::order_id(&r.order("acct", &kid, &secret).await.unwrap());
    assert!(is_problem(&r.finalize("acct", &kid, &id2, json!({"cn": "x", "key": "refused"})).await, AcmeProblem::BadCsr), "the authority refuses it");
    let ok = r.finalize("acct", &kid, &id2, json!({"cn": "dev-2", "key": "anything"})).await.unwrap();
    assert_eq!(ok.status.as_str(), "valid");
    let ev: Value = sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'certificate_issued' AND enrollment_id = 'dev-2'").fetch_one(&r.pool).await.unwrap();
    assert!(ev["attested"].is_null());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn housekeeping_ages_out_what_acme_leaves_behind() {
    let r = rig().await;
    let kid = r.account("acct").await;
    for _ in 0..12 {
        let secret = r.grant(grant(None)).await;
        r.order("acct", &kid, &secret).await.unwrap();
    }
    for _ in 0..5 {
        r.app.acme_new_nonce();
        let url = r.app.acme_url("/new-account").unwrap();
        let b = r.request("someone-else", &url, &r.app.acme_new_nonce(), None, Some(json!({})));
        r.app.acme_new_account(&b, &url).await.unwrap();
    }
    assert_eq!(r.count("SELECT count(*) FROM acme_orders").await, 12);
    let nothing = r.app.housekeeping_round().await.unwrap().unwrap();
    assert_eq!(nothing.acme_orders_pruned, 0, "nothing is old yet");
    // A day passes and then some: orders expired, nonces long past, accounts with no order.
    sqlx::query("UPDATE acme_orders SET expires_at = now() - interval '2 days'").execute(&r.pool).await.unwrap();
    sqlx::query("UPDATE acme_accounts SET created_at = now() - interval '2 days'").execute(&r.pool).await.unwrap();
    sqlx::query("UPDATE acme_nonces SET expires_at = now() - interval '1 hour'").execute(&r.pool).await.unwrap();
    let first = r.app.housekeeping_round().await.unwrap().unwrap();
    assert!(first.acme_orders_pruned >= 12 && first.acme_nonces_pruned >= 5, "{first:?}");
    let second = r.app.housekeeping_round().await.unwrap().unwrap();
    assert!(first.acme_accounts_pruned + second.acme_accounts_pruned == 2, "accounts with no order go at once, the others once their orders are gone: {first:?} {second:?}");
    assert!(second.acme_accounts_pruned >= 1, "{second:?}");
    assert_eq!(r.count("SELECT count(*) FROM acme_orders").await, 0);
    assert_eq!(r.count("SELECT count(*) FROM acme_accounts").await, 0);
    assert!(r.app.render_metrics().contains("fleetcore_acme_pruned_total{kind=\"orders\"}"));
}

// ---------------------------------------------------------------------------------------------------------------
// The commands a User Enrollment may be sent
// ---------------------------------------------------------------------------------------------------------------

fn cmd(uuid: &str, rt: &str, queries: &[&str]) -> Command {
    Command { uuid: uuid.into(), request_type: rt.into(), payload: format!("plist-{uuid}").into_bytes(), queries: queries.iter().map(|q| (*q).to_owned()).collect(), correlation_id: String::new() }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enqueue_refuses_a_user_enrollment_what_apple_does_not_allow_and_says_why() {
    let r = rig().await;
    let (dev, ue, ue_user) = (format!("D-{}", uuid::Uuid::new_v4().simple()), format!("UE-{}", uuid::Uuid::new_v4().simple()), format!("UEU-{}", uuid::Uuid::new_v4().simple()));
    sqlx::query("INSERT INTO enrollments (id, kind, enabled) VALUES ($1, 'device', true), ($2, 'user_enrollment_device', true), ($3, 'user_enrollment', true)").bind(&dev).bind(&ue).bind(&ue_user).execute(&r.pool).await.unwrap();
    let ids = |v: &[&String]| v.iter().map(|s| EnrollmentId((*s).clone())).collect::<Vec<_>>();
    // A device enrollment takes anything.
    assert_eq!(r.app.enqueue(cmd(&uuid::Uuid::new_v4().to_string(), "EraseDevice", &[]), &ids(&[&dev]), true, None).await.unwrap().queued, 1);
    // A User Enrollment does not, and the error names the command, the enrollment and the rule.
    for rt in ["EraseDevice", "DeviceLock_", "RestartDevice", "ScheduleOSUpdate", "AccountConfiguration"] {
        let before = r.count("SELECT count(*) FROM commands").await;
        match r.app.enqueue(cmd(&uuid::Uuid::new_v4().to_string(), rt, &[]), &ids(&[&ue]), true, None).await {
            Err(AppError::Invalid(m)) => assert!(m.contains(rt) && m.contains(&ue) && m.contains("User Enrollment"), "{m}"),
            other => panic!("{rt}: {other:?}"),
        }
        assert_eq!(r.count("SELECT count(*) FROM commands").await, before, "{rt}: not even the command is stored");
    }
    // Its user channel is restricted the same way, and one restricted enrollment among many refuses them all.
    assert!(matches!(r.app.enqueue(cmd("c-1", "EraseDevice", &[]), &ids(&[&ue_user]), true, None).await, Err(AppError::Invalid(_))));
    assert!(matches!(r.app.enqueue(cmd("c-2", "EraseDevice", &[]), &ids(&[&dev, &ue]), true, None).await, Err(AppError::Invalid(_))));
    assert_eq!(r.count(&format!("SELECT count(*) FROM command_queue WHERE enrollment_id = '{dev}' AND command_uuid = 'c-2'")).await, 0);
    // What Apple allows is queued; queries that name the person's device are not.
    for rt in ["InstallProfile", "ProfileList", "InstalledApplicationList", "SecurityInfo", "DeclarativeManagement"] {
        assert_eq!(r.app.enqueue(cmd(&uuid::Uuid::new_v4().to_string(), rt, &[]), &ids(&[&ue]), true, None).await.unwrap().queued, 1, "{rt}");
    }
    assert_eq!(r.app.enqueue(cmd(&uuid::Uuid::new_v4().to_string(), "DeviceInformation", &["OSVersion", "DeviceName"]), &ids(&[&ue]), true, None).await.unwrap().queued, 1);
    match r.app.enqueue(cmd(&uuid::Uuid::new_v4().to_string(), "DeviceInformation", &["OSVersion", "UDID"]), &ids(&[&ue]), true, None).await {
        Err(AppError::Invalid(m)) => assert!(m.contains("UDID"), "{m}"),
        other => panic!("{other:?}"),
    }
    // An id that is no enrollment is reported unknown as before, not refused.
    let out = r.app.enqueue(cmd(&uuid::Uuid::new_v4().to_string(), "EraseDevice", &[]), &ids(&[&dev, &"no-such".to_owned()]), true, None).await.unwrap();
    assert_eq!((out.queued, out.unknown.len()), (1, 1));
}

// ---------------------------------------------------------------------------------------------------------------
// Account-driven enrollment
// ---------------------------------------------------------------------------------------------------------------

fn new_grant(mode: AccountMode) -> NewAccountGrant {
    NewAccountGrant { user_identifier: "alex@example.com".into(), managed_apple_id: "alex@appleid.example.com".into(), mode, params: Default::default(), expires_in: None, identity_source: None, note: String::new() }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_discovery_answer_follows_the_settings() {
    let r = rig().await;
    assert!(matches!(r.app.account_discovery(None).await, Err(AppError::NotFound(_))), "off by default");
    for (setting, asked, want) in [("byod", None, "mdm-byod"), ("adde", None, "mdm-adde"), ("both", None, "mdm-byod"), ("both", Some("adde"), "mdm-adde"), ("adde", Some("adde"), "mdm-adde"), ("both", Some("nonsense"), "mdm-byod")] {
        r.set("account.enrollment_types", json!(setting)).await;
        let d = r.app.account_discovery(asked).await.unwrap();
        assert_eq!(d.version, want, "{setting} {asked:?}");
        assert_eq!(d.base_url, format!("{PUBLIC}/enroll/account/{}", &want[4..]));
    }
    // A type that is not offered.
    for (setting, asked) in [("byod", Some("adde")), ("adde", Some("byod"))] {
        r.set("account.enrollment_types", json!(setting)).await;
        assert!(matches!(r.app.account_discovery(asked).await, Err(AppError::NotFound(_))), "{setting} {asked:?}");
    }
    r.set("account.base_url", json!("https://devices.example.com:8443")).await;
    r.set("account.enrollment_types", json!("adde")).await;
    assert_eq!(r.app.account_discovery(None).await.unwrap().base_url, "https://devices.example.com:8443/enroll/account/adde");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_is_minted_for_a_named_person_exchanged_once_and_its_token_fetches_the_profile() {
    let r = rig().await;
    r.set("account.enrollment_types", json!("both")).await;
    // Minting needs a person, an account and a sane lifetime.
    let mut bad = new_grant(AccountMode::Byod);
    bad.user_identifier = "  ".into();
    assert!(matches!(r.app.mint_account_grant(bad, "t").await, Err(AppError::Invalid(_))));
    let mut bad = new_grant(AccountMode::Byod);
    bad.managed_apple_id = String::new();
    assert!(matches!(r.app.mint_account_grant(bad, "t").await, Err(AppError::Invalid(_))));
    for secs in [0u64, 3601] {
        let mut bad = new_grant(AccountMode::Byod);
        bad.expires_in = Some(std::time::Duration::from_secs(secs));
        assert!(matches!(r.app.mint_account_grant(bad, "t").await, Err(AppError::Invalid(_))), "{secs}");
    }
    let m = r.app.mint_account_grant(new_grant(AccountMode::Byod), "product").await.unwrap();
    assert_eq!(m.grant.state.as_str(), "active");
    assert!(m.authenticate_url.as_deref().is_some_and(|u| u.starts_with(&format!("{PUBLIC}/enroll/account/authenticate?grant="))));
    // Only a hash is stored; the event names who and for whom, and never the grant.
    let stored: Vec<u8> = sqlx::query_scalar("SELECT grant_hash FROM account_grants WHERE id = $1").bind(&m.grant.id).fetch_one(&r.pool).await.unwrap();
    assert_eq!(stored.len(), 32);
    let ev: Value = sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'account_grant_minted' ORDER BY seq DESC LIMIT 1").fetch_one(&r.pool).await.unwrap();
    assert!(!ev.to_string().contains(&m.secret) && ev["user_identifier"] == "alex@example.com" && ev["actor"] == "product");

    // The sign-in step: without a grant, to the product's page (when it is set up); with one, the access token.
    let q = |kv: &[(&str, &str)]| kv.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect::<BTreeMap<_, _>>();
    assert!(matches!(r.app.account_authenticate(&q(&[("user-identifier", "alex@example.com")])).await, Err(AppError::NotConfigured(_))));
    r.set("account.login_url", json!("https://login.example.com/in?lang=en")).await;
    match r.app.account_authenticate(&q(&[("user-identifier", "alex@example.com")])).await.unwrap() {
        AuthStep::Redirect(u) => {
            assert!(u.starts_with("https://login.example.com/in?lang=en&"), "a query on the sign-in address is kept: {u}");
            assert!(u.contains("user-identifier=alex%40example.com") && u.contains("return_url=https%3A%2F%2Fmdm.example.com%2Fenroll%2Faccount%2Fauthenticate"), "{u}");
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(r.app.account_authenticate(&q(&[("grant", "wrong")])).await, Err(AppError::Unauthorized(_))));
    let AuthStep::Complete { access_token } = r.app.account_authenticate(&q(&[("grant", &m.secret)])).await.unwrap() else { panic!("complete") };
    assert_ne!(access_token, m.secret);
    assert!(matches!(r.app.account_authenticate(&q(&[("grant", &m.secret)])).await, Err(AppError::Unauthorized(_))), "once");

    // The profile: no token, a wrong token, the other kind's endpoint: challenged. The right one: the profile.
    let device = fc_app::AccountDevice::default();
    let AccountHandout::Challenge { authenticate_url } = r.app.account_handout(None, AccountMode::Byod, &device).await.unwrap() else { panic!("challenge") };
    assert_eq!(authenticate_url, format!("{PUBLIC}/enroll/account/authenticate"));
    assert!(matches!(r.app.account_handout(Some("nope"), AccountMode::Byod, &device).await.unwrap(), AccountHandout::Challenge { .. }));
    assert!(matches!(r.app.account_handout(Some(&access_token), AccountMode::Adde, &device).await.unwrap(), AccountHandout::Challenge { .. }));
    let AccountHandout::Profile(h) = r.app.account_handout(Some(&access_token), AccountMode::Byod, &device).await.unwrap() else { panic!("profile") };
    assert_eq!(h.profile.mode, fc_domain::EnrollmentMode::UserEnrollment { managed_apple_id: "alex@appleid.example.com".into() });
    assert_eq!(h.profile.effective_access_rights(), None);
    let IdentitySource::Scep(s) = &h.profile.identity else { panic!("the default identity source is SCEP") };
    assert!(s.subject_common_name.starts_with("ue-") && !s.challenge.is_empty());
    assert!(h.profile.server_url.contains("account_mode=byod") && h.profile.server_url.contains("account_grant="));
    let origin: Value = sqlx::query_scalar("SELECT origin FROM scep_challenges WHERE origin->>'source' = 'account' ORDER BY created_at DESC LIMIT 1").fetch_one(&r.pool).await.unwrap();
    assert_eq!((origin["mode"].as_str(), origin["grant_id"].as_str()), (Some("byod"), Some(m.grant.id.as_str())));
    // The token fetches the profile a few times and then no more.
    for _ in 1..fc_app::MAX_PROFILE_FETCHES {
        assert!(matches!(r.app.account_handout(Some(&access_token), AccountMode::Byod, &device).await.unwrap(), AccountHandout::Profile(_)));
    }
    assert!(matches!(r.app.account_handout(Some(&access_token), AccountMode::Byod, &device).await.unwrap(), AccountHandout::Challenge { .. }));
    // What the server still lacks is said first and spends nothing.
    let m2 = r.app.mint_account_grant(new_grant(AccountMode::Adde), "product").await.unwrap();
    let AuthStep::Complete { access_token: t2 } = r.app.account_authenticate(&q(&[("grant", &m2.secret)])).await.unwrap() else { panic!() };
    sqlx::query("DELETE FROM push_certs").execute(&r.pool).await.unwrap();
    assert!(matches!(r.app.account_handout(Some(&t2), AccountMode::Adde, &device).await, Err(AppError::NotConfigured(_))));
    r.app.put_push_cert("com.apple.mgmt.External.fake", "CERT", "KEY", OffsetDateTime::now_utc() + time::Duration::days(300)).await.unwrap();
    // The grant chose ACME for itself; a device enrollment gets its rights and a hardware-bound key.
    let mut with_acme = new_grant(AccountMode::Adde);
    with_acme.identity_source = Some(fc_domain::IdentityKind::Acme);
    let m3 = r.app.mint_account_grant(with_acme, "product").await.unwrap();
    let AuthStep::Complete { access_token: t3 } = r.app.account_authenticate(&q(&[("grant", &m3.secret)])).await.unwrap() else { panic!() };
    let AccountHandout::Profile(h) = r.app.account_handout(Some(&t3), AccountMode::Adde, &device).await.unwrap() else { panic!() };
    assert_eq!(h.profile.effective_access_rights(), Some(8191));
    let IdentitySource::Acme(a) = &h.profile.identity else { panic!("acme") };
    assert!(a.hardware_bound && a.attest && a.subject_common_name == "%HardwareUUID%");
    let spent = fc_store::acme::take_grant(&mut r.pool.acquire().await.unwrap(), a.client_identifier.as_deref().unwrap()).await.unwrap().unwrap();
    assert_eq!((spent.mode.as_str(), spent.origin["source"].as_str()), ("device", Some("account")));

    // Listing and revoking.
    let all = r.app.list_account_grants(None, Some("alex@example.com"), 100, None).await.unwrap();
    assert_eq!(all.len(), 3);
    assert!(r.app.revoke_account_grant(&m2.grant.id, "admin").await.unwrap());
    assert!(!r.app.revoke_account_grant(&m2.grant.id, "admin").await.unwrap());
    assert!(matches!(r.app.revoke_account_grant("nope", "admin").await, Err(AppError::NotFound(_))));
    assert!(matches!(r.app.account_handout(Some(&t2), AccountMode::Adde, &device).await.unwrap(), AccountHandout::Challenge { .. }), "a revoked grant's token is no good");
    assert_eq!(r.count("SELECT count(*) FROM events WHERE kind = 'account_grant_revoked'").await.min(1), 1);
    // Off: nothing is served.
    r.set("account.enrollment_types", json!("off")).await;
    assert!(matches!(r.app.account_handout(None, AccountMode::Byod, &device).await, Err(AppError::NotFound(_))));
}
