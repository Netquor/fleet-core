//! ACME with Apple's device attestation, and account-driven enrollment, end to end: two fleetcore instances in this process
//! on one PostgreSQL database, and a simulated device that does what Apple's client does (an account key, an order named
//! with the profile's `ClientIdentifier`, an attestation object from a test attestation authority, a CSR for a hardware-bound
//! EC key) and then speaks MDM with the certificate it was issued, signing with ECDSA. Needs `DATABASE_URL`.
//!
//! The attestation authority is `fc_pki::TestAttestationAuthority` (the `test-util` feature, never in a server build); its root
//! is handed to the server by the `acme.trust_roots_pem` setting, as `ade.trust_roots_pem` is for Apple Business.

use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{CertificateSet, DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos};
use der::asn1::{ObjectIdentifier as Oid, OctetString, SetOfVec};
use der::{Any, Decode, Encode};
use fc_api::connectrpc::client::{ClientConfig, HttpClient};
use fc_api::connectrpc::error::{ConnectError, ErrorCode};
use fc_api::v1::*;
use fc_app::ports::{PushOutcome, Pusher};
use fc_domain::{EnrollmentId, PushInfo};
use fc_pki::{DeviceFacts, TestAttestationAuthority};
use fleetcore::{DbSettings, Options, PgPool, Running, Settings};
use rcgen::{CertificateParams, DnType, KeyPair, SigningKey as _};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha384};
use spki::AlgorithmIdentifierOwned;
use std::future::Future;
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use x509_cert::attr::Attribute;
use x509_cert::Certificate;

const API_KEY: &str = "e2e-api-key-0123456789abcdef0123456789";
const MASTER_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const PUSH_KEY: &str = include_str!("fixtures/push_key.pem");
const TOPIC: &str = "com.apple.mgmt.External.e2e0a1b2";
/// The address devices believe they are talking to. The nodes listen on loopback ports; a device here sends the public address
/// in its JWS `url` headers, as a real one does, and the test sends the request to the node.
const PUBLIC: &str = "https://mdm.e2e.example";

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ---------------------------------------------------------------------------------------------------------------
// Instances
// ---------------------------------------------------------------------------------------------------------------

struct NoPush;

#[async_trait]
impl Pusher for NoPush {
    async fn push(&self, targets: &[(EnrollmentId, PushInfo)]) -> Vec<PushOutcome> {
        vec![PushOutcome::Sent; targets.len()]
    }
}

struct Node {
    base: String,
    running: Running,
    stop: oneshot::Sender<()>,
    server: JoinHandle<()>,
}

fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL must name a scratch PostgreSQL database")
}

fn settings() -> Settings {
    let url = database_url();
    Settings::from_lookup(&|k| match k {
        "DATABASE_URL" => Some(url.clone()),
        "FLEETCORE_API_KEY" => Some(API_KEY.to_owned()),
        "FLEETCORE_MASTER_KEY" => Some(MASTER_KEY.to_owned()),
        _ => None,
    })
    .expect("test settings are valid")
}

async fn start_node() -> Node {
    let pool = fleetcore::connect(&DbSettings { database_url: database_url(), max_connections: 30 }).await.unwrap();
    let opts = Options {
        pusher: Some(std::sync::Arc::new(NoPush)),
        app: Some(fc_app::Config { push_poll_interval: Duration::from_millis(100), last_seen_interval: Duration::from_millis(500), ..Default::default() }),
        http: Some(Box::new(|c| c.event_poll_interval = Duration::from_millis(300))),
        authority: Some(std::sync::Arc::new(fleetcore::authority::SmallKeyFactory { bits: 2048 })),
        apple_business: Some(std::sync::Arc::new(fleetcore::apple_business::DepFactory::with_key_bits(2048))),
        ..Default::default()
    };
    let running = fleetcore::assemble(pool, &settings(), opts).await.unwrap();
    eventually(Duration::from_secs(10), "the listener connecting", || async { running.app.listener_status().connected }).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stop_rx) = oneshot::channel::<()>();
    let router = running.router.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, router).with_graceful_shutdown(async { let _ = stop_rx.await; }).await.unwrap();
    });
    Node { base, running, stop, server }
}

impl Node {
    async fn stop(self) {
        self.running.close_streams();
        let _ = self.stop.send(());
        tokio::time::timeout(Duration::from_secs(10), self.server).await.expect("the server drains").unwrap();
        self.running.shutdown().await;
    }
}

async fn eventually<F, Fut>(within: Duration, what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let started = Instant::now();
    while !f().await {
        assert!(started.elapsed() < within, "{what} did not happen within {within:?}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn migrated_pool() -> PgPool {
    let pool = fleetcore::connect(&DbSettings { database_url: database_url(), max_connections: 30 }).await.unwrap();
    fleetcore::migrate(&pool).await.unwrap();
    pool
}

/// Puts the shared database back to a known state: default settings, a push certificate for the profile's topic.
async fn fresh_state(pool: &PgPool) {
    for sql in ["DELETE FROM settings", "DELETE FROM cert_exceptions", "DELETE FROM push_queue", "DELETE FROM push_certs"] {
        sqlx::query(sql).execute(pool).await.unwrap();
    }
    use fc_app::ports::Sealer;
    let master: [u8; 32] = STANDARD.decode(MASTER_KEY).unwrap().try_into().unwrap();
    let sealed = fleetcore::sealer::AesGcmSealer::new(&master).seal(PUSH_KEY.as_bytes());
    let key = KeyPair::from_pkcs8_pem_and_sign_algo(PUSH_KEY, &rcgen::PKCS_RSA_SHA256).unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.not_before = OffsetDateTime::now_utc() - time::Duration::days(1);
    p.not_after = OffsetDateTime::now_utc() + time::Duration::days(300);
    p.distinguished_name.push(DnType::CustomDnType(vec![0, 9, 2342, 19_200_300, 100, 1, 1]), TOPIC);
    p.distinguished_name.push(DnType::CommonName, "APSP:e2e");
    let cert = p.self_signed(&key).unwrap();
    let row = fc_store::push_certs::PushCert { topic: TOPIC.to_owned(), cert_pem: cert.pem(), key_sealed: sealed, not_after: OffsetDateTime::now_utc() + time::Duration::days(300) };
    fc_store::push_certs::put(&mut pool.acquire().await.unwrap(), &row).await.unwrap();
}

// ---------------------------------------------------------------------------------------------------------------
// The management API
// ---------------------------------------------------------------------------------------------------------------

struct Api {
    settings: SettingsServiceClient<HttpClient>,
    links: EnrollmentLinkServiceClient<HttpClient>,
    commands: CommandServiceClient<HttpClient>,
    enrollments: EnrollmentServiceClient<HttpClient>,
    authority: AuthorityServiceClient<HttpClient>,
    accounts: AccountEnrollmentServiceClient<HttpClient>,
    origins: EnrollmentOriginServiceClient<HttpClient>,
}

impl Api {
    fn new(base: &str) -> Self {
        let cfg = || ClientConfig::new(base.parse().unwrap()).with_default_header("authorization", format!("Bearer {API_KEY}")).with_default_header("x-actor", "e2e".to_owned());
        Self {
            settings: SettingsServiceClient::new(HttpClient::plaintext(), cfg()),
            links: EnrollmentLinkServiceClient::new(HttpClient::plaintext(), cfg()),
            commands: CommandServiceClient::new(HttpClient::plaintext(), cfg()),
            enrollments: EnrollmentServiceClient::new(HttpClient::plaintext(), cfg()),
            authority: AuthorityServiceClient::new(HttpClient::plaintext(), cfg()),
            accounts: AccountEnrollmentServiceClient::new(HttpClient::plaintext(), cfg()),
            origins: EnrollmentOriginServiceClient::new(HttpClient::plaintext(), cfg()),
        }
    }

    async fn set(&self, changes: &[(&str, Value)]) {
        let changes = changes.iter().map(|(k, v)| SettingChange { key: (*k).to_owned(), value_json: v.to_string(), ..Default::default() }).collect();
        self.settings.update(UpdateSettingsRequest { changes, ..Default::default() }).await.unwrap();
    }

    async fn mint_link(&self, identity_source: &str, params_json: &str) -> String {
        self.mint_link_with_id(identity_source, params_json).await.1
    }

    /// The link's id and its code.
    async fn mint_link_with_id(&self, identity_source: &str, params_json: &str) -> (String, String) {
        let m = self
            .links
            .mint(MintEnrollmentLinkRequest { params_json: params_json.to_owned(), max_uses: 1, identity_source: identity_source.to_owned(), ..Default::default() })
            .await
            .unwrap()
            .into_owned();
        (m.link.id.clone(), m.code)
    }
}

async fn json_of(r: reqwest::Response) -> Value {
    serde_json::from_slice(&r.bytes().await.unwrap()).unwrap()
}

fn code<T>(r: Result<T, ConnectError>) -> ConnectError {
    match r {
        Ok(_) => panic!("the call was expected to fail"),
        Err(e) => e,
    }
}

/// Two instances on one database, set up for ACME and attestation with a test attestation root.
struct World {
    pool: PgPool,
    a: Node,
    b: Node,
    api_a: Api,
    api_b: Api,
    http: reqwest::Client,
    attest: TestAttestationAuthority,
    ca_der: Vec<u8>,
}

async fn world() -> World {
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let (a, b) = (start_node().await, start_node().await);
    let (api_a, api_b) = (Api::new(&a.base), Api::new(&b.base));
    let attest = TestAttestationAuthority::new(OffsetDateTime::now_utc());
    api_a.set(&[("server.public_url", json!(PUBLIC)), ("acme.trust_roots_pem", json!(attest.root_pem()))]).await;
    // The other instance hears about the settings by notification, not by waiting.
    eventually(Duration::from_secs(5), "the settings reaching the other instance", || async { b.running.app.settings().public_url() == PUBLIC }).await;
    let pem = api_a.authority.get(GetAuthorityRequest::default()).await.unwrap().into_owned().cert_pem;
    let ca_der = STANDARD.decode(pem.lines().filter(|l| !l.starts_with("-----")).collect::<String>()).unwrap();
    let http = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    World { pool, a, b, api_a, api_b, http, attest, ca_der }
}

impl World {
    async fn stop(self) {
        self.a.stop().await;
        self.b.stop().await;
    }

    /// `GET /enroll?code=` on node `n`: the status and the bytes.
    async fn profile(&self, n: &Node, code: &str) -> (u16, Vec<u8>) {
        let r = self.http.get(format!("{}/enroll?code={code}", n.base)).send().await.unwrap();
        (r.status().as_u16(), r.bytes().await.unwrap().to_vec())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The profile
// ---------------------------------------------------------------------------------------------------------------

struct Profile {
    identity: plist::Dictionary,
    mdm: plist::Dictionary,
}

fn read_profile(bytes: &[u8], ca_der: &[u8]) -> Profile {
    let v = fc_pki::cms_verify(bytes, None).expect("the profile is signed by the authority");
    assert_eq!(v.signer_cert_der, ca_der);
    let root = plist::Value::from_reader_xml(v.content.expect("attached").as_slice()).unwrap().into_dictionary().unwrap();
    let payloads = root.get("PayloadContent").unwrap().as_array().unwrap().clone();
    let by = |t: &str| payloads.iter().filter_map(|p| p.as_dictionary()).find(|d| d.get("PayloadType").and_then(|v| v.as_string()) == Some(t)).cloned();
    let mdm = by("com.apple.mdm").expect("an MDM payload");
    let identity = by("com.apple.security.acme").or_else(|| by("com.apple.security.scep")).expect("an identity payload");
    assert_eq!(mdm.get("IdentityCertificateUUID"), identity.get("PayloadUUID"), "the MDM payload names the identity payload");
    Profile { identity, mdm }
}

fn text(d: &plist::Dictionary, k: &str) -> String {
    d.get(k).and_then(|v| v.as_string()).unwrap_or_else(|| panic!("no {k}")).to_owned()
}

fn flag(d: &plist::Dictionary, k: &str) -> bool {
    d.get(k).and_then(|v| v.as_boolean()).unwrap_or_else(|| panic!("no {k}"))
}

// ---------------------------------------------------------------------------------------------------------------
// The ACME client: what Apple's does, with the account key of the test's choosing
// ---------------------------------------------------------------------------------------------------------------

enum AccountKey {
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    Rsa(rsa::RsaPrivateKey),
}

impl AccountKey {
    fn p256() -> Self {
        Self::P256(p256::ecdsa::SigningKey::random(&mut rand_core::OsRng))
    }

    fn alg(&self) -> &'static str {
        match self {
            Self::P256(_) => "ES256",
            Self::P384(_) => "ES384",
            Self::Rsa(_) => "RS256",
        }
    }

    fn jwk(&self) -> Value {
        use rsa::traits::PublicKeyParts;
        let b = |v: &[u8]| URL_SAFE_NO_PAD.encode(v);
        match self {
            Self::P256(k) => {
                let p = k.verifying_key().to_encoded_point(false);
                json!({"kty": "EC", "crv": "P-256", "x": b(p.x().unwrap()), "y": b(p.y().unwrap())})
            }
            Self::P384(k) => {
                let p = k.verifying_key().to_encoded_point(false);
                json!({"kty": "EC", "crv": "P-384", "x": b(p.x().unwrap()), "y": b(p.y().unwrap())})
            }
            Self::Rsa(k) => json!({"kty": "RSA", "n": b(&k.n().to_bytes_be()), "e": b(&k.e().to_bytes_be())}),
        }
    }

    fn sign(&self, input: &[u8]) -> Vec<u8> {
        match self {
            Self::P256(k) => {
                use p256::ecdsa::signature::Signer;
                let s: p256::ecdsa::Signature = k.sign(input);
                s.to_bytes().to_vec()
            }
            Self::P384(k) => {
                use p384::ecdsa::signature::Signer;
                let s: p384::ecdsa::Signature = k.sign(input);
                s.to_bytes().to_vec()
            }
            Self::Rsa(k) => k.sign(rsa::Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(input)).unwrap(),
        }
    }
}

struct Reply {
    status: u16,
    nonce: Option<String>,
    location: Option<String>,
    content_type: String,
    link: Option<String>,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", String::from_utf8_lossy(&self.body)))
    }

    /// The problem type of an error answer.
    fn problem(&self) -> String {
        assert_eq!(self.content_type, "application/problem+json", "an error is a problem document: {}", String::from_utf8_lossy(&self.body));
        self.json()["type"].as_str().unwrap().to_owned()
    }
}

struct Acme {
    http: reqwest::Client,
    key: AccountKey,
    kid: Option<String>,
    /// The nonce the last answer gave, as a client keeps it.
    nonce: Option<String>,
}

fn problem_urn(name: &str) -> String {
    format!("urn:ietf:params:acme:error:{name}")
}

impl Acme {
    fn new(http: &reqwest::Client, key: AccountKey) -> Self {
        Self { http: http.clone(), key, kid: None, nonce: None }
    }

    /// The URL a request to `url` (public address) is actually sent to on node `n`.
    fn local(n: &str, url: &str) -> String {
        url.replacen(PUBLIC, n, 1)
    }

    async fn fresh_nonce(&self, node: &str) -> String {
        let r = self.http.head(format!("{node}/acme/new-nonce")).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 200);
        r.headers()["replay-nonce"].to_str().unwrap().to_owned()
    }

    /// A signed request body: `payload` `None` is a POST-as-GET.
    fn body(&self, url: &str, nonce: &str, payload: Option<&Value>, use_jwk: bool) -> Vec<u8> {
        let mut protected = json!({"alg": self.key.alg(), "nonce": nonce, "url": url});
        if use_jwk {
            protected["jwk"] = self.key.jwk();
        } else {
            protected["kid"] = json!(self.kid.clone().expect("an account"));
        }
        let p = URL_SAFE_NO_PAD.encode(protected.to_string());
        let pl = payload.map(|v| URL_SAFE_NO_PAD.encode(v.to_string())).unwrap_or_default();
        let sig = self.key.sign(format!("{p}.{pl}").as_bytes());
        json!({"protected": p, "payload": pl, "signature": URL_SAFE_NO_PAD.encode(sig)}).to_string().into_bytes()
    }

    async fn post_raw(&mut self, node: &str, url: &str, body: Vec<u8>) -> Reply {
        let r = self.http.post(Self::local(node, url)).header("content-type", "application/jose+json").body(body).send().await.unwrap();
        let h = |k: &str| r.headers().get(k).map(|v| v.to_str().unwrap().to_owned());
        let reply = Reply {
            status: r.status().as_u16(),
            nonce: h("replay-nonce"),
            location: h("location"),
            content_type: h("content-type").unwrap_or_default(),
            link: h("link"),
            body: r.bytes().await.unwrap().to_vec(),
        };
        assert!(reply.nonce.is_some(), "every ACME answer, an error too, carries a fresh Replay-Nonce");
        self.nonce = reply.nonce.clone();
        reply
    }

    /// A request signed with the account (or, with `jwk`, with the key itself), on node `node`.
    async fn post(&mut self, node: &str, url: &str, payload: Option<Value>, jwk: bool) -> Reply {
        let nonce = match self.nonce.take() {
            Some(n) => n,
            None => self.fresh_nonce(node).await,
        };
        let body = self.body(url, &nonce, payload.as_ref(), jwk);
        self.post_raw(node, url, body).await
    }

    async fn new_account(&mut self, node: &str) -> Reply {
        let r = self.post(node, &format!("{PUBLIC}/acme/new-account"), Some(json!({"termsOfServiceAgreed": true})), true).await;
        if let Some(l) = &r.location {
            self.kid = Some(l.clone());
        }
        r
    }

    async fn new_order(&mut self, node: &str, identifier: &str) -> Reply {
        self.post(node, &format!("{PUBLIC}/acme/new-order"), Some(json!({"identifiers": [{"type": "permanent-identifier", "value": identifier}]})), false).await
    }

    /// The challenge URL and token of an order's authorization.
    async fn challenge_of(&mut self, node: &str, order: &Value) -> (String, String, Value) {
        let authz = order["authorizations"][0].as_str().unwrap().to_owned();
        let r = self.post(node, &authz, None, false).await;
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let a = r.json();
        let c = &a["challenges"][0];
        assert_eq!(c["type"], "device-attest-01");
        (c["url"].as_str().unwrap().to_owned(), c["token"].as_str().unwrap().to_owned(), a)
    }

    async fn answer(&mut self, node: &str, chall: &str, att_obj: Option<&[u8]>) -> Reply {
        let payload = att_obj.map(|a| json!({"attObj": URL_SAFE_NO_PAD.encode(a)})).unwrap_or_else(|| json!({}));
        self.post(node, chall, Some(payload), false).await
    }

    async fn finalize(&mut self, node: &str, url: &str, csr: &[u8]) -> Reply {
        self.post(node, url, Some(json!({"csr": URL_SAFE_NO_PAD.encode(csr)})), false).await
    }
}

/// A device's hardware-bound key and the CSR it sends for it.
struct DeviceKey {
    key: KeyPair,
    p384: bool,
}

impl DeviceKey {
    fn new(p384: bool) -> Self {
        let alg = if p384 { &rcgen::PKCS_ECDSA_P384_SHA384 } else { &rcgen::PKCS_ECDSA_P256_SHA256 };
        Self { key: KeyPair::generate_for(alg).unwrap(), p384 }
    }

    fn spki(&self) -> Vec<u8> {
        use rcgen::PublicKeyData;
        self.key.subject_public_key_info()
    }

    /// The same key again (a device that is not this one but holds a copy: what an imposter has).
    fn duplicate(&self) -> DeviceKey {
        let alg = if self.p384 { &rcgen::PKCS_ECDSA_P384_SHA384 } else { &rcgen::PKCS_ECDSA_P256_SHA256 };
        DeviceKey { key: KeyPair::from_pkcs8_pem_and_sign_algo(&self.key.serialize_pem(), alg).unwrap(), p384: self.p384 }
    }

    fn csr(&self, cn: &str) -> Vec<u8> {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(DnType::CommonName, cn);
        p.serialize_request(&self.key).unwrap().der().to_vec()
    }
}

fn pem_chain(body: &[u8]) -> Vec<Vec<u8>> {
    fc_pki::pem_certificates(std::str::from_utf8(body).unwrap())
}

/// What the device made of an enrollment: its key, its identity certificate.
struct Issued {
    key: DeviceKey,
    chain: Vec<Vec<u8>>,
}

struct Identity {
    /// `UDID` for a device enrollment, `EnrollmentID` for a User Enrollment.
    key: &'static str,
    value: String,
}

// ---------------------------------------------------------------------------------------------------------------
// The simulated device speaking MDM with an EC identity
// ---------------------------------------------------------------------------------------------------------------

const ID_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.1");
const SIGNED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.2");
const CONTENT_TYPE: Oid = Oid::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.4");
const SHA256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
const SHA384: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.2");
const ECDSA_SHA256: Oid = Oid::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_SHA384: Oid = Oid::new_unwrap("1.2.840.10045.4.3.3");

fn alg(oid: Oid) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned { oid, parameters: None }
}

fn attr(oid: Oid, value: Any) -> Attribute {
    Attribute { oid, values: SetOfVec::try_from(vec![value]).unwrap() }
}

/// A detached CMS signature over `body` by an EC key (ECDSA with the key's own hash), as a device with an ACME identity sends.
fn mdm_signature(key: &DeviceKey, cert: &Certificate, body: &[u8]) -> String {
    let (digest_oid, sig_oid) = if key.p384 { (SHA384, ECDSA_SHA384) } else { (SHA256, ECDSA_SHA256) };
    let md = if key.p384 { Sha384::digest(body).to_vec() } else { Sha256::digest(body).to_vec() };
    let attrs = SetOfVec::try_from(vec![attr(CONTENT_TYPE, Any::encode_from(&ID_DATA).unwrap()), attr(MESSAGE_DIGEST, Any::encode_from(&OctetString::new(md).unwrap()).unwrap())]).unwrap();
    let signature = key.key.sign(&attrs.to_der().unwrap()).unwrap();
    let si = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber { issuer: cert.tbs_certificate.issuer.clone(), serial_number: cert.tbs_certificate.serial_number.clone() }),
        digest_alg: alg(digest_oid),
        signed_attrs: Some(attrs),
        signature_algorithm: alg(sig_oid),
        signature: OctetString::new(signature).unwrap(),
        unsigned_attrs: None,
    };
    let sd = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: DigestAlgorithmIdentifiers::try_from(vec![alg(digest_oid)]).unwrap(),
        encap_content_info: EncapsulatedContentInfo { econtent_type: ID_DATA, econtent: None },
        certificates: Some(CertificateSet(SetOfVec::try_from(vec![CertificateChoices::Certificate(cert.clone())]).unwrap())),
        crls: None,
        signer_infos: SignerInfos(SetOfVec::try_from(vec![si]).unwrap()),
    };
    STANDARD.encode(ContentInfo { content_type: SIGNED_DATA, content: Any::encode_from(&sd).unwrap() }.to_der().unwrap())
}

struct Device {
    id: Identity,
    key: DeviceKey,
    cert: Certificate,
    /// The query of the URLs the profile gave (its parameters).
    query: String,
}

fn plist_of(entries: &str) -> Vec<u8> {
    format!(r#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>{entries}</dict></plist>"#).into_bytes()
}

impl Device {
    fn ident(&self) -> String {
        format!("<key>{}</key><string>{}</string>", self.id.key, self.id.value)
    }

    async fn send(&self, http: &reqwest::Client, base: &str, body: Vec<u8>, checkin: bool) -> (u16, Vec<u8>) {
        let sig = mdm_signature(&self.key, &self.cert, &body);
        let url = if self.query.is_empty() { format!("{base}/mdm") } else { format!("{base}/mdm?{}", self.query) };
        let r = http
            .put(url)
            .header("Content-Type", if checkin { "application/x-apple-aspen-mdm-checkin" } else { "application/x-apple-aspen-mdm" })
            .header("Mdm-Signature", sig)
            .body(body)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.bytes().await.unwrap().to_vec())
    }

    async fn authenticate(&self, http: &reqwest::Client, base: &str, serial: Option<&str>) -> u16 {
        let serial = serial.map(|s| format!("<key>SerialNumber</key><string>{s}</string>")).unwrap_or_default();
        let body = plist_of(&format!(
            "<key>MessageType</key><string>Authenticate</string><key>Topic</key><string>{TOPIC}</string>{}{serial}<key>Model</key><string>iPhone15,2</string><key>OSVersion</key><string>17.2</string><key>DeviceName</key><string>simulated</string>",
            self.ident()
        ));
        self.send(http, base, body, true).await.0
    }

    async fn token_update(&self, http: &reqwest::Client, base: &str) -> u16 {
        let body = plist_of(&format!(
            "<key>MessageType</key><string>TokenUpdate</string><key>Topic</key><string>{TOPIC}</string>{}<key>Token</key><data>{}</data><key>PushMagic</key><string>magic</string>",
            self.ident(),
            STANDARD.encode([0xAB; 32])
        ));
        self.send(http, base, body, true).await.0
    }

    async fn idle(&self, http: &reqwest::Client, base: &str) -> (u16, Vec<u8>) {
        self.send(http, base, plist_of(&format!("<key>Status</key><string>Idle</string>{}", self.ident())), false).await
    }

    async fn acknowledged(&self, http: &reqwest::Client, base: &str, uuid: &str) -> (u16, Vec<u8>) {
        self.send(http, base, plist_of(&format!("<key>Status</key><string>Acknowledged</string>{}<key>CommandUUID</key><string>{uuid}</string>", self.ident())), false).await
    }
}

fn command(uuid: &str, request_type: &str, queries: &[&str]) -> Vec<u8> {
    let q = if queries.is_empty() { String::new() } else { format!("<key>Queries</key><array>{}</array>", queries.iter().map(|q| format!("<string>{q}</string>")).collect::<String>()) };
    plist_of(&format!("<key>CommandUUID</key><string>{uuid}</string><key>Command</key><dict><key>RequestType</key><string>{request_type}</string>{q}</dict>"))
}

async fn enqueue(api: &Api, id: &str, uuid: &str, request_type: &str, queries: &[&str]) -> Result<EnqueueResponse, ConnectError> {
    api.commands.enqueue(EnqueueRequest { command: command(uuid, request_type, queries), enrollment_ids: vec![id.to_owned()], no_push: true, ..Default::default() }).await.map(|r| r.into_owned())
}

// ---------------------------------------------------------------------------------------------------------------
// The whole of an ACME enrollment, with the instances alternating as a load balancer would
// ---------------------------------------------------------------------------------------------------------------

struct Run<'a> {
    w: &'a World,
    account: AccountKey,
    p384_device: bool,
    /// What the attestation says about the device.
    facts: Option<DeviceFacts>,
    /// The identifier the device sends (the profile's ClientIdentifier).
    identifier: String,
}

/// Account, order, authorization, attestation, finalize and download.
async fn acme_enroll(r: Run<'_>, cn: &str) -> Issued {
    let w = r.w;
    let (a, b) = (w.a.base.as_str(), w.b.base.as_str());
    let mut acme = Acme::new(&w.http, r.account);
    let acct = acme.new_account(a).await;
    assert_eq!(acct.status, 201, "{}", String::from_utf8_lossy(&acct.body));
    assert_eq!(acct.json()["status"], "valid");
    let order = acme.new_order(b, &r.identifier).await;
    assert_eq!(order.status, 201, "{}", String::from_utf8_lossy(&order.body));
    assert!(order.location.as_deref().is_some_and(|l| l.starts_with(&format!("{PUBLIC}/acme/order/"))));
    let order_json = order.json();
    let (chall, token, _) = acme.challenge_of(a, &order_json).await;
    let key = DeviceKey::new(r.p384_device);
    if order_json["status"] == "pending" {
        let now = OffsetDateTime::now_utc();
        let att = r.facts.map(|mut f| {
            f.public_key_spki_der = key.spki();
            f.freshness = Some(fc_pki::freshness_for(&token));
            w.attest.attestation_object(&f, now)
        });
        let ans = acme.answer(b, &chall, att.as_deref()).await;
        assert_eq!(ans.status, 200, "{}", String::from_utf8_lossy(&ans.body));
        assert_eq!(ans.json()["status"], "valid", "{}", String::from_utf8_lossy(&ans.body));
        assert!(ans.link.as_deref().is_some_and(|l| l.contains("rel=\"up\"")));
    } else {
        assert_eq!(order_json["status"], "ready", "no attestation is asked for");
    }
    let order_url = order.location.clone().unwrap();
    let poll = acme.post(a, &order_url, None, false).await;
    assert_eq!(poll.json()["status"], "ready");
    let fin = acme.finalize(b, order_json["finalize"].as_str().unwrap(), &key.csr(cn)).await;
    assert_eq!(fin.status, 200, "{}", String::from_utf8_lossy(&fin.body));
    let done = fin.json();
    assert_eq!(done["status"], "valid");
    let cert = acme.post(a, done["certificate"].as_str().unwrap(), None, false).await;
    assert_eq!((cert.status, cert.content_type.as_str()), (200, "application/pem-certificate-chain"));
    let chain = pem_chain(&cert.body);
    assert_eq!(chain.len(), 2, "the certificate and the authority's");
    assert_eq!(chain[1], w.ca_der);
    Issued { key, chain }
}

fn device_of(i: Issued, id: Identity, query: &str) -> Device {
    Device { id, key: i.key, cert: Certificate::from_der(&i.chain[0]).unwrap(), query: query.to_owned() }
}

fn client_identifier(profile: &Profile) -> String {
    text(&profile.identity, "ClientIdentifier")
}

fn url_query(profile: &Profile) -> String {
    text(&profile.mdm, "ServerURL").split_once('?').map_or(String::new(), |(_, q)| q.to_owned())
}

async fn events_of(pool: &PgPool, kind: &str, enrollment: &str) -> Vec<Value> {
    sqlx::query_scalar("SELECT payload FROM events WHERE kind = $1 AND enrollment_id = $2 ORDER BY seq").bind(kind).bind(enrollment).fetch_all(pool).await.unwrap()
}

fn unique(tag: &str) -> String {
    format!("{tag}-{}", uuid::Uuid::new_v4().simple())
}

fn facts_for(udid: &str, serial: &str) -> DeviceFacts {
    let mut f = DeviceFacts::new(Vec::new(), "placeholder");
    f.udid = Some(udid.to_owned());
    f.serial_number = Some(serial.to_owned());
    f
}

// ---------------------------------------------------------------------------------------------------------------
// (a) A device enrolls with ACME and attestation through a link, and checks in over MDM with the EC certificate
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_enrolls_with_acme_and_attestation_through_a_link_and_checks_in_with_its_ec_certificate() {
    let _serial = SERIAL.lock().await;
    let w = world().await;
    for p384 in [false, true] {
        let (udid, serial) = (unique("UDID"), format!("C02{}", uuid::Uuid::new_v4().simple().to_string()[..8].to_uppercase()));
        // The code is minted on one instance and the profile fetched from the other. The default setting is SCEP: the link
        // chooses ACME for itself.
        let code = w.api_a.mint_link("acme", r#"{"team":"ops","batch":7}"#).await;
        let (status, bytes) = w.profile(&w.b, &code).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&bytes));
        let profile = read_profile(&bytes, &w.ca_der);
        assert_eq!(text(&profile.identity, "PayloadType"), "com.apple.security.acme", "the link chose ACME over the SCEP default");
        assert_eq!(text(&profile.identity, "DirectoryURL"), format!("{PUBLIC}/acme/directory"));
        assert!(flag(&profile.identity, "HardwareBound") && flag(&profile.identity, "Attest"), "the key is hardware bound and attested (acme.attestation defaults to require)");
        assert_eq!((text(&profile.identity, "KeyType").as_str(), profile.identity.get("KeySize").and_then(|v| v.as_unsigned_integer())), ("ECSECPrimeRandom", Some(384)));
        assert_eq!(url_query(&profile), "batch=7&team=ops");
        let identifier = client_identifier(&profile);
        assert!(identifier.len() >= 32, "the grant is a secret, not a name");

        // The device finds the directory on one instance and enrolls across both.
        let dir = w.http.get(format!("{}/acme/directory", w.a.base)).send().await.unwrap();
        assert_eq!(dir.status().as_u16(), 200);
        let d: Value = json_of(dir).await;
        for k in ["newNonce", "newAccount", "newOrder"] {
            assert!(d[k].as_str().unwrap().starts_with(&format!("{PUBLIC}/acme/")), "{k}");
        }
        let issued = acme_enroll(
            Run { w: &w, account: if p384 { AccountKey::P384(p384::ecdsa::SigningKey::random(&mut rand_core::OsRng)) } else { AccountKey::p256() }, p384_device: p384, facts: Some(facts_for(&udid, &serial)), identifier },
            &udid,
        )
        .await;
        let cert = Certificate::from_der(&issued.chain[0]).unwrap();
        let spki = cert.tbs_certificate.subject_public_key_info.to_der().unwrap();
        assert_eq!(spki, issued.key.spki(), "the certificate carries the attested key");
        let device = device_of(issued, Identity { key: "UDID", value: udid.clone(), }, &url_query(&profile));

        // MDM with the EC certificate: Authenticate on one instance, the rest on the other.
        assert_eq!(device.authenticate(&w.http, &w.b.base, Some(&serial)).await, 200, "Authenticate with the ACME-issued EC certificate (Mdm-Signature is ECDSA)");
        assert_eq!(device.token_update(&w.http, &w.a.base).await, 200);
        let e = w.api_b.enrollments.get(GetEnrollmentRequest { id: udid.clone(), ..Default::default() }).await.unwrap().into_owned();
        assert!(e.enabled && e.serial_number == serial);
        enqueue(&w.api_a, &udid, &unique("cmd"), "DeviceInformation", &["OSVersion"]).await.unwrap();
        let (st, cmd) = device.idle(&w.http, &w.b.base).await;
        assert_eq!(st, 200);
        let uuid = String::from_utf8_lossy(&cmd).split("<string>").nth(1).unwrap().split('<').next().unwrap().to_owned();
        assert!(!uuid.is_empty(), "the device is handed its command");
        assert_eq!(device.acknowledged(&w.http, &w.a.base, &uuid).await.0, 200);

        // What was recorded.
        let issued_events = events_of(&w.pool, "certificate_issued", &udid).await;
        assert_eq!(issued_events.len(), 1);
        assert_eq!((issued_events[0]["issued_via"].as_str(), issued_events[0]["attested"]["serial_number"].as_str()), (Some("acme"), Some(serial.as_str())));
        assert_eq!(issued_events[0]["params"]["team"], "ops", "the link's parameters ride into the certificate_issued event");
        let first = events_of(&w.pool, "token_update", &udid).await;
        assert_eq!(first[0]["url_params"]["team"], "ops", "and into the first TokenUpdate, as for SCEP");
        let o = w.api_b.origins.get(GetEnrollmentOriginRequest { enrollment_id: udid.clone(), ..Default::default() }).await.unwrap().into_owned();
        assert_eq!(o.source, EnrollmentSource::ENROLLMENT_SOURCE_LINK);
        assert_eq!(o.identity_via, IdentityVia::IDENTITY_VIA_ACME);
        assert!(o.attested);
        assert_eq!((o.attested_serial_number.as_str(), o.attested_udid.as_str(), o.serial_number.as_str()), (serial.as_str(), udid.as_str(), serial.as_str()));
        let certs = w.api_a.authority.list_certificates(ListCertificatesRequest { enrollment_id: udid.clone(), ..Default::default() }).await.unwrap().into_owned().certificates;
        assert_eq!((certs.len(), certs[0].issued_via.as_str()), (1, "acme"));
        assert!(certs[0].attested_json.contains(&serial));
        // The listing can ask for ACME enrollments from links.
        let listed = w.api_a.origins.list(ListEnrollmentOriginsRequest { source: EnrollmentSource::ENROLLMENT_SOURCE_LINK.into(), identity_via: IdentityVia::IDENTITY_VIA_ACME.into(), limit: 1000, ..Default::default() }).await.unwrap().into_owned();
        assert!(listed.origins.iter().any(|o| o.enrollment_id == udid));
        // It is the same certificate the revocation rules know: revoking it ends the device's access on the other instance.
        let serials = w.api_a.authority.revoke_certificates(RevokeCertificatesRequest { enrollment_id: udid.clone(), ..Default::default() }).await.unwrap().into_owned().serials;
        assert_eq!(serials.len(), 1);
        eventually(Duration::from_secs(5), "the revoked certificate refused on the other instance", || async { device.idle(&w.http, &w.b.base).await.0 == 400 }).await;
    }
    w.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_account_key_may_be_es256_es384_or_rs256_and_the_directory_and_nonces_are_as_the_rfc_says() {
    let _serial = SERIAL.lock().await;
    let w = world().await;
    // new-nonce: HEAD is 200, GET is 204, both with the nonce and no caching.
    let head = w.http.head(format!("{}/acme/new-nonce", w.a.base)).send().await.unwrap();
    assert_eq!(head.status().as_u16(), 200);
    assert_eq!(head.headers()["cache-control"], "no-store");
    assert!(head.headers().contains_key("replay-nonce"));
    let get = w.http.get(format!("{}/acme/new-nonce", w.b.base)).send().await.unwrap();
    assert_eq!(get.status().as_u16(), 204);
    assert_ne!(head.headers()["replay-nonce"], get.headers()["replay-nonce"], "every nonce is new");
    let dir: Value = json_of(w.http.get(format!("{}/acme/directory", w.a.base)).send().await.unwrap()).await;
    assert_eq!(dir["meta"]["externalAccountRequired"], false);
    // Accounts with each key type: created once per key, found again by it.
    for key in [AccountKey::p256(), AccountKey::P384(p384::ecdsa::SigningKey::random(&mut rand_core::OsRng)), AccountKey::Rsa(rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 2048).unwrap())] {
        let name = key.alg();
        let mut acme = Acme::new(&w.http, key);
        let first = acme.new_account(&w.a.base).await;
        assert_eq!(first.status, 201, "{name}: {}", String::from_utf8_lossy(&first.body));
        let again = acme.new_account(&w.b.base).await;
        assert_eq!((again.status, again.location.clone()), (200, first.location.clone()), "{name}: the same key is the same account, on either instance");
        let me = acme.post(&w.a.base, first.location.as_deref().unwrap(), None, false).await;
        assert_eq!((me.status, me.json()["status"].clone()), (200, json!("valid")));
        // Another account's URL is not readable with this one's key.
        let mut other = Acme::new(&w.http, AccountKey::p256());
        other.new_account(&w.a.base).await;
        let theirs = other.post(&w.a.base, first.location.as_deref().unwrap(), None, false).await;
        assert_eq!(theirs.status, 403, "{name}");
        assert_eq!(theirs.problem(), problem_urn("unauthorized"));
        // onlyReturnExisting for a key with no account.
        let mut fresh = Acme::new(&w.http, AccountKey::p256());
        let r = fresh.post(&w.a.base, &format!("{PUBLIC}/acme/new-account"), Some(json!({"onlyReturnExisting": true})), true).await;
        assert_eq!((r.status, r.problem()), (400, problem_urn("accountDoesNotExist")));
    }
    // Everything else on the surface: methods and paths that are not ACME.
    assert_eq!(w.http.get(format!("{}/acme/new-order", w.a.base)).send().await.unwrap().status().as_u16(), 405);
    w.stop().await;
}

// ---------------------------------------------------------------------------------------------------------------
// Negative: a device that attests wrongly gets nothing, and what it got wrong is the reason
// ---------------------------------------------------------------------------------------------------------------

/// An order opened through a link of its own, on `node`, ready for the device to answer the challenge.
struct Open {
    acme: Acme,
    order: Value,
    order_url: String,
    chall: String,
    token: String,
    key: DeviceKey,
}

async fn open_order(w: &World, identifier: Option<String>) -> Open {
    let identifier = match identifier {
        Some(i) => i,
        None => {
            let code = w.api_a.mint_link("acme", "").await;
            let (st, bytes) = w.profile(&w.a, &code).await;
            assert_eq!(st, 200);
            client_identifier(&read_profile(&bytes, &w.ca_der))
        }
    };
    let mut acme = Acme::new(&w.http, AccountKey::p256());
    assert_eq!(acme.new_account(&w.a.base).await.status, 201);
    let order = acme.new_order(&w.b.base, &identifier).await;
    assert_eq!(order.status, 201, "{}", String::from_utf8_lossy(&order.body));
    let order_url = order.location.clone().unwrap();
    let order = order.json();
    let (chall, token, _) = acme.challenge_of(&w.a.base, &order).await;
    Open { acme, order, order_url, chall, token, key: DeviceKey::new(false) }
}

impl Open {
    fn attestation(&self, w: &World, facts: DeviceFacts) -> Vec<u8> {
        let mut f = facts;
        f.public_key_spki_der = self.key.spki();
        w.attest.attestation_object(&f, OffsetDateTime::now_utc())
    }
}

async fn order_status(o: &mut Open, node: &str) -> String {
    let r = o.acme.post(node, &o.order_url.clone(), None, false).await;
    r.json()["status"].as_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attestation_that_is_wrong_in_any_way_is_refused_and_the_order_never_finalizes() {
    let _serial = SERIAL.lock().await;
    let w = world().await;
    let (udid, serial) = (unique("UDID"), "C02NEGATIVE1".to_owned());

    // The wrong root: an attestation authority the server was not told to trust.
    let mut o = open_order(&w, None).await;
    let stranger = TestAttestationAuthority::new(OffsetDateTime::now_utc());
    let mut f = facts_for(&udid, &serial);
    f.public_key_spki_der = o.key.spki();
    f.freshness = Some(fc_pki::freshness_for(&o.token));
    let att = stranger.attestation_object(&f, OffsetDateTime::now_utc());
    let r = o.acme.answer(&w.b.base, &o.chall, Some(&att)).await;
    assert_eq!((r.status, r.json()["status"].clone()), (200, json!("invalid")), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(order_status(&mut o, &w.a.base).await, "invalid");
    let fin = o.acme.finalize(&w.a.base, o.order["finalize"].as_str().unwrap(), &o.key.csr(&udid)).await;
    assert_eq!((fin.status, fin.problem()), (403, problem_urn("orderNotReady")));

    // A stale attestation: made for another challenge's token (the device replays what it sent before).
    let mut o = open_order(&w, None).await;
    let other = open_order(&w, None).await;
    let mut f = facts_for(&udid, &serial);
    f.public_key_spki_der = o.key.spki();
    f.freshness = Some(fc_pki::freshness_for(&other.token));
    let att = w.attest.attestation_object(&f, OffsetDateTime::now_utc());
    let r = o.acme.answer(&w.a.base, &o.chall, Some(&att)).await;
    assert_eq!(r.json()["status"], "invalid");
    assert_eq!(order_status(&mut o, &w.b.base).await, "invalid");

    // An attestation that is not an attestation, and one in another format.
    let mut o = open_order(&w, None).await;
    let r = o.acme.answer(&w.a.base, &o.chall, Some(b"\xff\xff not cbor")).await;
    assert_eq!(r.json()["status"], "invalid");
    let mut o = open_order(&w, None).await;
    let mut other_format = Vec::new();
    ciborium::ser::into_writer(&ciborium::value::Value::Map(vec![(ciborium::value::Value::Text("fmt".into()), ciborium::value::Value::Text("packed".into()))]), &mut other_format).unwrap();
    assert_eq!(o.acme.answer(&w.a.base, &o.chall, Some(&other_format)).await.json()["status"], "invalid");

    // Under `require`, a response with no attestation is not an answer: the order stays open for one.
    let mut o = open_order(&w, None).await;
    let r = o.acme.answer(&w.a.base, &o.chall, None).await;
    assert_eq!((r.status, r.problem()), (400, problem_urn("malformed")));
    assert_eq!(order_status(&mut o, &w.a.base).await, "pending");
    let good = o.attestation(&w, facts_for(&udid, &serial));
    let mut f = facts_for(&udid, &serial);
    f.freshness = Some(fc_pki::freshness_for(&o.token));
    let good = { let _ = good; o.attestation(&w, f) };
    assert_eq!(o.acme.answer(&w.b.base, &o.chall, Some(&good)).await.json()["status"], "valid");
    assert_eq!(order_status(&mut o, &w.a.base).await, "ready");

    // The attested key differs from the CSR's: badCSR, and the order stays ready for the right one.
    let imposter = DeviceKey::new(false);
    let fin = o.acme.finalize(&w.a.base, o.order["finalize"].as_str().unwrap(), &imposter.csr(&udid)).await;
    assert_eq!((fin.status, fin.problem()), (400, problem_urn("badCSR")));
    assert_eq!(order_status(&mut o, &w.a.base).await, "ready");
    let fin = o.acme.finalize(&w.b.base, o.order["finalize"].as_str().unwrap(), &o.key.csr(&udid)).await;
    assert_eq!(fin.status, 200, "{}", String::from_utf8_lossy(&fin.body));

    // A second finalize of the same order, and a certificate request that is not a request.
    let again = o.acme.finalize(&w.a.base, o.order["finalize"].as_str().unwrap(), &o.key.csr(&udid)).await;
    assert_eq!((again.status, again.problem()), (403, problem_urn("orderNotReady")));
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM issued_certs WHERE common_name = $1 AND issued_via = 'acme'").bind(&udid).fetch_one(&w.pool).await.unwrap(), 1, "one certificate however many times it was asked");
    let mut o2 = open_order(&w, None).await;
    let good = { let mut f = facts_for(&udid, &serial); f.freshness = Some(fc_pki::freshness_for(&o2.token)); o2.attestation(&w, f) };
    assert_eq!(o2.acme.answer(&w.a.base, &o2.chall, Some(&good)).await.json()["status"], "valid");
    let bad = o2.acme.finalize(&w.a.base, o2.order["finalize"].as_str().unwrap(), b"not a csr").await;
    assert_eq!((bad.status, bad.problem()), (400, problem_urn("badCSR")));
    w.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_finalizes_at_once_issue_one_certificate() {
    let _serial = SERIAL.lock().await;
    let w = world().await;
    let (udid, serial) = (unique("UDID"), "C02RACE00001".to_owned());
    let mut o = open_order(&w, None).await;
    let mut f = facts_for(&udid, &serial);
    f.freshness = Some(fc_pki::freshness_for(&o.token));
    let att = o.attestation(&w, f);
    assert_eq!(o.acme.answer(&w.a.base, &o.chall, Some(&att)).await.json()["status"], "valid");
    let url = o.order["finalize"].as_str().unwrap().to_owned();
    let csr = o.key.csr(&udid);
    // The same account on two connections: each request has its own nonce.
    let mut results = Vec::new();
    let mut tasks = Vec::new();
    for node in [w.a.base.clone(), w.b.base.clone(), w.a.base.clone(), w.b.base.clone()] {
        let mut c = Acme { http: w.http.clone(), key: AccountKey::P256(match &o.acme.key { AccountKey::P256(k) => k.clone(), _ => unreachable!() }), kid: o.acme.kid.clone(), nonce: None };
        let (url, csr) = (url.clone(), csr.clone());
        tasks.push(tokio::spawn(async move { c.finalize(&node, &url, &csr).await.status }));
    }
    for t in tasks {
        results.push(t.await.unwrap());
    }
    results.sort_unstable();
    assert_eq!(results, vec![200, 403, 403, 403], "one finalize wins");
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM issued_certs WHERE common_name = $1").bind(&udid).fetch_one(&w.pool).await.unwrap(), 1);
    w.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_request_a_reused_nonce_on_another_instance_and_an_expired_nonce_are_badnonce() {
    let _serial = SERIAL.lock().await;
    let w = world().await;
    let mut acme = Acme::new(&w.http, AccountKey::p256());
    let url = format!("{PUBLIC}/acme/new-account");
    // The same signed body twice is a replay: refused the second time, whichever instance sees it.
    let nonce = acme.fresh_nonce(&w.a.base).await;
    let body = acme.body(&url, &nonce, Some(&json!({})), true);
    assert_eq!(acme.post_raw(&w.a.base, &url, body.clone()).await.status, 201);
    let replay = acme.post_raw(&w.b.base, &url, body.clone()).await;
    assert_eq!((replay.status, replay.problem()), (400, problem_urn("badNonce")));
    let replay = acme.post_raw(&w.a.base, &url, body).await;
    assert_eq!(replay.problem(), problem_urn("badNonce"));
    // The answer to a bad nonce carries a good one: the client retries with it and succeeds.
    let retry = acme.post(&w.b.base, &url, Some(json!({})), true).await;
    assert_eq!(retry.status, 200);

    // One nonce, two different requests, on two instances: the second is refused. (Both are signed, both fine but for that.)
    let nonce = acme.fresh_nonce(&w.a.base).await;
    let first = acme.body(&format!("{PUBLIC}/acme/new-account"), &nonce, Some(&json!({"onlyReturnExisting": true})), true);
    let second = acme.body(&format!("{PUBLIC}/acme/new-account"), &nonce, Some(&json!({"termsOfServiceAgreed": true})), true);
    assert_eq!(acme.post_raw(&w.a.base, &url, first).await.status, 200);
    let r = acme.post_raw(&w.b.base, &url, second).await;
    assert_eq!((r.status, r.problem()), (400, problem_urn("badNonce")), "a nonce spent on one instance is spent on the other");

    // A nonce nobody issued, no nonce at all, and a wrong url in the header.
    let r = acme.post_raw(&w.a.base, &url, acme.body(&url, "bm90LWEtbm9uY2U", Some(&json!({})), true)).await;
    assert_eq!(r.problem(), problem_urn("badNonce"));
    let nonce = acme.fresh_nonce(&w.a.base).await;
    let r = acme.post_raw(&w.a.base, &url, acme.body(&format!("{PUBLIC}/acme/new-order"), &nonce, Some(&json!({})), true)).await;
    assert_eq!((r.status, r.problem()), (403, problem_urn("unauthorized")), "the url header must name the url it was sent to");
    // A body that is not a JWS, and a signature by another key.
    let r = acme.post_raw(&w.a.base, &url, b"not a jws".to_vec()).await;
    assert_eq!((r.status, r.problem()), (400, problem_urn("malformed")));
    let nonce = acme.fresh_nonce(&w.a.base).await;
    let mut other = Acme::new(&w.http, AccountKey::p256());
    other.kid = None;
    let mut forged: Value = serde_json::from_slice(&other.body(&url, &nonce, Some(&json!({})), true)).unwrap();
    let mine: Value = serde_json::from_slice(&acme.body(&url, &nonce, Some(&json!({})), true)).unwrap();
    forged["protected"] = mine["protected"].clone();
    let r = acme.post_raw(&w.a.base, &url, forged.to_string().into_bytes()).await;
    assert_eq!((r.status, r.problem()), (400, problem_urn("malformed")), "a signature by another key");

    // A nonce that has expired: acme.nonce_seconds is at its smallest.
    w.api_a.set(&[("acme.nonce_seconds", json!(10))]).await;
    eventually(Duration::from_secs(5), "the setting", || async { w.b.running.app.settings().get_i64("acme.nonce_seconds") == Some(10) }).await;
    let old = acme.fresh_nonce(&w.a.base).await;
    tokio::time::sleep(Duration::from_secs(11)).await;
    let r = acme.post_raw(&w.b.base, &url, acme.body(&url, &old, Some(&json!({})), true)).await;
    assert_eq!((r.status, r.problem()), (400, problem_urn("badNonce")), "an expired nonce");
    w.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_order_is_bound_to_a_one_use_grant_and_an_expired_order_goes_nowhere() {
    let _serial = SERIAL.lock().await;
    let w = world().await;
    let code = w.api_a.mint_link("acme", "").await;
    let (_, bytes) = w.profile(&w.a, &code).await;
    let grant = client_identifier(&read_profile(&bytes, &w.ca_der));

    // Nobody can open an order with something that is not a grant.
    let mut acme = Acme::new(&w.http, AccountKey::p256());
    acme.new_account(&w.a.base).await;
    for guess in ["", "guess", "00000000000000000000000000000000", &code] {
        let r = acme.new_order(&w.a.base, guess).await;
        assert_eq!(r.status, 400, "{guess:?}");
        assert!(matches!(r.json()["type"].as_str(), Some(t) if t == problem_urn("rejectedIdentifier") || t == problem_urn("malformed")), "{}", String::from_utf8_lossy(&r.body));
    }
    // The wrong identifier type, and two identifiers.
    let r = acme.post(&w.a.base, &format!("{PUBLIC}/acme/new-order"), Some(json!({"identifiers": [{"type": "dns", "value": "example.com"}]})), false).await;
    assert_eq!(r.problem(), problem_urn("unsupportedIdentifier"));
    let r = acme.post(&w.a.base, &format!("{PUBLIC}/acme/new-order"), Some(json!({"identifiers": [{"type": "permanent-identifier", "value": "a"}, {"type": "permanent-identifier", "value": "b"}]})), false).await;
    assert_eq!(r.problem(), problem_urn("rejectedIdentifier"));

    // The grant opens one order. The same account asking again gets that order back (its answer was lost); another account
    // that has the grant too gets nothing.
    let first = acme.new_order(&w.a.base, &grant).await;
    assert_eq!(first.status, 201);
    let again = acme.new_order(&w.b.base, &grant).await;
    assert_eq!((again.status, again.json()["finalize"].clone()), (201, first.json()["finalize"].clone()), "the same order, not a second grant spent");
    let mut thief = Acme::new(&w.http, AccountKey::p256());
    thief.new_account(&w.a.base).await;
    let r = thief.new_order(&w.a.base, &grant).await;
    assert_eq!((r.status, r.problem()), (400, problem_urn("rejectedIdentifier")), "a spent grant opens nothing for anyone else");
    // Another account cannot read or answer the order either.
    let order = first.json();
    assert_eq!(thief.post(&w.a.base, first.location.as_deref().unwrap(), None, false).await.status, 403);
    assert_eq!(thief.post(&w.a.base, order["authorizations"][0].as_str().unwrap(), None, false).await.status, 403);

    // The order expires: it is invalid, its challenge cannot be answered and it cannot be finalized.
    let (chall, token, _) = acme.challenge_of(&w.a.base, &order).await;
    sqlx::query("UPDATE acme_orders SET expires_at = now() - interval '1 second' WHERE identifier = $1").bind(&grant).execute(&w.pool).await.unwrap();
    let r = acme.post(&w.b.base, first.location.as_deref().unwrap(), None, false).await;
    assert_eq!(r.json()["status"], "invalid");
    let key = DeviceKey::new(false);
    let mut f = facts_for("U", "C02EXPIRED01");
    f.public_key_spki_der = key.spki();
    f.freshness = Some(fc_pki::freshness_for(&token));
    let att = w.attest.attestation_object(&f, OffsetDateTime::now_utc());
    let r = acme.answer(&w.a.base, &chall, Some(&att)).await;
    assert_eq!(r.json()["status"], "invalid", "an expired order's challenge cannot be won");
    let fin = acme.finalize(&w.a.base, order["finalize"].as_str().unwrap(), &key.csr("U")).await;
    assert_eq!((fin.status, fin.problem()), (403, problem_urn("orderNotReady")));

    // A revoked link takes its unspent grant with it.
    let (link_id, code) = w.api_a.mint_link_with_id("acme", "").await;
    let (_, bytes) = w.profile(&w.a, &code).await;
    let grant = client_identifier(&read_profile(&bytes, &w.ca_der));
    w.api_b.links.revoke(RevokeEnrollmentLinkRequest { id: link_id, ..Default::default() }).await.unwrap();
    let r = acme.new_order(&w.a.base, &grant).await;
    assert_eq!((r.status, r.problem()), (400, problem_urn("rejectedIdentifier")));
    w.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_attested_serial_must_be_the_one_the_order_is_for_and_the_one_that_authenticates() {
    let _serial = SERIAL.lock().await;
    let w = world().await;
    // An order for a named device, as an Apple Business handout makes (the serial number from Setup Assistant). No token is
    // synced here, so the device is not listed: `ade.unknown_serials` lets it through (the listing is tested in fc-app).
    w.api_a.set(&[("ade.unknown_serials", json!("allow"))]).await;
    eventually(Duration::from_secs(5), "the setting", || async { w.b.running.app.settings().text("ade.unknown_serials") == "allow" }).await;
    let make = |serial: &str| {
        let secret = unique("grant");
        let g = fc_store::acme::Grant {
            link_id: None,
            mode: "device".into(),
            params: Default::default(),
            origin: json!({"source": "ade", "token_id": "t", "profile_id": "p", "serial": serial}),
            expected: fc_domain::acme::Expected { serial: Some(serial.to_owned()), udid: None },
        };
        (secret, g)
    };
    let pool = w.pool.clone();
    let put = |s: String, g: fc_store::acme::Grant| {
        let pool = pool.clone();
        async move { fc_store::acme::put_grant(&mut pool.acquire().await.unwrap(), &s, 600.0, &g).await.unwrap() }
    };
    // The device attests another serial number than the one it was assigned: refused.
    let (secret, g) = make("C02ASSIGNED1");
    put(secret.clone(), g).await;
    let mut o = open_order(&w, Some(secret)).await;
    let mut f = facts_for("U-1", "C02SOMEONEELSE");
    f.freshness = Some(fc_pki::freshness_for(&o.token));
    let att = o.attestation(&w, f);
    let r = o.acme.answer(&w.a.base, &o.chall, Some(&att)).await;
    assert_eq!(r.json()["status"], "invalid", "the attested serial is not the assigned one");
    // The right serial, in other case and with a space: accepted.
    let (secret, g) = make("C02ASSIGNED2");
    put(secret.clone(), g).await;
    let mut o = open_order(&w, Some(secret)).await;
    let mut f = facts_for("U-2", " c02assigned2");
    f.freshness = Some(fc_pki::freshness_for(&o.token));
    let att = o.attestation(&w, f);
    assert_eq!(o.acme.answer(&w.a.base, &o.chall, Some(&att)).await.json()["status"], "valid");
    // An attestation with no serial number cannot vouch for a named device under `require`.
    let (secret, g) = make("C02ASSIGNED3");
    put(secret.clone(), g).await;
    let mut o = open_order(&w, Some(secret)).await;
    let mut f = facts_for("U-3", "x");
    f.serial_number = None;
    f.freshness = Some(fc_pki::freshness_for(&o.token));
    let att = o.attestation(&w, f);
    assert_eq!(o.acme.answer(&w.a.base, &o.chall, Some(&att)).await.json()["status"], "invalid");
    // `acme.match` off: the attestation is checked and recorded but not compared.
    w.api_a.set(&[("acme.match", json!("off"))]).await;
    eventually(Duration::from_secs(5), "the setting", || async { w.b.running.app.settings().get_str("acme.match") == Some("off") && w.a.running.app.settings().get_str("acme.match") == Some("off") }).await;
    let (secret, g) = make("C02ASSIGNED4");
    put(secret.clone(), g).await;
    let mut o = open_order(&w, Some(secret)).await;
    let mut f = facts_for("U-4", "C02UNRELATED");
    f.freshness = Some(fc_pki::freshness_for(&o.token));
    let att = o.attestation(&w, f);
    assert_eq!(o.acme.answer(&w.b.base, &o.chall, Some(&att)).await.json()["status"], "valid");
    w.api_a.set(&[("acme.match", json!("enforce"))]).await;
    eventually(Duration::from_secs(5), "the setting", || async { w.b.running.app.settings().get_str("acme.match") == Some("enforce") && w.a.running.app.settings().get_str("acme.match") == Some("enforce") }).await;

    // After enrollment: the device that sends Authenticate with the certificate must be the one that was attested.
    let (udid, serial) = (unique("UDID"), "C02AUTHN0001".to_owned());
    let code = w.api_a.mint_link("acme", "").await;
    let (_, bytes) = w.profile(&w.a, &code).await;
    let profile = read_profile(&bytes, &w.ca_der);
    let issued = acme_enroll(Run { w: &w, account: AccountKey::p256(), p384_device: false, facts: Some(facts_for(&udid, &serial)), identifier: client_identifier(&profile) }, &udid).await;
    let device = device_of(issued, Identity { key: "UDID", value: udid.clone(), }, &url_query(&profile));
    assert_eq!(device.authenticate(&w.http, &w.a.base, Some("C02ANOTHERONE")).await, 400, "another serial number than the attested one");
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM enrollments WHERE id = $1").bind(&udid).fetch_one(&w.pool).await.unwrap(), 0, "nothing was recorded for it");
    let imposter = Device { id: Identity { key: "UDID", value: unique("OTHER-UDID") }, key: device.key.duplicate(), cert: device.cert.clone(), query: device.query.clone() };
    assert_eq!(imposter.authenticate(&w.http, &w.b.base, Some(&serial)).await, 400, "another UDID than the attested one");
    assert_eq!(device.authenticate(&w.http, &w.b.base, Some(&serial)).await, 200, "the attested device");
    w.stop().await;
}

// ---------------------------------------------------------------------------------------------------------------
// The policy: require, prefer, off
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_attestation_policy_decides_what_the_profile_asks_and_what_the_server_accepts() {
    let _serial = SERIAL.lock().await;
    let w = world().await;
    let attest_flag = |bytes: &[u8]| flag(&read_profile(bytes, &w.ca_der).identity, "Attest");
    for (policy, asks) in [("require", true), ("prefer", true), ("off", false)] {
        w.api_a.set(&[("acme.attestation", json!(policy))]).await;
        eventually(Duration::from_secs(5), "the setting", || async { w.b.running.app.settings().text("acme.attestation") == policy }).await;
        let code = w.api_a.mint_link("acme", "").await;
        let (st, bytes) = w.profile(&w.b, &code).await;
        assert_eq!(st, 200);
        assert_eq!(attest_flag(&bytes), asks, "{policy}: Attest in the profile");
        let profile = read_profile(&bytes, &w.ca_der);
        assert!(flag(&profile.identity, "HardwareBound"), "{policy}: the key stays hardware bound");
        let identifier = client_identifier(&profile);
        let udid = unique("UDID");
        match policy {
            "require" => {
                let r = Run { w: &w, account: AccountKey::p256(), p384_device: false, facts: Some(facts_for(&udid, "C02POLICY001")), identifier };
                let issued = acme_enroll(r, &udid).await;
                assert!(events_of(&w.pool, "certificate_issued", &udid).await[0]["attested"].is_object());
                drop(issued);
            }
            "prefer" => {
                // A device that sends no evidence is served and recorded as not attested.
                let mut acme = Acme::new(&w.http, AccountKey::p256());
                acme.new_account(&w.a.base).await;
                let order = acme.new_order(&w.a.base, &identifier).await.json();
                assert_eq!(order["status"], "pending");
                let (chall, _, _) = acme.challenge_of(&w.a.base, &order).await;
                assert_eq!(acme.answer(&w.b.base, &chall, None).await.json()["status"], "valid");
                let key = DeviceKey::new(false);
                let fin = acme.finalize(&w.a.base, order["finalize"].as_str().unwrap(), &key.csr(&udid)).await;
                assert_eq!(fin.status, 200, "{}", String::from_utf8_lossy(&fin.body));
                let ev = events_of(&w.pool, "certificate_issued", &udid).await;
                assert!(ev[0]["attested"].is_null(), "not attested");
                let att = events_of(&w.pool, "acme_attestation", "").await;
                assert!(att.iter().any(|e| e["outcome"] == "absent"));
                // Evidence that is sent must still check out under prefer.
                let code = w.api_a.mint_link("acme", "").await;
                let (_, bytes) = w.profile(&w.a, &code).await;
                let mut o = open_order(&w, Some(client_identifier(&read_profile(&bytes, &w.ca_der)))).await;
                let stranger = TestAttestationAuthority::new(OffsetDateTime::now_utc());
                let mut f = facts_for("U", "C02PREFER001");
                f.public_key_spki_der = o.key.spki();
                f.freshness = Some(fc_pki::freshness_for(&o.token));
                let att = stranger.attestation_object(&f, OffsetDateTime::now_utc());
                assert_eq!(o.acme.answer(&w.a.base, &o.chall, Some(&att)).await.json()["status"], "invalid");
            }
            _ => {
                // Off: the order is ready at once, there is nothing to attest, and what a device sends is ignored.
                let mut acme = Acme::new(&w.http, AccountKey::p256());
                acme.new_account(&w.a.base).await;
                let order = acme.new_order(&w.a.base, &identifier).await.json();
                assert_eq!(order["status"], "ready");
                let r = acme.post(&w.b.base, order["authorizations"][0].as_str().unwrap(), None, false).await.json();
                assert_eq!(r["status"], "valid");
                let key = DeviceKey::new(false);
                let fin = acme.finalize(&w.b.base, order["finalize"].as_str().unwrap(), &key.csr(&udid)).await;
                assert_eq!(fin.status, 200, "{}", String::from_utf8_lossy(&fin.body));
                assert!(events_of(&w.pool, "certificate_issued", &udid).await[0]["attested"].is_null());
            }
        }
    }
    w.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_default_identity_source_is_a_setting_a_link_and_an_apple_business_profile_may_override() {
    let _serial = SERIAL.lock().await;
    let w = world().await;
    let kind = |bytes: &[u8]| text(&read_profile(bytes, &w.ca_der).identity, "PayloadType");
    let (_, scep) = w.profile(&w.a, &w.api_a.mint_link("", "").await).await;
    assert_eq!(kind(&scep), "com.apple.security.scep", "SCEP is the default");
    w.api_a.set(&[("enroll.identity_source", json!("acme"))]).await;
    eventually(Duration::from_secs(5), "the setting", || async { w.b.running.app.settings().text("enroll.identity_source") == "acme" }).await;
    let (_, acme) = w.profile(&w.b, &w.api_a.mint_link("", "").await).await;
    assert_eq!(kind(&acme), "com.apple.security.acme", "the setting changed the default");
    let (_, scep) = w.profile(&w.a, &w.api_a.mint_link("scep", "").await).await;
    assert_eq!(kind(&scep), "com.apple.security.scep", "a link overrides it");
    let bad = code(w.api_a.links.mint(MintEnrollmentLinkRequest { identity_source: "est".into(), ..Default::default() }).await);
    assert_eq!(bad.code, ErrorCode::InvalidArgument);
    let listed = w.api_a.links.list(ListEnrollmentLinksRequest::default()).await.unwrap().into_owned().links;
    assert!(listed.iter().any(|l| l.identity_source == "acme") && listed.iter().any(|l| l.identity_source.is_empty()));
    assert_eq!(code(w.api_a.settings.update(UpdateSettingsRequest { changes: vec![SettingChange { key: "enroll.identity_source".into(), value_json: "\"est\"".into(), ..Default::default() }], ..Default::default() }).await).code, ErrorCode::InvalidArgument);
    w.stop().await;
}

// ---------------------------------------------------------------------------------------------------------------
// (b) Account-driven enrollment, from discovery to the first check-in, on two instances
// ---------------------------------------------------------------------------------------------------------------

const DEVICE_REQUEST: &str = r#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>LANGUAGE</key><string>en-US</string><key>PRODUCT</key><string>iPhone17,2</string><key>VERSION</key><string>19A240</string></dict></plist>"#;

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 3 <= b.len() {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

fn local(n: &Node, url: &str) -> String {
    url.replacen(PUBLIC, &n.base, 1)
}

/// What a device does with the service discovery and the first POST: where to post, and where to sign in.
async fn discover(w: &World, node: &Node, user: &str) -> (String, String) {
    let r = w.http.get(format!("{}/.well-known/com.apple.remotemanagement?user-identifier={user}&model-family=iPhone", node.base)).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers()["content-type"], "application/json");
    let v: Value = json_of(r).await;
    let servers = v["Servers"].as_array().unwrap();
    assert_eq!(servers.len(), 1, "Apple: the array holds a single item");
    (servers[0]["Version"].as_str().unwrap().to_owned(), servers[0]["BaseURL"].as_str().unwrap().to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn account_driven_user_enrollment_from_discovery_to_the_first_check_in_on_two_instances() {
    let _serial = SERIAL.lock().await;
    let w = world().await;
    let user = "alex@example.com";
    // Off by default: the device is told there is nothing here.
    assert_eq!(w.http.get(format!("{}/.well-known/com.apple.remotemanagement", w.a.base)).send().await.unwrap().status().as_u16(), 404);
    w.api_a
        .set(&[
            ("account.enrollment_types", json!("byod")),
            ("account.login_url", json!("https://login.example.com/sign-in")),
            ("enroll.identity_source", json!("acme")),
            ("acme.user_enrollment_attestation", json!("require")),
        ])
        .await;
    eventually(Duration::from_secs(5), "the settings reaching the other instance", || async { w.b.running.app.settings().text("account.enrollment_types") == "byod" }).await;

    // 1. Discovery, on one instance.
    let (version, base_url) = discover(&w, &w.a, user).await;
    assert_eq!((version.as_str(), base_url.as_str()), ("mdm-byod", format!("{PUBLIC}/enroll/account/byod").as_str()));
    // 2. The first POST, on the other: 401 and where to sign in.
    let first = w.http.post(local(&w.b, &base_url)).header("content-type", "application/xml").body(DEVICE_REQUEST).send().await.unwrap();
    assert_eq!(first.status().as_u16(), 401);
    let challenge = first.headers()["www-authenticate"].to_str().unwrap().to_owned();
    assert!(challenge.starts_with("Bearer method=\"apple-as-web\", url=\""), "{challenge}");
    let auth_url = challenge.split("url=\"").nth(1).unwrap().trim_end_matches('"').to_owned();
    assert_eq!(auth_url, format!("{PUBLIC}/enroll/account/authenticate"));
    // An invalid token is challenged the same way.
    let bad = w.http.post(local(&w.a, &base_url)).header("authorization", "Bearer not-a-token").body(DEVICE_REQUEST).send().await.unwrap();
    assert_eq!(bad.status().as_u16(), 401);
    assert!(bad.headers().contains_key("www-authenticate"));
    // A body that is not Apple's request is not served.
    assert_eq!(w.http.post(local(&w.a, &base_url)).body("nonsense").send().await.unwrap().status().as_u16(), 400);

    // 3. The device's web sign-in opens the sign-in address: it is sent on to the product's page, with where to come back to.
    let go = w.http.get(format!("{}?user-identifier={user}", local(&w.a, &auth_url))).send().await.unwrap();
    assert_eq!(go.status().as_u16(), 302);
    let loc = go.headers()["location"].to_str().unwrap().to_owned();
    assert!(loc.starts_with("https://login.example.com/sign-in?"), "{loc}");
    let q: std::collections::HashMap<String, String> = loc.split_once('?').unwrap().1.split('&').filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k.to_owned(), pct_decode(v))).collect();
    assert_eq!(q["user-identifier"], user);
    let return_url = q["return_url"].clone();
    assert_eq!(return_url, format!("{PUBLIC}/enroll/account/authenticate"));

    // 4. The product authenticates the person its own way, and mints a grant for them, on the other instance.
    let minted = w
        .api_b
        .accounts
        .mint_grant(MintAccountGrantRequest {
            user_identifier: user.to_owned(),
            managed_apple_id: "alex@appleid.example.com".into(),
            mode: AccountEnrollmentMode::ACCOUNT_ENROLLMENT_MODE_BYOD.into(),
            params_json: r#"{"dept":"eng"}"#.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_owned();
    assert_eq!(minted.grant.state, AccountGrantState::ACCOUNT_GRANT_STATE_ACTIVE);
    assert!(minted.authenticate_url.starts_with(&format!("{PUBLIC}/enroll/account/authenticate?grant=")));
    assert!(!w.api_a.accounts.list_grants(ListAccountGrantsRequest::default()).await.unwrap().into_owned().grants[0].id.is_empty());

    // 5. The browser comes back with the grant: 308 to Apple's callback scheme with the access token.
    let back = w.http.get(format!("{}?grant={}", local(&w.a, &return_url), minted.secret)).send().await.unwrap();
    assert_eq!(back.status().as_u16(), 308);
    let loc = back.headers()["location"].to_str().unwrap().to_owned();
    let token = loc.strip_prefix("apple-remotemanagement-user-login://authentication-results?access-token=").unwrap_or_else(|| panic!("{loc}")).to_owned();
    assert!(token.len() >= 32 && token != minted.secret, "the device gets a token of its own, not the grant");
    // The grant is spent: another browser with it is refused (on either instance).
    for n in [&w.a, &w.b] {
        let again = w.http.get(format!("{}?grant={}", local(n, &return_url), minted.secret)).send().await.unwrap();
        assert_eq!(again.status().as_u16(), 403);
    }
    let g = w.api_a.accounts.list_grants(ListAccountGrantsRequest { user_identifier: user.into(), ..Default::default() }).await.unwrap().into_owned().grants;
    assert_eq!(g[0].state, AccountGrantState::ACCOUNT_GRANT_STATE_REDEEMED);

    // 6. The device repeats its POST with the token, on either instance, and is given its profile.
    let r = w.http.post(local(&w.b, &base_url)).header("authorization", format!("Bearer {token}")).body(DEVICE_REQUEST).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers()["content-type"], "application/x-apple-aspen-config");
    let bytes = r.bytes().await.unwrap().to_vec();
    let profile = read_profile(&bytes, &w.ca_der);
    assert_eq!(text(&profile.mdm, "EnrollmentMode"), "BYOD");
    assert_eq!(text(&profile.mdm, "AssignedManagedAppleID"), "alex@appleid.example.com");
    assert!(profile.mdm.get("AccessRights").is_none(), "Apple: AccessRights must not be present for a User Enrollment");
    assert_eq!(text(&profile.identity, "PayloadType"), "com.apple.security.acme");
    assert!(flag(&profile.identity, "Attest") && flag(&profile.identity, "HardwareBound"));
    let subject_cn = profile.identity.get("Subject").unwrap().as_array().unwrap().iter().flat_map(|rdn| rdn.as_array().unwrap().iter()).find(|p| p.as_array().unwrap()[0].as_string() == Some("CN")).unwrap().as_array().unwrap()[1].as_string().unwrap().to_owned();
    assert!(subject_cn.starts_with("ue-") && subject_cn != "%HardwareUUID%", "a User Enrollment has no UDID to name its certificate: {subject_cn}");
    let query = url_query(&profile);
    assert!(query.contains("dept=eng") && query.contains("account_grant="), "{query}");
    let g = w.api_a.accounts.list_grants(ListAccountGrantsRequest { user_identifier: user.into(), ..Default::default() }).await.unwrap().into_owned().grants;
    assert_eq!(g[0].state, AccountGrantState::ACCOUNT_GRANT_STATE_USED);
    assert_eq!(g[0].profile_fetches, 1);

    // 7. ACME for the User Enrollment: the attestation names no serial number or UDID (Apple omits them), and the order is
    // for a person's device, so `acme.user_enrollment_attestation` (require) applies.
    let mut f = DeviceFacts::new(Vec::new(), "x");
    (f.serial_number, f.udid) = (None, None);
    let issued = acme_enroll(Run { w: &w, account: AccountKey::p256(), p384_device: false, facts: Some(f), identifier: client_identifier(&profile) }, &subject_cn).await;
    let enrollment_id = unique("EID");
    let device = device_of(issued, Identity { key: "EnrollmentID", value: enrollment_id.clone(), }, &query);

    // 8. The first check-in: Authenticate with an EnrollmentID (no UDID), TokenUpdate, Idle, on alternating instances.
    assert_eq!(device.authenticate(&w.http, &w.b.base, None).await, 200);
    assert_eq!(device.token_update(&w.http, &w.a.base).await, 200);
    assert_eq!(device.idle(&w.http, &w.b.base).await.0, 200);
    let e = w.api_a.enrollments.get(GetEnrollmentRequest { id: enrollment_id.clone(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(e.kind, EnrollmentKind::ENROLLMENT_KIND_USER_ENROLLMENT_DEVICE);
    assert!(e.enabled);
    let tu = events_of(&w.pool, "token_update", &enrollment_id).await;
    assert_eq!((tu[0]["url_params"]["dept"].as_str(), tu[0]["first"].as_bool()), (Some("eng"), Some(true)), "the first TokenUpdate says where the enrollment came from");
    assert!(tu[0]["url_params"]["account_grant"].is_string());
    let o = w.api_b.origins.get(GetEnrollmentOriginRequest { enrollment_id: enrollment_id.clone(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(o.source, EnrollmentSource::ENROLLMENT_SOURCE_ACCOUNT);
    assert_eq!(o.identity_via, IdentityVia::IDENTITY_VIA_ACME);
    assert!(o.attested);
    assert!(o.attested_serial_number.is_empty() && o.attested_udid.is_empty(), "User Enrollment attestations carry neither");
    assert!(o.origin_json.contains("\"mode\":\"byod\""));
    assert!(!events_of(&w.pool, "account_enrollment_started", "").await.is_empty());

    // The token ran its course: it fetches the profile a few times and no more, and a revoked grant fetches none.
    let m2 = w.api_a.accounts.mint_grant(MintAccountGrantRequest { user_identifier: user.into(), managed_apple_id: "alex@appleid.example.com".into(), mode: AccountEnrollmentMode::ACCOUNT_ENROLLMENT_MODE_BYOD.into(), ..Default::default() }).await.unwrap().into_owned();
    let back = w.http.get(format!("{}?grant={}", local(&w.b, &return_url), m2.secret)).send().await.unwrap();
    let token2 = back.headers()["location"].to_str().unwrap().rsplit('=').next().unwrap().to_owned();
    assert!(w.api_a.accounts.revoke_grant(RevokeAccountGrantRequest { id: m2.grant.id.clone(), ..Default::default() }).await.unwrap().into_owned().revoked);
    assert!(!w.api_b.accounts.revoke_grant(RevokeAccountGrantRequest { id: m2.grant.id.clone(), ..Default::default() }).await.unwrap().into_owned().revoked, "repeatable");
    let r = w.http.post(local(&w.a, &base_url)).header("authorization", format!("Bearer {token2}")).body(DEVICE_REQUEST).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401, "a revoked grant's token is challenged again");
    // A grant for the other kind of enrollment does not open this endpoint.
    let m3 = w.api_a.accounts.mint_grant(MintAccountGrantRequest { user_identifier: user.into(), managed_apple_id: "alex@appleid.example.com".into(), mode: AccountEnrollmentMode::ACCOUNT_ENROLLMENT_MODE_ADDE.into(), ..Default::default() }).await.unwrap().into_owned();
    let back = w.http.get(format!("{}?grant={}", local(&w.a, &return_url), m3.secret)).send().await.unwrap();
    let token3 = back.headers()["location"].to_str().unwrap().rsplit('=').next().unwrap().to_owned();
    let r = w.http.post(local(&w.a, &base_url)).header("authorization", format!("Bearer {token3}")).body(DEVICE_REQUEST).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401, "an mdm-adde token does not enroll a mdm-byod device");
    w.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn account_driven_device_enrollment_is_offered_by_setting_and_gets_a_device_profile_with_access_rights() {
    let _serial = SERIAL.lock().await;
    let w = world().await;
    w.api_a.set(&[("account.enrollment_types", json!("both")), ("account.login_url", json!("https://login.example.com/in")), ("acme.attestation", json!("off"))]).await;
    eventually(Duration::from_secs(5), "the settings", || async { w.b.running.app.settings().text("account.enrollment_types") == "both" }).await;
    // `both` answers mdm-byod unless the redirect that brought the device says ?type=adde.
    let r: Value = json_of(w.http.get(format!("{}/.well-known/com.apple.remotemanagement", w.a.base)).send().await.unwrap()).await;
    assert_eq!(r["Servers"][0]["Version"], "mdm-byod");
    let r: Value = json_of(w.http.get(format!("{}/.well-known/com.apple.remotemanagement?type=adde", w.b.base)).send().await.unwrap()).await;
    assert_eq!((r["Servers"][0]["Version"].as_str(), r["Servers"][0]["BaseURL"].as_str()), (Some("mdm-adde"), Some(format!("{PUBLIC}/enroll/account/adde").as_str())));
    // Only adde offered: byod's endpoint is not there.
    w.api_a.set(&[("account.enrollment_types", json!("adde")), ("account.base_url", json!("https://devices.example.com:8443"))]).await;
    eventually(Duration::from_secs(5), "the settings", || async { w.b.running.app.settings().text("account.enrollment_types") == "adde" && !w.b.running.app.settings().text("account.base_url").is_empty() }).await;
    let r: Value = json_of(w.http.get(format!("{}/.well-known/com.apple.remotemanagement", w.b.base)).send().await.unwrap()).await;
    assert_eq!(r["Servers"][0]["BaseURL"], "https://devices.example.com:8443/enroll/account/adde", "account.base_url names where the device posts");
    assert_eq!(w.http.get(format!("{}/.well-known/com.apple.remotemanagement?type=byod", w.a.base)).send().await.unwrap().status().as_u16(), 404);
    assert_eq!(w.http.post(format!("{}/enroll/account/byod", w.a.base)).body(DEVICE_REQUEST).send().await.unwrap().status().as_u16(), 404);
    let first = w.http.post(format!("{}/enroll/account/adde", w.a.base)).body(DEVICE_REQUEST).send().await.unwrap();
    assert_eq!(first.status().as_u16(), 401);
    assert!(first.headers()["www-authenticate"].to_str().unwrap().contains("https://devices.example.com:8443/enroll/account/authenticate"));

    let m = w
        .api_a
        .accounts
        .mint_grant(MintAccountGrantRequest { user_identifier: "sam@example.com".into(), managed_apple_id: "sam@appleid.example.com".into(), mode: AccountEnrollmentMode::ACCOUNT_ENROLLMENT_MODE_ADDE.into(), identity_source: "scep".into(), ..Default::default() })
        .await
        .unwrap()
        .into_owned();
    let back = w.http.get(format!("{}/enroll/account/authenticate?grant={}", w.b.base, m.secret)).send().await.unwrap();
    let token = back.headers()["location"].to_str().unwrap().rsplit('=').next().unwrap().to_owned();
    let r = w.http.post(format!("{}/enroll/account/adde", w.a.base)).header("authorization", format!("Bearer {token}")).body(DEVICE_REQUEST).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let profile = read_profile(&r.bytes().await.unwrap(), &w.ca_der);
    assert_eq!(text(&profile.mdm, "EnrollmentMode"), "ADDE");
    assert_eq!(text(&profile.mdm, "AssignedManagedAppleID"), "sam@appleid.example.com");
    assert_eq!(profile.mdm.get("AccessRights").and_then(|v| v.as_unsigned_integer()), Some(8191), "a device enrollment is managed fully");
    assert_eq!(text(&profile.identity, "PayloadType"), "com.apple.security.scep", "the grant chose SCEP");
    w.stop().await;
}

// ---------------------------------------------------------------------------------------------------------------
// (c) A command a User Enrollment may not be sent is refused
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_enrollment_is_refused_the_commands_apple_does_not_give_the_organization() {
    let _serial = SERIAL.lock().await;
    let w = world().await;
    w.api_a.set(&[("account.enrollment_types", json!("byod")), ("account.login_url", json!("https://login.example.com/in")), ("acme.user_enrollment_attestation", json!("off")), ("enroll.identity_source", json!("acme"))]).await;
    eventually(Duration::from_secs(5), "the settings", || async { w.b.running.app.settings().text("account.enrollment_types") == "byod" }).await;
    // A User Enrollment and an ordinary device enrollment.
    let m = w.api_a.accounts.mint_grant(MintAccountGrantRequest { user_identifier: "kim@example.com".into(), managed_apple_id: "kim@appleid.example.com".into(), mode: AccountEnrollmentMode::ACCOUNT_ENROLLMENT_MODE_BYOD.into(), ..Default::default() }).await.unwrap().into_owned();
    let back = w.http.get(format!("{}/enroll/account/authenticate?grant={}", w.a.base, m.secret)).send().await.unwrap();
    let token = back.headers()["location"].to_str().unwrap().rsplit('=').next().unwrap().to_owned();
    let r = w.http.post(format!("{}/enroll/account/byod", w.b.base)).header("authorization", format!("Bearer {token}")).body(DEVICE_REQUEST).send().await.unwrap();
    let profile = read_profile(&r.bytes().await.unwrap(), &w.ca_der);
    let cn = {
        let subj = profile.identity.get("Subject").unwrap().as_array().unwrap().clone();
        subj.iter().flat_map(|rdn| rdn.as_array().unwrap().iter()).find(|p| p.as_array().unwrap()[0].as_string() == Some("CN")).unwrap().as_array().unwrap()[1].as_string().unwrap().to_owned()
    };
    let issued = acme_enroll(Run { w: &w, account: AccountKey::p256(), p384_device: false, facts: None, identifier: client_identifier(&profile) }, &cn).await;
    let ue_id = unique("EID");
    let ue = device_of(issued, Identity { key: "EnrollmentID", value: ue_id.clone(), }, &url_query(&profile));
    assert_eq!(ue.authenticate(&w.http, &w.a.base, None).await, 200);
    assert_eq!(ue.token_update(&w.http, &w.b.base).await, 200);

    let link_code = w.api_a.mint_link("acme", "").await;
    let (_, bytes) = w.profile(&w.a, &link_code).await;
    let (udid, serial) = (unique("UDID"), "C02DEVICE001".to_owned());
    let p2 = read_profile(&bytes, &w.ca_der);
    // acme.attestation is "require" (the default) for this one.
    let issued = acme_enroll(Run { w: &w, account: AccountKey::p256(), p384_device: false, facts: Some(facts_for(&udid, &serial)), identifier: client_identifier(&p2) }, &udid).await;
    let dev = device_of(issued, Identity { key: "UDID", value: udid.clone(), }, &url_query(&p2));
    assert_eq!(dev.authenticate(&w.http, &w.b.base, Some(&serial)).await, 200);
    assert_eq!(dev.token_update(&w.http, &w.a.base).await, 200);

    // Refused for the User Enrollment, with the reason, on either instance; queued for the device enrollment.
    for (api, who) in [(&w.api_a, "A"), (&w.api_b, "B")] {
        for rt in ["EraseDevice", "RestartDevice", "ClearPasscode", "EnableLostMode", "ScheduleOSUpdate"] {
            let e = code(enqueue(api, &ue_id, &unique("cmd"), rt, &[]).await);
            assert_eq!(e.code, ErrorCode::InvalidArgument, "{who} {rt}");
            let msg = format!("{e:?}");
            assert!(msg.contains(rt) && msg.contains("User Enrollment") && msg.contains(&ue_id), "{who}: the error says what, why and for whom: {msg}");
        }
    }
    let e = code(enqueue(&w.api_a, &ue_id, &unique("cmd"), "DeviceInformation", &["OSVersion", "SerialNumber"]).await);
    assert!(format!("{e:?}").contains("SerialNumber"), "{e:?}");
    // Several enrollments, one of them restricted: nothing is queued for any.
    let both = w.api_a.commands.enqueue(EnqueueRequest { command: command(&unique("cmd"), "EraseDevice", &[]), enrollment_ids: vec![udid.clone(), ue_id.clone()], no_push: true, ..Default::default() }).await;
    assert_eq!(code(both).code, ErrorCode::InvalidArgument);
    assert_eq!(w.api_a.commands.list_queue(ListQueueRequest { enrollment_id: udid.clone(), ..Default::default() }).await.unwrap().into_owned().commands.len(), 0, "all or nothing");
    // What Apple allows on a User Enrollment is queued and reaches the device.
    let ok = enqueue(&w.api_b, &ue_id, &unique("cmd"), "DeviceInformation", &["OSVersion", "DeviceName"]).await.unwrap();
    assert_eq!(ok.queued, 1);
    enqueue(&w.api_a, &ue_id, &unique("cmd"), "ProfileList", &[]).await.unwrap();
    let (st, body) = ue.idle(&w.http, &w.a.base).await;
    assert_eq!(st, 200);
    assert!(String::from_utf8_lossy(&body).contains("RequestType"));
    // The device enrollment has no such limits.
    assert_eq!(enqueue(&w.api_a, &udid, &unique("cmd"), "EraseDevice", &[]).await.unwrap().queued, 1);
    assert_eq!(enqueue(&w.api_a, &udid, &unique("cmd"), "DeviceInformation", &["SerialNumber"]).await.unwrap().queued, 1);
    w.stop().await;
}

// ---------------------------------------------------------------------------------------------------------------
// Throughput
// ---------------------------------------------------------------------------------------------------------------

fn env_number(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// How fast ACME enrolls devices through two instances sharing one database: the whole exchange of a device (account, order,
/// authorization, attestation, finalize, certificate: seven requests, from a profile fetched with a one-use grant). Not a
/// pass or fail: it prints the rate. The authority's key here is 2048 bits (a test authority); the production authority's is
/// 4096, whose signature costs about six times as much, so the figure printed is an upper bound for the signing part.
///
/// `cargo test -p fleetcore --release --test acme_e2e -- --ignored --nocapture`; `ACME_LOAD_DEVICES` and
/// `ACME_LOAD_CONCURRENCY` change the size.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "throughput, not a pass mark: cargo test -p fleetcore --release --test acme_e2e -- --ignored --nocapture"]
async fn acme_enrollment_throughput() {
    use futures::StreamExt;
    let _serial = SERIAL.lock().await;
    let (devices, concurrency) = (env_number("ACME_LOAD_DEVICES", 400), env_number("ACME_LOAD_CONCURRENCY", 32));
    let w = world().await;
    w.api_a.set(&[("enroll.identity_source", json!("acme"))]).await;
    // The grants first (a product mints them ahead), so the clock measures the device's exchange.
    let mut identifiers = Vec::with_capacity(devices);
    for i in 0..devices {
        let code = w.api_a.mint_link("", "").await;
        let node = if i % 2 == 0 { &w.a } else { &w.b };
        let (status, bytes) = w.profile(node, &code).await;
        assert_eq!(status, 200);
        identifiers.push(client_identifier(&read_profile(&bytes, &w.ca_der)));
    }
    let started = Instant::now();
    let mut lat: Vec<Duration> = futures::stream::iter(identifiers.into_iter().enumerate())
        .map(|(i, identifier)| {
            let w = &w;
            async move {
                let t = Instant::now();
                let udid = format!("LOAD-{i}-{}", uuid::Uuid::new_v4().simple());
                let r = Run { w, account: AccountKey::p256(), p384_device: i % 4 == 0, facts: Some(facts_for(&udid, &format!("C02LOAD{i:05}"))), identifier };
                acme_enroll(r, &udid).await;
                t.elapsed()
            }
        })
        .buffer_unordered(concurrency)
        .collect()
        .await;
    let took = started.elapsed();
    lat.sort();
    let p = |q: f64| lat[((lat.len() as f64 * q) as usize).min(lat.len() - 1)];
    eprintln!(
        "ACME enrollment: {devices} devices at {concurrency} in flight through two instances: {:.1} s, {:.0} enrollments/s; per device p50 {:?} p95 {:?} p99 {:?}",
        took.as_secs_f64(),
        devices as f64 / took.as_secs_f64(),
        p(0.5),
        p(0.95),
        p(0.99)
    );
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM issued_certs WHERE issued_via = 'acme' AND common_name LIKE 'LOAD-%'").fetch_one(&w.pool).await.unwrap() as usize, devices);
    w.stop().await;
}
