use std::error::Error as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use fc_app::ports::{PushCertSource, PushOutcome, Pusher};
use fc_domain::{EnrollmentId, PushInfo};
use futures::future::BoxFuture;
use futures::stream::{FuturesUnordered, StreamExt};
use moka::future::Cache;

pub const PRODUCTION_URL: &str = "https://api.push.apple.com";

/// Knobs of the APNs client.
#[derive(Debug, Clone)]
pub struct ApnsConfig {
    /// APNs endpoint without a trailing slash. An `http://` URL is spoken to as HTTP/2 with prior knowledge (tests, mocks).
    pub base_url: String,
    /// Wake-ups in flight at once across all topics of this instance.
    pub max_in_flight: usize,
    /// Total time one request may take, connect included.
    pub request_timeout: Duration,
    /// How long a client built from a certificate is reused. A replaced certificate is picked up after this.
    pub client_ttl: Duration,
    /// Sent as `apns-expiration` (now plus this) when set. nanopush sends none by default, which tells APNs to try once.
    pub expiration: Option<Duration>,
    /// Extra trusted roots (PEM) for the server certificate, on top of the system roots. For tests and private mocks.
    pub root_certs_pem: Vec<String>,
}

impl Default for ApnsConfig {
    fn default() -> Self {
        Self {
            base_url: PRODUCTION_URL.to_owned(),
            max_in_flight: 256,
            request_timeout: Duration::from_secs(10),
            client_ttl: Duration::from_secs(300),
            expiration: None,
            root_certs_pem: Vec::new(),
        }
    }
}

struct Entry {
    id: u64,
    client: reqwest::Client,
}

/// Sends MDM wake-ups to APNs, one HTTP/2 client per topic, each authenticated by that topic's push certificate.
pub struct ApnsPusher {
    cfg: ApnsConfig,
    source: Arc<dyn PushCertSource>,
    clients: Cache<String, Arc<Entry>>,
    next_id: AtomicU64,
}

impl ApnsPusher {
    pub fn new(cfg: ApnsConfig, source: Arc<dyn PushCertSource>) -> Self {
        let clients = Cache::builder().time_to_live(cfg.client_ttl).max_capacity(1024).build();
        Self { cfg, source, clients, next_id: AtomicU64::new(1) }
    }

    /// The cached client for a topic, built on first use. Concurrent callers share one build.
    async fn entry(&self, topic: &str) -> Result<Arc<Entry>, String> {
        self.clients
            .try_get_with(topic.to_owned(), self.build(topic))
            .await
            .map_err(|e: Arc<String>| (*e).clone())
    }

    async fn build(&self, topic: &str) -> Result<Arc<Entry>, String> {
        let ident = self
            .source
            .identity(topic)
            .await
            .ok_or_else(|| format!("no push certificate for topic {topic}"))?;
        let mut pem = String::with_capacity(ident.cert_pem.len() + ident.key_pem.len() + 1);
        pem.push_str(&ident.cert_pem);
        pem.push('\n');
        pem.push_str(&ident.key_pem);
        let identity = reqwest::Identity::from_pem(pem.as_bytes()).map_err(|e| format!("push certificate unusable: {e}"))?;
        let mut b = reqwest::Client::builder()
            .identity(identity)
            .timeout(self.cfg.request_timeout)
            .connect_timeout(self.cfg.request_timeout)
            .http2_keep_alive_interval(Duration::from_secs(30))
            .http2_keep_alive_while_idle(true);
        if self.cfg.base_url.starts_with("http://") {
            b = b.http2_prior_knowledge();
        }
        for root in &self.cfg.root_certs_pem {
            let cert = reqwest::Certificate::from_pem(root.as_bytes()).map_err(|e| format!("root certificate unusable: {e}"))?;
            b = b.add_root_certificate(cert);
        }
        let client = b.build().map_err(|e| format!("http client: {}", chain(&e)))?;
        Ok(Arc::new(Entry { id: self.next_id.fetch_add(1, Ordering::Relaxed), client }))
    }

    fn indexed<'a>(&'a self, i: usize, t: &'a (EnrollmentId, PushInfo)) -> BoxFuture<'a, (usize, PushOutcome)> {
        Box::pin(async move { (i, self.push_one(&t.1).await) })
    }

    async fn push_one(&self, info: &PushInfo) -> PushOutcome {
        let entry = match self.entry(&info.topic).await {
            Ok(e) => e,
            Err(reason) => return PushOutcome::Failed(reason),
        };
        let url = format!("{}/3/device/{}", self.cfg.base_url, info.token_hex());
        let mut req = entry
            .client
            .post(url)
            .header("apns-topic", info.topic.as_str())
            .header("apns-push-type", "mdm")
            .header("content-type", "application/json")
            .body(info.payload());
        if let Some(exp) = self.cfg.expiration {
            let at = SystemTime::now().checked_add(exp).and_then(|t| t.duration_since(UNIX_EPOCH).ok());
            if let Some(at) = at {
                req = req.header("apns-expiration", at.as_secs().to_string());
            }
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => return PushOutcome::Failed(chain(&e)),
        };
        let status = resp.status();
        if status.as_u16() == 200 {
            return PushOutcome::Sent;
        }
        let body = resp.bytes().await.unwrap_or_default();
        let reason = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("reason").and_then(|r| r.as_str().map(str::to_owned)))
            .unwrap_or_default();
        match (status.as_u16(), reason.as_str()) {
            (410, _) | (400, "BadDeviceToken" | "DeviceTokenNotForTopic" | "Unregistered") => PushOutcome::TokenInvalid,
            (403, _) => {
                // Certificate rejected: forget the client so the next push reads the certificate again.
                if self.clients.get(&info.topic).await.is_some_and(|c| c.id == entry.id) {
                    self.clients.invalidate(&info.topic).await;
                }
                PushOutcome::Failed(format!("APNs 403: {reason}"))
            }
            (s, "") => PushOutcome::Failed(format!("APNs {s}")),
            (s, r) => PushOutcome::Failed(format!("APNs {s}: {r}")),
        }
    }
}

/// An error with its causes, without the request URL (it contains the device token).
fn chain(e: &reqwest::Error) -> String {
    let mut out = String::new();
    if e.is_timeout() {
        out.push_str("timeout");
    } else if e.is_connect() {
        out.push_str("connect");
    } else {
        out.push_str("request");
    }
    let mut src = e.source();
    while let Some(s) = src {
        out.push_str(": ");
        out.push_str(&s.to_string());
        src = s.source();
    }
    out
}

#[async_trait]
impl Pusher for ApnsPusher {
    async fn push(&self, targets: &[(EnrollmentId, PushInfo)]) -> Vec<PushOutcome> {
        // `buffered` keeps at most `max_in_flight` futures alive and yields in input order.
        // A sliding window over the input: at most `max_in_flight` futures exist at once, and results land at their
        // input index, so a slow request never holds back the ones behind it. Written as a loop rather than with
        // stream combinators because their closures cannot be proven `Send` through `async_trait`.
        let limit = self.cfg.max_in_flight.max(1);
        let mut out = vec![PushOutcome::Failed("not sent".into()); targets.len()];
        let mut running = FuturesUnordered::new();
        let mut next = targets.iter().enumerate();
        loop {
            while running.len() < limit {
                let Some((i, t)) = next.next() else { break };
                running.push(self.indexed(i, t));
            }
            match running.next().await {
                Some((i, o)) => out[i] = o,
                None => break,
            }
        }
        out
    }
}
