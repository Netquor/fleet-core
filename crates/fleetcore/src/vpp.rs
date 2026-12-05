//! Apple's Apps and Books service (VPP v2) behind `fc-app`'s port: the HTTP client. Glue in the binary crate, like the other
//! adapters. Which calls to make, when, and what the answers mean for a device is `fc-app`'s; this reads and writes Apple's JSON.
//!
//! The endpoints and field names are those of the Go implementation this one replaces (`fleetcore/vpp`), which follows Apple's
//! documentation of the v2 service; none of it has been run against Apple (see the milestone report).

use async_trait::async_trait;
use fc_app::ports::{AppsAndBooks, AppsAndBooksFactory, VppError, VppEvent, VppEventStatus, VppHeld, VppLocation, VppPage};
use fc_domain::vpp::Asset;
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::Instant;
use zeroize::Zeroizing;

const MAX_BODY: usize = 16 << 20;

/// Opens locations over HTTPS.
pub struct HttpVppFactory {
    http: reqwest::Client,
}

impl HttpVppFactory {
    pub fn new() -> Self {
        Self { http: reqwest::Client::builder().timeout(Duration::from_secs(30)).user_agent("fleetcore").build().expect("an HTTP client with default settings builds") }
    }
}

impl Default for HttpVppFactory {
    fn default() -> Self {
        Self::new()
    }
}

impl AppsAndBooksFactory for HttpVppFactory {
    fn open(&self, service_token: &str, base_url: &str, requests_per_second: u32) -> Result<Arc<dyn AppsAndBooks>, VppError> {
        let parsed = fc_domain::vpp::parse_token(service_token).map_err(VppError::Rejected)?;
        let base = base_url.trim_end_matches('/').to_owned();
        if !(base.starts_with("https://") || base.starts_with("http://")) {
            return Err(VppError::Malformed(format!("apps.api_url {base_url:?} is not an http or https address")));
        }
        Ok(Arc::new(HttpVpp { http: self.http.clone(), base, token: Zeroizing::new(parsed.raw), gap: Duration::from_secs_f64(1.0 / f64::from(requests_per_second.max(1))), next: Mutex::new(Instant::now()) }))
    }
}

struct HttpVpp {
    http: reqwest::Client,
    base: String,
    /// The service token as downloaded: what Apple takes as the bearer credential.
    token: Zeroizing<String>,
    gap: Duration,
    next: Mutex<Instant>,
}

#[derive(Deserialize, Default)]
struct ApiError {
    #[serde(default, rename = "errorNumber")]
    number: i64,
    #[serde(default, rename = "errorMessage")]
    message: String,
}

/// What a non-success answer means.
fn map_error(status: u16, body: &[u8], retry_after: Option<u64>) -> VppError {
    let e: ApiError = serde_json::from_slice(body).unwrap_or_default();
    let text = if e.message.is_empty() { format!("HTTP {status}") } else { e.message.clone() };
    match status {
        401 | 403 => VppError::Rejected(text),
        429 => VppError::RateLimited(retry_after.unwrap_or(5).clamp(1, 3600)),
        500..=599 => VppError::Unavailable(text),
        _ => VppError::Refused { number: e.number, message: text },
    }
}

impl HttpVpp {
    async fn pace(&self) {
        let wait = {
            let mut next = self.next.lock().await;
            let now = Instant::now();
            let at = (*next).max(now);
            *next = at + self.gap;
            at - now
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }

    async fn call(&self, method: reqwest::Method, path: &str, query: &[(&str, &str)], body: Option<serde_json::Value>) -> Result<Vec<u8>, VppError> {
        self.pace().await;
        let mut url = format!("{}{path}", self.base);
        for (i, (k, v)) in query.iter().enumerate() {
            url.push(if i == 0 { '?' } else { '&' });
            url.push_str(&format!("{}={}", percent(k), percent(v)));
        }
        let mut req = self.http.request(method, url).bearer_auth(self.token.as_str()).header("Accept", "application/json");
        if let Some(b) = body {
            req = req.json_bytes(&b);
        }
        let mut resp = req.send().await.map_err(|e| VppError::Unavailable(e.without_url().to_string()))?;
        let status = resp.status().as_u16();
        let retry_after = resp.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u64>().ok());
        let mut out = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| VppError::Unavailable(e.without_url().to_string()))? {
            if out.len() + chunk.len() > MAX_BODY {
                return Err(VppError::Malformed("the answer is larger than 16 MiB".into()));
            }
            out.extend_from_slice(&chunk);
        }
        if !(200..300).contains(&status) {
            return Err(map_error(status, &out, retry_after));
        }
        Ok(out)
    }
}

/// A query component, percent-encoded (everything but the unreserved characters of RFC 3986).
fn percent(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `reqwest`'s JSON body without its `json` feature: bytes with the right header.
trait JsonBody {
    fn json_bytes(self, v: &serde_json::Value) -> Self;
}

impl JsonBody for reqwest::RequestBuilder {
    fn json_bytes(self, v: &serde_json::Value) -> Self {
        self.header("Content-Type", "application/json").body(v.to_string())
    }
}

#[derive(Deserialize)]
struct ConfigDoc {
    #[serde(default, rename = "locationName")]
    location_name: String,
    #[serde(default, rename = "countryISO2ShortCode")]
    country: String,
    #[serde(default, rename = "maxBatchAssociateSize")]
    max_batch: i64,
}

#[derive(Deserialize)]
struct AssetDoc {
    #[serde(rename = "adamId")]
    adam_id: String,
    #[serde(default, rename = "pricingParam")]
    pricing_param: String,
    #[serde(default, rename = "productType")]
    product_type: String,
    #[serde(default, rename = "deviceAssignable")]
    device_assignable: bool,
    #[serde(default)]
    revocable: bool,
    #[serde(default, rename = "supportedPlatforms")]
    supported_platforms: Vec<String>,
    #[serde(default, rename = "totalCount")]
    total: i64,
    #[serde(default, rename = "assignedCount")]
    assigned: i64,
    #[serde(default, rename = "retiredCount")]
    retired: i64,
    #[serde(default, rename = "availableCount")]
    available: i64,
}

#[derive(Deserialize)]
struct AssetsDoc {
    #[serde(default)]
    assets: Vec<AssetDoc>,
    #[serde(default, rename = "nextPageToken")]
    next: String,
}

#[derive(Deserialize)]
struct AssignmentDoc {
    #[serde(rename = "adamId")]
    adam_id: String,
    #[serde(default, rename = "serialNumber")]
    serial: String,
}

#[derive(Deserialize)]
struct AssignmentsDoc {
    #[serde(default)]
    assignments: Vec<AssignmentDoc>,
    #[serde(default, rename = "nextPageToken")]
    next: String,
}

#[derive(Deserialize)]
struct EventDoc {
    #[serde(default, rename = "eventId")]
    event_id: String,
    #[serde(default, rename = "eventStatus")]
    status: String,
}

fn parse<'a, T: Deserialize<'a>>(body: &'a [u8], what: &str) -> Result<T, VppError> {
    serde_json::from_slice(body).map_err(|e| VppError::Malformed(format!("{what}: {e}")))
}

fn assets_of(body: &[u8]) -> Result<VppPage<Asset>, VppError> {
    let doc: AssetsDoc = parse(body, "assets")?;
    let items = doc
        .assets
        .into_iter()
        .map(|a| Asset {
            adam_id: a.adam_id,
            pricing_param: if a.pricing_param.is_empty() { "STDQ".into() } else { a.pricing_param },
            product_type: a.product_type,
            device_assignable: a.device_assignable,
            revocable: a.revocable,
            supported_platforms: a.supported_platforms,
            total: a.total,
            assigned: a.assigned,
            retired: a.retired,
            available: a.available,
        })
        .collect();
    Ok(VppPage { items, next: doc.next })
}

fn assignments_of(body: &[u8]) -> Result<VppPage<VppHeld>, VppError> {
    let doc: AssignmentsDoc = parse(body, "assignments")?;
    // An assignment of a user (no serial number) is not a device license.
    let items = doc.assignments.into_iter().filter(|a| !a.serial.is_empty()).map(|a| (a.adam_id, fc_domain::vpp::normalize_serial(&a.serial))).collect();
    Ok(VppPage { items, next: doc.next })
}

fn event_of(body: &[u8]) -> Result<VppEvent, VppError> {
    let doc: EventDoc = parse(body, "event")?;
    if doc.event_id.is_empty() {
        return Err(VppError::Malformed("event: no eventId".into()));
    }
    Ok(VppEvent { event_id: doc.event_id })
}

fn status_of(body: &[u8]) -> Result<(VppEventStatus, String), VppError> {
    let doc: EventDoc = parse(body, "status")?;
    Ok(match doc.status.to_ascii_uppercase().as_str() {
        "COMPLETE" => (VppEventStatus::Complete, String::new()),
        "FAILED" => (VppEventStatus::Failed, "Apple reports that the request failed".into()),
        _ => (VppEventStatus::Processing, String::new()),
    })
}

#[async_trait]
impl AppsAndBooks for HttpVpp {
    async fn location(&self) -> Result<VppLocation, VppError> {
        let body = self.call(reqwest::Method::GET, "/client/config", &[], None).await?;
        let doc: ConfigDoc = parse(&body, "client config")?;
        Ok(VppLocation { location_name: doc.location_name, country: doc.country, max_batch: if doc.max_batch > 0 { doc.max_batch } else { 1000 } })
    }

    async fn assets(&self, page: &str) -> Result<VppPage<Asset>, VppError> {
        let mut q = vec![("includeLicenseCounts", "true")];
        if !page.is_empty() {
            q.push(("pageToken", page));
        }
        assets_of(&self.call(reqwest::Method::GET, "/assets", &q, None).await?)
    }

    async fn assignments(&self, page: &str) -> Result<VppPage<VppHeld>, VppError> {
        let q: Vec<(&str, &str)> = if page.is_empty() { Vec::new() } else { vec![("pageToken", page)] };
        assignments_of(&self.call(reqwest::Method::GET, "/assignments", &q, None).await?)
    }

    async fn associate(&self, adam_id: &str, pricing_param: &str, serials: &[String]) -> Result<VppEvent, VppError> {
        let body = serde_json::json!({ "assets": [{ "adamId": adam_id, "pricingParam": pricing_param }], "serialNumbers": serials });
        event_of(&self.call(reqwest::Method::POST, "/assignments/associate", &[], Some(body)).await?)
    }

    async fn disassociate(&self, adam_id: &str, pricing_param: &str, serials: &[String]) -> Result<VppEvent, VppError> {
        let body = serde_json::json!({ "assets": [{ "adamId": adam_id, "pricingParam": pricing_param }], "serialNumbers": serials });
        event_of(&self.call(reqwest::Method::POST, "/assignments/disassociate", &[], Some(body)).await?)
    }

    async fn event_status(&self, event_id: &str) -> Result<(VppEventStatus, String), VppError> {
        status_of(&self.call(reqwest::Method::GET, "/status", &[("eventId", event_id)], None).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apples_errors_keep_the_cases_a_worker_must_tell_apart() {
        assert!(matches!(map_error(401, br#"{"errorNumber":9622,"errorMessage":"expired"}"#, None), VppError::Rejected(m) if m == "expired"));
        assert!(matches!(map_error(403, b"", None), VppError::Rejected(m) if m == "HTTP 403"));
        assert_eq!(map_error(429, b"", Some(30)), VppError::RateLimited(30));
        assert_eq!(map_error(429, b"", None), VppError::RateLimited(5));
        assert_eq!(map_error(429, b"", Some(999_999)), VppError::RateLimited(3600), "a wait is bounded");
        assert!(matches!(map_error(503, b"", None), VppError::Unavailable(_)));
        assert_eq!(map_error(400, br#"{"errorNumber":9609,"errorMessage":"no such asset"}"#, None), VppError::Refused { number: 9609, message: "no such asset".into() });
    }

    #[test]
    fn assets_assignments_and_events_are_read() {
        let a = assets_of(br#"{"assets":[{"adamId":"361309726","pricingParam":"STDQ","productType":"App","deviceAssignable":true,"revocable":true,"supportedPlatforms":["iOS","macOS"],"totalCount":10,"assignedCount":4,"retiredCount":1,"availableCount":5},{"adamId":"1"}],"nextPageToken":"p2"}"#).unwrap();
        assert_eq!((a.items.len(), a.next.as_str()), (2, "p2"));
        assert_eq!((a.items[0].adam_id.as_str(), a.items[0].available, a.items[0].supported_platforms.len()), ("361309726", 5, 2));
        assert_eq!(a.items[1].pricing_param, "STDQ", "Apple's default when none is given");
        let h = assignments_of(br#"{"assignments":[{"adamId":"1","serialNumber":"c02abc"},{"adamId":"2","clientUserId":"u"}],"nextPageToken":""}"#).unwrap();
        assert_eq!(h.items, vec![("1".to_string(), "C02ABC".to_string())], "a user's license is not a device's");
        assert!(h.next.is_empty());
        assert_eq!(event_of(br#"{"eventId":"E1"}"#).unwrap().event_id, "E1");
        assert!(event_of(b"{}").is_err());
        assert_eq!(status_of(br#"{"eventId":"E1","eventStatus":"COMPLETE"}"#).unwrap().0, VppEventStatus::Complete);
        assert_eq!(status_of(br#"{"eventStatus":"FAILED"}"#).unwrap().0, VppEventStatus::Failed);
        assert_eq!(status_of(br#"{"eventStatus":"PROCESSING"}"#).unwrap().0, VppEventStatus::Processing);
        assert!(assets_of(b"not json").is_err());
    }

    #[test]
    fn a_query_value_is_percent_encoded() {
        assert_eq!(percent("abc-1.2_3~"), "abc-1.2_3~");
        assert_eq!(percent("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
    }

    #[test]
    fn the_factory_checks_the_token_and_the_address_without_a_network() {
        use base64::Engine;
        let f = HttpVppFactory::new();
        let tok = base64::engine::general_purpose::STANDARD.encode(r#"{"token":"abc","orgName":"Acme"}"#);
        assert!(f.open(&tok, "https://vpp.example.com/mdm/v2/", 5).is_ok());
        assert!(f.open("not a token", "https://vpp.example.com", 5).is_err());
        assert!(f.open(&tok, "ftp://nope", 5).is_err());
    }
}
