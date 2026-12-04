//! Rate limits, transient failures, the assign method, malformed records and clock skew, against the mock.
//!
//! Waits are driven by `ManualClock` (see `common`): sleeping advances a virtual clock at once and is recorded, so each test
//! checks the exact waits the client chose and spends none of them. The unit tests in `src/client.rs` and `src/retry.rs`
//! do the same on tokio's paused clock.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use fc_dep::sync::Step;
use fc_dep::{sync_step, AssignMethod, DepClient, DepConfig, DepError, DeviceResult, Phase, Profile, RateLimit, RetryPolicy, SyncPosition};
use serde_json::json;

const SECS: fn(u64) -> Duration = Duration::from_secs;

/// Captures what the client logs (warn level and above by default) for as long as the guard lives.
struct Logs(Arc<Mutex<Vec<u8>>>);
struct Sink(Arc<Mutex<Vec<u8>>>);
impl Write for Sink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl Logs {
    fn capture() -> (Logs, tracing::subscriber::DefaultGuard) {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let b = buf.clone();
        let sub = tracing_subscriber::fmt().with_writer(move || Sink(b.clone())).with_ansi(false).without_time().finish();
        (Logs(buf), tracing::subscriber::set_default(sub))
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 429, 5xx, timeouts
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_429_with_retry_after_seconds_waits_exactly_that() {
    let m = mock().await;
    let clock = ManualClock::new();
    let c = retrying_client(&m, &clock, |_| {});
    m.force(429, "", vec![("Retry-After", "7")]);
    assert_eq!(c.account_detail().await.unwrap().server_name.as_deref(), Some("Fleet"));
    assert_eq!(clock.sleeps(), [SECS(7)]);
    assert_eq!(m.api_requests().len(), 2);
}

#[tokio::test]
async fn a_429_with_a_retry_after_date_waits_until_then() {
    let m = mock().await;
    let clock = ManualClock::new();
    let c = retrying_client(&m, &clock, |_| {});
    // Nine and a half seconds from now, in the whole seconds an HTTP date has.
    let date = httpdate::fmt_http_date(clock.unix_now_for_tests() + Duration::from_millis(9500));
    m.force(429, "", vec![("Retry-After", date.as_str())]);
    c.account_detail().await.unwrap();
    let waits = clock.sleeps();
    assert_eq!(waits.len(), 1);
    assert!(waits[0] >= SECS(8) && waits[0] <= SECS(10), "{waits:?}");
    // A date already past means no wait at all.
    m.force(429, "", vec![("Retry-After", "Wed, 21 Oct 2015 07:28:00 GMT")]);
    c.account_detail().await.unwrap();
    assert_eq!(clock.sleeps()[1], Duration::ZERO);
}

#[tokio::test]
async fn a_429_without_retry_after_backs_off_exponentially() {
    let m = mock().await;
    let clock = ManualClock::new();
    let c = retrying_client(&m, &clock, |_| {});
    for _ in 0..3 {
        m.force(429, "", vec![]);
    }
    c.account_detail().await.unwrap();
    assert_eq!(clock.sleeps(), [SECS(1), SECS(2), SECS(4)], "jitter 1.0: the full backoff each time");
    clock.set_jitter(0.0);
    m.force(429, "", vec![]);
    c.account_detail().await.unwrap();
    assert_eq!(clock.sleeps()[3], Duration::from_millis(500), "a 429 with no hint never comes straight back");
}

#[tokio::test]
async fn a_503_then_success() {
    let m = mock().await;
    let clock = ManualClock::new();
    let c = retrying_client(&m, &clock, |_| {});
    m.force(503, "busy", vec![]);
    c.account_detail().await.unwrap();
    assert_eq!(clock.sleeps(), [SECS(1)]);
    // A 503 that says how long is believed.
    m.force(503, "busy", vec![("Retry-After", "3")]);
    c.account_detail().await.unwrap();
    assert_eq!(clock.sleeps(), [SECS(1), SECS(3)]);
    assert_eq!(m.api_requests().len(), 4);
}

#[tokio::test]
async fn a_timeout_then_success() {
    let m = mock().await;
    let clock = ManualClock::new();
    let c = retrying_client(&m, &clock, |cfg| cfg.request_timeout = Duration::from_millis(150));
    // Held back for ten times the client's patience; the retry is not held.
    m.force_after(200, "{}", vec![], Duration::from_millis(1500));
    assert_eq!(c.account_detail().await.unwrap().server_name.as_deref(), Some("Fleet"));
    assert_eq!(clock.sleeps(), [SECS(1)]);
    assert_eq!(m.api_requests().len(), 2);
}

#[tokio::test]
async fn a_connection_error_is_retried_and_reported_with_the_wait() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = l.local_addr().unwrap();
    drop(l);
    let clock = ManualClock::new();
    let c = DepClient::new(DepConfig { base_url: format!("http://{dead}"), clock: clock.clone(), rate_limit: RateLimit::unlimited(), ..DepConfig::default() }, token_with(AS)).unwrap();
    let e = c.account_detail().await.unwrap_err();
    match &e {
        DepError::RetriesExhausted { last, attempts: 5, waited } => {
            assert!(matches!(**last, DepError::Network(_)));
            assert_eq!(*waited, SECS(1 + 2 + 4 + 8));
        }
        e => panic!("{e:?}"),
    }
    assert_eq!(clock.sleeps(), [SECS(1), SECS(2), SECS(4), SECS(8)]);
    assert!(e.is_transient() && !e.needs_operator());
    assert!(!e.to_string().contains(&dead.to_string()), "no URL in {e}");
    assert_error_is_clean(&e);
}

#[tokio::test]
async fn exhaustion_returns_the_last_error_and_the_time_waited() {
    let m = mock().await;
    let clock = ManualClock::new();
    let c = retrying_client(&m, &clock, |cfg| cfg.retry.max_attempts = 3);
    for _ in 0..5 {
        m.force(503, "still busy", vec![]);
    }
    let e = c.account_detail().await.unwrap_err();
    assert_eq!(e.waited(), Some(SECS(3)));
    match &e {
        DepError::RetriesExhausted { last, attempts: 3, .. } => assert!(matches!(&**last, DepError::Server { status: 503, body } if body == "still busy")),
        e => panic!("{e:?}"),
    }
    assert_eq!(m.api_requests().len(), 3);
    assert_error_is_clean(&e);
}

#[tokio::test]
async fn the_deadline_stops_the_call_before_it_waits_past_it() {
    let m = mock().await;
    let clock = ManualClock::new();
    let c = retrying_client(&m, &clock, |cfg| cfg.retry = RetryPolicy { max_attempts: 50, deadline: SECS(20), ..RetryPolicy::default() });
    for _ in 0..20 {
        m.force(429, "", vec![]);
    }
    let e = c.account_detail().await.unwrap_err();
    // Waits of 1, 2, 4 and 8 seconds end at 15; the next, 16, would end at 31.
    assert_eq!(clock.sleeps(), [SECS(1), SECS(2), SECS(4), SECS(8)]);
    assert!(matches!(&e, DepError::DeadlineExceeded { attempts: 5, waited, last } if *waited == SECS(15) && matches!(**last, DepError::RateLimited { .. })), "{e:?}");
    assert!(e.is_transient());

    // A Retry-After that cannot fit is not waited for at all.
    let m = mock().await;
    let clock = ManualClock::new();
    let c = retrying_client(&m, &clock, |_| {});
    m.force(429, "", vec![("Retry-After", "3600")]);
    let e = c.account_detail().await.unwrap_err();
    assert!(matches!(e, DepError::DeadlineExceeded { attempts: 1, .. }), "{e:?}");
    assert!(clock.sleeps().is_empty());
}

#[tokio::test]
async fn errors_a_retry_cannot_fix_are_not_retried() {
    let m = mock().await;
    let clock = ManualClock::new();
    let c = retrying_client(&m, &clock, |_| {});
    for (status, body, want) in [(400, "INVALID_CURSOR", DepError::InvalidCursor), (403, "T_C_NOT_SIGNED", DepError::TermsNotSigned), (403, "ACCESS_DENIED", DepError::AccessDenied)] {
        m.force(status, body, vec![]);
        assert_eq!(c.account_detail().await.unwrap_err(), want);
    }
    assert!(clock.sleeps().is_empty());
}

#[tokio::test]
async fn dropping_a_call_stops_it_for_good() {
    let m = mock().await;
    let clock = ManualClock::new();
    let c = retrying_client(&m, &clock, |_| {});
    c.account_detail().await.unwrap();
    m.with(|i| i.delay = Duration::from_millis(400));
    let before = m.api_requests().len();
    assert!(tokio::time::timeout(Duration::from_millis(100), c.account_detail()).await.is_err());
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(m.api_requests().len(), before + 1, "the abandoned call sent nothing more");
    assert!(clock.sleeps().is_empty());
}

// ---------------------------------------------------------------------------------------------------------------
// define_profile creates a new profile every time
// ---------------------------------------------------------------------------------------------------------------

fn profile() -> Profile {
    Profile::new("P", "https://mdm.example.com/enroll")
}

#[tokio::test]
async fn define_profile_is_not_repeated_when_the_outcome_is_unknown() {
    let m = mock().await;
    let clock = ManualClock::new();
    let c = retrying_client(&m, &clock, |cfg| cfg.request_timeout = Duration::from_millis(150));
    c.account_detail().await.unwrap();

    // The request is sent and Apple is slow: it may have been applied.
    m.force_after(200, "{\"profile_uuid\":\"LATE\"}", vec![], Duration::from_millis(900));
    let e = c.define_profile(&profile()).await.unwrap_err();
    assert_eq!(e, DepError::OutcomeUnknown { cause: Box::new(DepError::Timeout) });
    assert!(e.is_outcome_unknown() && !e.is_transient());
    // A 5xx says nothing about whether the profile was made either.
    m.force(503, "busy", vec![]);
    let e = c.define_profile(&profile()).await.unwrap_err();
    assert!(matches!(e, DepError::OutcomeUnknown { ref cause } if matches!(**cause, DepError::Server { status: 503, .. })), "{e:?}");

    let posts = m.api_requests().into_iter().filter(|r| r.path == "/profile").count();
    assert_eq!(posts, 2, "one request per call, never a second");
    assert!(clock.sleeps().is_empty(), "and no waiting for a retry");
    assert_error_is_clean(&e);
}

#[tokio::test]
async fn define_profile_is_repeated_when_apple_refused_before_acting() {
    let m = mock().await;
    let clock = ManualClock::new();
    let c = retrying_client(&m, &clock, |_| {});
    m.force(429, "", vec![("Retry-After", "2")]);
    let r = c.define_profile(&profile()).await.unwrap();
    assert_eq!(r.profile_uuid.as_deref(), Some("PROFILE-1"));
    assert_eq!(clock.sleeps(), [SECS(2)]);
    assert_eq!(m.with(|i| i.profiles.len()), 1, "exactly one profile exists");

    // Not connecting is just as safe.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = l.local_addr().unwrap();
    drop(l);
    let clock = ManualClock::new();
    let c = DepClient::new(DepConfig { base_url: format!("http://{dead}"), clock: clock.clone(), rate_limit: RateLimit::unlimited(), ..DepConfig::default() }, token_with(AS)).unwrap();
    assert!(matches!(c.define_profile(&profile()).await.unwrap_err(), DepError::RetriesExhausted { attempts: 5, .. }));
}

// ---------------------------------------------------------------------------------------------------------------
// The rate limiter
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn calls_are_spaced_by_the_token_bucket() {
    let m = mock().await;
    let clock = ManualClock::new();
    let c = retrying_client(&m, &clock, |cfg| cfg.rate_limit = RateLimit { burst: 2, interval: SECS(1) });
    for _ in 0..4 {
        c.account_detail().await.unwrap();
    }
    // Five requests (the sign-in is one): two at once, then one second apart.
    assert_eq!(m.requests().len(), 5);
    assert_eq!(clock.sleeps(), [SECS(1), SECS(1), SECS(1)]);
}

// ---------------------------------------------------------------------------------------------------------------
// Assigning: POST as documented, PUT when Apple refuses it
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn assign_uses_the_documented_post_by_default() {
    let m = mock().await;
    let c = client(&m);
    c.assign_profile("U", &serials(1)).await.unwrap();
    assert_eq!(m.api_requests().iter().map(|r| r.method.as_str()).collect::<Vec<_>>(), ["POST"]);
    assert_eq!(c.assign_method_in_use(), reqwest::Method::POST);
}

#[tokio::test]
async fn a_405_falls_back_to_put_once_and_remembers_it() {
    let (logs, _guard) = Logs::capture();
    let m = mock().await;
    m.with(|i| i.assign_methods = vec!["PUT"]);
    let c = client(&m);
    let r = c.assign_profile("U", &serials(2)).await.unwrap();
    assert_eq!(r.devices["S0"], DeviceResult::Success);
    let methods = |m: &Mock| m.api_requests().iter().map(|r| r.method.clone()).collect::<Vec<_>>();
    assert_eq!(methods(&m), ["POST", "PUT"]);
    assert_eq!(c.assign_method_in_use(), reqwest::Method::PUT);

    // The second call goes straight to PUT, and a clone shares the memory.
    c.clone().assign_profile("U", &serials(1)).await.unwrap();
    assert_eq!(methods(&m), ["POST", "PUT", "PUT"]);

    let text = logs.text();
    let warned: Vec<_> = text.lines().filter(|l| l.contains("WARN") && l.contains("405")).collect();
    assert_eq!(warned.len(), 1, "logged once, at warn level: {text}");
    assert_no_secrets(&text);
}

#[tokio::test]
async fn the_fallback_works_the_other_way_too() {
    let m = mock().await;
    let c = client_with(&m, |cfg| cfg.assign_method = AssignMethod::Put);
    // Pinned to PUT: the answer is the answer.
    m.with(|i| i.assign_methods = vec!["POST"]);
    let e = c.assign_profile("U", &serials(1)).await.unwrap_err();
    assert!(matches!(e, DepError::Http { status: 405, .. }), "{e:?}");
    assert_eq!(m.api_requests().len(), 1, "a pinned method is never swapped");

    let m = mock().await;
    m.with(|i| i.assign_methods = vec!["PUT"]);
    let c = client_with(&m, |cfg| cfg.assign_method = AssignMethod::Post);
    assert!(matches!(c.assign_profile("U", &serials(1)).await.unwrap_err(), DepError::Http { status: 405, .. }));
    assert_eq!(m.api_requests().len(), 1);
}

#[tokio::test]
async fn a_404_is_a_missing_profile_not_a_wrong_method() {
    let m = mock().await;
    let c = client(&m);
    c.account_detail().await.unwrap();
    m.force(404, "", vec![]);
    let e = c.assign_profile("GONE", &serials(1)).await.unwrap_err();
    assert!(matches!(e, DepError::Http { status: 404, .. }), "{e:?}");
    assert_eq!(m.api_requests().len(), 2, "no second attempt with the other method");
    assert_eq!(c.assign_method_in_use(), reqwest::Method::POST);
}

#[tokio::test]
async fn a_405_on_both_methods_is_reported_and_nothing_is_remembered() {
    let m = mock().await;
    m.with(|i| i.assign_methods = vec![]);
    let c = client(&m);
    let e = c.assign_profile("U", &serials(1)).await.unwrap_err();
    assert!(matches!(e, DepError::Http { status: 405, .. }), "{e:?}");
    assert_eq!(m.api_requests().len(), 2);
    assert_eq!(c.assign_method_in_use(), reqwest::Method::POST);
}

#[tokio::test]
async fn throttled_devices_are_assigned_again_after_the_wait_apple_names() {
    let (logs, _guard) = Logs::capture();
    let m = mock().await;
    m.with(|i| {
        i.throttle.insert("S1".into(), 2);
        i.retry_after_seconds = Some(30);
    });
    let clock = ManualClock::new();
    let c = retrying_client(&m, &clock, |_| {});
    let r = c.assign_profile("U", &serials(3)).await.unwrap();
    assert!(r.devices.values().all(|d| *d == DeviceResult::Success), "{:?}", r.devices);
    assert_eq!(r.devices.len(), 3);
    assert_eq!(clock.sleeps(), [SECS(30), SECS(30)]);
    let bodies: Vec<_> = m.api_requests().iter().map(|r| serde_json::from_str::<serde_json::Value>(&r.body).unwrap()["devices"].clone()).collect();
    assert_eq!(bodies, [json!(["S0", "S1", "S2"]), json!(["S1"]), json!(["S1"])], "only the throttled serial is sent again");
    assert!(logs.text().contains("throttled"));

    // When the rounds run out the serial stays THROTTLED in the answer; it is not an error.
    let m = mock().await;
    m.with(|i| {
        i.throttle.insert("S1".into(), 99);
        i.retry_after_seconds = Some(5);
    });
    let clock = ManualClock::new();
    let c = retrying_client(&m, &clock, |cfg| cfg.retry.max_attempts = 3);
    let r = c.assign_profile("U", &serials(2)).await.unwrap();
    assert_eq!(r.devices["S0"], DeviceResult::Success);
    assert_eq!(r.devices["S1"], DeviceResult::Throttled);
    assert_eq!(r.throttled(), ["S1"]);
    assert_eq!(r.retry_after_seconds, Some(5));
    assert_eq!(m.api_requests().len(), 3);
}

// ---------------------------------------------------------------------------------------------------------------
// One bad record never stalls a sync
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_page_with_good_and_bad_records_is_delivered_with_counts() {
    let (logs, _guard) = Logs::capture();
    let m = mock().await;
    m.push_raw(json!({"serial_number": "BADDATE", "model": "Mac", "device_assigned_date": "yesterday-ish", "profile_assign_time": "2026-02-01T00:00:00Z"}));
    m.push_raw(json!({"serial_number": "BADTYPE", "model": ["Mac"], "color": "RED", "profile_push_time": 12345}));
    m.push_raw(json!({"model": "no serial at all"}));
    m.push_raw(json!("not even an object"));
    m.push_raw(json!({"serial_number": "FRACTION", "device_assigned_date": "2026-02-01T10:00:00.123456+02:00", "profile_assign_time": "20260201T080000Z"}));
    let c = client(&m);

    let mut pos = SyncPosition::resume(None);
    let mut devices = vec![];
    let (mut skipped, mut degraded) = (0, 0);
    for _ in 0..5 {
        let Step::Page(p) = sync_step(&c, &pos, Some(100)).await.unwrap() else { panic!("a restart") };
        skipped += p.skipped_records;
        degraded += p.degraded_records;
        devices.extend(p.devices);
        pos = p.next;
        if !p.continue_now {
            break;
        }
    }
    assert_eq!(pos.phase, Phase::Sync);
    let serials: Vec<_> = devices.iter().map(|d| d.serial_number.as_str()).collect();
    assert_eq!(&serials[..5], ["D0", "D1", "D2", "D3", "D4"]);
    assert!(serials.contains(&"BADDATE") && serials.contains(&"BADTYPE") && serials.contains(&"FRACTION"));
    assert_eq!((skipped, degraded), (2, 2), "two records skipped, two kept with a bad field");

    let by = |s: &str| devices.iter().find(|d| d.serial_number == s).unwrap();
    let bad_date = by("BADDATE");
    assert_eq!(bad_date.device_assigned_date, None);
    assert_eq!(bad_date.extra["device_assigned_date"], json!("yesterday-ish"), "the raw text is kept");
    assert_eq!(bad_date.degraded_fields, ["device_assigned_date"]);
    assert!(bad_date.profile_assign_time.is_some() && bad_date.model.as_deref() == Some("Mac"));
    let bad_type = by("BADTYPE");
    assert_eq!((bad_type.model.clone(), bad_type.color.as_deref()), (None, Some("RED")));
    assert_eq!(bad_type.degraded_fields, ["model", "profile_push_time"]);
    let f = by("FRACTION");
    assert!(f.degraded_fields.is_empty());
    assert_eq!(f.device_assigned_date.unwrap().unix_timestamp(), 1_769_932_800, "10:00:00.123456+02:00 is 08:00 UTC");
    assert_eq!(f.device_assigned_date.unwrap().microsecond(), 123_456);
    assert_eq!(f.profile_assign_time.unwrap().unix_timestamp(), 1_769_932_800, "the basic format reads the same");

    // The log names the serial and the field and nothing of the values.
    let text = logs.text();
    let line = text.lines().find(|l| l.contains("BADDATE")).unwrap_or_else(|| panic!("{text}"));
    assert!(line.contains("WARN") && line.contains("device_assigned_date"), "{line}");
    assert!(!text.contains("yesterday-ish") && !text.contains("12345"), "values must not be logged: {text}");
    assert!(text.lines().any(|l| l.contains("BADTYPE") && l.contains("profile_push_time")));
    assert!(text.lines().any(|l| l.contains("skipped_records=2")));
    assert_no_secrets(&text);
}

// ---------------------------------------------------------------------------------------------------------------
// Clock skew
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_sign_in_refused_for_a_wrong_clock_is_repeated_with_apples_time() {
    let (logs, _guard) = Logs::capture();
    let m = mock().await;
    // This host believes it is an hour ahead.
    let c = client_with(&m, |cfg| cfg.clock_offset_secs = 3600);
    assert_eq!(c.account_detail().await.unwrap().server_name.as_deref(), Some("Fleet"));
    assert_eq!(m.with(|i| i.sig_failures), 1, "the first sign-in was refused for its timestamp");
    assert_eq!(m.sessions(), 1);
    assert!(c.clock_offset_secs().abs() <= 2, "corrected to Apple's clock: {}", c.clock_offset_secs());
    assert!(logs.text().lines().any(|l| l.contains("WARN") && l.contains("clock")), "{}", logs.text());
    // Remembered: the next sign-in is right the first time.
    m.expire_sessions();
    c.account_detail().await.unwrap();
    assert_eq!(m.with(|i| i.sig_failures), 1);
    assert_eq!(m.sessions(), 2);
}

#[tokio::test]
async fn a_refusal_that_is_not_about_the_clock_is_not_repeated() {
    let m = mock().await;
    let c = DepClient::new(DepConfig { base_url: m.url(), retry: RetryPolicy::none(), ..DepConfig::default() }, token_with("wrong")).unwrap();
    assert_eq!(c.account_detail().await.unwrap_err(), DepError::Unauthorized);
    assert_eq!(m.with(|i| i.sig_failures), 1, "one sign-in, no second guess");
    assert_eq!(c.clock_offset_secs(), 0);
}
