//! Apple's documentation against the client: every example Apple prints, every documented key and every documented error.
//!
//! The fixtures are in `tests/fixtures/apple-docs/`; its README says which are verbatim from Apple's pages (the
//! authentication examples) and which are written from the documented key tables (Apple prints no payload examples for the device
//! and profile calls).

mod common;

use std::collections::BTreeSet;

use common::*;
use fc_dep::oauth1::{self, Credentials};
use fc_dep::{AccountDetail, DepConfig, DepError, DeviceDetails, DevicePage, Profile, ProfileResult, ServerToken};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};

fn text(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/apple-docs/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn fixture(name: &str) -> Value {
    serde_json::from_str(&text(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

// ---------------------------------------------------------------------------------------------------------------
// The two authentication examples Apple prints
// ---------------------------------------------------------------------------------------------------------------

/// `name="value"` pairs of the example `Authorization` header (Apple spreads it over several lines).
fn doc_header_params() -> Vec<(String, String)> {
    let req = text("session_request.txt");
    let start = req.find("OAuth ").unwrap() + "OAuth ".len();
    let header: String = req[start..].lines().take_while(|l| !l.trim().is_empty()).collect::<Vec<_>>().join(" ");
    header
        .split(',')
        .map(|p| {
            let (k, v) = p.trim().split_once('=').unwrap();
            (k.to_owned(), v.trim_matches('"').to_owned())
        })
        .collect()
}

#[test]
fn the_sign_in_header_has_exactly_the_shape_of_apples_example() {
    let doc = doc_header_params();
    let doc_names: Vec<_> = doc.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(doc_names.first(), Some(&"realm"));

    let value = |k: &str| doc.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()).unwrap();
    // Our header for the example's own key, token, timestamp and nonce. The signature cannot be compared: it depends on two
    // secrets Apple does not print.
    let creds = Credentials { consumer_key: &value("oauth_consumer_key"), consumer_secret: "any", token: &value("oauth_token"), token_secret: "any" };
    let url = reqwest::Url::parse("https://mdmenrollment.apple.com/session").unwrap();
    let ours = oauth1::authorization_header(&creds, "GET", &url, &value("oauth_nonce"), value("oauth_timestamp").parse().unwrap());
    let rest = ours.strip_prefix("OAuth ").unwrap();
    let mine: Vec<(String, String)> = rest
        .split(", ")
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap();
            (k.to_owned(), v.trim_matches('"').to_owned())
        })
        .collect();

    let theirs: BTreeSet<_> = doc_names.iter().copied().collect();
    let ours: BTreeSet<_> = mine.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(theirs, ours, "same parameters, realm included");
    for k in ["realm", "oauth_consumer_key", "oauth_token", "oauth_signature_method", "oauth_timestamp", "oauth_nonce", "oauth_version"] {
        let m = mine.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()).unwrap();
        assert_eq!(m, value(k), "{k}");
    }
    // A signature in the same form: base64 of a 20 byte HMAC-SHA1, so it ends in a percent-encoded `=`.
    let sig = &mine.iter().find(|(n, _)| n == "oauth_signature").unwrap().1;
    assert!(sig.ends_with("%3D") && value("oauth_signature").ends_with("%3D"));
}

#[tokio::test]
async fn the_session_answer_in_apples_example_is_accepted() {
    let answer = text("session_response.txt");
    let body = answer.split_once("\n\n").unwrap().1.trim().to_owned();
    let token = serde_json::from_str::<Value>(&body).unwrap()["auth_session_token"].as_str().unwrap().to_owned();
    assert_eq!(token, "87a235815b8d6661ac73329f75815b8d6661ac73329f815");

    let m = mock().await;
    m.with(|i| i.session_body = Some((token.clone(), body)));
    client(&m).account_detail().await.unwrap();
    assert_eq!(m.api_requests()[0].headers["x-adm-auth-session"], token, "the token from Apple's example answer is the one sent on the next call");
}

#[test]
fn apples_decrypted_token_example_is_read() {
    let t = ServerToken::parse(text("server_token_decrypted.txt").as_bytes()).unwrap();
    assert_eq!(t.access_secret, "AS_8c3313de9a3462014c6c96f39dd7c3d4342b8cea");
    assert!(t.is_expired(time::OffsetDateTime::now_utc()), "the example's expiry is in 2015");
}

// ---------------------------------------------------------------------------------------------------------------
// Responses: every documented key is modeled, nothing is lost
// ---------------------------------------------------------------------------------------------------------------

/// Reads the fixture, requires that nothing fell into `extra` or was degraded, and that writing it back gives the same JSON.
fn reads_completely<T: DeserializeOwned + Serialize>(name: &str, extra_of: impl Fn(&T) -> &serde_json::Map<String, Value>) -> T {
    let want = fixture(name);
    let v: T = serde_json::from_value(want.clone()).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert!(extra_of(&v).is_empty(), "{name}: keys the types do not model: {:?}", extra_of(&v).keys().collect::<Vec<_>>());
    assert_eq!(serde_json::to_value(&v).unwrap(), want, "{name}: written back differently");
    v
}

#[test]
fn documented_device_pages_are_read_whole() {
    let fetch: DevicePage = reads_completely("fetch_response.json", |p: &DevicePage| &p.extra);
    assert_eq!(fetch.devices.len(), 2);
    assert!(fetch.devices.iter().all(|d| d.extra.is_empty() && d.degraded_fields.is_empty()));
    assert_eq!((fetch.skipped_records, fetch.degraded_records), (0, 0));
    assert!(fetch.fetched_until.is_some() && !fetch.more_to_follow);
    let d = &fetch.devices[0];
    assert_eq!(d.imei, ["350000000000001", "350000000000002"]);
    assert_eq!(d.is_replacement_device, Some(true));
    assert!(d.mdm_migration_deadline.is_some() && d.profile_push_time.is_some());

    let sync: DevicePage = reads_completely("sync_response.json", |p: &DevicePage| &p.extra);
    assert!(sync.more_to_follow);
    assert!(sync.devices.iter().all(|d| d.extra.is_empty() && d.op_type.is_some() && d.op_date.is_some()));
    assert_eq!(sync.devices[2].released_by_replacement, Some(true));

    let details: DeviceDetails = reads_completely("device_details_response.json", |p: &DeviceDetails| &p.extra);
    assert_eq!(details.devices["NOT-MINE-0000"].response_status.as_deref(), Some("NOT_ACCESSIBLE"));
}

#[test]
fn documented_profile_and_account_answers_are_read_whole() {
    let p: Profile = reads_completely("get_profile_response.json", |p: &Profile| &p.extra);
    assert!(p.degraded_fields.is_empty() && p.is_mdm_removable == Some(false) && p.is_return_to_service == Some(false));
    for name in ["define_profile_response.json", "assign_response.json", "assign_response_throttled.json", "clear_response.json"] {
        reads_completely::<ProfileResult>(name, |p| &p.extra);
    }
    let throttled: ProfileResult = serde_json::from_value(fixture("assign_response_throttled.json")).unwrap();
    assert_eq!(throttled.throttled(), ["C02ZZ0000003"]);
    assert_eq!(throttled.retry_after_seconds, Some(30));
    let a: AccountDetail = reads_completely("account_detail_response.json", |p: &AccountDetail| &p.extra);
    assert_eq!(a.urls.len(), 4);
    assert_eq!(a.urls[1].limit.as_ref().unwrap().maximum, Some(1000));
    assert!(a.urls.iter().all(|u| u.extra.is_empty()));
}

// ---------------------------------------------------------------------------------------------------------------
// Requests: built exactly as documented
// ---------------------------------------------------------------------------------------------------------------

fn all_documented_profile() -> Profile {
    Profile {
        profile_name: Some("Fleet enrollment".into()),
        url: Some("https://mdm.example.com/enroll".into()),
        allow_pairing: Some(false),
        is_supervised: Some(true),
        is_multi_user: Some(false),
        is_mandatory: Some(true),
        await_device_configured: Some(true),
        is_mdm_removable: Some(false),
        is_return_to_service: Some(false),
        do_not_use_profile_from_backup: Some(true),
        support_phone_number: Some("+1 555 0100".into()),
        support_email_address: Some("it@example.com".into()),
        org_magic: Some("org-1".into()),
        anchor_certs: vec!["QUJD".into()],
        supervising_host_certs: vec!["REVG".into()],
        skip_setup_items: vec!["Siri".into(), "Privacy".into(), "Passcode".into()],
        department: Some("IT".into()),
        language: Some("en".into()),
        region: Some("US".into()),
        auto_advance_setup: Some(false),
        configuration_web_url: Some("https://mdm.example.com/auth".into()),
        devices: vec!["C02ZZ0000001".into()],
        ..Profile::default()
    }
}

#[tokio::test]
async fn every_call_is_the_documented_method_path_and_body() {
    let m = mock().await;
    let c = client(&m);
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    let uuid = "1ECE2D2C-0F94-4B7A-9E5B-0C6A5D0E1111";
    let cursor = "MTpuaW5ldHktZml2ZQ";

    // Replies do not matter here (the cursors are not the mock's); what Apple would have received does.
    let _ = c.account_detail().await;
    let _ = c.fetch_devices(None, Some(100)).await;
    let _ = c.fetch_devices(Some(cursor), Some(1000)).await;
    let _ = c.sync_devices(cursor, Some(1000)).await;
    let _ = c.device_details(&s(&["C02ZZ0000001", "NOT-MINE-0000"])).await;
    let _ = c.define_profile(&all_documented_profile()).await;
    let _ = c.assign_profile(uuid, &s(&["C02ZZ0000001", "C02ZZ0000003"])).await;
    let _ = c.remove_profile(&s(&["C02ZZ0000001", "C02ZZ0000003"])).await;
    let _ = c.get_profile(uuid).await;

    let api = m.api_requests();
    let got: Vec<(&str, &str, Option<Value>)> = api.iter().map(|r| (r.method.as_str(), r.path.as_str(), serde_json::from_str(&r.body).ok())).collect();
    let want: Vec<(&str, &str, Option<Value>)> = vec![
        ("GET", "/account", None),
        ("POST", "/server/devices", Some(fixture("fetch_request_first.json"))),
        ("POST", "/server/devices", Some(fixture("fetch_request_next.json"))),
        ("POST", "/devices/sync", Some(fixture("sync_request.json"))),
        ("POST", "/devices", Some(fixture("device_details_request.json"))),
        ("POST", "/profile", Some(fixture("define_profile_request.json"))),
        ("POST", "/profile/devices", Some(fixture("assign_request.json"))),
        ("DELETE", "/profile/devices", Some(fixture("clear_request.json"))),
        ("GET", "/profile", None),
    ];
    assert_eq!(got, want);
    assert_eq!(api[8].query, format!("profile_uuid={uuid}"));

    // Headers: the session on every call, the protocol version on every call, a User-Agent (Apple answers
    // USER_AGENT_MISSING without one), and a JSON body type exactly when there is a body.
    for r in &api {
        assert!(r.headers["x-adm-auth-session"].starts_with("sess-"), "{} {}", r.method, r.path);
        assert_eq!(r.headers["x-server-protocol-version"], "10");
        assert!(r.headers["user-agent"].starts_with("fleetcore-dep/"));
        assert_eq!(r.headers.get("content-type").map(String::as_str), (!r.body.is_empty()).then_some(JSON_TYPE), "{} {}", r.method, r.path);
    }
    let session = &m.requests()[0];
    assert_eq!((session.method.as_str(), session.path.as_str()), ("GET", "/session"));
    assert_eq!(session.headers["x-server-protocol-version"], "10");
    assert!(session.headers["authorization"].starts_with("OAuth realm=\"ADM\", "));
}

#[tokio::test]
async fn the_protocol_version_is_what_the_config_says() {
    let m = mock().await;
    let c = client_with(&m, |cfg| cfg.protocol_version = "8".into());
    // The mock insists on 10, so the sign-in is refused; the point is what was sent.
    assert_eq!(c.account_detail().await.unwrap_err(), DepError::Unauthorized);
    assert_eq!(m.requests()[0].headers["x-server-protocol-version"], "8");
    assert_eq!(DepConfig::default().protocol_version, "10", "the newest version Apple's pages describe");
}

// ---------------------------------------------------------------------------------------------------------------
// Errors: every code Apple documents
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn every_documented_error_code_comes_back_as_itself() {
    let m = mock().await;
    let c = client(&m);
    c.account_detail().await.unwrap();

    // Typed by the client because a sync loop must act on them.
    for (status, code, want) in [
        (400, "INVALID_CURSOR", DepError::InvalidCursor),
        (400, "EXHAUSTED_CURSOR", DepError::ExhaustedCursor),
        (400, "EXPIRED_CURSOR", DepError::ExpiredCursor),
    ] {
        m.force(status, code, vec![]);
        assert_eq!(c.account_detail().await.unwrap_err(), want, "{code}");
    }

    // Everything else Apple lists is an HTTP error that carries its code, however the body wraps it.
    let documented = [
        (400, "CURSOR_REQUIRED"),
        (400, "DEVICE_ID_REQUIRED"),
        (400, "PROFILE_UUID_REQUIRED"),
        (400, "NOT_FOUND"),
        (400, "USER_AGENT_INVALID"),
        (400, "USER_AGENT_MISSING"),
        (400, "CONFIG_NAME_INVALID"),
        (400, "CONFIG_NAME_REQUIRED"),
        (400, "CONFIG_URL_INVALID"),
        (400, "CONFIG_URL_REQUIRED"),
        (400, "DEPARTMENT_INVALID"),
        (400, "FLAGS_INVALID"),
        (400, "LOCALE_INVALID"),
        (400, "MAGIC_INVALID"),
        (400, "SUPPORT_EMAIL_INVALID"),
        (400, "SUPPORT_PHONE_INVALID"),
        (404, "DEVICE_NOT_FOUND"),
    ];
    for (status, code) in documented {
        for body in [code.to_owned(), format!("\"{code}\""), json!({"code": code}).to_string()] {
            m.force(status, &body, vec![]);
            match c.account_detail().await.unwrap_err() {
                DepError::Http { status: s, code: Some(got), .. } => assert_eq!((s, got.as_str()), (status, code), "{body}"),
                e => panic!("{body}: {e:?}"),
            }
        }
    }
    // The 404 of the assign page ("the profile with the specified UUID could not be found") has no code to extract.
    m.force(404, "", vec![]);
    assert!(matches!(c.account_detail().await.unwrap_err(), DepError::Http { status: 404, code: None, .. }));
    // 401: the session token expired. Apple's page says only that.
    assert_eq!(m.sessions(), 1, "none of these asked for a new sign-in");
}
