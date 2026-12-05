//! The client against a mock Apple (axum on 127.0.0.1) that verifies OAuth signatures for real.

mod common;

use std::time::Duration;

use common::*;
use fc_dep::sync::{RestartReason, Step};
use fc_dep::{sync_step, DepClient, DepConfig, DepError, Device, OpType, Phase, Profile, SyncPosition};
use serde_json::{json, Value};

// ---------------------------------------------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_session_is_signed_for_real_and_reused() {
    let m = mock().await;
    let c = client(&m);
    let a = c.account_detail().await.unwrap();
    assert_eq!(a.server_name.as_deref(), Some("Fleet"));
    assert_eq!(a.org_version.as_deref(), Some("v2"));
    assert_eq!(a.extra["added_by_apple"], json!(true), "unknown fields are kept");
    c.account_detail().await.unwrap();

    assert_eq!(m.sessions(), 1, "one sign-in serves both calls");
    assert_eq!(m.with(|i| i.sig_failures), 0);
    let reqs = m.requests();
    assert_eq!(reqs[0].path, "/session");
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(reqs[0].headers["x-server-protocol-version"], PROTOCOL);
    let api = m.api_requests();
    assert_eq!(api.len(), 2);
    for r in &api {
        assert_eq!(r.headers["x-adm-auth-session"], "sess-1");
        assert_eq!(r.headers["x-server-protocol-version"], PROTOCOL);
        assert_eq!(r.headers["accept"], JSON_TYPE);
        assert!(r.headers["user-agent"].starts_with("fleetcore-dep/"));
        assert!(!r.headers.contains_key("authorization"), "OAuth is for /session only");
    }
    // The secrets never go on the wire; only the key, the token and the signature do.
    for r in &reqs {
        let all = format!("{} {:?} {}", r.path, r.headers, r.body);
        assert!(!all.contains(CS) && !all.contains(AS) && !all.contains("AS-secret"));
    }
}

#[tokio::test]
async fn a_wrong_secret_is_unauthorized_and_leaks_nothing() {
    let m = mock().await;
    let c = DepClient::new(DepConfig { base_url: m.url(), retry: fc_dep::RetryPolicy::none(), ..DepConfig::default() }, token_with("not-the-secret")).unwrap();
    let e = c.account_detail().await.unwrap_err();
    assert_eq!(e, DepError::Unauthorized);
    assert_eq!(m.with(|i| i.sig_failures), 1);
    assert!(m.api_requests().is_empty(), "no API call without a session");
    assert_error_is_clean(&e);
    assert_no_secrets(&format!("{c:?} {:?}", c.token()));
    assert!(!format!("{c:?}").contains("not-the-secret"));
}

#[tokio::test]
async fn an_expired_session_signs_in_once_more_and_repeats_the_call() {
    let m = mock().await;
    let c = client(&m);
    c.account_detail().await.unwrap();
    m.expire_sessions();
    let r = c.define_profile(&Profile::new("P", "https://mdm.example/enroll")).await.unwrap();
    assert_eq!(r.profile_uuid.as_deref(), Some("PROFILE-1"));

    assert_eq!(m.sessions(), 2);
    assert_eq!(m.with(|i| i.sig_failures), 0, "the second sign-in used a fresh nonce");
    let posts: Vec<_> = m.api_requests().into_iter().filter(|r| r.path == "/profile").collect();
    assert_eq!(posts.len(), 2, "rejected once, then repeated");
    assert_eq!(posts[0].headers["x-adm-auth-session"], "sess-1");
    assert_eq!(posts[1].headers["x-adm-auth-session"], "sess-2");
    assert_eq!(posts[0].body, posts[1].body, "the body is sent again intact");
    assert!(posts[1].body.contains("\"profile_name\":\"P\""));
}

#[tokio::test]
async fn a_403_forbidden_session_is_handled_like_a_401() {
    let m = mock().await;
    m.with(|i| i.forbidden_style = true);
    let c = client(&m);
    c.account_detail().await.unwrap();
    m.expire_sessions();
    c.account_detail().await.unwrap();
    assert_eq!(m.sessions(), 2);
}

#[tokio::test]
async fn a_rejected_session_is_retried_once_and_then_reported() {
    // A session that exists but Apple will not accept: one sign-in and one repeat, then Unauthorized.
    let m = mock().await;
    let c = client(&m);
    c.account_detail().await.unwrap();
    m.with(|i| i.reject_all = Some(401));
    let e = c.account_detail().await.unwrap_err();
    assert_eq!(e, DepError::Unauthorized);
    assert_eq!(m.sessions(), 2);
    assert_eq!(m.api_requests().len(), 3);
    assert_error_is_clean(&e);

    // No session yet and Apple rejects the new one at once (token revoked after signing in): no second sign-in.
    let m = mock().await;
    m.with(|i| i.reject_all = Some(401));
    let c = client(&m);
    assert_eq!(c.account_detail().await.unwrap_err(), DepError::Unauthorized);
    assert_eq!(m.sessions(), 1);
    assert_eq!(m.api_requests().len(), 1);
}

#[tokio::test]
async fn the_newest_session_token_from_the_response_header_is_kept() {
    let m = mock().await;
    let c = client(&m);
    c.account_detail().await.unwrap();
    m.with(|i| i.rotate_next = Some("sess-rotated-1".into()));
    c.account_detail().await.unwrap();
    m.with(|i| i.rotate_next = Some("sess-rotated-2".into()));
    c.account_detail().await.unwrap();
    c.account_detail().await.unwrap();

    let api = m.api_requests();
    let used: Vec<_> = api.iter().map(|r| r.headers["x-adm-auth-session"].as_str()).collect();
    assert_eq!(used, ["sess-1", "sess-1", "sess-rotated-1", "sess-rotated-2"]);
    assert_eq!(m.sessions(), 1, "rotation never needed a new sign-in (the old tokens were invalidated)");
}

#[tokio::test]
async fn concurrent_callers_share_one_sign_in_and_stay_within_the_bound() {
    let m = mock().await;
    m.with(|i| i.delay = Duration::from_millis(60));
    let c = client_with(&m, |cfg| cfg.max_concurrent = 3);
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..12 {
        let c = c.clone();
        set.spawn(async move { c.account_detail().await });
    }
    while let Some(r) = set.join_next().await {
        r.unwrap().unwrap();
    }
    assert_eq!(m.sessions(), 1, "twelve callers, one /session");
    let peak = m.with(|i| i.peak);
    assert!(peak <= 3, "peak in flight was {peak}");
    assert!(peak >= 2, "the calls did overlap ({peak})");
    assert_eq!(m.api_requests().len(), 12);
}

// ---------------------------------------------------------------------------------------------------------------
// Fetch and sync
// ---------------------------------------------------------------------------------------------------------------

struct Run {
    devices: Vec<Device>,
    cursors: Vec<String>,
    restarts: Vec<RestartReason>,
    cleared: bool,
    calls: usize,
    last: SyncPosition,
}

/// What a caller does: loop `sync_step`, store each cursor, stop when caught up.
async fn run(c: &DepClient, stored: Option<&str>, limit: u32) -> Run {
    let mut pos = SyncPosition::resume(stored.map(str::to_owned));
    let mut out = Run { devices: vec![], cursors: vec![], restarts: vec![], cleared: false, calls: 0, last: pos.clone() };
    loop {
        out.calls += 1;
        assert!(out.calls < 40, "the loop must terminate");
        match sync_step(c, &pos, Some(limit)).await.unwrap() {
            Step::Page(p) => {
                out.devices.extend(p.devices);
                if p.cursor_changed {
                    out.cursors.push(p.cursor.clone());
                }
                pos = p.next.clone();
                if !p.continue_now {
                    break;
                }
            }
            Step::Restart(r) => {
                out.cleared |= r.clear_stored_cursor;
                out.restarts.push(r.reason);
                pos = r.next;
            }
        }
    }
    out.last = pos;
    out
}

#[tokio::test]
async fn a_full_fetch_then_syncs_walk_the_cursors() {
    let m = mock().await;
    let c = client(&m);

    // First run: no cursor. Fetch pages of 2 (3 pages), then the one sync a finished fetch asks for.
    let r1 = run(&c, None, 2).await;
    let serials1: Vec<_> = r1.devices.iter().map(|d| d.serial_number.as_str()).collect();
    assert_eq!(serials1, ["D0", "D1", "D2", "D3", "D4"]);
    assert_eq!(r1.cursors, ["c2", "c4", "c5"]);
    assert_eq!(r1.calls, 4, "three fetch pages and one sync");
    assert!(r1.restarts.is_empty());
    assert_eq!(r1.last, SyncPosition { phase: Phase::Sync, cursor: Some("c5".into()) });
    assert!(r1.devices.iter().all(|d| d.op_type.is_none()), "a fetch carries no op_type");
    assert_eq!(r1.devices[0].extra["apple_added_this_later"], json!({"x": 0}));
    assert_eq!(r1.devices[0].model.as_deref(), Some("MacBook Air"));
    assert!(r1.devices[0].device_assigned_date.is_some());

    let reqs: Vec<_> = m.api_requests().into_iter().map(|r| (r.path, r.body)).collect();
    assert_eq!(reqs[0], ("/server/devices".into(), r#"{"limit":2}"#.into()), "no cursor key on the first fetch");
    assert_eq!(reqs[1].1, r#"{"cursor":"c2","limit":2}"#);
    assert_eq!(reqs[3].0, "/devices/sync");

    // Changes arrive; a restart of the process resumes with the stored cursor. Apple says the fetch cursor is exhausted,
    // and the loop moves on to a sync from the same cursor.
    m.push_change("D1", "modified");
    m.push_change("D9", "added");
    m.push_change("D0", "deleted");
    let before = m.api_requests().len();
    let r2 = run(&c, Some("c5"), 2).await;
    let ops: Vec<_> = r2.devices.iter().map(|d| (d.serial_number.as_str(), d.op_type.clone().unwrap())).collect();
    assert_eq!(ops, [("D1", OpType::Modified), ("D9", OpType::Added), ("D0", OpType::Deleted)]);
    assert_eq!(r2.restarts, [RestartReason::Exhausted]);
    assert!(!r2.cleared);
    assert_eq!(r2.cursors, ["c7", "c8"]);
    let paths: Vec<_> = m.api_requests()[before..].iter().map(|r| r.path.clone()).collect();
    assert_eq!(paths, ["/server/devices", "/devices/sync", "/devices/sync"]);
    assert!(r2.devices[0].op_date.is_some());

    // Nothing new: one sync, an unchanged cursor, caught up.
    let r3 = run(&c, Some("c8"), 2).await;
    assert!(r3.devices.is_empty() && r3.cursors.is_empty());
}

#[tokio::test]
async fn expired_and_invalid_cursors_start_over_with_a_fetch() {
    let m = mock().await;
    let c = client(&m);
    for bad in ["expired", "garbage"] {
        let r = run(&c, Some(bad), 100).await;
        assert!(r.cleared, "{bad}: the stored cursor must be dropped");
        assert!(matches!(r.restarts[0], RestartReason::CursorRejected(DepError::ExpiredCursor | DepError::InvalidCursor)));
        let s: Vec<_> = r.devices.iter().map(|d| d.serial_number.as_str()).collect();
        assert_eq!(s, ["D0", "D1", "D2", "D3", "D4"], "{bad}: the whole list comes again");
        assert_eq!(r.last.cursor.as_deref(), Some("c5"));
    }
    // The bodies Apple's simulator quotes are understood too (`"INVALID_CURSOR"` above); a bare sync with a bad cursor.
    let e = c.sync_devices("garbage", None).await.unwrap_err();
    assert_eq!(e, DepError::InvalidCursor);
}

// ---------------------------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn each_apple_error_is_told_apart() {
    let m = mock().await;
    let c = client(&m);
    c.account_detail().await.unwrap();
    type Headers = Vec<(&'static str, &'static str)>;
    let cases: Vec<(u16, &'static str, Headers, DepError)> = vec![
        (400, "EXPIRED_CURSOR", vec![], DepError::ExpiredCursor),
        (400, "EXHAUSTED_CURSOR", vec![], DepError::ExhaustedCursor),
        (400, "INVALID_CURSOR", vec![], DepError::InvalidCursor),
        (403, "T_C_NOT_SIGNED", vec![], DepError::TermsNotSigned),
        (403, "ACCESS_DENIED", vec![], DepError::AccessDenied),
        (429, "", vec![("Retry-After", "30")], DepError::RateLimited { retry_after: Some(Duration::from_secs(30)) }),
        (429, "", vec![], DepError::RateLimited { retry_after: None }),
    ];
    for (status, body, headers, want) in cases {
        m.force(status, body, headers);
        let e = c.account_detail().await.unwrap_err();
        assert_eq!(e, want, "{status} {body}");
        assert_error_is_clean(&e);
    }
    m.force(500, "internal oops", vec![]);
    match c.account_detail().await.unwrap_err() {
        DepError::Server { status: 500, body } => assert_eq!(body, "internal oops"),
        e => panic!("{e:?}"),
    }
    m.force(404, "NOT_FOUND", vec![]);
    assert!(matches!(c.account_detail().await.unwrap_err(), DepError::Http { status: 404, code: Some(c), .. } if c == "NOT_FOUND"));
    assert_eq!(m.sessions(), 1, "terms, access and cursor errors never trigger a new sign-in");

    assert!(DepError::TermsNotSigned.needs_operator() && DepError::RateLimited { retry_after: None }.is_transient());
}

#[tokio::test]
async fn a_slow_answer_times_out() {
    let m = mock().await;
    let c = client_with(&m, |cfg| cfg.request_timeout = Duration::from_millis(150));
    c.account_detail().await.unwrap();
    m.with(|i| i.delay = Duration::from_millis(800));
    let e = c.account_detail().await.unwrap_err();
    assert_eq!(e, DepError::Timeout);
    assert!(e.is_transient());
    assert_error_is_clean(&e);
}

#[tokio::test]
async fn a_closed_port_is_a_network_error_without_the_url() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = l.local_addr().unwrap();
    drop(l);
    let c = DepClient::new(DepConfig { base_url: format!("http://{dead}"), retry: fc_dep::RetryPolicy::none(), ..DepConfig::default() }, token_with(AS)).unwrap();
    let e = c.account_detail().await.unwrap_err();
    assert!(matches!(e, DepError::Network(_)), "{e:?}");
    assert!(!e.to_string().contains(&dead.to_string()), "no URL in {e}");
    assert_error_is_clean(&e);
}

// ---------------------------------------------------------------------------------------------------------------
// Profiles and devices
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn profiles_are_defined_assigned_removed_and_read() {
    let m = mock().await;
    let c = client(&m);

    let mut p = Profile::new("Fleet enroll", "https://mdm.example/enroll/ade");
    p.is_supervised = Some(true);
    p.is_mandatory = Some(true);
    p.is_mdm_removable = Some(false);
    p.await_device_configured = Some(true);
    p.skip_setup_items = vec!["Siri".into(), "Privacy".into()];
    p.org_magic = Some("magic".into());
    p.anchor_certs = vec!["QQ==".into()];
    p.extra.insert("future_key".into(), json!({"keep": "me"}));
    let defined = c.define_profile(&p).await.unwrap();
    let uuid = defined.profile_uuid.clone().unwrap();

    let got = c.get_profile(&uuid).await.unwrap();
    assert_eq!(got.profile_name.as_deref(), Some("Fleet enroll"));
    assert_eq!(got.extra["future_key"], json!({"keep": "me"}));
    assert_eq!(got.skip_setup_items, ["Siri", "Privacy"]);
    assert_eq!(got.profile_uuid.as_deref(), Some(uuid.as_str()));

    let ss = vec!["S1".to_owned(), "BAD2".to_owned()];
    let assigned = c.assign_profile(&uuid, &ss).await.unwrap();
    assert_eq!(assigned.profile_uuid.as_deref(), Some(uuid.as_str()));
    assert_eq!(assigned.devices["S1"].as_str(), "SUCCESS");
    assert_eq!(assigned.devices["BAD2"].as_str(), "NOT_ACCESSIBLE");
    let removed = c.remove_profile(&ss).await.unwrap();
    assert_eq!(removed.devices["S1"], fc_dep::DeviceResult::Success);

    let details = c.device_details(&ss).await.unwrap();
    assert_eq!(details.devices["S1"].model.as_deref(), Some("MacBook Air"));
    assert_eq!(details.devices["BAD2"].response_status.as_deref(), Some("NOT_ACCESSIBLE"));

    // Request shapes as Apple's pages document them: methods, paths and bodies.
    let api = m.api_requests();
    let by = |method: &str, path: &str| api.iter().find(|r| r.method == method && r.path == path).unwrap().clone();
    let define = by("POST", "/profile");
    assert_eq!(define.headers["content-type"], JSON_TYPE);
    let sent: Value = serde_json::from_str(&define.body).unwrap();
    assert_eq!(sent["profile_name"], "Fleet enroll");
    assert_eq!(sent["is_mdm_removable"], false);
    assert_eq!(sent["future_key"], json!({"keep": "me"}));
    assert!(sent.get("department").is_none(), "unset keys are not sent");
    let get = by("GET", "/profile");
    assert_eq!(get.query, format!("profile_uuid={uuid}"));
    assert!(get.body.is_empty() && !get.headers.contains_key("content-type"));
    let assign = by("POST", "/profile/devices");
    assert_eq!(serde_json::from_str::<Value>(&assign.body).unwrap(), json!({"devices": ["S1", "BAD2"], "profile_uuid": uuid}));
    let remove = by("DELETE", "/profile/devices");
    assert_eq!(serde_json::from_str::<Value>(&remove.body).unwrap(), json!({"devices": ["S1", "BAD2"]}), "the call has always worked without a profile_uuid, so none is sent");
    assert_eq!(by("POST", "/devices").body, r#"{"devices":["S1","BAD2"]}"#);
    // Apple lists NOT_FOUND among the 400 errors of the get-profile call.
    let missing = c.get_profile("missing").await.unwrap_err();
    assert!(matches!(&missing, DepError::Http { status: 400, code: Some(c), .. } if c == "NOT_FOUND"), "{missing:?}");
    assert_error_is_clean(&missing);
}

#[tokio::test]
async fn bad_arguments_never_reach_the_network() {
    let m = mock().await;
    let c = client(&m);
    let too_many = serials(1001);
    let mut errs = vec![
        c.assign_profile("U", &too_many).await.unwrap_err(),
        c.assign_profile("U", &[]).await.unwrap_err(),
        c.assign_profile("", &serials(1)).await.unwrap_err(),
        c.remove_profile(&too_many).await.unwrap_err(),
        c.device_details(&[]).await.unwrap_err(),
        c.fetch_devices(None, Some(0)).await.unwrap_err(),
        c.fetch_devices(None, Some(1001)).await.unwrap_err(),
        c.sync_devices("", None).await.unwrap_err(),
        c.get_profile("").await.unwrap_err(),
        c.define_profile(&Profile::default()).await.unwrap_err(),
        c.define_profile(&Profile { profile_name: Some("x".into()), ..Profile::default() }).await.unwrap_err(),
    ];
    assert!(errs.drain(..).all(|e| matches!(e, DepError::InvalidArgument(_))));
    assert!(m.requests().is_empty());
    // 1000 is allowed.
    c.assign_profile("U", &serials(1000)).await.unwrap();
}

#[tokio::test]
async fn the_base_url_is_validated() {
    let t = token_with(AS);
    for bad in ["", "not a url", "ftp://x.example"] {
        let e = DepClient::new(DepConfig { base_url: bad.into(), ..DepConfig::default() }, t.clone()).unwrap_err();
        assert!(matches!(e, DepError::Config(_)), "{bad}");
    }
    assert!(DepClient::new(DepConfig::default(), t).is_ok());
    assert_eq!(DepConfig::default().base_url, "https://mdmenrollment.apple.com");
}

#[tokio::test]
async fn a_refused_sign_in_says_why() {
    // (status, body, what the caller must be able to tell)
    let cases: [(u16, &str, DepError); 5] = [
        (401, "", DepError::Unauthorized),
        (403, "T_C_NOT_SIGNED", DepError::TermsNotSigned),
        (403, "ACCESS_DENIED", DepError::AccessDenied),
        (400, "", DepError::Unauthorized),
        (403, "FORBIDDEN", DepError::Unauthorized),
    ];
    for (status, body, want) in cases {
        let m = mock().await;
        m.with(|i| i.session_refusal = Some((status, body.to_owned())));
        let c = DepClient::new(DepConfig { base_url: m.url(), retry: fc_dep::RetryPolicy::none(), ..DepConfig::default() }, token_with(AS)).unwrap();
        let e = c.account_detail().await.unwrap_err();
        assert_eq!(e, want, "{status} {body}");
        assert!(m.api_requests().is_empty(), "no API call without a session");
        assert!(e.needs_operator());
    }
    // A refusal about the request itself is not the token's fault and is not read as such.
    let m = mock().await;
    m.with(|i| i.session_refusal = Some((400, "USER_AGENT_INVALID".to_owned())));
    let c = DepClient::new(DepConfig { base_url: m.url(), retry: fc_dep::RetryPolicy::none(), ..DepConfig::default() }, token_with(AS)).unwrap();
    match c.account_detail().await.unwrap_err() {
        DepError::Http { status: 400, code: Some(c), .. } => assert_eq!(c, "USER_AGENT_INVALID"),
        e => panic!("{e:?}"),
    }
}
