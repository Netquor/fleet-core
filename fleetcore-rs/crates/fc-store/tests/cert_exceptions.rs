mod common;
use common::*;
use fc_store::cert_auth;
use fc_store::cert_exceptions::{self as x, Decision, ExceptionReason, ExceptionState, Target};
use tokio::sync::Mutex;

/// `decide` with all pending touches every pending row; tests that count rows take turns.
static TURN: Mutex<()> = Mutex::const_new(());

async fn backdate(pool: &fc_store::PgPool, id: i64) {
    sqlx::query("UPDATE cert_exceptions SET last_seen_at = now() - interval '2 minutes' WHERE id = $1").bind(id).execute(pool).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_request_is_recorded_once_and_touched_at_most_once_a_minute() {
    let _t = TURN.lock().await;
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let d = id(&uniq("x-dev"));
    let other = [id("someone-else")];

    let first = x::record(&mut c, &d, b"cert-1", "CN=a", ExceptionReason::CertificateInUse, &other).await.unwrap().unwrap();
    assert!(first.created);
    let row = x::get_for(&mut c, &d, b"cert-1").await.unwrap().unwrap();
    assert_eq!((row.state, row.attempts, row.reason, row.cert_subject.as_str()), (ExceptionState::Pending, 1, ExceptionReason::CertificateInUse, "CN=a"));
    assert_eq!(row.conflicts, other.to_vec());
    assert!(row.decided_at.is_none() && row.decided_by.is_empty());

    // A device in a loop: a thousand attempts in the same minute are one row and no more writes.
    for _ in 0..1000 {
        assert_eq!(x::record(&mut c, &d, b"cert-1", "", ExceptionReason::CertificateInUse, &other).await.unwrap(), None);
    }
    let row = x::get_for(&mut c, &d, b"cert-1").await.unwrap().unwrap();
    assert_eq!(row.attempts, 1);

    // A minute later the row is touched: attempts up, last seen moved, the facts refreshed, the subject kept.
    backdate(&pool, first.id).await;
    let next = x::record(&mut c, &d, b"cert-1", "", ExceptionReason::CertificateInUse, &[id("a"), id("b")]).await.unwrap().unwrap();
    assert_eq!((next.id, next.created), (first.id, false));
    let row = x::get_for(&mut c, &d, b"cert-1").await.unwrap().unwrap();
    assert_eq!((row.attempts, row.cert_subject.as_str(), row.conflicts.len()), (2, "CN=a", 2));
    assert!(row.last_seen_at > row.first_seen_at);

    // A different certificate for the same device is its own row.
    let second = x::record(&mut c, &d, b"cert-2", "", ExceptionReason::NoCertificateOnRecord, &[]).await.unwrap().unwrap();
    assert!(second.created && second.id != first.id);

    // A decided row is never reopened or touched, however old.
    x::decide(&mut c, Target::Ids(&[first.id]), Decision::Deny, "no", "root").await.unwrap();
    backdate(&pool, first.id).await;
    assert_eq!(x::record(&mut c, &d, b"cert-1", "", ExceptionReason::CertificateInUse, &other).await.unwrap(), None);
    let row = x::get_for(&mut c, &d, b"cert-1").await.unwrap().unwrap();
    assert_eq!((row.state, row.attempts), (ExceptionState::Denied, 2));
}

#[tokio::test(flavor = "multi_thread")]
async fn decisions_name_who_when_and_why_and_report_unknown_ids() {
    let _t = TURN.lock().await;
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let pre = uniq("x-dec");
    let mut ids = Vec::new();
    for i in 0..5 {
        let r = x::record(&mut c, &id(&format!("{pre}-{i}")), b"c", "", ExceptionReason::NoCertificateOnRecord, &[]).await.unwrap().unwrap();
        ids.push(r.id);
    }
    let missing = ids.iter().max().unwrap() + 1_000_000;

    // Two approved, one id that does not exist; a repeated id counts once.
    let out = x::decide(&mut c, Target::Ids(&[ids[0], ids[1], ids[1], missing]), Decision::Approve, "migrated", "alice").await.unwrap();
    assert_eq!((out.decided, out.unknown.clone()), (2, vec![missing]));
    assert_eq!(out.ids, vec![ids[0], ids[1]]);
    let row = x::get_for(&mut c, &id(&format!("{pre}-0")), b"c").await.unwrap().unwrap();
    assert_eq!((row.state, row.decided_by.as_str(), row.note.as_str()), (ExceptionState::Approved, "alice", "migrated"));
    assert!(row.decided_at.is_some());

    // Deciding again changes nothing and is not "unknown".
    let again = x::decide(&mut c, Target::Ids(&[ids[0], ids[2]]), Decision::Deny, "late", "bob").await.unwrap();
    assert_eq!((again.decided, again.unknown), (1, vec![]));
    let row = x::get_for(&mut c, &id(&format!("{pre}-0")), b"c").await.unwrap().unwrap();
    assert_eq!((row.state, row.decided_by.as_str()), (ExceptionState::Approved, "alice"));

    // Everything still pending, whatever it is.
    let rest = x::decide(&mut c, Target::AllPending, Decision::Deny, "bulk", "carol").await.unwrap();
    assert!(rest.decided >= 2);
    assert!(rest.unknown.is_empty());
    for i in [3, 4] {
        let row = x::get_for(&mut c, &id(&format!("{pre}-{i}")), b"c").await.unwrap().unwrap();
        assert_eq!((row.state, row.decided_by.as_str(), row.note.as_str()), (ExceptionState::Denied, "carol", "bulk"));
    }
    assert!(x::list(&mut c, Some(ExceptionState::Pending), 1000, None).await.unwrap().is_empty());
    assert_eq!(x::decide(&mut c, Target::AllPending, Decision::Approve, "", "x").await.unwrap().decided, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn exceptions_list_by_state_with_keyset_paging() {
    let _t = TURN.lock().await;
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let pre = uniq("x-list");
    let mut mine = Vec::new();
    for i in 0..7 {
        let r = x::record(&mut c, &id(&format!("{pre}-{i}")), b"c", "", ExceptionReason::CertificateInUse, &[]).await.unwrap().unwrap();
        mine.push(r.id);
    }
    x::decide(&mut c, Target::Ids(&mine[..3]), Decision::Approve, "", "a").await.unwrap();

    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let page = x::list(&mut c, Some(ExceptionState::Pending), 3, after).await.unwrap();
        if page.is_empty() {
            break;
        }
        assert!(page.len() <= 3 && page.iter().all(|e| e.state == ExceptionState::Pending));
        after = page.last().map(|e| e.id);
        seen.extend(page.into_iter().map(|e| e.id));
    }
    assert!(seen.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(seen.iter().filter(|i| mine.contains(i)).count(), 4);
    let approved = x::list(&mut c, Some(ExceptionState::Approved), 1000, None).await.unwrap();
    assert_eq!(approved.iter().filter(|e| mine.contains(&e.id)).count(), 3);
    let all = x::list(&mut c, None, 1000, Some(mine[0] - 1)).await.unwrap();
    assert_eq!(all.iter().filter(|e| mine.contains(&e.id)).count(), 7);
    x::decide(&mut c, Target::Ids(&mine), Decision::Deny, "", "a").await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn facts_gather_what_the_rules_need_in_one_statement() {
    // It records an exception, which `decide` with all pending in the other tests would otherwise decide under its feet.
    let _t = TURN.lock().await;
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let (a, b) = (uniq("f-a"), uniq("f-b"));
    // Certificates no earlier run of this test left on record.
    let (cert_a, cert_other) = (format!("cert-a-{a}").into_bytes(), format!("cert-other-{a}").into_bytes());
    let (cert_a, cert_other) = (&cert_a[..], &cert_other[..]);
    seed(&pool, &[id(&a)]).await;
    cert_auth::associate(&mut c, &id(&a), cert_a).await.unwrap();
    cert_auth::associate(&mut c, &id(&b), cert_a).await.unwrap_err(); // b is not an enrollment: the foreign key says so

    let f = cert_auth::facts(&mut c, &id(&a), cert_a).await.unwrap();
    assert_eq!((f.enrolled, f.on_record, f.has_any, f.others.len(), f.decision), (true, true, true, 0, None));

    seed(&pool, &[id(&b)]).await;
    cert_auth::associate(&mut c, &id(&b), cert_a).await.unwrap();
    let f = cert_auth::facts(&mut c, &id(&a), cert_a).await.unwrap();
    assert_eq!(f.others, vec![id(&b)]);
    let f = cert_auth::facts(&mut c, &id(&a), cert_other).await.unwrap();
    assert_eq!((f.on_record, f.has_any, f.others.len()), (false, true, 0));
    let f = cert_auth::facts(&mut c, &id("nobody-f"), cert_a).await.unwrap();
    assert_eq!((f.enrolled, f.on_record, f.has_any, f.others.len()), (false, false, false, 2));

    let rec = x::record(&mut c, &id(&a), cert_other, "", ExceptionReason::CertificateInUse, &[]).await.unwrap().unwrap();
    assert_eq!(cert_auth::facts(&mut c, &id(&a), cert_other).await.unwrap().decision, Some(ExceptionState::Pending));
    x::decide(&mut c, Target::Ids(&[rec.id]), Decision::Approve, "", "t").await.unwrap();
    assert_eq!(cert_auth::facts(&mut c, &id(&a), cert_other).await.unwrap().decision, Some(ExceptionState::Approved));
}
