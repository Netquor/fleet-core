mod common;
use common::*;
use fc_domain::{EnrollmentId, QueueState};
use fc_store::commands as q;
use std::time::Duration;

#[tokio::test(flavor = "multi_thread")]
async fn enqueue_to_ten_thousand_with_unknown_ids() {
    let pool = pool().await;
    let p = uniq("many");
    let known: Vec<EnrollmentId> = (0..10_000).map(|i| id(&format!("{p}-k{i}"))).collect();
    seed(&pool, &known).await;
    let mut ids = known.clone();
    let unknown: Vec<EnrollmentId> = (0..250).map(|i| id(&format!("{p}-u{i:03}"))).collect();
    ids.extend(unknown.iter().cloned());
    ids.push(known[0].clone()); // a repeated id counts once
    let cmd = command(&uniq("cmd"));

    let mut c = pool.acquire().await.unwrap();
    let (queued, unk) = q::enqueue(&mut c, &cmd, &ids).await.unwrap();
    assert_eq!(queued, 10_000);
    assert_eq!(unk, unknown);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM command_queue WHERE command_uuid = $1").bind(&cmd.uuid).fetch_one(&mut *c).await.unwrap();
    assert_eq!(rows, 10_000);
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM commands WHERE uuid = $1").bind(&cmd.uuid).fetch_one(&mut *c).await.unwrap();
    assert_eq!(stored, 1);

    // Queuing it again is a no-op.
    let (again, unk2) = q::enqueue(&mut c, &cmd, &ids).await.unwrap();
    assert_eq!(again, 0);
    assert_eq!(unk2.len(), 250);
    assert_eq!(q::enqueue(&mut c, &cmd, &[]).await.unwrap(), (0, vec![]));
}

#[tokio::test(flavor = "multi_thread")]
async fn queued_come_before_not_now_and_not_now_can_be_skipped() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let d = id(&uniq("ord"));
    seed(&pool, std::slice::from_ref(&d)).await;
    let (a, b, cc) = (command(&uniq("a")), command(&uniq("b")), command(&uniq("c")));
    for cmd in [&a, &b, &cc] {
        q::enqueue(&mut c, cmd, std::slice::from_ref(&d)).await.unwrap();
    }
    // The device answered NotNow to the oldest.
    assert_eq!(q::state_for_update(&mut c, &d, &a.uuid).await.unwrap(), Some((QueueState::Queued, "DeviceInformation".into(), String::new())));
    assert!(q::finish(&mut c, &d, &a.uuid, QueueState::NotNow, b"nn").await.unwrap());

    assert_eq!(q::next(&mut c, &d, true).await.unwrap(), Some(b.clone()));
    assert_eq!(q::next(&mut c, &d, false).await.unwrap(), Some(b.clone()));
    q::finish(&mut c, &d, &b.uuid, QueueState::Acknowledged, b"ok").await.unwrap();
    assert_eq!(q::next(&mut c, &d, true).await.unwrap(), Some(cc.clone()));
    q::finish(&mut c, &d, &cc.uuid, QueueState::Error, b"err").await.unwrap();
    // Only the NotNow one is left.
    assert_eq!(q::next(&mut c, &d, false).await.unwrap(), None);
    assert_eq!(q::next(&mut c, &d, true).await.unwrap(), Some(a.clone()));
    q::finish(&mut c, &d, &a.uuid, QueueState::FormatError, b"fe").await.unwrap();
    assert_eq!(q::next(&mut c, &d, true).await.unwrap(), None);
    assert_eq!(q::state_for_update(&mut c, &d, "nope").await.unwrap(), None);
    assert!(!q::finish(&mut c, &d, "nope", QueueState::Error, b"").await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn next_sets_sent_at_and_finish_sets_result() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let d = id(&uniq("sent"));
    seed(&pool, std::slice::from_ref(&d)).await;
    let cmd = command(&uniq("x"));
    q::enqueue(&mut c, &cmd, std::slice::from_ref(&d)).await.unwrap();
    let before = q::list(&mut c, &d, 10, None, true).await.unwrap();
    assert!(before[0].sent_at.is_none() && before[0].answered_at.is_none() && before[0].result.is_none());
    q::next(&mut c, &d, true).await.unwrap().unwrap();
    q::finish(&mut c, &d, &cmd.uuid, QueueState::Acknowledged, b"report").await.unwrap();
    let after = q::list(&mut c, &d, 10, None, true).await.unwrap();
    assert!(after[0].sent_at.is_some() && after[0].answered_at.is_some());
    assert_eq!(after[0].result.as_deref(), Some(&b"report"[..]));
    assert_eq!((after[0].state, after[0].request_type.as_str()), (QueueState::Acknowledged, "DeviceInformation"));
    assert!(q::list(&mut c, &d, 10, None, false).await.unwrap()[0].result.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn state_for_update_locks_the_row() {
    let pool = pool().await;
    let d = id(&uniq("lock"));
    seed(&pool, std::slice::from_ref(&d)).await;
    let cmd = command(&uniq("x"));
    q::enqueue(&mut pool.acquire().await.unwrap(), &cmd, std::slice::from_ref(&d)).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    q::state_for_update(&mut tx, &d, &cmd.uuid).await.unwrap().unwrap();
    let (pool2, d2, u2) = (pool.clone(), d.clone(), cmd.uuid.clone());
    let other = tokio::spawn(async move {
        let mut tx2 = pool2.begin().await.unwrap();
        let s = q::state_for_update(&mut tx2, &d2, &u2).await.unwrap().unwrap();
        tx2.rollback().await.unwrap();
        s.0
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!other.is_finished(), "the second locker must wait");
    q::finish(&mut tx, &d, &cmd.uuid, QueueState::Acknowledged, b"r").await.unwrap();
    tx.commit().await.unwrap();
    // It saw the committed state once the first transaction finished.
    assert_eq!(other.await.unwrap(), QueueState::Acknowledged);
}

#[tokio::test(flavor = "multi_thread")]
async fn list_pages_newest_first() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let d = id(&uniq("page"));
    seed(&pool, std::slice::from_ref(&d)).await;
    let cmds: Vec<_> = (0..5).map(|i| command(&uniq(&format!("p{i}")))).collect();
    for cmd in &cmds {
        q::enqueue(&mut c, cmd, std::slice::from_ref(&d)).await.unwrap();
    }
    let p1 = q::list(&mut c, &d, 2, None, false).await.unwrap();
    assert_eq!(p1.iter().map(|e| &e.command_uuid).collect::<Vec<_>>(), [&cmds[4].uuid, &cmds[3].uuid]);
    let p2 = q::list(&mut c, &d, 2, Some(p1[1].seq), false).await.unwrap();
    assert_eq!(p2.iter().map(|e| &e.command_uuid).collect::<Vec<_>>(), [&cmds[2].uuid, &cmds[1].uuid]);
    let p3 = q::list(&mut c, &d, 2, Some(p2[1].seq), false).await.unwrap();
    assert_eq!(p3.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn clear_pending_keeps_history() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let d = id(&uniq("clr"));
    seed(&pool, std::slice::from_ref(&d)).await;
    let (a, b, n) = (command(&uniq("a")), command(&uniq("b")), command(&uniq("n")));
    for x in [&a, &b, &n] {
        q::enqueue(&mut c, x, std::slice::from_ref(&d)).await.unwrap();
    }
    q::finish(&mut c, &d, &a.uuid, QueueState::Acknowledged, b"r").await.unwrap();
    q::finish(&mut c, &d, &n.uuid, QueueState::NotNow, b"r").await.unwrap();
    assert_eq!(q::clear_pending(&mut c, &d).await.unwrap(), 2);
    let left = q::list(&mut c, &d, 10, None, false).await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].state, QueueState::Acknowledged);
}

#[tokio::test(flavor = "multi_thread")]
async fn summary_counts_pending_and_stale() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let p = uniq("sum");
    let ids: Vec<_> = (0..3).map(|i| id(&format!("{p}-{i}"))).collect();
    seed(&pool, &ids).await;
    for i in &ids {
        q::enqueue(&mut c, &command(&uniq("s")), std::slice::from_ref(i)).await.unwrap();
    }
    // Age the commands of two enrollments by an hour.
    sqlx::query("UPDATE command_queue SET queued_at = now() - interval '1 hour' WHERE enrollment_id = ANY($1)")
        .bind(vec![ids[0].as_str(), ids[1].as_str()])
        .execute(&mut *c)
        .await
        .unwrap();
    let (pending, stale, stale_ids) = q::summary(&mut c, Some(Duration::from_secs(1800)), 1000).await.unwrap();
    assert!(pending >= 3 && stale >= 2);
    let mine: Vec<_> = stale_ids.iter().filter(|i| i.as_str().starts_with(&p)).collect();
    assert_eq!(mine, [&ids[0], &ids[1]]);
    let (_, none, no_ids) = q::summary(&mut c, None, 1000).await.unwrap();
    assert_eq!((none, no_ids.len()), (0, 0));
    let (_, _, limited) = q::summary(&mut c, Some(Duration::from_secs(1800)), 1).await.unwrap();
    assert!(limited.len() <= 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn pending_stats_count_pending_rows_and_age_the_oldest() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let d = id(&uniq("stats"));
    seed(&pool, std::slice::from_ref(&d)).await;
    let (before, _) = q::pending_stats(&mut c).await.unwrap();
    let cmd = command(&uniq("stat"));
    q::enqueue(&mut c, &cmd, std::slice::from_ref(&d)).await.unwrap();
    // Other tests share the table, so only what this one changed is asserted: one more pending row (at least), and an
    // oldest row at least as old as the one made one hour old here.
    sqlx::query("UPDATE command_queue SET queued_at = now() - interval '1 hour' WHERE enrollment_id = $1").bind(d.as_str()).execute(&mut *c).await.unwrap();
    let (after, oldest) = q::pending_stats(&mut c).await.unwrap();
    assert!(after >= 1, "{before} -> {after}");
    assert!(oldest.expect("a row is pending") >= 3599.0, "{oldest:?}");
    // Answered, the row leaves the pending set (the count itself is shared with the other tests running).
    assert!(q::finish(&mut c, &d, &cmd.uuid, QueueState::Acknowledged, b"ok").await.unwrap());
    let still: i64 = sqlx::query_scalar("SELECT count(*) FROM command_queue WHERE enrollment_id = $1 AND state IN ('queued', 'not_now')")
        .bind(d.as_str())
        .fetch_one(&mut *c)
        .await
        .unwrap();
    assert_eq!(still, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn marking_sent_never_waits_for_a_row_a_device_report_holds_and_only_marks_unsent_rows() {
    let pool = pool().await;
    let p = uniq("sent");
    let ids: Vec<EnrollmentId> = (0..40).map(|i| id(&format!("{p}-{i:02}"))).collect();
    seed(&pool, &ids).await;
    let cmd = command(&uniq("cmd"));
    let mut c = pool.acquire().await.unwrap();
    q::enqueue(&mut c, &cmd, &ids).await.unwrap();
    let pairs: Vec<(EnrollmentId, String)> = ids.iter().map(|i| (i.clone(), cmd.uuid.clone())).collect();

    // A device report holds one row (its transaction is open).
    let mut report = pool.begin().await.unwrap();
    assert!(q::state_for_update(&mut report, &ids[7], &cmd.uuid).await.unwrap().is_some());
    let changed = tokio::time::timeout(Duration::from_secs(10), q::mark_sent(&mut c, &pairs)).await.expect("the flush must not wait for the report").unwrap();
    assert_eq!(changed, 39, "every row but the held one");
    let held: Option<time::OffsetDateTime> = sqlx::query_scalar("SELECT sent_at FROM command_queue WHERE enrollment_id = $1").bind(ids[7].as_str()).fetch_one(&pool).await.unwrap();
    assert!(held.is_none(), "the held row was skipped");
    report.commit().await.unwrap();

    // A second flush marks only what is still unsent, and a row marked once keeps its first time.
    assert_eq!(q::mark_sent(&mut c, &pairs).await.unwrap(), 1);
    assert_eq!(q::mark_sent(&mut c, &pairs).await.unwrap(), 0);
    assert_eq!(q::mark_sent(&mut c, &[]).await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_report_is_never_held_up_by_the_flush_beyond_a_short_bound() {
    let pool = pool().await;
    let p = uniq("held");
    let ids: Vec<EnrollmentId> = (0..3000).map(|i| id(&format!("{p}-{i:05}"))).collect();
    seed(&pool, &ids).await;
    let cmd = command(&uniq("cmd"));
    let mut c = pool.acquire().await.unwrap();
    q::enqueue(&mut c, &cmd, &ids).await.unwrap();
    let pairs: Vec<(EnrollmentId, String)> = ids.iter().map(|i| (i.clone(), cmd.uuid.clone())).collect();

    // The flush runs in chunks of 250, as the app does, while reports lock rows of the same chunks.
    let flush_pool = pool.clone();
    let flush = tokio::spawn(async move {
        let mut c = flush_pool.acquire().await.unwrap();
        for chunk in pairs.chunks(250) {
            q::mark_sent(&mut c, chunk).await.unwrap();
        }
    });
    // A report waits for a lock at most 2 s here (a row held for a second, as on the real cluster, would fail this); in
    // practice it is a few milliseconds.
    for k in (0..3000).step_by(97) {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '2s'").execute(&mut *tx).await.unwrap();
        q::state_for_update(&mut tx, &ids[k], &cmd.uuid).await.expect("no report may wait more than the bound for the flush");
        tx.commit().await.unwrap();
    }
    flush.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_commands_correlation_is_stored_and_echoed_on_the_queue() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let d = id(&uniq("corr"));
    seed(&pool, std::slice::from_ref(&d)).await;
    let mut cmd = command(&uniq("cmd"));
    cmd.correlation_id = "inventory".into();
    q::enqueue(&mut c, &cmd, std::slice::from_ref(&d)).await.unwrap();

    let next = q::next(&mut c, &d, true).await.unwrap().unwrap();
    assert_eq!((next.uuid.as_str(), next.correlation_id.as_str()), (cmd.uuid.as_str(), "inventory"));
    let (_, _, correlation) = q::state_for_update(&mut c, &d, &cmd.uuid).await.unwrap().unwrap();
    assert_eq!(correlation, "inventory");
    let listed = q::list(&mut c, &d, 10, None, false).await.unwrap();
    assert_eq!(listed[0].correlation_id, "inventory");
    q::finish(&mut c, &d, &cmd.uuid, QueueState::Acknowledged, b"ok").await.unwrap();
    let listed = q::list(&mut c, &d, 10, None, false).await.unwrap();
    assert_eq!(listed[0].correlation_id, "inventory", "it stays with the answered command");
}
