mod common;
use common::*;
use fc_store::{commands as q, inventory};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread")]
async fn a_device_is_due_until_it_answers_and_not_while_an_inventory_command_waits() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let d = id(&uniq("inv"));
    seed(&pool, std::slice::from_ref(&d)).await;

    // Never asked: due.
    assert!(inventory::due(&mut c, 100_000).await.unwrap().iter().any(|x| x == d.as_str()));
    inventory::mark_queued(&mut c, std::slice::from_ref(&d.0), Duration::from_secs(3600)).await.unwrap();
    assert!(!inventory::due(&mut c, 100_000).await.unwrap().iter().any(|x| x == d.as_str()), "queued: not due again yet");

    // An answer moves the next refresh on; making it due again brings it back.
    inventory::answered(&mut c, d.as_str(), Duration::from_secs(3600)).await.unwrap();
    inventory::mark_due(&mut c, d.as_str()).await.unwrap();
    assert!(inventory::due(&mut c, 100_000).await.unwrap().iter().any(|x| x == d.as_str()));

    // An inventory command still waiting hides it, whatever the schedule says.
    let mut cmd = command(&uniq("inv-cmd"));
    cmd.correlation_id = "inventory".into();
    q::enqueue(&mut c, &cmd, std::slice::from_ref(&d)).await.unwrap();
    inventory::mark_due(&mut c, d.as_str()).await.unwrap();
    assert!(!inventory::due(&mut c, 100_000).await.unwrap().iter().any(|x| x == d.as_str()), "one is pending: coalesced");
    q::finish(&mut c, &d, &cmd.uuid, fc_domain::QueueState::Acknowledged, b"ok").await.unwrap();
    inventory::mark_due(&mut c, d.as_str()).await.unwrap();
    assert!(inventory::due(&mut c, 100_000).await.unwrap().iter().any(|x| x == d.as_str()));
}
