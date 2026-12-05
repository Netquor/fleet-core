//! EventService: a shard of the outbox as a server stream that stays open.
//!
//! A batch may be empty. While nothing happens the stream sends a heartbeat every `HttpConfig::event_heartbeat`
//! (15 s): an `EventBatch` with no events and the cursor to resume from. A consumer must accept it (it keeps proxies
//! from closing an idle connection) and may simply ignore it, or store its cursor.
//!
//! A batch with `rewound` set has no events: the cursor the stream was resumed from is not from this database's history
//! (it failed over to a replica that was behind), and the consumer must resync. See "Failover and replication" in
//! ARCHITECTURE.md.

use super::convert::{connect_err, cursor_of, event};
use crate::Shared;
use fc_api::connectrpc::error::ConnectError;
use fc_api::connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult, ServiceStream};
use fc_api::v1::*;
use fc_app::{App, EventSignals, FeedPosition, FeedRead, StreamGuard};
use fc_domain::event::EVENT_SHARDS;
use fc_domain::EventKind;
use futures::stream;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

pub(crate) struct Events(pub Arc<Shared>);

/// After a notification the event may not be visible yet (the reader only sees transactions older than the oldest
/// running one), so for a short while the stream re-reads quickly instead of waiting for the next notification.
const RECHECK_EVERY: Duration = Duration::from_millis(50);
const RECHECKS_AFTER_NOTIFY: u8 = 8;

#[allow(refining_impl_trait)]
impl EventService for Events {
    async fn stream(&self, _ctx: RequestContext, request: ServiceRequest<'_, StreamEventsRequest>) -> ServiceResult<ServiceStream<EventBatch>> {
        let req = request.to_owned_message();
        if req.shard >= u32::from(EVENT_SHARDS) {
            return Err(ConnectError::invalid_argument(format!("shard must be below {EVENT_SHARDS}")));
        }
        let after = match req.after.as_option() {
            None => None,
            Some(c) => Some(FeedPosition {
                txid: c.txid,
                seq: i64::try_from(c.seq).map_err(|_| ConnectError::invalid_argument("the cursor is not valid: use one this API returned"))?,
                timeline: i32::try_from(c.timeline).map_err(|_| ConnectError::invalid_argument("the cursor is not valid: use one this API returned"))?,
            }),
        };
        let kinds = req
            .kinds
            .iter()
            .map(|k| EventKind::parse(k).ok_or_else(|| ConnectError::invalid_argument(format!("unknown event kind {k:?}"))))
            .collect::<Result<Vec<_>, _>>()?;
        let cfg = &self.0.cfg;
        let max_batch = if req.max_batch == 0 { cfg.event_default_batch } else { req.max_batch.min(cfg.event_max_batch) }.max(1);
        // Registered for the lag metrics from here until the stream is dropped (finished, failed or the client left).
        let guard = self.0.app.metrics().open_stream(&req.consumer, req.shard as u16, after.map(|p| (p.txid, p.seq)));
        let state = Tail {
            guard,
            app: self.0.app.clone(),
            signals: self.0.app.event_signals(),
            stop: self.0.stop.subscribe(),
            shard: req.shard as u16,
            cursor: after,
            kinds,
            max_batch: i64::from(max_batch),
            poll: cfg.event_poll_interval,
            heartbeat: cfg.event_heartbeat,
            rechecks: 0,
            last_sent: Instant::now(),
            failed: false,
        };
        Response::stream_ok(tail(state))
    }

    async fn describe(&self, _ctx: RequestContext, _request: ServiceRequest<'_, DescribeEventsRequest>) -> ServiceResult<DescribeEventsResponse> {
        Response::ok(DescribeEventsResponse { shards: u32::from(EVENT_SHARDS), ..Default::default() })
    }
}

fn position(p: FeedPosition) -> EventCursor {
    EventCursor { txid: p.txid, seq: p.seq as u64, timeline: p.timeline.max(0) as u32, ..Default::default() }
}

/// Everything one open stream owns. It borrows nothing from the request.
struct Tail {
    /// Tells the metrics where this stream is, and leaves them when it is dropped.
    guard: StreamGuard,
    app: App,
    signals: Arc<EventSignals>,
    stop: watch::Receiver<bool>,
    shard: u16,
    /// Where the stream is, with the timeline that position was read on.
    cursor: Option<FeedPosition>,
    kinds: Vec<EventKind>,
    max_batch: i64,
    poll: Duration,
    heartbeat: Duration,
    rechecks: u8,
    last_sent: Instant,
    failed: bool,
}

/// Reads batches from the cursor and, once caught up, waits for more.
///
/// The stream is pulled one batch at a time, so a slow consumer holds the next read back (backpressure) and a
/// consumer that goes away drops the stream, and with it everything here: nothing runs on its own.
fn tail(state: Tail) -> impl futures::Stream<Item = Result<EventBatch, ConnectError>> + Send + 'static {
    stream::unfold(state, |mut st| async move {
        if st.failed {
            return None;
        }
        loop {
            if *st.stop.borrow() {
                return None;
            }
            // Created before the read, so a notification that lands between the read and the wait is not lost.
            let signals = st.signals.clone();
            let notified = signals.shard(st.shard).notified();
            tokio::pin!(notified);

            match st.app.read_feed(st.shard, st.cursor, st.max_batch, &st.kinds).await {
                // The database is busy or away for a moment: a reader of a long-lived stream waits and tries again, it does
                // not end the stream (the consumer would only reconnect into the same trouble).
                Err(fc_app::AppError::Unavailable(why)) => {
                    tracing::warn!(shard = st.shard, error = %why, "event stream: the database is unavailable; trying again shortly");
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                        _ = st.stop.changed() => return None,
                    }
                    continue;
                }
                Err(e) => {
                    st.failed = true;
                    return Some((Err(connect_err(e)), st));
                }
                // The cursor is not from this database's history. Say so, once, in a batch of its own, and carry on from
                // the position the database is at now; the consumer resyncs from the API. Silence would skip events.
                Ok(FeedRead::Rewound { reason, was, resume }) => {
                    st.cursor = Some(resume);
                    st.rechecks = 0;
                    st.last_sent = Instant::now();
                    st.guard.sent(0, Some((resume.txid, resume.seq)));
                    let batch = EventBatch {
                        cursor: position(resume).into(),
                        rewound: true,
                        rewound_from: position(was).into(),
                        rewound_reason: reason.as_str().to_owned(),
                        ..Default::default()
                    };
                    return Some((Ok(batch), st));
                }
                Ok(FeedRead::Events { events, timeline }) if !events.is_empty() => {
                    let last = cursor_of(events.last().expect("events is not empty"), timeline);
                    st.cursor = Some(FeedPosition { txid: last.txid, seq: last.seq as i64, timeline });
                    st.rechecks = 0;
                    st.last_sent = Instant::now();
                    st.guard.sent(events.len(), st.cursor.map(|p| (p.txid, p.seq)));
                    let batch = EventBatch { events: events.into_iter().map(|e| event(e, timeline)).collect(), cursor: last.into(), ..Default::default() };
                    return Some((Ok(batch), st));
                }
                Ok(FeedRead::Events { timeline, .. }) => {
                    // Caught up: what the heartbeat carries says which timeline the position was last confirmed on.
                    if let Some(c) = st.cursor.as_mut() {
                        if timeline != 0 {
                            c.timeline = timeline;
                        }
                    }
                }
            }

            let wait = if st.rechecks > 0 { RECHECK_EVERY } else { st.poll };
            let heartbeat_at = st.last_sent + st.heartbeat;
            tokio::select! {
                _ = &mut notified => st.rechecks = RECHECKS_AFTER_NOTIFY,
                _ = tokio::time::sleep(wait) => st.rechecks = st.rechecks.saturating_sub(1),
                _ = tokio::time::sleep_until(heartbeat_at) => {
                    st.last_sent = Instant::now();
                    st.guard.sent(0, st.cursor.map(|p| (p.txid, p.seq)));
                    let cursor = st.cursor.map(position);
                    return Some((Ok(EventBatch { cursor: cursor.into(), ..Default::default() }), st));
                }
                // Told to stop, or the server is gone.
                _ = st.stop.changed() => return None,
            }
        }
    })
}
