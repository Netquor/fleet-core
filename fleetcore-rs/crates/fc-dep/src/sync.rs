//! One page of the device sync NanoDEP's `Syncer` runs, as a function the caller loops and persists around.
//!
//! The decisions are in [`plan`] and [`decide`], which do no I/O. [`sync_step`] is those two around one call.
//!
//! How Apple's two calls fit: a *fetch* walks the whole device list from nothing, page by page. A *sync* returns what
//! changed since a cursor. NanoDEP starts every run with a fetch from the stored cursor; when Apple answers
//! `EXHAUSTED_CURSOR` that cursor had already finished a fetch, so it switches to sync. When a fetch finishes it goes
//! straight on to one sync. A cursor that is expired (older than seven days) or invalid sends it back to a fetch with no
//! cursor, which re-delivers every device.
//!
//! The caller owns the loop:
//!
//! ```text
//! let mut pos = SyncPosition::resume(stored_cursor);
//! loop {
//!     match sync_step(&client, &pos, Some(1000)).await? {
//!         Step::Page(p)    => { handle(p.devices); store(p.cursor); pos = p.next; if !p.continue_now { break } }
//!         Step::Restart(r) => { if r.clear_stored_cursor { clear() } pos = r.next }
//!     }
//! }
//! ```

use crate::client::DepClient;
use crate::error::DepError;
use crate::types::{Device, DevicePage};

/// Which of Apple's two calls comes next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Fetch,
    Sync,
}

/// Where a sync loop stands. Only the cursor is worth storing; the phase is rebuilt on start with [`resume`].
///
/// [`resume`]: SyncPosition::resume
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncPosition {
    pub phase: Phase,
    pub cursor: Option<String>,
}

impl SyncPosition {
    /// The start of a run: a fetch from the stored cursor, or from nothing when there is none (as NanoDEP does).
    pub fn resume(stored: Option<String>) -> Self {
        Self { phase: Phase::Fetch, cursor: stored.filter(|c| !c.is_empty()) }
    }
}

/// The call [`plan`] chose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    Fetch { cursor: Option<String> },
    Sync { cursor: String },
}

/// What the position calls for. A sync needs a cursor; with none (a fetch has never completed) it is a fetch.
pub fn plan(pos: &SyncPosition) -> Call {
    match (pos.phase, &pos.cursor) {
        (Phase::Sync, Some(c)) => Call::Sync { cursor: c.clone() },
        _ => Call::Fetch { cursor: pos.cursor.clone() },
    }
}

/// A page of devices and where to go next.
#[derive(Debug, Clone, PartialEq)]
pub struct PageStep {
    pub devices: Vec<Device>,
    /// Store this. It is Apple's cursor from this answer.
    pub cursor: String,
    /// False when it equals the cursor sent (nothing new to persist).
    pub cursor_changed: bool,
    /// True when this page came from a fetch (no `op_type` on its devices); false for a sync.
    pub was_fetch: bool,
    /// Apple's `more_to_follow`.
    pub more_to_follow: bool,
    pub next: SyncPosition,
    /// True: call again now with `next`. False: the run is caught up; wait for the next interval.
    /// A finished fetch asks for one immediate sync, as NanoDEP does.
    pub continue_now: bool,
    /// Apple's `fetched_until`, when it sent one.
    pub fetched_until: Option<time::OffsetDateTime>,
}

/// A cursor problem the loop recovers from by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestartReason {
    /// A fetch cursor that had already returned everything: sync from it.
    Exhausted,
    /// Expired or invalid: start over from a fetch with no cursor.
    CursorRejected(DepError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartStep {
    pub next: SyncPosition,
    pub reason: RestartReason,
    /// True when the stored cursor is useless and the whole device list will arrive again; the caller should clear the
    /// stored cursor (so a crash does not resume from the dead one) and expect devices it already has.
    pub clear_stored_cursor: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    Page(PageStep),
    Restart(RestartStep),
}

/// Decides what an answer means. Pure.
///
/// Errors other than the cursor cases come back unchanged for the caller to wait on (`DepError::is_transient`,
/// `retry_after`). A cursor error that cannot be fixed by starting over (the fetch with no cursor failed too) is also
/// returned, so a loop cannot spin.
pub fn decide(pos: &SyncPosition, answer: Result<DevicePage, DepError>) -> Result<Step, DepError> {
    let was_fetch = matches!(plan(pos), Call::Fetch { .. });
    match answer {
        Ok(page) => {
            let more = page.more_to_follow;
            let cursor_changed = pos.cursor.as_deref() != Some(page.cursor.as_str());
            let (next_phase, continue_now) = match (was_fetch, more) {
                (_, true) => (if was_fetch { Phase::Fetch } else { Phase::Sync }, true),
                (true, false) => (Phase::Sync, true),
                (false, false) => (Phase::Sync, false),
            };
            Ok(Step::Page(PageStep {
                cursor: page.cursor.clone(),
                cursor_changed,
                was_fetch,
                more_to_follow: more,
                next: SyncPosition { phase: next_phase, cursor: (!page.cursor.is_empty()).then(|| page.cursor.clone()) },
                continue_now,
                fetched_until: page.fetched_until,
                devices: page.devices,
            }))
        }
        Err(DepError::ExhaustedCursor) if was_fetch && pos.cursor.is_some() => Ok(Step::Restart(RestartStep {
            next: SyncPosition { phase: Phase::Sync, cursor: pos.cursor.clone() },
            reason: RestartReason::Exhausted,
            clear_stored_cursor: false,
        })),
        Err(e @ (DepError::ExpiredCursor | DepError::InvalidCursor)) if pos.cursor.is_some() => Ok(Step::Restart(RestartStep {
            next: SyncPosition { phase: Phase::Fetch, cursor: None },
            reason: RestartReason::CursorRejected(e),
            clear_stored_cursor: true,
        })),
        Err(e) => Err(e),
    }
}

/// One call to Apple and what to do with its answer.
pub async fn sync_step(client: &DepClient, pos: &SyncPosition, limit: Option<u32>) -> Result<Step, DepError> {
    let answer = match plan(pos) {
        Call::Fetch { cursor } => client.fetch_devices(cursor.as_deref(), limit).await,
        Call::Sync { cursor } => client.sync_devices(&cursor, limit).await,
    };
    decide(pos, answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(cursor: &str, more: bool, n: usize) -> DevicePage {
        DevicePage {
            cursor: cursor.into(),
            more_to_follow: more,
            devices: (0..n).map(|i| Device { serial_number: format!("S{i}"), ..Device::default() }).collect(),
            ..DevicePage::default()
        }
    }
    fn pos(phase: Phase, cursor: Option<&str>) -> SyncPosition {
        SyncPosition { phase, cursor: cursor.map(str::to_owned) }
    }
    fn page_step(s: Step) -> PageStep {
        match s {
            Step::Page(p) => p,
            Step::Restart(r) => panic!("expected a page, got {r:?}"),
        }
    }

    #[test]
    fn resume_starts_with_a_fetch_and_drops_an_empty_cursor() {
        assert_eq!(SyncPosition::resume(None), pos(Phase::Fetch, None));
        assert_eq!(SyncPosition::resume(Some("".into())), pos(Phase::Fetch, None));
        assert_eq!(SyncPosition::resume(Some("c".into())), pos(Phase::Fetch, Some("c")));
    }

    #[test]
    fn plan_picks_the_call() {
        assert_eq!(plan(&pos(Phase::Fetch, None)), Call::Fetch { cursor: None });
        assert_eq!(plan(&pos(Phase::Fetch, Some("c"))), Call::Fetch { cursor: Some("c".into()) });
        assert_eq!(plan(&pos(Phase::Sync, Some("c"))), Call::Sync { cursor: "c".into() });
        // A sync with nothing to sync from is a fetch.
        assert_eq!(plan(&pos(Phase::Sync, None)), Call::Fetch { cursor: None });
    }

    #[test]
    fn a_fetch_with_more_continues_the_fetch() {
        let p = page_step(decide(&pos(Phase::Fetch, None), Ok(page("c1", true, 2))).unwrap());
        assert!(p.was_fetch && p.more_to_follow && p.continue_now && p.cursor_changed);
        assert_eq!(p.next, pos(Phase::Fetch, Some("c1")));
        assert_eq!(p.devices.len(), 2);
    }

    #[test]
    fn a_finished_fetch_goes_straight_to_one_sync() {
        let p = page_step(decide(&pos(Phase::Fetch, Some("c1")), Ok(page("c2", false, 1))).unwrap());
        assert!(p.continue_now);
        assert_eq!(p.next, pos(Phase::Sync, Some("c2")));
    }

    #[test]
    fn a_sync_with_more_continues_and_a_finished_sync_stops() {
        let p = page_step(decide(&pos(Phase::Sync, Some("c2")), Ok(page("c3", true, 1))).unwrap());
        assert!(p.continue_now && !p.was_fetch);
        assert_eq!(p.next, pos(Phase::Sync, Some("c3")));
        let p = page_step(decide(&pos(Phase::Sync, Some("c3")), Ok(page("c3", false, 0))).unwrap());
        assert!(!p.continue_now && !p.cursor_changed);
        assert_eq!(p.next, pos(Phase::Sync, Some("c3")));
    }

    #[test]
    fn exhausted_on_a_fetch_means_sync_from_that_cursor() {
        let s = decide(&pos(Phase::Fetch, Some("c9")), Err(DepError::ExhaustedCursor)).unwrap();
        assert_eq!(s, Step::Restart(RestartStep { next: pos(Phase::Sync, Some("c9")), reason: RestartReason::Exhausted, clear_stored_cursor: false }));
    }

    #[test]
    fn expired_or_invalid_cursors_start_over_from_a_fetch() {
        for e in [DepError::ExpiredCursor, DepError::InvalidCursor] {
            for p in [pos(Phase::Fetch, Some("c")), pos(Phase::Sync, Some("c"))] {
                let s = decide(&p, Err(e.clone())).unwrap();
                assert_eq!(s, Step::Restart(RestartStep { next: pos(Phase::Fetch, None), reason: RestartReason::CursorRejected(e.clone()), clear_stored_cursor: true }));
            }
        }
    }

    #[test]
    fn a_cursor_error_with_no_cursor_is_returned_so_the_loop_cannot_spin() {
        for e in [DepError::ExpiredCursor, DepError::InvalidCursor, DepError::ExhaustedCursor] {
            assert_eq!(decide(&pos(Phase::Fetch, None), Err(e.clone())).unwrap_err(), e);
        }
        assert_eq!(decide(&pos(Phase::Sync, Some("c")), Err(DepError::ExhaustedCursor)).unwrap_err(), DepError::ExhaustedCursor);
    }

    #[test]
    fn other_errors_pass_through() {
        for e in [DepError::TermsNotSigned, DepError::Unauthorized, DepError::Timeout, DepError::RateLimited { retry_after: None }] {
            assert_eq!(decide(&pos(Phase::Sync, Some("c")), Err(e.clone())).unwrap_err(), e);
        }
    }
}
