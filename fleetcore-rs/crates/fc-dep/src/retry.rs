//! The bounded retry policy and the per-account rate limiter.
//!
//! Apple's documentation states no rate limit and no retry rule for these endpoints (see `APPLE-API.md`), so both
//! defaults are conservative guesses and both are configurable. The one documented throttle is per device in an assign
//! answer (`THROTTLED` and `retry_after_seconds`, `X-Server-Protocol-Version` 9 and 10); the client honors it.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use crate::clock::Clock;

/// How hard one call tries before it gives up.
#[derive(Debug, Clone, PartialEq)]
pub struct RetryPolicy {
    /// Attempts per call, the first included. 1 means never retry.
    pub max_attempts: u32,
    /// Backoff before the second attempt; doubles each time.
    pub base_delay: Duration,
    /// Backoff never grows past this (a `Retry-After` from Apple is honored even when longer).
    pub max_delay: Duration,
    /// Everything one call may spend, waiting and limiter spacing included. A wait that would cross it is not started.
    pub deadline: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self { max_attempts: 5, base_delay: Duration::from_secs(1), max_delay: Duration::from_secs(60), deadline: Duration::from_secs(300) }
    }
}

impl RetryPolicy {
    /// One attempt, no waiting: the caller decides what to do with every failure.
    pub fn none() -> Self {
        Self { max_attempts: 1, ..Self::default() }
    }

    /// The upper bound of the backoff before attempt `attempt + 1`: `base * 2^(attempt - 1)`, capped.
    pub fn backoff_cap(&self, attempt: u32) -> Duration {
        let shift = attempt.saturating_sub(1).min(32);
        self.base_delay.saturating_mul(1u32.checked_shl(shift).unwrap_or(u32::MAX)).min(self.max_delay)
    }
}

/// A token bucket in front of every request to Apple: up to `burst` calls at once, then one per `interval`.
#[derive(Debug, Clone, PartialEq)]
pub struct RateLimit {
    pub burst: u32,
    pub interval: Duration,
}

impl Default for RateLimit {
    /// Five calls at once, then one per second. Not Apple's number (Apple states none): low enough that a sync loop
    /// paging through a large account does not look like a burst.
    fn default() -> Self {
        Self { burst: 5, interval: Duration::from_secs(1) }
    }
}

impl RateLimit {
    /// No spacing at all.
    pub fn unlimited() -> Self {
        Self { burst: u32::MAX, interval: Duration::ZERO }
    }
}

struct State {
    /// The generic cell rate algorithm's theoretical arrival time: when the bucket is next completely empty.
    tat: Instant,
    /// Set after Apple said to wait: nobody sends before this.
    blocked_until: Option<Instant>,
}

/// Spaces calls and holds everyone back when Apple asks for a pause.
pub(crate) struct Limiter {
    clock: Arc<dyn Clock>,
    cfg: RateLimit,
    state: Mutex<State>,
}

/// A slot taken in the bucket. Dropped before its wait ends, it hands the slot back.
struct Slot<'a> {
    limiter: &'a Limiter,
    taken: bool,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if !self.taken {
            let mut st = self.limiter.state.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(t) = st.tat.checked_sub(self.limiter.cfg.interval) {
                st.tat = t;
            }
        }
    }
}

impl Limiter {
    pub(crate) fn new(clock: Arc<dyn Clock>, cfg: RateLimit) -> Self {
        let now = clock.now();
        Self { clock, cfg, state: Mutex::new(State { tat: now, blocked_until: None }) }
    }

    /// Waits for a slot. `Err(needed)` when the wait would end after `deadline`; nothing is taken then.
    pub(crate) async fn acquire(&self, deadline: Instant) -> Result<Duration, Duration> {
        let wait = {
            let now = self.clock.now();
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let pause = st.blocked_until.filter(|b| *b > now).unwrap_or(now);
            let by_bucket = if self.cfg.interval.is_zero() {
                now
            } else {
                let spare = self.cfg.interval.saturating_mul(self.cfg.burst.max(1) - 1);
                st.tat.checked_sub(spare).unwrap_or(now)
            };
            let allow_at = now.max(pause).max(by_bucket);
            if allow_at > deadline {
                return Err(allow_at.saturating_duration_since(now));
            }
            if !self.cfg.interval.is_zero() {
                st.tat = st.tat.max(allow_at) + self.cfg.interval;
            }
            allow_at.saturating_duration_since(now)
        };
        let mut slot = Slot { limiter: self, taken: self.cfg.interval.is_zero() };
        if !wait.is_zero() {
            self.clock.sleep(wait).await;
        }
        slot.taken = true;
        Ok(wait)
    }

    /// Apple asked for a pause of `d`: no call leaves before it passes.
    pub(crate) fn pause_for(&self, d: Duration) {
        let until = self.clock.now() + d;
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.blocked_until = Some(st.blocked_until.map_or(until, |b| b.max(until)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::SystemClock;

    #[test]
    fn backoff_doubles_and_is_capped() {
        let p = RetryPolicy::default();
        let caps: Vec<_> = (1..=8).map(|a| p.backoff_cap(a).as_secs()).collect();
        assert_eq!(caps, [1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(p.backoff_cap(u32::MAX), Duration::from_secs(60));
    }

    fn limiter(burst: u32, secs: u64) -> Limiter {
        Limiter::new(Arc::new(SystemClock), RateLimit { burst, interval: Duration::from_secs(secs) })
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_goes_at_once_and_the_rest_are_spaced() {
        let l = limiter(3, 2);
        let t0 = Instant::now();
        let far = t0 + Duration::from_secs(3600);
        for _ in 0..3 {
            assert_eq!(l.acquire(far).await, Ok(Duration::ZERO));
        }
        assert_eq!(Instant::now(), t0);
        assert_eq!(l.acquire(far).await, Ok(Duration::from_secs(2)));
        assert_eq!(l.acquire(far).await, Ok(Duration::from_secs(2)));
        assert_eq!(Instant::now() - t0, Duration::from_secs(4));
    }

    #[tokio::test(start_paused = true)]
    async fn the_bucket_refills_while_idle() {
        let l = limiter(2, 1);
        let far = Instant::now() + Duration::from_secs(3600);
        l.acquire(far).await.unwrap();
        l.acquire(far).await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(l.acquire(far).await, Ok(Duration::ZERO));
        assert_eq!(l.acquire(far).await, Ok(Duration::ZERO));
        assert_eq!(l.acquire(far).await, Ok(Duration::from_secs(1)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_past_the_deadline_is_refused_and_takes_nothing() {
        let l = limiter(1, 10);
        let t0 = Instant::now();
        l.acquire(t0 + Duration::from_secs(5)).await.unwrap();
        assert_eq!(l.acquire(t0 + Duration::from_secs(5)).await, Err(Duration::from_secs(10)));
        assert_eq!(l.acquire(t0 + Duration::from_secs(15)).await, Ok(Duration::from_secs(10)));
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_wait_hands_the_slot_back() {
        let l = limiter(1, 10);
        let t0 = Instant::now();
        let far = t0 + Duration::from_secs(3600);
        l.acquire(far).await.unwrap();
        // Cancelled after one second of a ten second wait.
        assert!(tokio::time::timeout(Duration::from_secs(1), l.acquire(far)).await.is_err());
        // Without the refund this would wait another ten seconds (twenty from the start).
        l.acquire(far).await.unwrap();
        assert_eq!(Instant::now() - t0, Duration::from_secs(10));
    }

    #[tokio::test(start_paused = true)]
    async fn a_pause_from_apple_holds_everyone_back() {
        let l = Limiter::new(Arc::new(SystemClock), RateLimit::unlimited());
        let t0 = Instant::now();
        let far = t0 + Duration::from_secs(3600);
        l.pause_for(Duration::from_secs(30));
        l.pause_for(Duration::from_secs(5));
        assert_eq!(l.acquire(far).await, Ok(Duration::from_secs(30)));
        assert_eq!(Instant::now() - t0, Duration::from_secs(30));
        assert_eq!(l.acquire(far).await, Ok(Duration::ZERO));
    }
}
