//! The client's only source of time, so waits can be driven by a test.
//!
//! Everything that waits or reads the time in this crate goes through [`Clock`]: backoff sleeps, the rate limiter, the
//! per-call deadline, `Retry-After` dates and the OAuth timestamp. [`SystemClock`] is the production one; it uses
//! tokio's timer, so a test that pauses tokio's time (`start_paused`) drives it without waiting.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, SystemTime};

use tokio::time::Instant;

/// A boxed sleep. Dropping it stops the wait.
pub type Sleep<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// Time, waiting and randomness for the client.
pub trait Clock: Send + Sync + fmt::Debug + 'static {
    /// A monotonic reading. Only differences between two readings mean anything.
    fn now(&self) -> Instant;
    /// Wall-clock time, for HTTP dates and the OAuth timestamp.
    fn unix_now(&self) -> SystemTime;
    /// Completes after `d`. The future holds nothing: dropping it cancels the wait.
    fn sleep(&self, d: Duration) -> Sleep<'_>;
    /// A number in `[0, 1]` for backoff jitter.
    fn random(&self) -> f64 {
        // The top 53 bits of 128 random bits fill an f64 mantissa exactly.
        let bits = uuid::Uuid::new_v4().as_u128() >> 75;
        bits as f64 / (1u64 << 53) as f64
    }
}

/// The real clock: tokio's timer and the system's wall clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn unix_now(&self) -> SystemTime {
        SystemTime::now()
    }
    fn sleep(&self, d: Duration) -> Sleep<'_> {
        Box::pin(tokio::time::sleep(d))
    }
}
