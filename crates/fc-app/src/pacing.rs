//! Pacing of wake-ups: the push worker never wakes devices faster than the instance is serving them.
//!
//! A wake-up costs the engine about two device requests a moment later (the device polls, then reports), so the rate
//! at which wake-ups go out is the rate at which load arrives, one device round trip later. Left alone the worker
//! sends everything that is due as fast as APNs takes it, and a command to 20,000 devices arrives as 2,500 requests a
//! second on a database that commits fewer. This module decides how many wake-ups may be on their way at once.
//!
//! **The formulation is a window, not a rate.** `window` is the most wake-ups that may be *outstanding* on this
//! instance: sent, and not yet answered by the device coming back. A rate limit has to guess how long a device takes;
//! a window measures it, because a slow database makes devices come back late, outstanding wake-ups stay outstanding,
//! and the window is full: Little's law, the same reason TCP uses a congestion window and not a pacing rate. The
//! signal arrives one device round trip after the action, so the window also holds back the next wake-ups until
//! the answers to the last ones are in, and a cut is not repeated until the cut has had time to show its effect.
//!
//! **The window adapts with AIMD**, per instance, from signals the instance already has (see [`Signals`]):
//! * a device request refused in the last interval: the strongest signal. The window is cut by half the share of requests
//!   refused (as DCTCP cuts by the share of packets marked), at least 5% and at most 50%: a few refusals among many
//!   served mean the database is at its limit and cost a little, a storm of them halves the window;
//! * device requests waiting long for a database connection (a tenth of them for more than a quarter of
//!   `device.db_wait_ms`): the refusals are about to start, the window is multiplied by 0.7;
//! * the pool is saturated and requests queue behind it, two ticks in a row: multiplied by 0.85.
//!
//! While none of these holds and the window is in use, it grows: by 15% a tick (it doubles in about a second, about one device round trip, so the answer to a doubling is in before the next one) up to the size it last backed off
//! from (slow start, so an idle database is found quickly), then by `max(8, window / 32)` a tick (additive
//! increase, so the climb is steady and the sawtooth narrow).
//!
//! Why these numbers. Halving is Reno's constant and is kept for a storm; a refusal that is a few percent of the requests is a
//! database sitting at its limit, and cutting it to half there would give away a third of the throughput. 0.7 and 0.85 are for signals that come before the failure: the earlier the signal the
//! smaller the cut, so a database that is merely busy is not pushed back to the floor. The increase of
//! 1/32 of the window a tick (about 12% a second at 4 ticks a second) climbs back from a halving in about six
//! seconds, short enough that a command to a million devices does not crawl, long enough that a database at capacity
//! spends most of the cycle below it. After a cut nothing is cut again, and nothing grows, for 1.5 round trips (at least
//! one second, at most five): the signals of the wake-ups sent before the cut are still arriving. The window never
//! goes below 32 (one instance must always make progress, and a command to a few dozen devices must not wait) and
//! starts at 256 (a command to 100 devices goes out at once, before anything is known).
//!
//! A wake-up stays outstanding until the device is seen by this instance (any device request for it), or until
//! twice the smoothed round trip has passed (at least one second, at most ten), because behind a load balancer the
//! answer may reach another instance, and a device that is offline must not hold a place for ever. The round trip
//! is measured from the devices this instance does see.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// The window never goes below this: one instance must always make progress.
pub const WINDOW_MIN: f64 = 32.0;
/// The window a new instance starts with.
pub const WINDOW_INITIAL: f64 = 256.0;
/// The window never grows beyond this.
pub const WINDOW_MAX: f64 = 50_000.0;
/// The interval the increase is stated for; a tick that comes later or sooner grows the window in proportion.
const CONTROL: f64 = 0.25;
const SLOW_START_GROWTH: f64 = 0.15;
const INCREASE_MIN: f64 = 8.0;
const INCREASE_DIV: f64 = 32.0;
const CUT_REFUSAL_MAX: f64 = 0.5;
const CUT_REFUSAL_MIN: f64 = 0.95;
const CUT_SLOW: f64 = 0.7;
const CUT_SATURATED: f64 = 0.85;
const HOLD_OFF_MIN: f64 = 1.0;
const HOLD_OFF_MAX: f64 = 5.0;
const GRACE_MIN: f64 = 1.0;
const GRACE_MAX: f64 = 10.0;
const SRTT_INITIAL: f64 = 2.0;
/// The most an operator ceiling lets through in one burst, in seconds of its rate.
const BURST_SECS: f64 = 0.5;
/// How often an instance says it is alive, and how recent that must be to count.
pub const BEAT_EVERY: Duration = Duration::from_secs(5);
pub const BEAT_LIVE: Duration = Duration::from_secs(15);

/// Why the window was cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// A device request was refused.
    Refusal,
    /// Device requests waited long for a database connection.
    SlowAcquire,
    /// The pool is saturated and requests queue behind it.
    Saturated,
}

impl Reason {
    pub const ALL: [Reason; 3] = [Reason::Refusal, Reason::SlowAcquire, Reason::Saturated];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Refusal => "refusal",
            Self::SlowAcquire => "slow_acquire",
            Self::Saturated => "saturated",
        }
    }
}

/// What the instance saw since the last tick.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Signals {
    /// Device requests turned away (the in-flight limit, a connection wait that ran out).
    pub refused: u64,
    /// Device requests answered normally in the same time.
    pub served: u64,
    /// Device requests that took a database connection, and how many of them waited a quarter of the budget or more.
    pub acquires: u64,
    pub slow: u64,
    /// Every pool connection is in use now.
    pub saturated: bool,
    /// Device requests being served now, and the pool's size.
    pub in_flight: i64,
    pub pool_max: u32,
}

/// The counters the device path writes and the push worker reads. All atomics: the request path never takes a lock.
pub struct Health {
    refused: AtomicU64,
    served: AtomicU64,
    acquires: AtomicU64,
    slow: AtomicU64,
    slow_after_us: AtomicU64,
}

impl Health {
    pub(crate) fn new() -> Self {
        Self { refused: AtomicU64::new(0), served: AtomicU64::new(0), acquires: AtomicU64::new(0), slow: AtomicU64::new(0), slow_after_us: AtomicU64::new(250_000) }
    }

    pub(crate) fn refused(&self) {
        self.refused.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn served(&self) {
        self.served.fetch_add(1, Ordering::Relaxed);
    }

    /// A device request waited `waited` for a connection.
    pub(crate) fn acquired(&self, waited: Duration) {
        self.acquires.fetch_add(1, Ordering::Relaxed);
        if waited.as_micros() as u64 >= self.slow_after_us.load(Ordering::Relaxed) {
            self.slow.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// What counts as a slow wait: a quarter of `device.db_wait_ms`.
    pub(crate) fn set_slow_after(&self, db_wait: Duration) {
        self.slow_after_us.store((db_wait.as_micros() as u64 / 4).max(1000), Ordering::Relaxed);
    }

    /// The counts since the last call, which start over.
    pub(crate) fn take(&self) -> (u64, u64, u64, u64) {
        (self.refused.swap(0, Ordering::Relaxed), self.served.swap(0, Ordering::Relaxed), self.acquires.swap(0, Ordering::Relaxed), self.slow.swap(0, Ordering::Relaxed))
    }
}

/// The control law. Pure: time is passed in, so a test drives it with a simulated clock.
#[derive(Debug)]
pub struct Pacer {
    window: f64,
    ssthresh: f64,
    srtt: f64,
    hold_off_until: f64,
    last_tick: Option<f64>,
    soft_streak: u32,
    /// The window was filled by the last send, or found full: it, and not the queue, is what limits the rate.
    bound: bool,
    last_room: usize,
    tokens: f64,
    refilled_at: Option<f64>,
    /// Wake-ups sent and not yet seen, by when they were sent, and the same in the order they were sent (to expire).
    outstanding: HashMap<String, f64>,
    order: VecDeque<(f64, String)>,
    decreases: [u64; 3],
}

impl Default for Pacer {
    fn default() -> Self {
        Self::new()
    }
}

impl Pacer {
    pub fn new() -> Self {
        Self {
            window: WINDOW_INITIAL,
            ssthresh: WINDOW_MAX,
            srtt: SRTT_INITIAL,
            hold_off_until: 0.0,
            last_tick: None,
            soft_streak: 0,
            bound: false,
            last_room: 0,
            tokens: 0.0,
            refilled_at: None,
            outstanding: HashMap::new(),
            order: VecDeque::new(),
            decreases: [0; 3],
        }
    }

    /// The most wake-ups that may be outstanding now.
    pub fn window(&self) -> f64 {
        self.window
    }

    /// Wake-ups sent and not yet seen or expired.
    pub fn outstanding(&self) -> usize {
        self.outstanding.len()
    }

    /// The smoothed time from a wake-up to the device's first request, in seconds.
    pub fn srtt(&self) -> f64 {
        self.srtt
    }

    /// How many times the window was cut for each reason, in the order of [`Reason::ALL`].
    pub fn decreases(&self) -> [u64; 3] {
        self.decreases
    }

    fn grace(&self) -> f64 {
        (2.0 * self.srtt).clamp(GRACE_MIN, GRACE_MAX)
    }

    fn expire(&mut self, t: f64) {
        let grace = self.grace();
        while let Some((sent, _)) = self.order.front() {
            if sent + grace > t {
                break;
            }
            if let Some((sent, id)) = self.order.pop_front() {
                if self.outstanding.get(&id) == Some(&sent) {
                    self.outstanding.remove(&id);
                }
            }
        }
    }

    /// One control step: forget wake-ups that have been outstanding too long, then cut the window if a signal says so
    /// (returning why) or grow it if it is in use and everything is well.
    pub fn tick(&mut self, now: Duration, sig: &Signals) -> Option<Reason> {
        let t = now.as_secs_f64();
        let dt = self.last_tick.map_or(CONTROL, |l| (t - l).max(0.0));
        self.last_tick = Some(t);
        let scale = (dt / CONTROL).min(4.0);
        self.expire(t);
        let queued_behind_pool = sig.saturated && sig.in_flight > 2 * i64::from(sig.pool_max);
        self.soft_streak = if queued_behind_pool { self.soft_streak + 1 } else { 0 };
        let reason = if sig.refused > 0 {
            Some(Reason::Refusal)
        } else if sig.slow >= 3 && sig.slow * 10 >= sig.acquires {
            Some(Reason::SlowAcquire)
        } else if self.soft_streak >= 2 {
            Some(Reason::Saturated)
        } else {
            None
        };
        let in_use = std::mem::take(&mut self.bound) || self.outstanding.len() as f64 * 2.0 >= self.window;
        if t < self.hold_off_until {
            return None;
        }
        if let Some(r) = reason {
            let factor = match r {
                // The share of requests refused sets the cut (as DCTCP sets it by the share of packets marked): a few
                // refused among many served is a database at its limit and costs a little, a storm of them halves.
                Reason::Refusal => (1.0 - sig.refused as f64 / (sig.refused + sig.served).max(1) as f64 / 2.0).clamp(CUT_REFUSAL_MAX, CUT_REFUSAL_MIN),
                Reason::SlowAcquire => CUT_SLOW,
                Reason::Saturated => CUT_SATURATED,
            };
            self.window = (self.window * factor).max(WINDOW_MIN);
            self.ssthresh = self.window;
            self.hold_off_until = t + (1.5 * self.srtt).clamp(HOLD_OFF_MIN, HOLD_OFF_MAX);
            self.soft_streak = 0;
            self.decreases[r as usize] += 1;
            return Some(r);
        }
        if in_use {
            if self.window < self.ssthresh {
                self.window *= 1.0 + SLOW_START_GROWTH * scale;
            } else {
                self.window += INCREASE_MIN.max(self.window / INCREASE_DIV) * scale;
            }
            self.window = self.window.min(WINDOW_MAX);
        }
        None
    }

    /// How many wake-ups may be sent now: what the window has room for, at most `cap`, and with an operator `ceiling`
    /// (wake-ups a second for this instance) at most what that has accumulated since the last call.
    pub fn allowance(&mut self, now: Duration, ceiling: Option<f64>, cap: usize) -> usize {
        let room = (self.window.floor() as usize).saturating_sub(self.outstanding.len());
        self.last_room = room;
        if room == 0 {
            self.bound = true;
        }
        self.within_ceiling(now, ceiling, room.min(cap))
    }

    /// Like [`Pacer::allowance`] with no window (adaptive pacing is off): only the operator ceiling holds back.
    pub fn allowance_unwindowed(&mut self, now: Duration, ceiling: Option<f64>, cap: usize) -> usize {
        self.last_room = usize::MAX;
        self.within_ceiling(now, ceiling, cap)
    }

    fn within_ceiling(&mut self, now: Duration, ceiling: Option<f64>, mut n: usize) -> usize {
        let t = now.as_secs_f64();
        match ceiling {
            Some(rate) => {
                let burst = (rate * BURST_SECS).max(1.0);
                self.tokens = match self.refilled_at {
                    Some(l) => (self.tokens + rate * (t - l).max(0.0)).min(burst),
                    None => burst,
                };
                self.refilled_at = Some(t);
                n = n.min(self.tokens.floor() as usize);
            }
            None => self.refilled_at = None,
        }
        n
    }

    /// `n` wake-ups were sent with no window to account them in: only the ceiling's tokens are used up.
    pub fn spend(&mut self, n: usize) {
        self.tokens = (self.tokens - n as f64).max(0.0);
    }

    /// These wake-ups were sent: they are outstanding now.
    pub fn sent<'a>(&mut self, now: Duration, ids: impl IntoIterator<Item = &'a str>) {
        let t = now.as_secs_f64();
        let mut n = 0usize;
        for id in ids {
            n += 1;
            self.outstanding.insert(id.to_owned(), t);
            self.order.push_back((t, id.to_owned()));
        }
        self.tokens = (self.tokens - n as f64).max(0.0);
        if n > 0 && n >= self.last_room {
            self.bound = true;
        }
    }

    /// A request from this device reached this instance: its wake-up has been answered.
    pub fn seen(&mut self, id: &str, now: Duration) {
        if let Some(sent) = self.outstanding.remove(id) {
            let sample = (now.as_secs_f64() - sent).max(0.0);
            self.srtt = 0.875 * self.srtt + 0.125 * sample;
        }
    }
}

/// What an instance keeps for pacing: the control law behind a lock (taken by the push worker, and by a device request
/// only while wake-ups are outstanding), and the number of live instances.
pub struct Pacing {
    pacer: Mutex<Pacer>,
    outstanding: AtomicUsize,
    epoch: Instant,
    instances: AtomicU32,
    beat: Mutex<Option<Instant>>,
}

impl Pacing {
    pub(crate) fn new() -> Self {
        Self { pacer: Mutex::new(Pacer::new()), outstanding: AtomicUsize::new(0), epoch: Instant::now(), instances: AtomicU32::new(1), beat: Mutex::new(None) }
    }

    /// Time on this instance's own clock, the one the control law is driven by in production.
    pub(crate) fn now(&self) -> Duration {
        self.epoch.elapsed()
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Pacer> {
        self.pacer.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Records the number of outstanding wake-ups where the request path can read it without a lock.
    pub(crate) fn publish(&self, p: &Pacer) {
        self.outstanding.store(p.outstanding(), Ordering::Relaxed);
    }

    /// A device request for `id` was served or seen. Free (one atomic read) unless wake-ups are outstanding.
    pub(crate) fn seen(&self, id: &str, now: Duration) {
        if self.outstanding.load(Ordering::Relaxed) == 0 {
            return;
        }
        let mut p = self.lock();
        p.seen(id, now);
        self.publish(&p);
    }

    /// This instance has wake-ups out that nobody has answered: devices that come back now are probably those.
    pub(crate) fn waking(&self) -> bool {
        self.outstanding.load(Ordering::Relaxed) > 0
    }

    pub(crate) fn instances(&self) -> u32 {
        self.instances.load(Ordering::Relaxed).max(1)
    }

    pub(crate) fn set_instances(&self, n: u32) {
        self.instances.store(n.max(1), Ordering::Relaxed);
    }

    /// Whether the heartbeat is due, and if so, it is now counted as taken.
    pub(crate) fn beat_due(&self) -> bool {
        let mut b = self.beat.lock().unwrap_or_else(|p| p.into_inner());
        match *b {
            Some(at) if at.elapsed() < BEAT_EVERY => false,
            _ => {
                *b = Some(Instant::now());
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEALTHY: Signals = Signals { refused: 0, served: 100, acquires: 100, slow: 0, saturated: false, in_flight: 10, pool_max: 30 };
    const REFUSED: Signals = Signals { refused: 5, served: 0, acquires: 100, slow: 0, saturated: false, in_flight: 10, pool_max: 30 };

    fn at(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    /// One 100 ms step of a sender with unlimited demand and devices that answer after `rtt_ms`: returns what it sent.
    struct Rig {
        p: Pacer,
        ms: u64,
        next: u64,
        due: VecDeque<(u64, String)>,
        rtt_ms: u64,
    }

    impl Rig {
        fn new(rtt_ms: u64) -> Self {
            Self { p: Pacer::new(), ms: 0, next: 0, due: VecDeque::new(), rtt_ms }
        }

        fn step(&mut self, sig: &Signals, ceiling: Option<f64>) -> usize {
            self.ms += 100;
            while self.due.front().is_some_and(|(t, _)| *t <= self.ms) {
                let (_, id) = self.due.pop_front().unwrap();
                self.p.seen(&id, at(self.ms));
            }
            self.p.tick(at(self.ms), sig);
            let n = self.p.allowance(at(self.ms), ceiling, usize::MAX);
            let ids: Vec<String> = (0..n).map(|i| format!("d{}", self.next + i as u64)).collect();
            self.next += n as u64;
            self.p.sent(at(self.ms), ids.iter().map(String::as_str));
            for id in ids {
                self.due.push_back((self.ms + self.rtt_ms, id));
            }
            n
        }
    }

    #[test]
    fn a_small_burst_goes_out_at_once() {
        let mut p = Pacer::new();
        p.tick(at(100), &HEALTHY);
        assert!(p.allowance(at(100), None, usize::MAX) >= 200, "a fresh instance must let a few hundred wake-ups out in one go");
        let mut r = Rig::new(500);
        assert!(r.step(&HEALTHY, None) >= 200);
    }

    #[test]
    fn it_ramps_up_while_healthy_and_stays_under_the_ceiling() {
        let mut r = Rig::new(1000);
        let start = r.p.window();
        for _ in 0..40 {
            r.step(&HEALTHY, None);
        }
        assert!(r.p.window() > 4.0 * start, "window {}", r.p.window());
        for _ in 0..300 {
            r.step(&HEALTHY, None);
        }
        assert_eq!(r.p.window(), WINDOW_MAX);
        assert!(r.p.outstanding() as f64 <= WINDOW_MAX);
    }

    #[test]
    fn it_does_not_grow_when_nothing_needs_the_room() {
        let mut p = Pacer::new();
        for i in 1..200 {
            p.tick(at(i * 100), &HEALTHY);
            assert_eq!(p.allowance(at(i * 100), None, 10), 10);
            // Ten allowed, none sent: the queue was empty, the window was not what limited anything.
        }
        assert_eq!(p.window(), WINDOW_INITIAL);
    }

    #[test]
    fn a_refusal_halves_the_window_at_once_and_is_not_cut_twice_for_the_same_wave() {
        let mut r = Rig::new(1000);
        for _ in 0..60 {
            r.step(&HEALTHY, None);
        }
        let before = r.p.window();
        r.step(&REFUSED, None);
        let after = r.p.window();
        assert!((after - before * 0.5).abs() < 1.0, "{before} -> {after}");
        // The refusals of wake-ups sent before the cut keep arriving for a round trip: no second cut, no growth.
        for _ in 0..8 {
            r.step(&REFUSED, None);
        }
        assert_eq!(r.p.window(), after);
        assert_eq!(r.p.decreases()[Reason::Refusal as usize], 1);
        // Still refused after the hold-off: cut again.
        for _ in 0..30 {
            r.step(&REFUSED, None);
        }
        assert!(r.p.window() < after);
    }

    #[test]
    fn a_few_refusals_among_many_served_cut_a_little() {
        let mut r = Rig::new(1000);
        for _ in 0..60 {
            r.step(&HEALTHY, None);
        }
        let w = r.p.window();
        r.step(&Signals { refused: 3, served: 97, ..HEALTHY }, None);
        assert!((r.p.window() - w * 0.95).abs() < 1.0, "{w} -> {}", r.p.window());
    }

    #[test]
    fn the_floor_and_the_ceiling_hold() {
        let mut r = Rig::new(1000);
        for _ in 0..2000 {
            r.step(&REFUSED, None);
        }
        assert_eq!(r.p.window(), WINDOW_MIN);
        assert!(r.step(&REFUSED, None) <= WINDOW_MIN as usize);
    }

    #[test]
    fn slow_connection_waits_cut_gently_before_anything_is_refused() {
        let mut r = Rig::new(1000);
        for _ in 0..60 {
            r.step(&HEALTHY, None);
        }
        let before = r.p.window();
        r.step(&Signals { acquires: 100, slow: 20, ..HEALTHY }, None);
        assert!((r.p.window() - before * 0.7).abs() < 1.0);
        assert_eq!(r.p.decreases()[Reason::SlowAcquire as usize], 1);
        // One slow request in a hundred is not a signal.
        let w = r.p.window();
        for _ in 0..50 {
            r.step(&Signals { acquires: 100, slow: 1, ..HEALTHY }, None);
        }
        assert!(r.p.window() >= w);
    }

    #[test]
    fn a_saturated_pool_needs_two_ticks_in_a_row() {
        let mut r = Rig::new(1000);
        for _ in 0..60 {
            r.step(&HEALTHY, None);
        }
        let queued = Signals { saturated: true, in_flight: 100, ..HEALTHY };
        let before = r.p.window();
        r.step(&queued, None);
        assert!(r.p.window() >= before);
        r.step(&HEALTHY, None);
        r.step(&queued, None);
        assert!(r.p.window() >= before, "not in a row");
        let w = r.p.window();
        r.step(&queued, None);
        assert!((r.p.window() - w * 0.85).abs() < 1.0, "{} {}", w, r.p.window());
        assert_eq!(r.p.decreases()[Reason::Saturated as usize], 1);
    }

    #[test]
    fn the_window_bounds_what_is_outstanding() {
        let mut p = Pacer::new();
        let mut next = 0;
        // Nobody answers: whatever the demand, outstanding wake-ups never exceed the window.
        for i in 1..=30u64 {
            p.tick(at(i * 100), &HEALTHY);
            let n = p.allowance(at(i * 100), None, usize::MAX);
            let ids: Vec<String> = (0..n).map(|k| format!("d{}", next + k)).collect();
            next += n;
            p.sent(at(i * 100), ids.iter().map(String::as_str));
            assert!(p.outstanding() as f64 <= p.window().floor() + 0.5, "{} > {}", p.outstanding(), p.window());
        }
        // Unanswered wake-ups give their places back after a while (the device is offline, or answered elsewhere).
        p.tick(at(60_000), &HEALTHY);
        assert_eq!(p.outstanding(), 0);
        assert!(p.allowance(at(60_000), None, usize::MAX) >= WINDOW_INITIAL as usize);
    }

    #[test]
    fn an_answer_gives_its_place_back_at_once_and_measures_the_round_trip() {
        let mut p = Pacer::new();
        p.sent(at(0), ["a", "b"]);
        assert_eq!(p.outstanding(), 2);
        p.seen("a", at(400));
        assert_eq!(p.outstanding(), 1);
        assert!(p.srtt() < SRTT_INITIAL);
        p.seen("a", at(500));
        p.seen("zzz", at(500));
        assert_eq!(p.outstanding(), 1);
    }

    #[test]
    fn a_wake_up_sent_again_is_one_place_and_expires_by_its_latest_send() {
        let mut p = Pacer::new();
        p.sent(at(0), ["a"]);
        p.sent(at(3000), ["a"]);
        assert_eq!(p.outstanding(), 1);
        p.tick(at(3500), &HEALTHY);
        assert_eq!(p.outstanding(), 1, "the first send's expiry must not release the second");
        p.tick(at(20_000), &HEALTHY);
        assert_eq!(p.outstanding(), 0);
    }

    #[test]
    fn the_operator_ceiling_holds_over_time_and_with_a_burst_of_half_a_second() {
        let mut r = Rig::new(10);
        let mut sent = 0;
        for _ in 0..100 {
            sent += r.step(&HEALTHY, Some(100.0));
        }
        // 10 s at 100 a second, plus the half second of burst the bucket starts with.
        assert!((900..=1050).contains(&sent), "{sent}");
        // A rate below one a tick still gets through.
        let mut r = Rig::new(10);
        let sent: usize = (0..100).map(|_| r.step(&HEALTHY, Some(0.5))).sum();
        assert!((3..=8).contains(&sent), "{sent}");
    }

    #[test]
    fn after_a_cut_it_climbs_back_in_a_few_seconds() {
        let mut r = Rig::new(1000);
        for _ in 0..80 {
            r.step(&HEALTHY, None);
        }
        let top = r.p.window();
        r.step(&REFUSED, None);
        let low = r.p.window();
        let mut steps = 0;
        while r.p.window() < top * 0.95 && steps < 1000 {
            r.step(&HEALTHY, None);
            steps += 1;
        }
        assert!(r.p.window() < top * 3.0);
        assert!(steps < 120, "{steps} steps from {low} to {top}");
    }
}
