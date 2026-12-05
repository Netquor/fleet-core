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
//! signal arrives one device round trip after the action, so a cut is not repeated until the cut has had time to
//! show its effect.
//!
//! **Three levels of memory** keep a wave of commands (10 to 40 seconds long) from spending itself on learning:
//! * `window`, what may be outstanding now;
//! * `good`, the largest window that ran clean (no signal for 3 s and 1.5 round trips). It survives cuts and idle time:
//!   a refusal storm cuts the window to the floor, and as soon as the signals have been quiet for 3 s the window is put
//!   back to `good` (and while wake-ups are being sent it climbs back by doubling every half round trip, at most one
//!   second). It is lowered, to 0.85 of itself, only when a cut hits at `good` itself and is either mild (the database at
//!   its limit) or comes within 10 s of the window getting back to `good` (a storm that is over does not come back;
//!   a lost capacity does): then `good` was too high;
//! * `ssthresh`, where the first climb stops (never, until the first cut).
//!
//! **Climbing.** The window starts at 2,048 per instance (a command to a few thousand devices goes out at once). While
//! it is the limit (the last send filled it) and the signals are clean it doubles every smoothed round trip (0.5 to
//! 2 s) up to the larger of `ssthresh` and `good`, so an instance reaches tens of thousands in about five seconds.
//! Above that it grows by `max(8, window / 32)` per 250 ms (additive increase: about 12% a second), which probes for a
//! larger capacity without a sawtooth.
//!
//! **Signals** are summed over at least 200 ms before they are judged, so a handful of requests cannot make a share:
//! * a device request refused: the window is cut by half the share of requests refused (as DCTCP cuts by the share of
//!   packets marked), at least 3% and at most 50%: a few refusals among thousands served mean the database is at its
//!   limit and cost a little, a storm halves the window;
//! * at least 5 device requests, and a fifth of them, waited half of `device.db_wait_ms` or more for a connection, for two
//!   full seconds: multiplied by 0.85. A spike of a second or less is normal load and cuts nothing, and the
//!   signal must build up again for two seconds after a cut;
//! * the pool is full and more than twice its size of device requests are in flight, for two full seconds: multiplied by 0.85.
//!
//! After a cut nothing is cut or grown for 1.5 round trips (1 to 3 s): the signals of the wake-ups sent before the cut
//! are still arriving. The window never goes below 32 or above 100,000.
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
pub const WINDOW_INITIAL: f64 = 2048.0;
/// The window never grows beyond this.
pub const WINDOW_MAX: f64 = 100_000.0;
/// The interval the additive increase is stated for; an evaluation that comes later or sooner grows the window in proportion.
const CONTROL: f64 = 0.25;
/// Signals are summed over at least this long before they are judged.
const EVAL_EVERY: f64 = 0.2;
const INCREASE_MIN: f64 = 8.0;
const INCREASE_DIV: f64 = 32.0;
const CUT_REFUSAL_MAX: f64 = 0.5;
const CUT_REFUSAL_MIN: f64 = 0.97;
const CUT_SLOW: f64 = 0.85;
const CUT_SATURATED: f64 = 0.85;
/// A cut gentler than this is the database at its limit; harsher, a storm.
const MILD_CUT: f64 = 0.8;
/// How long signals may go on without a gap of `QUIET` before `good` starts coming down.
const EPISODE_GRACE: f64 = 30.0;
/// What `good` becomes when a cut shows it was too high.
const GOOD_CUT: f64 = 0.85;
/// How long a slow-connection or saturation condition must last before it cuts.
const SUSTAIN: f64 = 2.0;
/// How long the signals must be quiet before the window is put back to `good`, and before `good` is raised.
const QUIET: f64 = 3.0;
const HOLD_OFF_MIN: f64 = 1.0;
const HOLD_OFF_MAX: f64 = 3.0;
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

/// What a push round did about pacing: how the worker should wait before the next one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pace {
    /// Nothing may go out now (the window is full, or the ceiling's tokens are used): come back after a tick.
    Held,
    /// As many as were allowed were claimed: more are probably waiting, go on at once.
    More,
    /// Fewer than allowed were due: the queue is empty, wait for the poll interval or a notification.
    Drained,
}

/// What the instance saw since the last tick.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Signals {
    /// Device requests turned away (the in-flight limit, a connection wait that ran out).
    pub refused: u64,
    /// Device requests answered normally in the same time.
    pub served: u64,
    /// Device requests that took a database connection, and how many of them waited half the budget or more.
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
        Self { refused: AtomicU64::new(0), served: AtomicU64::new(0), acquires: AtomicU64::new(0), slow: AtomicU64::new(0), slow_after_us: AtomicU64::new(500_000) }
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

    /// What counts as a slow wait: half of `device.db_wait_ms`.
    pub(crate) fn set_slow_after(&self, db_wait: Duration) {
        self.slow_after_us.store((db_wait.as_micros() as u64 / 2).max(1000), Ordering::Relaxed);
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
    good: f64,
    srtt: f64,
    hold_off_until: f64,
    /// The factor of the cut the hold-off is for (1.0 when none).
    cut_factor: f64,
    last_eval: Option<f64>,
    /// The last time any signal was on (a refusal, a slow wait, a saturated pool).
    last_signal: f64,
    /// When `good` next comes down if the signals have not stopped.
    decay_at: f64,
    acc: Signals,
    slow_since: Option<f64>,
    soft_since: Option<f64>,
    /// Since when the window has been at `good` (within 10%), if it is.
    at_good_since: Option<f64>,
    /// The window at recent evaluations, to learn what ran clean.
    trail: VecDeque<(f64, f64)>,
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
            good: WINDOW_INITIAL,
            srtt: SRTT_INITIAL,
            hold_off_until: 0.0,
            cut_factor: 1.0,
            last_eval: None,
            last_signal: -1e9,
            decay_at: 0.0,
            acc: Signals::default(),
            slow_since: None,
            soft_since: None,
            at_good_since: None,
            trail: VecDeque::new(),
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

    /// The largest window that ran clean: what the next wave starts from.
    pub fn good(&self) -> f64 {
        self.good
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

    /// One control step. Forgets wake-ups that have been outstanding too long, adds `sig` to what has been seen
    /// since the last judgment, and, when at least 200 ms have passed since it, judges: cuts the window if a signal
    /// says so (returning why), puts it back to `good` after quiet, or grows it if it is in use and all is well.
    pub fn tick(&mut self, now: Duration, sig: &Signals) -> Option<Reason> {
        let t = now.as_secs_f64();
        self.expire(t);
        self.acc.refused += sig.refused;
        self.acc.served += sig.served;
        self.acc.acquires += sig.acquires;
        self.acc.slow += sig.slow;
        let since = self.last_eval.map_or(CONTROL, |l| (t - l).max(0.0));
        if self.last_eval.is_some() && since < EVAL_EVERY {
            return None;
        }
        self.last_eval = Some(t);
        let s = std::mem::take(&mut self.acc);
        let scale = (since / CONTROL).min(4.0);

        let slow_cond = s.slow >= 5 && s.slow * 5 >= s.acquires;
        let soft_cond = sig.saturated && sig.in_flight > 2 * i64::from(sig.pool_max);
        self.slow_since = if slow_cond { self.slow_since.or(Some(t)) } else { None };
        self.soft_since = if soft_cond { self.soft_since.or(Some(t)) } else { None };
        let sustained = |since: Option<f64>| since.is_some_and(|x| t - x >= SUSTAIN);
        let reason = if s.refused > 0 {
            Some(Reason::Refusal)
        } else if sustained(self.slow_since) {
            Some(Reason::SlowAcquire)
        } else if sustained(self.soft_since) {
            Some(Reason::Saturated)
        } else {
            None
        };
        if s.refused > 0 || slow_cond || soft_cond {
            if t - self.last_signal >= QUIET {
                self.decay_at = t + EPISODE_GRACE;
            }
            self.last_signal = t;
            // Signals that never stop for longer than a storm lasts are not a storm: what was good is not any more, and
            // it comes down towards what the window can do, a step every 15 s, after the first 30 s.
            if t >= self.decay_at {
                self.good = (self.good * GOOD_CUT).max(self.window).max(WINDOW_MIN);
                self.decay_at = t + 15.0;
            }
        }
        let in_use = std::mem::take(&mut self.bound) || self.outstanding.len() as f64 * 2.0 >= self.window;

        // What ran clean: the window as it was long enough ago for its signals to have arrived.
        self.trail.push_back((t, self.window));
        let lag = QUIET.max(1.5 * self.srtt);
        while self.trail.get(1).is_some_and(|(at, _)| t - at >= lag) {
            self.trail.pop_front();
        }
        if t - self.last_signal >= lag {
            if let Some(&(at, w)) = self.trail.front() {
                if t - at >= lag {
                    self.good = self.good.max(w).min(WINDOW_MAX);
                }
            }
        }
        // Quiet again: a cut that was a storm's must not pin the next wave low.
        if t - self.last_signal >= QUIET && self.window < self.good {
            self.window = self.good;
        }
        if self.window >= 0.9 * self.good {
            self.at_good_since.get_or_insert(t);
        } else {
            self.at_good_since = None;
        }
        let hold = t < self.hold_off_until;
        if !hold {
            self.cut_factor = 1.0;
        }
        if let Some(r) = reason {
            let factor = match r {
                // The share of requests refused sets the cut (as DCTCP sets it by the share of packets marked): a few
                // refused among many served is a database at its limit and costs a little, a storm of them halves.
                Reason::Refusal => (1.0 - s.refused as f64 / (s.refused + s.served).max(1) as f64 / 2.0).clamp(CUT_REFUSAL_MAX, CUT_REFUSAL_MIN),
                Reason::SlowAcquire => CUT_SLOW,
                Reason::Saturated => CUT_SATURATED,
            };
            // The first judgment of a storm is often diluted by the requests served just before it. During the hold-off
            // only a clearly harsher refusal share cuts again, by the difference.
            let mut apply = factor;
            if hold {
                if r == Reason::Refusal && factor + 0.15 < self.cut_factor {
                    apply = factor / self.cut_factor;
                } else {
                    return None;
                }
            }
            let before = self.window;
            self.window = (before * apply).max(WINDOW_MIN);
            // `good` is lowered by a cut that hits it: a mild one (the database at its limit), or a harsh one soon after
            // the window got back to `good` (a storm that is over does not come back; a lost capacity does).
            let came_back = self.at_good_since.is_some_and(|since| t - since < 10.0);
            if before >= 0.9 * self.good && (factor > MILD_CUT || came_back) {
                self.good = (self.good * GOOD_CUT).max(self.window).max(WINDOW_MIN);
            }
            self.ssthresh = self.window;
            if !hold {
                self.hold_off_until = t + (1.5 * self.srtt).clamp(HOLD_OFF_MIN, HOLD_OFF_MAX);
            }
            self.cut_factor = factor;
            self.slow_since = None;
            self.soft_since = None;
            self.trail.clear();
            self.at_good_since = None;
            self.decreases[r as usize] += 1;
            return Some(r);
        }
        if hold {
            return None;
        }
        if in_use && reason.is_none() && !(slow_cond || soft_cond) {
            let target = self.ssthresh.max(self.good);
            if self.window < target {
                // Doubling every smoothed round trip; back to a level known to be good, every half of it.
                let doubling = if self.window < self.good { (0.5 * self.srtt).clamp(0.25, 1.0) } else { self.srtt.clamp(0.5, 2.0) };
                self.window = (self.window * 2f64.powf(since / doubling)).min(target);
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
    const SLOW: Signals = Signals { acquires: 100, slow: 30, ..HEALTHY };

    fn at(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    /// A sender with demand that can be switched off, devices that answer after `rtt_ms`, and, when `cap` is set, a
    /// database that refuses requests once more than `cap` wake-ups are outstanding. A step is 100 ms.
    struct Rig {
        p: Pacer,
        ms: u64,
        next: u64,
        due: VecDeque<(u64, String)>,
        rtt_ms: u64,
        cap: Option<usize>,
    }

    impl Rig {
        fn new(rtt_ms: u64) -> Self {
            Self { p: Pacer::new(), ms: 0, next: 0, due: VecDeque::new(), rtt_ms, cap: None }
        }

        fn with_cap(rtt_ms: u64, cap: usize) -> Self {
            Self { cap: Some(cap), ..Self::new(rtt_ms) }
        }

        fn step_with(&mut self, sig: Option<&Signals>, demand: bool, ceiling: Option<f64>) -> usize {
            self.ms += 100;
            while self.due.front().is_some_and(|(t, _)| *t <= self.ms) {
                let (_, id) = self.due.pop_front().unwrap();
                self.p.seen(&id, at(self.ms));
            }
            let own;
            let sig = match (sig, self.cap) {
                (Some(s), _) => s,
                (None, Some(cap)) if self.p.outstanding() > cap => {
                    own = Signals { refused: ((self.p.outstanding() - cap) / 4).max(1) as u64, served: 100, ..HEALTHY };
                    &own
                }
                _ => &HEALTHY,
            };
            self.p.tick(at(self.ms), sig);
            if !demand {
                return 0;
            }
            let n = self.p.allowance(at(self.ms), ceiling, usize::MAX);
            let ids: Vec<String> = (0..n).map(|i| format!("d{}", self.next + i as u64)).collect();
            self.next += n as u64;
            self.p.sent(at(self.ms), ids.iter().map(String::as_str));
            for id in ids {
                self.due.push_back((self.ms + self.rtt_ms, id));
            }
            n
        }

        fn step(&mut self, sig: &Signals, ceiling: Option<f64>) -> usize {
            self.step_with(Some(sig), true, ceiling)
        }

        /// Runs `secs` of simulated time with the database's own signals.
        fn run(&mut self, secs: u64, demand: bool) {
            for _ in 0..secs * 10 {
                self.step_with(None, demand, None);
            }
        }
    }

    #[test]
    fn a_small_burst_goes_out_at_once() {
        let mut p = Pacer::new();
        p.tick(at(100), &HEALTHY);
        assert!(p.allowance(at(100), None, usize::MAX) >= 2000, "a fresh instance must let a few thousand wake-ups out in one go");
        let mut r = Rig::new(500);
        assert!(r.step(&HEALTHY, None) >= 2000);
    }

    #[test]
    fn it_ramps_from_the_initial_window_to_a_high_capacity_within_seconds() {
        // A database that can serve 40,000 outstanding wake-ups on an instance, devices answering in 1.5 s.
        let mut r = Rig::with_cap(1500, 40_000);
        let mut reached = None;
        for i in 1..=300u64 {
            r.step_with(None, true, None);
            if reached.is_none() && r.p.window() >= 30_000.0 {
                reached = Some(i as f64 / 10.0);
            }
        }
        let secs = reached.expect("the window must reach 30,000");
        println!("ramp: 2,048 to 30,000 in {secs} s");
        assert!(secs <= 10.0, "{secs} s to reach 30,000");
        assert!(r.p.window() >= 0.4 * 40_000.0 && r.p.window() <= 1.3 * 40_000.0, "{}", r.p.window());
    }

    #[test]
    fn it_ramps_up_while_healthy_and_stops_at_the_ceiling() {
        let mut r = Rig::new(1000);
        let start = r.p.window();
        for _ in 0..40 {
            r.step(&HEALTHY, None);
        }
        assert!(r.p.window() > 4.0 * start, "window {}", r.p.window());
        for _ in 0..200 {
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
    fn a_refusal_storm_cuts_hard_once_and_is_not_cut_again_for_the_same_wave() {
        let mut r = Rig::new(1000);
        for _ in 0..60 {
            r.step(&HEALTHY, None);
        }
        let before = r.p.window();
        for _ in 0..6 {
            r.step(&REFUSED, None);
        }
        let after = r.p.window();
        assert!(after >= 0.4 * before && after <= 0.7 * before, "{before} -> {after}");
        // The refusals of wake-ups sent before the cut keep arriving for a round trip: no second cut, no growth.
        for _ in 0..6 {
            r.step(&REFUSED, None);
        }
        assert_eq!(r.p.window(), after);
        assert!(r.p.decreases()[Reason::Refusal as usize] <= 2);
        // Still refused after the hold-off: cut again.
        for _ in 0..40 {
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
        r.step(&Signals { refused: 3, served: 9997, ..HEALTHY }, None);
        r.step(&Signals { refused: 0, served: 100, ..HEALTHY }, None);
        assert!(r.p.window() >= 0.95 * w * 0.97 && r.p.window() <= w * 0.98, "{w} -> {}", r.p.window());
    }

    #[test]
    fn the_floor_holds() {
        let mut r = Rig::new(1000);
        for _ in 0..3000 {
            r.step(&REFUSED, None);
        }
        assert_eq!(r.p.window(), WINDOW_MIN);
        assert!(r.step(&REFUSED, None) <= WINDOW_MIN as usize);
    }

    #[test]
    fn a_spike_of_slow_connection_waits_cuts_nothing_and_a_sustained_one_cuts_rarely() {
        let mut r = Rig::new(1000);
        for _ in 0..60 {
            r.step(&HEALTHY, None);
        }
        // Half a second of waits, as a load spike makes: nothing.
        for _ in 0..5 {
            r.step(&SLOW, None);
        }
        for _ in 0..30 {
            r.step(&HEALTHY, None);
        }
        assert_eq!(r.p.decreases()[Reason::SlowAcquire as usize], 0);
        // Ten seconds of them: the first cut comes after two full seconds, and then no more than one in about 2 s.
        let w = r.p.window();
        let mut first = None;
        for i in 0..100 {
            r.step(&SLOW, None);
            if first.is_none() && r.p.decreases()[Reason::SlowAcquire as usize] > 0 {
                first = Some(i);
            }
        }
        assert!(first.unwrap() >= 19, "cut after {:?} steps", first);
        let cuts = r.p.decreases()[Reason::SlowAcquire as usize];
        assert!((1..=5).contains(&cuts), "{cuts} cuts in ten seconds");
        assert!(r.p.window() < w);
        // One slow request in a hundred is not a signal.
        let mut r = Rig::new(1000);
        for _ in 0..200 {
            r.step(&Signals { acquires: 100, slow: 1, ..HEALTHY }, None);
        }
        assert_eq!(r.p.decreases(), [0, 0, 0]);
    }

    #[test]
    fn a_saturated_pool_must_last_two_seconds() {
        let queued = Signals { saturated: true, in_flight: 100, ..HEALTHY };
        let mut r = Rig::new(1000);
        for _ in 0..60 {
            r.step(&HEALTHY, None);
        }
        for _ in 0..12 {
            r.step(&queued, None);
        }
        for _ in 0..4 {
            r.step(&HEALTHY, None);
        }
        for _ in 0..12 {
            r.step(&queued, None);
        }
        assert_eq!(r.p.decreases()[Reason::Saturated as usize], 0, "not for two full seconds at a time");
        for _ in 0..30 {
            r.step(&queued, None);
        }
        assert_eq!(r.p.decreases()[Reason::Saturated as usize], 1);
    }

    #[test]
    fn a_second_wave_starts_near_what_the_first_one_learned() {
        let mut r = Rig::with_cap(1500, 20_000);
        r.run(40, true);
        let good = r.p.good();
        assert!(good >= 8_000.0, "the first wave learned {good}");
        // The wave ends with a refusal that cuts the window, and then a minute of nothing.
        for _ in 0..6 {
            r.step(&REFUSED, None);
        }
        assert!(r.p.window() < 0.9 * good);
        r.run(60, false);
        assert!(r.p.window() >= 0.8 * good, "the second wave would start at {} after {good}", r.p.window());
        // And it goes out at that size at once, not at 2,048.
        let sent = r.step_with(None, true, None);
        println!("second wave: good {good:.0}, window after a cut and a minute idle {:.0}, first round sends {sent}", r.p.window());
        assert!(sent as f64 >= 0.75 * good, "{sent} of {good}");
    }

    #[test]
    fn it_recovers_to_the_previous_good_level_within_seconds_after_a_refusal_storm() {
        let mut r = Rig::with_cap(1500, 20_000);
        r.run(40, true);
        let good = r.p.good();
        assert!(good >= 8_000.0);
        // Twenty seconds in which every request is refused, whatever the window.
        for _ in 0..200 {
            r.step_with(Some(&Signals { refused: 500, served: 10, ..HEALTHY }), true, None);
        }
        assert!(r.p.window() <= 0.1 * good, "{}", r.p.window());
        // The storm is over.
        let mut secs = None;
        for i in 1..=200u64 {
            r.step_with(None, true, None);
            if r.p.window() >= 0.8 * good {
                secs = Some(i as f64 / 10.0);
                break;
            }
        }
        let secs = secs.expect("the window must come back");
        println!("storm: good {good:.0}, back to 80% in {secs} s");
        assert!(secs <= 6.0, "{secs} s to get back to {good}");
        assert!(r.p.good() >= 0.8 * good, "the memory of what was good survived the storm: {}", r.p.good());
    }

    #[test]
    fn a_true_loss_of_capacity_lowers_what_is_remembered() {
        let mut r = Rig::with_cap(1500, 20_000);
        r.run(40, true);
        let good = r.p.good();
        r.cap = Some(5_000);
        r.run(300, true);
        assert!(r.p.good() < 0.65 * good, "{} against {good}", r.p.good());
        assert!(r.p.window() < 10_000.0, "{}", r.p.window());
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
}
