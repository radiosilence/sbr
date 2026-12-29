//! Outbound health: notice paths that complete a handshake and then stop
//! carrying data, and keep `urltest` off them.
//!
//! The censors sbr is built against rarely refuse a connection any more.
//! Russia's TSPU freezes a flow after roughly 16–20 KB downstream (or about
//! 25 packets either way), and Iran drops one after its first six to ten
//! packets. A TCP handshake completes under both and one `HEAD` under the
//! first, so delay probes alone keep choosing a dead path.
//!
//! Two inputs feed a per-leaf [`Record`]:
//!
//! - **Passive**, from the relay ([`watch`], [`finish`]). *Hard* signals are
//!   unambiguous about one connection: reset or closed before the remote sent
//!   a byte, a request with no answer at all for [`STALL`], a failed connect.
//!   A burst of them from [`BURST`] distinct destinations within [`WINDOW`]
//!   degrades the leaf; distinct destinations, so one dead website cannot.
//!   A clean close before any data and a failed connect are the weakest of
//!   these: servers and push endpoints close on purpose, a starved relay
//!   tears flows down the same way, and through a proxy a failed connect is
//!   as often the destination's fault (a dead host, an IPv6 address the exit
//!   cannot reach) as the path's. A burst made only of these asks for a
//!   probe and degrades only if that fails. Closes are ignored outright while the
//!   leaf is moving [`PROOF_BYTES`] for other connections.
//!   *Soft* signals are what a freeze looks like but a long poll does too: the
//!   remote silent for [`STALL`] mid-TLS-record, or while the client waits.
//!   They never degrade on their own; they ask for a data probe.
//! - **Active**, a data probe (`HttpClient::data_probe`) that pulls
//!   [`PROOF_BYTES`] through the leaf on one connection. A probe that stops
//!   mid-transfer or is reset degrades the leaf at once: a freeze is
//!   deterministic per flow, so one conclusive probe is enough.
//!
//! A degraded leaf is out of `urltest` selection for a back-off that starts
//! at the residual-block length (120 s) and doubles on each repeat, then
//! comes back only after a probe started after the back-off. A connection
//! that moves [`PROOF_BYTES`] downstream proves the path is not frozen and
//! clears the failure history and the back-off.
//!
//! A leaf that dials through a `urltest` (`detour`) fails in the same way
//! whether its own server is at fault or the member it was reached through.
//! It is judged as any other leaf, and the member is asked for a check of
//! its own ([`Record::ask`], `outbound/group/detour.rs`), whose result has no
//! effect on the leaf's.
//!
//! Cost: per connection, two relaxed timestamp stores per chunk and one timer
//! that is armed only while data is moving or a reply is outstanding. An idle
//! connection has no timer. The map lock is taken per signal, not per chunk.

use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

use crate::track::Conn;

/// Remote silence that makes a live connection suspect. Shorter than most
/// people wait for a page, longer than any server pauses inside a response.
pub const STALL: Duration = Duration::from_secs(8);
/// How long a connection that had been receiving stays open on a demoted
/// leaf while it is stalled. A WAN stall on poor Wi-Fi ends within this and
/// the transfer resumes; a censor's freeze does not, and the connection is
/// then closed so the app retries on the member that replaced it.
pub const FREEZE_GRACE: Duration = Duration::from_secs(30);
/// Downstream bytes on one flow that prove it is not frozen: well past the
/// 16–20 KB and 25-packet thresholds, with the tunnel's own handshake on top.
pub const PROOF_BYTES: u64 = 64 * 1024;
/// How long hard failures count towards a burst.
pub const WINDOW: Duration = Duration::from_secs(60);
/// Distinct destinations whose hard failures degrade a leaf.
pub const BURST: usize = 3;
/// First exclusion; TSPU's residual blocks last 120–600 s.
pub const BACKOFF_BASE: Duration = Duration::from_secs(120);
pub const BACKOFF_MAX: Duration = Duration::from_secs(1800);
/// Minimum spacing of probes a signal triggers for one leaf.
pub const PROBE_COOLDOWN: Duration = Duration::from_secs(30);
/// How long a leaf that carried [`PROOF_BYTES`], or passed a data probe,
/// needs no scheduled data probe. On a phone each probe keeps the radio up
/// for seconds and moves 64 KiB, and a member carrying traffic proves itself
/// all the time; elsewhere every scheduled probe runs, as before.
pub const PROOF_TTL: Duration = if crate::MOBILE {
    Duration::from_secs(3600)
} else {
    Duration::ZERO
};
/// After a probe a soft signal triggered passes (a false alarm), soft signals
/// stop triggering probes for this long, so an app that long-polls does not
/// keep the radio up with probes.
pub const QUIET_AFTER_FALSE_ALARM: Duration = Duration::from_secs(300);

/// How long after sbr closed sessions of a leaf the failures of connections
/// and probes that began before are put down to that.
const EXCUSED: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    /// Reset before the remote sent anything (or a data probe was reset).
    Reset,
    /// Closed by the remote before it sent anything.
    Closed,
    /// The client sent data and nothing at all came back for [`STALL`].
    NoResponse,
    /// The outbound could not connect.
    Connect,
    /// Soft: the client is waiting for a reply the remote has not sent.
    Waiting,
    /// Soft: the remote went silent in the middle of a TLS record.
    MidRecord,
    /// A data probe stopped receiving mid-transfer.
    Frozen,
}

impl Signal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reset => "reset",
            Self::Closed => "closed",
            Self::NoResponse => "no_response",
            Self::Connect => "connect",
            Self::Waiting => "waiting",
            Self::MidRecord => "mid_record",
            Self::Frozen => "frozen",
        }
    }

    fn hard(self) -> bool {
        !matches!(self, Self::Waiting | Self::MidRecord)
    }

    /// Hard, but as likely the remote's doing as the path's: a burst of
    /// these degrades only once a probe through the leaf fails.
    fn needs_confirming(self) -> bool {
        matches!(self, Self::Closed | Self::Connect)
    }
}

/// What a data probe found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// [`PROOF_BYTES`] arrived.
    Pass,
    /// Data flowed, then stopped with more owed.
    Frozen,
    /// The connection was reset.
    Reset,
    /// Nothing to conclude: no target, the target closed early or served
    /// too little, the inner handshake failed.
    Inconclusive,
    /// The group's delay probe through the leaf failed.
    Unreachable,
}

#[derive(Debug, Clone, Copy)]
pub struct Degraded {
    pub reason: Signal,
    pub until: Instant,
}

/// Events kept per leaf: far more distinct destinations than a burst needs.
const MAX_EVENTS: usize = 64;

#[derive(Debug, Clone)]
struct Event {
    at: Instant,
    signal: Signal,
    dest: String,
    conn: Option<u64>,
}

/// What a report asks the caller to do.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    /// The leaf just became degraded.
    pub degraded: bool,
    /// Run a data probe; the record now counts one as running.
    pub probe: bool,
    /// Like `probe`, for a burst of closes that degrades only if the leaf's
    /// delay probe or data probe then fails.
    pub confirm: bool,
    /// A close while the leaf carries data elsewhere, or a failure sbr caused
    /// by closing the leaf's sessions; not counted.
    pub ignored: bool,
    /// Counted, and a probe has it covered: one of the leaf is running, or
    /// one passed within [`QUIET_AFTER_FALSE_ALARM`] for a signal as weak.
    pub answered: bool,
}

/// What a signal's request for a probe comes to.
#[derive(PartialEq, Eq)]
enum Claim {
    /// The record now counts one as running.
    Taken,
    /// See [`Outcome::answered`].
    Answered,
    /// One was triggered within [`PROBE_COOLDOWN`].
    Lately,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    None,
    Degraded,
    Readmitted,
}

/// One leaf's health. Pure: callers pass the clock.
#[derive(Debug, Default)]
pub struct Record {
    events: Vec<Event>,
    degraded: Option<Degraded>,
    strikes: u32,
    probing: bool,
    /// The running probe was asked for by a soft signal.
    soft_probe: bool,
    last_triggered: Option<Instant>,
    false_alarm: Option<Instant>,
    /// The running probe decides a burst of closes and failed connects, and
    /// this is the reason given should it fail.
    confirming: Option<Signal>,
    last_carried: Option<Instant>,
    /// When the latest flow known to have moved [`PROOF_BYTES`] was opened.
    proven: Option<Instant>,
    /// Flows opened before this prove nothing: the last demotion, failed
    /// delay probe, network change, long sleep or test by hand.
    since: Option<Instant>,
    /// When sbr last closed sessions of the leaf.
    excused: Option<Instant>,
    asked: Asked,
}

/// The checks a leaf is asked for by the outbounds that dial through it.
#[derive(Debug, Default)]
struct Asked {
    queued: Queued,
    /// No check starts before this.
    until: Option<Instant>,
    /// How long the last check held the next one off.
    wait: Duration,
    /// The last check could not reach the leaf.
    unreachable: bool,
}

/// What a request for a check waits for.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Queued {
    #[default]
    No,
    /// A timer, which then calls [`Record::ask_queued`].
    Timed,
    /// The device to wake.
    Asleep,
}

/// What a request for a check comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask {
    /// Run the check; the record counts a probe as running.
    Start,
    /// Call [`Record::ask_queued`] then.
    Later(Instant),
    /// Nothing to do: one is queued already, or the leaf is degraded.
    No,
}

/// What a check that could not reach the leaf comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreachable {
    /// Asked again: call [`Record::ask_queued`] then, unless a request was
    /// queued already or waits for the device to wake.
    Again(Option<Instant>),
    /// The leaf just became degraded.
    Degraded,
    Ignored,
}

impl Record {
    pub fn report(&mut self, now: Instant, signal: Signal, dest: &str, conn: Option<u64>) -> Outcome {
        let mut out = Outcome::default();
        // A degraded leaf gets no new connections; stragglers prove nothing.
        if self.degraded.is_some() {
            return out;
        }
        let within = |t: Option<Instant>, d: Duration| t.is_some_and(|t| now.duration_since(t) < d);
        if signal == Signal::Closed && within(self.last_carried, WINDOW) {
            out.ignored = true;
            return out;
        }
        if signal.hard() {
            // Only distinct destinations count, so one destination keeps one
            // event per kind: an app retrying a dead host in a loop would
            // otherwise add one per attempt, each counted under the lock.
            let closed = signal == Signal::Closed;
            self.events.retain(|e| {
                now.duration_since(e.at) < WINDOW
                    && (conn.is_none() || e.conn != conn)
                    && !(e.dest == dest && (e.signal == Signal::Closed) == closed)
            });
            if self.events.len() >= MAX_EVENTS {
                self.events.remove(0);
            }
            self.events.push(Event {
                at: now,
                signal,
                dest: dest.to_owned(),
                conn,
            });
            if self.distinct(|e| !e.signal.needs_confirming()) >= BURST {
                self.degrade(now, signal);
                out.degraded = true;
                return out;
            }
            if self.distinct(|_| true) >= BURST {
                let claim = self.claim_probe(now, false);
                if claim == Claim::Taken {
                    let connect = self.events.iter().any(|e| e.signal == Signal::Connect);
                    self.confirming = Some(if connect { Signal::Connect } else { Signal::Closed });
                    out.confirm = true;
                }
                out.answered = claim == Claim::Answered;
                return out;
            }
        }
        let claim = self.claim_probe(now, !signal.hard());
        out.probe = claim == Claim::Taken;
        out.answered = claim == Claim::Answered;
        out
    }

    fn distinct(&self, f: impl Fn(&Event) -> bool) -> usize {
        let mut dests: Vec<&str> = self.events.iter().filter(|e| f(e)).map(|e| e.dest.as_str()).collect();
        dests.sort_unstable();
        dests.dedup();
        dests.len()
    }

    /// Destinations counting towards a burst, for logs.
    pub fn suspects(&self) -> Vec<&str> {
        let mut dests: Vec<&str> = self.events.iter().map(|e| e.dest.as_str()).collect();
        dests.sort_unstable();
        dests.dedup();
        dests
    }

    /// Another connection on the leaf is receiving data and has moved
    /// [`PROOF_BYTES`]: closes within [`WINDOW`] of this are not the path.
    pub fn carrying(&mut self, now: Instant) {
        self.last_carried = Some(now);
        self.events.retain(|e| e.signal != Signal::Closed);
    }

    fn claim_probe(&mut self, now: Instant, soft: bool) -> Claim {
        let recent = |t: Option<Instant>, d: Duration| t.is_some_and(|t| now.duration_since(t) < d);
        if self.probing || (soft && recent(self.false_alarm, QUIET_AFTER_FALSE_ALARM)) {
            return Claim::Answered;
        }
        if recent(self.last_triggered, PROBE_COOLDOWN) {
            return Claim::Lately;
        }
        self.probing = true;
        self.soft_probe = soft;
        self.last_triggered = Some(now);
        Claim::Taken
    }

    /// Claim the probe slot for a scheduled probe. False if one is running,
    /// or if the leaf was proven within `ttl` and it would learn nothing new.
    pub fn begin_probe(&mut self, now: Instant, ttl: Duration) -> bool {
        if self.probing || self.proven_within(now, ttl) {
            return false;
        }
        self.probing = true;
        self.soft_probe = false;
        true
    }

    /// A probe was abandoned before it finished.
    pub fn abort_probe(&mut self) {
        self.probing = false;
        self.confirming = None;
    }

    /// An outbound that dials through the leaf fails, and the leaf may be
    /// why: ask for a check of it. `wait` is the first back-off.
    ///
    /// One request is kept while the leaf is probed, held off by its last
    /// check, or the device sleeps, and the rest are dropped: a connection
    /// reports its stall once, so the only report of a freeze may arrive
    /// while another outbound's failures hold the leaf off. A degraded leaf
    /// is not checked; its own back-off says when it is tried again.
    pub fn ask(&mut self, now: Instant, wait: Duration, asleep: bool) -> Ask {
        if self.asked.queued != Queued::No {
            return Ask::No;
        }
        self.start(now, wait, asleep)
    }

    /// What a request queued as `was` waited for has come. A timer that
    /// outlived its request finds another state and does nothing.
    pub fn ask_queued(&mut self, now: Instant, wait: Duration, asleep: bool, was: Queued) -> Ask {
        if self.asked.queued != was {
            return Ask::No;
        }
        self.start(now, wait, asleep)
    }

    fn start(&mut self, now: Instant, wait: Duration, asleep: bool) -> Ask {
        self.asked.queued = Queued::No;
        if self.degraded.is_some() {
            return Ask::No;
        }
        if asleep {
            self.asked.queued = Queued::Asleep;
            return Ask::No;
        }
        let later = if self.probing {
            Some(now + wait)
        } else {
            self.asked.until.filter(|t| *t > now)
        };
        match later {
            Some(t) => {
                self.asked.queued = Queued::Timed;
                Ask::Later(t)
            }
            None => {
                self.probing = true;
                self.soft_probe = false;
                Ask::Start
            }
        }
    }

    /// A check the leaf was asked for ended without degrading it, whatever
    /// it found: the next waits, twice as long after each, so that an
    /// outbound that is down does not have a healthy leaf probed for as
    /// long as it is. Returns when the wait ends.
    pub fn checked(&mut self, now: Instant, wait: Duration) -> Instant {
        let a = &mut self.asked;
        a.wait = if a.wait.is_zero() {
            wait
        } else {
            (a.wait * 2).min(QUIET_AFTER_FALSE_ALARM.max(wait))
        };
        let until = now + a.wait;
        a.until = Some(until);
        until
    }

    /// A check the leaf was asked for could not reach it. Once proves
    /// little, since a device that loses its signal reaches nothing: the leaf
    /// is asked again after the wait, and degraded if that fails too.
    pub fn unreachable(&mut self, now: Instant, wait: Duration, asleep: bool) -> Unreachable {
        self.probing = false;
        if self.degraded.is_some() {
            return Unreachable::Ignored;
        }
        if self.asked.unreachable {
            self.degrade(now, Signal::Connect);
            return Unreachable::Degraded;
        }
        let until = self.checked(now, wait);
        self.asked.unreachable = true;
        // A request that arrived during the check has its timer already.
        if self.asked.queued != Queued::No {
            return Unreachable::Again(None);
        }
        self.asked.queued = if asleep { Queued::Asleep } else { Queued::Timed };
        Unreachable::Again((!asleep).then_some(until))
    }

    /// A delay probe reached the leaf.
    pub fn reached(&mut self) {
        self.asked.unreachable = false;
    }

    /// A request for a check waits for the device to wake.
    pub fn asleep_queued(&self) -> bool {
        self.asked.queued == Queued::Asleep
    }

    pub fn probe_done(&mut self, now: Instant, v: Verdict) -> Change {
        self.probing = false;
        let confirming = std::mem::take(&mut self.confirming);
        let expired = self.degraded.is_some_and(|d| now >= d.until);
        match v {
            Verdict::Pass => {
                if self.soft_probe {
                    self.false_alarm = Some(now);
                }
                self.events.clear();
                self.asked.unreachable = false;
                match self.degraded {
                    None => {
                        self.strikes = 0;
                        Change::None
                    }
                    Some(_) if expired => {
                        self.degraded = None;
                        Change::Readmitted
                    }
                    Some(_) => Change::None,
                }
            }
            Verdict::Frozen | Verdict::Reset if self.degraded.is_none() || expired => {
                let reason = if v == Verdict::Reset {
                    Signal::Reset
                } else {
                    Signal::Frozen
                };
                self.degrade(now, reason);
                Change::Degraded
            }
            Verdict::Unreachable
                if self.degraded.is_none()
                    && let Some(reason) = confirming =>
            {
                self.degrade(now, reason);
                Change::Degraded
            }
            // Without a conclusive probe the handshake probe is the best
            // evidence there is; passive detection catches a relapse.
            Verdict::Inconclusive | Verdict::Unreachable if expired => {
                self.degraded = None;
                Change::Readmitted
            }
            _ => Change::None,
        }
    }

    /// A connection moved [`PROOF_BYTES`] downstream. It proves the leaf if
    /// `opened` says when it was opened.
    pub fn success(&mut self, now: Instant, opened: Option<Instant>) {
        // Connections opened before the demotion still finish; they don't
        // speak for new ones (port-443 policing kills later flows only).
        if self.degraded.is_none() {
            self.events.clear();
            self.strikes = 0;
            self.asked.unreachable = false;
            self.last_carried = Some(now);
            if let Some(opened) = opened {
                self.prove(opened);
            }
        }
    }

    /// A flow opened at `opened` moved [`PROOF_BYTES`]. Censors act on a flow
    /// as it starts, so it says what became of flows opened then, however
    /// long it went on.
    pub fn prove(&mut self, opened: Instant) {
        if self.since.is_none_or(|t| opened > t) {
            self.proven = self.proven.max(Some(opened));
        }
    }

    /// Only flows opened after `now` prove the leaf.
    pub fn forget_proof(&mut self, now: Instant) {
        self.proven = None;
        self.since = Some(now);
    }

    /// sbr is closing sessions of the leaf, which its connections see fail.
    pub fn excuse(&mut self, now: Instant) {
        self.excused = Some(now);
    }

    /// What fails now and began at `began` may have run over a session sbr
    /// has just closed. What began since did not.
    pub fn excused(&self, now: Instant, began: Instant) -> bool {
        self.excused
            .is_some_and(|t| began <= t && now.duration_since(t) < EXCUSED)
    }

    /// A stalled connection started receiving again: it wasn't frozen.
    pub fn retract(&mut self, conn: u64) {
        self.events.retain(|e| e.conn != Some(conn));
    }

    pub fn degraded(&self) -> Option<Degraded> {
        self.degraded
    }

    /// Proven within `ttl` and not degraded: a scheduled data probe would
    /// learn nothing new. Never with a zero `ttl`.
    pub fn proven_within(&self, now: Instant, ttl: Duration) -> bool {
        self.degraded.is_none() && self.proven.is_some_and(|t| now.duration_since(t) < ttl)
    }

    /// Degraded and past its back-off: probe it.
    pub fn due(&self, now: Instant) -> bool {
        self.degraded.is_some_and(|d| now >= d.until)
    }

    fn degrade(&mut self, now: Instant, reason: Signal) {
        let backoff = BACKOFF_BASE.saturating_mul(1 << self.strikes.min(8)).min(BACKOFF_MAX);
        self.degraded = Some(Degraded {
            reason,
            until: now + backoff,
        });
        self.strikes = self.strikes.saturating_add(1);
        self.events.clear();
        self.forget_proof(now);
        self.asked = Asked::default();
    }
}

/// Every leaf's [`Record`], by tag.
#[derive(Default)]
pub struct Health(Mutex<Records>);

#[derive(Default)]
struct Records {
    by_tag: HashMap<String, Record>,
    /// [`Record::since`] for a leaf that has no record yet.
    since: Option<Instant>,
    /// Network changes so far.
    generation: u64,
}

impl Records {
    fn record(&mut self, tag: &str) -> &mut Record {
        let since = self.since;
        self.by_tag.entry(tag.to_owned()).or_insert(Record {
            since,
            ..Record::default()
        })
    }
}

impl Health {
    pub fn with<R>(&self, tag: &str, f: impl FnOnce(&mut Record) -> R) -> R {
        f(self.0.lock().unwrap().record(tag))
    }

    /// Counts network changes. A probe notes it as it starts.
    pub fn generation(&self) -> u64 {
        self.0.lock().unwrap().generation
    }

    /// [`Self::with`], for what began in `generation`. `None` if the network
    /// has changed since: what was found on the last one changes nothing.
    pub fn in_generation<R>(&self, generation: u64, tag: &str, f: impl FnOnce(&mut Record) -> R) -> Option<R> {
        let mut m = self.0.lock().unwrap();
        (m.generation == generation).then(|| f(m.record(tag)))
    }

    /// The leaves whose request for a check waits for the device to wake.
    pub fn asleep_queued(&self) -> Vec<String> {
        let m = self.0.lock().unwrap();
        let queued = m.by_tag.iter().filter(|(_, r)| r.asleep_queued());
        queued.map(|(t, _)| t.clone()).collect()
    }

    pub fn degraded(&self, tag: &str) -> Option<Degraded> {
        self.0.lock().unwrap().by_tag.get(tag).and_then(Record::degraded)
    }

    pub fn due(&self, tag: &str, now: Instant) -> bool {
        self.0.lock().unwrap().by_tag.get(tag).is_some_and(|r| r.due(now))
    }

    /// A different network means a different censor: start over. Connections
    /// and probes still running on the old one prove nothing about this one.
    pub fn clear(&self) {
        let mut m = self.0.lock().unwrap();
        *m = Records {
            since: Some(Instant::now()),
            generation: m.generation + 1,
            ..Records::default()
        };
    }

    /// From here on only flows opened later prove a member: after a long
    /// sleep, since `Instant` stops while the device sleeps and the age of a
    /// proof is unknown, and before a test the user asked for.
    pub fn forget_proofs(&self) {
        let now = Instant::now();
        let mut m = self.0.lock().unwrap();
        m.since = Some(now);
        for r in m.by_tag.values_mut() {
            r.forget_proof(now);
        }
    }
}

// ---------------------------------------------------------------------------
// Per-connection bookkeeping

fn epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

/// Milliseconds since [`epoch`], plus one so that 0 means "never".
pub(crate) fn now_ms() -> u64 {
    epoch().elapsed().as_millis() as u64 + 1
}

/// `Activity::remote_end` values; 0 is open.
const EOF: u8 = 1;
const RESET: u8 = 2;
const ERROR: u8 = 3;

/// Timing of one TCP relay, written by its task and read by [`watch`] and
/// the registry. Each field has one writer.
#[derive(Default)]
pub struct Activity {
    last_up: AtomicU64,
    last_down: AtomicU64,
    mid_record: AtomicBool,
    remote_end: AtomicU8,
    stalled: AtomicBool,
    armed: AtomicBool,
    notify: Notify,
}

impl Activity {
    #[inline]
    pub fn on_up(&self) {
        self.last_up.store(now_ms(), Ordering::Relaxed);
        self.arm();
    }

    #[inline]
    pub fn on_down(&self) {
        self.last_down.store(now_ms(), Ordering::Relaxed);
        if self.stalled.load(Ordering::Relaxed) {
            self.notify.notify_one();
        }
        self.arm();
    }

    #[inline]
    fn arm(&self) {
        if !self.armed.load(Ordering::Relaxed) {
            self.armed.store(true, Ordering::Relaxed);
            self.notify.notify_one();
        }
    }

    /// When bytes last moved either way ([`now_ms`]); 0 if never.
    pub fn last_ms(&self) -> u64 {
        self.last_up
            .load(Ordering::Relaxed)
            .max(self.last_down.load(Ordering::Relaxed))
    }

    /// The remote sent data within `within`.
    pub fn receiving(&self, within: Duration) -> bool {
        let last = self.last_down.load(Ordering::Relaxed);
        last != 0 && now_ms().saturating_sub(last) < within.as_millis() as u64
    }

    /// [`watch`] has reported this connection and it has not recovered.
    pub fn stalled(&self) -> bool {
        self.stalled.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn set_stalled(&self, v: bool) {
        self.stalled.store(v, Ordering::Relaxed);
    }
}

pub enum Watched {
    Stalled(Signal),
    Recovered,
}

/// Runs beside a relay and never returns. Sleeps only while the connection
/// is busy or owed a reply; a quiet keep-alive connection costs no wakeups.
pub async fn watch(conn: &Conn, mut on: impl FnMut(Watched)) -> Infallible {
    let a = &conn.activity;
    loop {
        if !a.armed.load(Ordering::Relaxed) {
            a.notify.notified().await;
            continue;
        }
        let (up, down) = (a.last_up.load(Ordering::Relaxed), a.last_down.load(Ordering::Relaxed));
        let last = up.max(down);
        let quiet = Duration::from_millis(now_ms().saturating_sub(last));
        if quiet < STALL {
            tokio::time::sleep(STALL - quiet).await;
            continue;
        }
        let signal = if conn.down.load(Ordering::Relaxed) == 0 && conn.up.load(Ordering::Relaxed) > 0 {
            Some(Signal::NoResponse)
        } else if up > down {
            Some(Signal::Waiting)
        } else if a.mid_record.load(Ordering::Relaxed) {
            Some(Signal::MidRecord)
        } else {
            None
        };
        let Some(signal) = signal else {
            // A finished exchange: sleep until the next one starts.
            a.armed.store(false, Ordering::Relaxed);
            continue;
        };
        a.stalled.store(true, Ordering::Relaxed);
        on(Watched::Stalled(signal));
        while a.last_down.load(Ordering::Relaxed) <= down {
            a.notify.notified().await;
        }
        a.stalled.store(false, Ordering::Relaxed);
        on(Watched::Recovered);
    }
}

/// How a connection ended, as far as health goes.
#[derive(Debug, PartialEq, Eq)]
pub enum Finish {
    Failed(Signal),
    Proven,
}

pub fn finish(conn: &Conn) -> Option<Finish> {
    let (up, down) = (conn.up.load(Ordering::Relaxed), conn.down.load(Ordering::Relaxed));
    if down >= PROOF_BYTES {
        return Some(Finish::Proven);
    }
    if down > 0 || up == 0 {
        return None;
    }
    match conn.activity.remote_end.load(Ordering::Relaxed) {
        EOF => Some(Finish::Failed(Signal::Closed)),
        RESET => Some(Finish::Failed(Signal::Reset)),
        _ => None,
    }
}

/// The outbound side of a relay: records how the remote ends and whether it
/// stopped inside a TLS record.
pub struct Observed<'a, S> {
    inner: S,
    activity: &'a Activity,
    framing: Framing,
}

impl<'a, S> Observed<'a, S> {
    pub fn new(inner: S, activity: &'a Activity) -> Self {
        Self {
            inner,
            activity,
            framing: Framing::default(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Observed<'_, S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        match &r {
            Poll::Ready(Ok(())) => {
                let this = &mut *self;
                let new = &buf.filled()[before..];
                if new.is_empty() {
                    if buf.remaining() > 0 {
                        this.activity.remote_end.store(EOF, Ordering::Relaxed);
                    }
                } else if this.framing.feed(new) {
                    this.activity
                        .mid_record
                        .store(this.framing.partial(), Ordering::Relaxed);
                }
            }
            Poll::Ready(Err(e)) => {
                let end = match e.kind() {
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted => RESET,
                    _ => ERROR,
                };
                self.activity.remote_end.store(end, Ordering::Relaxed);
            }
            Poll::Pending => {}
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Observed<'_, S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Tracks TLS record boundaries in the downstream. A server writes whole
/// records, so a stream that goes quiet inside one was cut off in transit.
#[derive(Debug, Default)]
pub(crate) enum Framing {
    #[default]
    Unknown,
    NotTls,
    Tls {
        header: [u8; 5],
        have: u8,
        body: usize,
    },
}

impl Framing {
    /// Returns whether the stream is (still) TLS.
    pub(crate) fn feed(&mut self, mut b: &[u8]) -> bool {
        if let Self::Unknown = self {
            *self = match b.first() {
                Some(0x14..=0x17) => Self::Tls {
                    header: [0; 5],
                    have: 0,
                    body: 0,
                },
                _ => Self::NotTls,
            };
        }
        let Self::Tls { header, have, body } = self else {
            return false;
        };
        while !b.is_empty() {
            if *body > 0 {
                let k = (*body).min(b.len());
                *body -= k;
                b = &b[k..];
                continue;
            }
            let k = (5 - *have as usize).min(b.len());
            header[*have as usize..*have as usize + k].copy_from_slice(&b[..k]);
            *have += k as u8;
            b = &b[k..];
            if *have == 5 {
                if !(0x14..=0x18).contains(&header[0]) || header[1] != 3 {
                    *self = Self::NotTls;
                    return true;
                }
                *body = u16::from_be_bytes([header[3], header[4]]) as usize;
                *have = 0;
            }
        }
        true
    }

    pub(crate) fn partial(&self) -> bool {
        matches!(self, Self::Tls { have, body, .. } if *have > 0 || *body > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    #[test]
    fn burst_of_distinct_destinations_degrades() {
        let t = Instant::now();
        let mut r = Record::default();
        let o = r.report(t, Signal::Reset, "1", Some(1));
        assert_eq!(
            o,
            Outcome {
                probe: true,
                ..Default::default()
            }
        );
        r.probe_done(t, Verdict::Inconclusive);
        // The same destination failing again is one website, not the path.
        assert!(!r.report(t + S, Signal::Reset, "1", Some(2)).degraded);
        assert!(!r.report(t + S, Signal::Closed, "1", Some(3)).degraded);
        assert!(!r.report(t + 2 * S, Signal::NoResponse, "2", Some(4)).degraded);
        assert!(r.report(t + 3 * S, Signal::Reset, "3", None).degraded);
        let d = r.degraded().unwrap();
        assert_eq!(d.reason, Signal::Reset);
        assert_eq!(d.until, t + 3 * S + BACKOFF_BASE);
    }

    #[test]
    fn proof_spares_scheduled_probes_for_a_while() {
        let t = Instant::now();
        let ttl = Duration::from_secs(3600);
        let mut r = Record::default();
        assert!(!r.proven_within(t, ttl), "never proven");
        r.success(t, None);
        assert!(!r.proven_within(t, ttl), "another leaf may have carried it");
        r.success(t, Some(t));
        assert!(!r.begin_probe(t + 10 * S, ttl), "nothing to learn yet");
        assert!(!r.proven_within(t + ttl, ttl), "proof expires");
        assert!(!r.proven_within(t + S, Duration::ZERO), "a zero ttl spares nothing");
        // A long download that ends now was let through when it started.
        r.success(t + ttl, Some(t + S));
        assert!(r.proven_within(t + ttl, ttl));
        assert!(!r.proven_within(t + ttl + S, ttl));
        r.success(t + ttl, Some(t));
        assert!(r.proven_within(t + ttl, ttl), "an older one takes nothing back");
    }

    #[test]
    fn proof_ends_with_a_demotion() {
        let t = Instant::now();
        let ttl = Duration::from_secs(3600);
        let mut r = Record::default();
        r.prove(t);
        for d in ["1", "2", "3"] {
            r.report(t + 2 * S, Signal::Reset, d, None);
        }
        r.abort_probe(); // The one the first failure asked for.
        let retry = r.degraded().unwrap().until;
        assert!(r.begin_probe(retry, ttl), "only a probe readmits it");
        assert_eq!(r.probe_done(retry, Verdict::Inconclusive), Change::Readmitted);
        // Back on no evidence, and a connection that lasted from before the
        // demotion is none either.
        assert!(!r.proven_within(retry, ttl));
        r.success(retry, Some(t + S));
        assert!(!r.proven_within(retry, ttl));
        r.success(retry + S, Some(retry));
        assert!(r.proven_within(retry + S, ttl));
    }

    #[test]
    fn proof_does_not_outlive_its_network_or_a_long_sleep() {
        let ttl = Duration::from_secs(3600);
        let h = Health::default();
        let proven = |tag: &str| h.with(tag, |r| r.proven_within(Instant::now(), ttl));
        let opened = Instant::now();
        let prove = |tag: &str, opened| h.with(tag, |r| r.success(Instant::now(), Some(opened)));
        prove("a", opened);
        assert!(proven("a"));
        h.with("b", |r| {
            for d in ["1", "2", "3"] {
                r.report(opened, Signal::Reset, d, None);
            }
        });

        h.forget_proofs();
        assert!(h.degraded("b").is_some(), "a demotion outlasts a sleep");
        // "c" has no record before its connection ends.
        for tag in ["a", "c"] {
            prove(tag, opened);
            assert!(!proven(tag), "{tag}: opened before the sleep");
        }

        h.clear();
        assert!(h.degraded("b").is_none());
        for tag in ["a", "c"] {
            prove(tag, opened);
            assert!(!proven(tag), "{tag}: opened on the old network");
            prove(tag, Instant::now() + S);
            assert!(proven(tag));
        }
    }

    #[test]
    fn one_destination_retried_keeps_one_event() {
        let t = Instant::now();
        let mut r = Record::default();
        for i in 0..10_000u64 {
            r.report(t + Duration::from_millis(i), Signal::Connect, "dead.example", None);
        }
        assert_eq!(r.events.len(), 1);
        assert!(r.degraded().is_none(), "one website, not the path");
    }

    #[test]
    fn failures_outside_the_window_do_not_add_up() {
        let t = Instant::now();
        let mut r = Record::default();
        r.report(t, Signal::Reset, "1", None);
        r.report(t + 10 * S, Signal::Reset, "2", None);
        assert!(!r.report(t + WINDOW + S, Signal::Reset, "3", None).degraded);
        assert!(r.report(t + WINDOW + 2 * S, Signal::Reset, "4", None).degraded);
    }

    #[test]
    fn soft_signals_only_ask_for_probes() {
        let t = Instant::now();
        let mut r = Record::default();
        for i in 0..10u32 {
            let o = r.report(t + i * S, Signal::MidRecord, &i.to_string(), Some(i as u64));
            assert!(!o.degraded);
            assert_eq!(o.probe, i == 0, "one probe at a time");
        }
        assert_eq!(r.probe_done(t + 10 * S, Verdict::Pass), Change::None);
        // Within the cooldown nothing; after it, soft signals stay quiet
        // because the last one was a false alarm, hard ones still probe.
        assert!(!r.report(t + 20 * S, Signal::Waiting, "1", None).probe);
        assert!(!r.report(t + 50 * S, Signal::Waiting, "1", None).probe);
        assert!(r.report(t + 50 * S, Signal::Reset, "1", None).probe);
        r.probe_done(t + 51 * S, Verdict::Pass);
        assert!(
            r.report(t + 10 * S + QUIET_AFTER_FALSE_ALARM, Signal::Waiting, "1", None)
                .probe
        );

        // Scheduled probes neither delay nor silence signal-driven ones.
        let mut r = Record::default();
        assert!(r.begin_probe(t, Duration::ZERO));
        r.probe_done(t, Verdict::Pass);
        assert!(r.report(t + S, Signal::MidRecord, "1", None).probe);
    }

    #[test]
    fn retracted_stalls_do_not_count() {
        let t = Instant::now();
        let mut r = Record::default();
        r.report(t, Signal::NoResponse, "1", Some(10));
        r.report(t, Signal::NoResponse, "2", Some(11));
        r.retract(10);
        assert!(!r.report(t, Signal::NoResponse, "3", Some(12)).degraded);
        // The same connection reporting again replaces its event.
        assert!(!r.report(t, Signal::Reset, "3", Some(12)).degraded);
        assert!(r.report(t, Signal::Reset, "4", Some(13)).degraded);
    }

    #[test]
    fn frozen_probe_degrades_and_backoff_doubles_to_a_cap() {
        let t = Instant::now();
        let mut r = Record::default();
        assert!(r.begin_probe(t, Duration::ZERO));
        assert!(!r.begin_probe(t, Duration::ZERO));
        assert_eq!(r.probe_done(t, Verdict::Frozen), Change::Degraded);
        assert_eq!(r.degraded().unwrap().reason, Signal::Frozen);
        let mut now = t;
        let mut expect = BACKOFF_BASE;
        for _ in 0..8 {
            let d = r.degraded().unwrap();
            assert_eq!(d.until - now, expect);
            // Not readmitted early, even by a passing probe.
            assert_eq!(r.probe_done(now + S, Verdict::Pass), Change::None);
            assert!(!r.due(d.until - S) && r.due(d.until));
            now = d.until;
            assert_eq!(r.probe_done(now, Verdict::Frozen), Change::Degraded);
            expect = (expect * 2).min(BACKOFF_MAX);
        }
        assert_eq!(r.degraded().unwrap().until - now, BACKOFF_MAX);
    }

    #[test]
    fn readmission_keeps_strikes_until_real_traffic_succeeds() {
        let t = Instant::now();
        let mut r = Record::default();
        r.probe_done(t, Verdict::Reset);
        assert_eq!(r.degraded().unwrap().reason, Signal::Reset);
        let until = r.degraded().unwrap().until;
        // Success on an old connection while degraded changes nothing.
        r.success(t, Some(t));
        assert!(r.degraded().is_some());
        assert_eq!(r.probe_done(until, Verdict::Pass), Change::Readmitted);
        // Relapse: the second exclusion is twice as long.
        for d in 1..=3 {
            r.report(until + S, Signal::Reset, &d.to_string(), None);
        }
        assert_eq!(r.degraded().unwrap().until, until + S + 2 * BACKOFF_BASE);
        let until = r.degraded().unwrap().until;
        assert_eq!(r.probe_done(until, Verdict::Inconclusive), Change::Readmitted);
        r.success(t, Some(t));
        r.probe_done(until + 10 * S, Verdict::Frozen);
        assert_eq!(
            r.degraded().unwrap().until,
            until + 10 * S + BACKOFF_BASE,
            "strikes reset"
        );
    }

    #[test]
    fn degraded_leaf_ignores_reports() {
        let t = Instant::now();
        let mut r = Record::default();
        r.probe_done(t, Verdict::Frozen);
        assert_eq!(r.report(t, Signal::Reset, "1", None), Outcome::default());
    }

    #[test]
    fn closes_alone_wait_for_a_probe() {
        let t = Instant::now();
        let mut r = Record::default();
        let first = r.report(t, Signal::Closed, "a", Some(1));
        assert!(first.probe);
        r.probe_done(t, Verdict::Inconclusive);
        assert_eq!(r.report(t + S, Signal::Closed, "b", Some(2)), Outcome::default());
        let o = r.report(t + PROBE_COOLDOWN, Signal::Closed, "c", Some(3));
        assert!(!o.degraded && o.confirm && !o.probe);
        assert!(r.degraded().is_none());
        assert_eq!(r.suspects(), ["a", "b", "c"]);
        // One reset among the closes is still not three non-close failures.
        assert!(!r.report(t + PROBE_COOLDOWN, Signal::Reset, "d", Some(4)).degraded);
        assert!(r.degraded().is_none());
    }

    #[test]
    fn close_burst_with_a_failing_probe_degrades() {
        let t = Instant::now();
        for v in [Verdict::Unreachable, Verdict::Reset, Verdict::Frozen] {
            let mut r = Record::default();
            assert!(r.report(t, Signal::Closed, "a", Some(1)).probe);
            r.probe_done(t, Verdict::Inconclusive);
            r.report(t + S, Signal::Closed, "b", Some(2));
            assert!(r.report(t + PROBE_COOLDOWN, Signal::Closed, "c", Some(3)).confirm);
            assert!(r.degraded().is_none());
            assert_eq!(r.probe_done(t + PROBE_COOLDOWN + S, v), Change::Degraded, "{v:?}");
            assert!(r.degraded().is_some());
        }
        // Unreachable degrades only when it answers a burst.
        let mut r = Record::default();
        assert!(r.begin_probe(t, Duration::ZERO));
        assert_eq!(r.probe_done(t, Verdict::Unreachable), Change::None);
        assert!(r.degraded().is_none());
    }

    #[test]
    fn close_burst_with_a_passing_probe_clears() {
        let t = Instant::now();
        let mut r = Record::default();
        r.report(t, Signal::Closed, "a", Some(1));
        r.probe_done(t, Verdict::Inconclusive);
        r.report(t + S, Signal::Closed, "b", Some(2));
        assert!(r.report(t + PROBE_COOLDOWN, Signal::Closed, "c", Some(3)).confirm);
        assert_eq!(r.probe_done(t + PROBE_COOLDOWN, Verdict::Pass), Change::None);
        assert!(r.suspects().is_empty());
        // A later close starts from nothing.
        let later = t + 2 * PROBE_COOLDOWN;
        assert!(!r.report(later, Signal::Closed, "d", Some(4)).confirm);
        assert!(r.degraded().is_none());
    }

    #[test]
    fn connect_failures_wait_for_a_probe() {
        let t = Instant::now();
        // Dead destinations through a working proxy: the probe passes.
        let mut r = Record::default();
        assert!(r.report(t, Signal::Connect, "a", None).probe);
        r.probe_done(t, Verdict::Inconclusive);
        r.report(t + S, Signal::Connect, "b", None);
        let o = r.report(t + PROBE_COOLDOWN, Signal::Connect, "c", None);
        assert!(!o.degraded && o.confirm);
        assert_eq!(r.probe_done(t + PROBE_COOLDOWN, Verdict::Pass), Change::None);
        assert!(r.degraded().is_none());
        // The proxy itself unreachable: the probe fails too.
        let mut r = Record::default();
        r.report(t, Signal::Connect, "a", None);
        r.probe_done(t, Verdict::Inconclusive);
        r.report(t + S, Signal::Closed, "b", Some(1));
        assert!(r.report(t + PROBE_COOLDOWN, Signal::Connect, "c", None).confirm);
        assert_eq!(r.probe_done(t + PROBE_COOLDOWN, Verdict::Unreachable), Change::Degraded);
        assert_eq!(r.degraded().unwrap().reason, Signal::Connect);
    }

    #[test]
    fn closes_while_carrying_data_are_ignored() {
        let t = Instant::now();
        let mut r = Record::default();
        r.report(t, Signal::Closed, "a", Some(1));
        r.probe_done(t, Verdict::Inconclusive);
        r.carrying(t + S);
        assert!(r.suspects().is_empty(), "earlier closes are dropped too");
        for (i, d) in ["b", "c", "d", "e"].into_iter().enumerate() {
            let o = r.report(t + S * (i as u32 + 2), Signal::Closed, d, Some(i as u64 + 2));
            assert!(o.ignored && !o.confirm && !o.probe && !o.degraded);
        }
        assert!(r.degraded().is_none());
        // Other failures still count while it carries data.
        assert!(!r.report(t + 2 * S, Signal::Reset, "x", None).ignored);
        // A finished connection that moved PROOF_BYTES counts as carrying.
        let mut r = Record::default();
        r.success(t, Some(t));
        assert!(r.report(t + S, Signal::Closed, "a", Some(1)).ignored);
        assert!(!r.report(t + WINDOW, Signal::Closed, "a", Some(1)).ignored);
    }

    #[test]
    fn one_request_for_a_check_waits_out_the_back_off() {
        let t = Instant::now();
        let w = PROBE_COOLDOWN;
        let mut r = Record::default();
        assert_eq!(r.ask(t, w, false), Ask::Start);
        assert_eq!(r.ask(t, w, false), Ask::Later(t + w), "its own probe is running");
        assert_eq!(r.ask(t, w, false), Ask::No, "one request is kept");
        // Whatever it found, short of a reason to degrade the leaf.
        r.probe_done(t + S, Verdict::Inconclusive);
        assert_eq!(r.checked(t + S, w), t + S + w);
        assert_eq!(r.ask_queued(t + w, w, false, Queued::Timed), Ask::Later(t + S + w));
        assert_eq!(r.ask(t + w, w, false), Ask::No);
        assert_eq!(r.ask_queued(t + S + w, w, false, Queued::Timed), Ask::Start);
        assert_eq!(
            r.ask_queued(t + S + w, w, false, Queued::Timed),
            Ask::No,
            "a timer that outlived its request"
        );
        r.probe_done(t + S + w, Verdict::Pass);
        assert_eq!(r.checked(t + S + w, w), t + S + 3 * w, "twice as long");
        // A scheduled probe holds the slot: the request waits for it.
        let later = t + 10 * w;
        assert!(r.begin_probe(later, Duration::ZERO));
        assert_eq!(r.ask(later, w, false), Ask::Later(later + w));
    }

    /// A dead exit that stays in use reports a failure every second.
    #[test]
    fn a_dead_exit_in_use_costs_its_entry_fifteen_checks_in_an_hour() {
        let t = Instant::now();
        let w = PROBE_COOLDOWN;
        let mut r = Record::default();
        let (mut checks, mut timer) = (0u64, None);
        for s in 0..3600 {
            let now = t + s * S;
            let mut asks = vec![r.ask(now, w, false)];
            if timer.is_some_and(|at| at <= now) {
                timer = None;
                asks.push(r.ask_queued(now, w, false, Queued::Timed));
            }
            for ask in asks {
                match ask {
                    Ask::Start => {
                        checks += 1;
                        r.probe_done(now, Verdict::Pass);
                        r.checked(now, w);
                    }
                    Ask::Later(at) => assert!(timer.replace(at).is_none(), "one timer at a time"),
                    Ask::No => {}
                }
            }
        }
        // After 0, 30, 90, 210 and 450 s, then every 5 minutes.
        assert_eq!(checks, 15);
        assert_eq!(checks * PROOF_BYTES, 960 * 1024, "the data probes of an hour");
    }

    #[test]
    fn an_entry_unreachable_once_is_asked_again_before_it_is_degraded() {
        let t = Instant::now();
        let w = PROBE_COOLDOWN;
        let mut r = Record::default();
        assert_eq!(r.ask(t, w, false), Ask::Start);
        assert_eq!(r.unreachable(t, w, false), Unreachable::Again(Some(t + w)));
        assert!(r.degraded().is_none());
        assert_eq!(r.ask(t + S, w, false), Ask::No, "the second try is queued");
        // Reached the second time: the first counts for nothing.
        assert_eq!(r.ask_queued(t + w, w, false, Queued::Timed), Ask::Start);
        r.reached();
        r.probe_done(t + w, Verdict::Inconclusive);
        r.checked(t + w, w);
        assert_eq!(r.ask(t + 4 * w, w, false), Ask::Start);
        assert_eq!(r.unreachable(t + 4 * w, w, false), Unreachable::Again(Some(t + 8 * w)));
        // Unreachable twice running.
        assert_eq!(r.ask_queued(t + 8 * w, w, false, Queued::Timed), Ask::Start);
        assert_eq!(r.unreachable(t + 8 * w, w, false), Unreachable::Degraded);
        assert_eq!(r.degraded().unwrap().reason, Signal::Connect);
        assert_eq!(r.ask(t + 9 * w, w, false), Ask::No, "its own back-off retries it");
        // The demotion ends the wait, for when it is back.
        r.probe_done(t + 8 * w + BACKOFF_BASE, Verdict::Pass);
        assert_eq!(r.ask(t + 8 * w + BACKOFF_BASE, w, false), Ask::Start);
    }

    /// Long polling over a healthy path stalls again and again. What the
    /// leaf's own probe has covered is not put to what it dials through.
    #[test]
    fn a_signal_a_probe_has_covered_is_answered() {
        let t = Instant::now();
        let mut r = Record::default();
        assert!(r.report(t, Signal::Waiting, "a", Some(1)).probe);
        let during = r.report(t + S, Signal::Waiting, "b", Some(2));
        assert!(during.answered && !during.probe, "its probe is running");
        r.probe_done(t + 2 * S, Verdict::Pass);
        // A reset is no long poll, and the pass was not for one.
        let reset = r.report(t + 3 * S, Signal::Reset, "c", Some(3));
        assert!(
            !reset.answered && !reset.probe,
            "probed too lately, and no more than that"
        );
        let quiet = r.report(t + PROBE_COOLDOWN, Signal::Waiting, "d", Some(4));
        assert!(quiet.answered && !quiet.probe, "a false alarm lately");
        let after = r.report(t + 2 * S + QUIET_AFTER_FALSE_ALARM, Signal::Waiting, "e", Some(5));
        assert!(after.probe && !after.answered);
        // A probe that did not pass covers nothing.
        r.probe_done(t + 3 * S + QUIET_AFTER_FALSE_ALARM, Verdict::Inconclusive);
        let unanswered = r.report(t + 4 * S + QUIET_AFTER_FALSE_ALARM, Signal::Waiting, "f", Some(6));
        assert!(!unanswered.answered && !unanswered.probe);
    }

    #[test]
    fn an_unreachable_entry_with_a_request_queued_gets_no_second_timer() {
        let t = Instant::now();
        let w = PROBE_COOLDOWN;
        let mut r = Record::default();
        assert_eq!(r.ask(t, w, false), Ask::Start);
        assert_eq!(r.ask(t + S, w, false), Ask::Later(t + S + w));
        assert_eq!(r.unreachable(t + 2 * S, w, false), Unreachable::Again(None));
        // The one timer waits out what the check set.
        assert_eq!(
            r.ask_queued(t + S + w, w, false, Queued::Timed),
            Ask::Later(t + 2 * S + w)
        );
        assert_eq!(r.ask_queued(t + 2 * S + w, w, false, Queued::Timed), Ask::Start);
        r.reached();
        r.probe_done(t + 3 * w, Verdict::Pass);
        // Asleep by the time the check ends: no timer until the device wakes.
        assert_eq!(r.ask(t + 9 * w, w, false), Ask::Start);
        assert_eq!(r.unreachable(t + 9 * w, w, true), Unreachable::Again(None));
        assert!(r.asleep_queued());
        assert_eq!(
            r.ask_queued(t + 10 * w, w, false, Queued::Asleep),
            Ask::Later(t + 11 * w)
        );
    }

    #[test]
    fn a_check_asked_for_asleep_waits_for_the_device_to_wake() {
        let t = Instant::now();
        let w = PROBE_COOLDOWN;
        let mut r = Record::default();
        assert_eq!(r.ask(t, w, true), Ask::No);
        assert!(r.asleep_queued());
        assert_eq!(r.ask(t, w, false), Ask::No, "the waking starts it");
        assert_eq!(r.ask_queued(t, w, false, Queued::Timed), Ask::No);
        assert_eq!(r.ask_queued(t + S, w, false, Queued::Asleep), Ask::Start);
        assert!(!r.asleep_queued());
        // A timer that runs out asleep leaves its request to the waking.
        r.probe_done(t + S, Verdict::Pass);
        r.checked(t + S, w);
        assert_eq!(r.ask(t + 2 * S, w, false), Ask::Later(t + S + w));
        assert_eq!(r.ask_queued(t + S + w, w, true, Queued::Timed), Ask::No);
        assert!(r.asleep_queued());
    }

    #[test]
    fn what_began_before_a_network_change_changes_nothing() {
        let h = Health::default();
        let before = h.generation();
        assert_eq!(
            h.in_generation(before, "a", |r| r.begin_probe(Instant::now(), Duration::ZERO)),
            Some(true)
        );
        h.clear();
        let done = |r: &mut Record| r.probe_done(Instant::now(), Verdict::Frozen);
        assert_eq!(h.in_generation(before, "a", done), None);
        assert!(h.degraded("a").is_none());
        // Nor does it free a slot that a probe on this network holds.
        let now = h.generation();
        assert_eq!(
            h.in_generation(now, "a", |r| r.begin_probe(Instant::now(), Duration::ZERO)),
            Some(true)
        );
        assert_eq!(h.in_generation(before, "a", Record::abort_probe), None);
        assert_eq!(
            h.in_generation(now, "a", |r| r.begin_probe(Instant::now(), Duration::ZERO)),
            Some(false)
        );
    }

    #[test]
    fn tls_framing() {
        let mut f = Framing::default();
        // A 10-byte record split across reads, then a complete one.
        assert!(f.feed(&[0x17, 3, 3, 0, 10, 1, 2]));
        assert!(f.partial());
        assert!(f.feed(&[3, 4, 5, 6, 7, 8, 9, 10]));
        assert!(!f.partial());
        f.feed(&[0x17, 3]);
        assert!(f.partial(), "inside a header");
        f.feed(&[3, 0, 1, 0xff]);
        assert!(!f.partial());
        let mut f = Framing::default();
        assert!(!f.feed(b"HTTP/1.1 200 OK\r\n"));
        assert!(!f.partial());
        let mut f = Framing::default();
        assert!(f.feed(&[0x16, 9, 9, 0, 0]), "a bad version gives up");
        assert!(!f.partial());
        assert!(!f.feed(&[0x16]));
    }
}
