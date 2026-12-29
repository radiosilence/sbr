//! `selector` and `urltest` (sing-box `protocol/group`).
//!
//! `urltest` probing differs from sing-box in one deliberate way: without a
//! `url` it does **not** fall back to `https://www.gstatic.com/generate_204`
//! (sbr never contacts third parties unless the config says so). Instead it
//! measures the TCP handshake to each member's own server, through the
//! member's dialer/detour (QUIC protocols report their connection's RTT
//! instead, via `Outbound::probe_rtt`). That ranks servers by network distance but does
//! not prove the proxy protocol works end to end; set `url` to a URL you
//! control for that. Members without a server (`direct`, `block`) are not
//! measured in that mode and are only chosen when nothing else answers.
//!
//! On top of delay, sbr tracks whether each member actually carries data
//! (`crate::health`): members that freeze, reset or black-hole traffic after
//! their handshake are skipped for a back-off period, and the group switches
//! as soon as that is detected instead of at its next interval. Each
//! successful probe is followed by a data probe through the member: a GET of
//! `url`, or with no `url`, a fetch from the member's own server through the
//! member itself.
//!
//! Probing is shaped so it does not stand out on the wire. sing-box probes
//! every member at once, on a fixed period: at start that is one TLS
//! handshake per member to the same server within milliseconds, each with a
//! different SNI, which no browser does and which Russia's 2026 rules count
//! (more than three parallel handshakes to one endpoint). sbr probes members
//! that share a server address one after another with a random gap, servers
//! in parallel, adopts the first member that answers instead of waiting for
//! all of them, and varies each period by up to [`JITTER`] either way.

mod detour;

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime};

use sbr_core::{BoxFuture, BoxPacketConn, Destination, Group, Outbound, Stream};
use tokio::sync::watch;
use tracing::{debug, info, warn};

#[cfg(test)]
pub(super) use self::detour::gone;
pub(super) use self::detour::{Detoured, Udp, is_gone};
use super::Upstream;
use crate::cache::CacheFile;
use crate::fetch::{HttpClient, Target, Url, elapsed_ms};
use crate::health::{self, Change, Degraded, FREEZE_GRACE, Finish, Health, Outcome, Record, Signal, Verdict};
use crate::track::{Conn, Tracker};

/// sing-box defaults.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(180);
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(1800);
const DEFAULT_TOLERANCE: u16 = 50;
const CONCURRENCY: usize = 10;
/// Probe periods vary by this fraction either way.
pub const JITTER: f64 = 0.2;
/// Gap between probes of members on one server address.
pub const PROBE_GAP: std::ops::Range<u64> = 200..1200;

/// `interval`, varied by up to [`JITTER`] either way.
fn jittered(interval: Duration) -> Duration {
    interval.mul_f64(1.0 - JITTER + 2.0 * JITTER * fastrand::f64())
}

/// sing-box `adapter.URLTestHistory`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delay {
    pub time: SystemTime,
    pub delay: u16,
}

/// What groups share: the connection registry, the cache file, delay history.
pub struct GroupEnv {
    pub tracker: Arc<Tracker>,
    pub cache: Option<Arc<CacheFile>>,
    pub http: HttpClient,
    history: Mutex<HashMap<String, Delay>>,
    /// How to reach each leaf's own server, for URL-less probing.
    pub(crate) servers: OnceLock<HashMap<String, (Upstream, Destination)>>,
    pub(crate) urltests: OnceLock<HashMap<String, Arc<UrlTest>>>,
    /// Every built outbound, so a leaf can be probed by tag. Weak: groups
    /// hold this environment.
    pub(crate) outbounds: OnceLock<HashMap<String, Weak<dyn Outbound>>>,
    /// What a data probe through each leaf fetches when no `url` applies:
    /// the leaf's own server, reached through the leaf.
    pub(crate) targets: OnceLock<HashMap<String, Destination>>,
    /// The `detour` of each outbound that has one.
    pub(crate) detours: OnceLock<HashMap<String, String>>,
    /// Open sessions dialled through a `detour`.
    sessions: Arc<detour::Sessions>,
    /// How long a session over a demoted member may wait for a reply.
    freeze_grace: Duration,
    /// The first wait between checks of a member that outbounds dialling
    /// through it ask for ([`Record::ask`]).
    ask_wait: Duration,
    pub health: Health,
    /// Scheduled data probes skip a leaf proven within this
    /// ([`health::PROOF_TTL`]).
    pub proof_ttl: Duration,
    handle: OnceLock<tokio::runtime::Handle>,
    shutdown: watch::Sender<bool>,
    /// The device sleeps (`Engine::sleep`): scheduled probing waits for it
    /// to wake. Probes that failing traffic asks for still run.
    asleep: AtomicBool,
    /// Called whenever a group's selection changes.
    on_switch: Mutex<Vec<Switched>>,
}

type Switched = Box<dyn Fn() + Send + Sync>;

/// A standalone environment (own registry, no cache file), for outbounds
/// built outside the engine (e.g. DNS server dialers).
impl Default for GroupEnv {
    fn default() -> Self {
        Self::new(Arc::default(), None, HttpClient::new(None))
    }
}

impl GroupEnv {
    pub fn new(tracker: Arc<Tracker>, cache: Option<Arc<CacheFile>>, http: HttpClient) -> Self {
        Self {
            tracker,
            cache,
            http,
            history: Mutex::default(),
            servers: OnceLock::new(),
            urltests: OnceLock::new(),
            outbounds: OnceLock::new(),
            targets: OnceLock::new(),
            detours: OnceLock::new(),
            sessions: Arc::default(),
            freeze_grace: FREEZE_GRACE,
            ask_wait: health::PROBE_COOLDOWN,
            health: Health::default(),
            proof_ttl: health::PROOF_TTL,
            handle: OnceLock::new(),
            shutdown: watch::channel(false).0,
            asleep: AtomicBool::new(false),
            on_switch: Mutex::default(),
        }
    }

    /// Call `f` whenever a group's selection changes (resumed sessions
    /// move to the new path). `f` must not call back into groups.
    pub(crate) fn on_switch(&self, f: Switched) {
        self.on_switch.lock().unwrap_or_else(|e| e.into_inner()).push(f);
    }

    /// `group` selects another member.
    fn switched(&self, group: &str) {
        self.end_proofs(group);
        self.sessions.switched();
        for f in self.on_switch.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            f();
        }
    }

    /// What outbounds that dial through `group` carried says nothing about
    /// the member it selects now.
    fn end_proofs(&self, group: &str) {
        let now = Instant::now();
        for exit in self.detours.get().into_iter().flat_map(HashMap::keys) {
            if self.dials_through(exit, group) {
                self.health.with(exit, |r| r.forget_proof(now));
            }
        }
    }

    /// Whether `group` is on the path `exit` reaches its server by.
    fn dials_through(&self, exit: &str, group: &str) -> bool {
        let Some(detours) = self.detours.get() else {
            return false;
        };
        let mut at = exit.to_owned();
        // Configs whose detours and groups form a cycle are refused.
        while let Some(mut cur) = detours.get(&at).and_then(|d| self.leaf(d)) {
            loop {
                if cur.tag() == group {
                    return true;
                }
                match cur.as_group().map(|g| g.selected()) {
                    Some(next) => cur = next,
                    None => break,
                }
            }
            at = cur.tag().to_owned();
        }
        false
    }

    /// The device is going to sleep: probe loops stop at their next round
    /// and none starts until [`Self::wake`], so a phone in a pocket wakes
    /// no radio for them.
    pub fn sleep(&self) {
        self.asleep.store(true, Ordering::Release);
        for g in self.urltests() {
            g.idle_at_sleep
                .store(g.idle_for().as_millis() as u64, Ordering::Relaxed);
        }
    }

    /// Back from sleep. Time asleep does not count as idle (the uptime clock
    /// runs through the brief wakes in between), so a group in use when the
    /// device slept resumes probing on its interval at the next use, instead
    /// of re-measuring every member first; one idle before it is as idle as
    /// it was. A group a network change marked stale while asleep is
    /// re-probed now if its loop runs, else at its next use. Checks that
    /// failing outbounds asked of their entries meanwhile run now.
    pub fn wake(self: &Arc<Self>) {
        self.asleep.store(false, Ordering::Release);
        self.ask_woken();
        for g in self.urltests() {
            let idle = g.idle_at_sleep.load(Ordering::Relaxed);
            g.last_active.store(g.now_ms().saturating_sub(idle), Ordering::Relaxed);
            if g.probing()
                && g.stale.swap(false, Ordering::AcqRel)
                && let Some(me) = g.me.upgrade()
            {
                self.spawn(async move {
                    me.url_test(true).await;
                });
            }
        }
    }

    fn asleep(&self) -> bool {
        self.asleep.load(Ordering::Acquire)
    }

    pub fn history(&self, tag: &str) -> Option<Delay> {
        self.history.lock().unwrap().get(tag).copied()
    }

    #[cfg(test)]
    fn store(&self, tag: &str, delay: u16) {
        self.history.lock().unwrap().insert(
            tag.to_owned(),
            Delay {
                time: SystemTime::now(),
                delay,
            },
        );
    }

    fn forget(&self, tag: &str) {
        self.history.lock().unwrap().remove(tag);
    }

    pub fn urltest(&self, tag: &str) -> Option<&Arc<UrlTest>> {
        self.urltests.get()?.get(tag)
    }

    pub fn urltests(&self) -> impl Iterator<Item = &Arc<UrlTest>> {
        self.urltests.get().into_iter().flat_map(|m| m.values())
    }

    /// Start background probing (sing-box `PostStart`).
    pub fn start(&self) {
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            let _ = self.handle.set(h);
        }
        for g in self.urltests() {
            g.post_start();
        }
    }

    /// Stop every probe loop.
    pub fn shutdown(&self) {
        let _ = self.shutdown.send(true);
    }

    /// Measure one outbound and record it under its real (leaf) tag.
    /// `url` overrides the URL-less handshake measurement.
    async fn measure(&self, o: &Arc<dyn Outbound>, url: Option<&Url>) -> io::Result<u16> {
        let tag = real_tag(o.as_ref());
        let generation = self.health.generation();
        let r = self.delay(o, url).await;
        self.measured(generation, &tag, &r);
        r
    }

    /// The delay probe of [`Self::measure`], recording nothing.
    async fn delay(&self, o: &Arc<dyn Outbound>, url: Option<&Url>) -> io::Result<u16> {
        let tag = real_tag(o.as_ref());
        loop {
            let began = Instant::now();
            let r = match url {
                Some(u) => self.http.probe(o.as_ref(), u).await,
                None => {
                    let leaf = real_leaf(o);
                    match leaf.probe_rtt() {
                        Some(rtt) => tokio::time::timeout(crate::fetch::TIMEOUT, rtt)
                            .await
                            .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "probe timed out")))
                            .map(|d| d.as_millis().clamp(1, u16::MAX as u128) as u16),
                        None => self.handshake(leaf.tag()).await,
                    }
                }
            };
            if r.is_ok() || !self.cut_short(&tag, began) {
                break r;
            }
        }
    }

    /// Record the delay probe of `tag` that began in `generation`, unless the
    /// network has changed since: a delay from the last one must not count
    /// as measured on this one. False if it has.
    fn measured(&self, generation: u64, tag: &str, r: &io::Result<u16>) -> bool {
        {
            // `network_changed` starts the next generation before it clears
            // the history, so a late result is refused here or cleared there.
            let mut history = self.history.lock().unwrap();
            if self.health.generation() != generation {
                return false;
            }
            match r {
                Ok(d) => {
                    debug!(outbound = %tag, delay = d, "available");
                    let time = SystemTime::now();
                    history.insert(tag.to_owned(), Delay { time, delay: *d });
                }
                Err(e) => {
                    debug!(outbound = %tag, error = %e, "unavailable");
                    history.remove(tag);
                }
            }
        }
        let now = Instant::now();
        let noted = self.health.in_generation(generation, tag, |h| match r {
            Ok(_) => h.reached(),
            // Nor does what it carried before say how it comes back.
            Err(_) => h.forget_proof(now),
        });
        noted.is_some()
    }

    async fn handshake(&self, tag: &str) -> io::Result<u16> {
        let (up, server) = self
            .servers
            .get()
            .and_then(|m| m.get(tag))
            .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "no server to measure; set url"))?;
        let start = Instant::now();
        let s = tokio::time::timeout(crate::fetch::TIMEOUT, up.connect(server))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "handshake timed out"))??;
        let d = elapsed_ms(start);
        drop(s);
        Ok(d)
    }

    /// Re-evaluate every urltest group that contains `tag`. Repeats while
    /// anything switches, so an outer group sees its inner groups' new picks.
    pub fn recheck_containing(&self, tag: &str) {
        let groups = self.containing(tag);
        for _ in 0..groups.len() {
            if !groups.iter().fold(false, |any, g| g.perform_update_check() | any) {
                break;
            }
        }
    }

    fn containing(&self, tag: &str) -> Vec<&Arc<UrlTest>> {
        self.urltests()
            .filter(|g| contains(g.as_ref(), tag, &mut HashSet::new()))
            .collect()
    }

    fn spawn(&self, f: impl Future<Output = ()> + Send + 'static) {
        if let Some(h) = self
            .handle
            .get()
            .cloned()
            .or_else(|| tokio::runtime::Handle::try_current().ok())
        {
            h.spawn(f);
        }
    }

    fn leaf(&self, tag: &str) -> Option<Arc<dyn Outbound>> {
        self.outbounds.get()?.get(tag)?.upgrade()
    }

    /// Why `tag` (a leaf) is out of selection, if it is.
    pub fn degraded(&self, tag: &str) -> Option<Degraded> {
        self.health.degraded(tag)
    }

    /// Whether a probe of `tag` that began at `began` and has just failed ran
    /// over a session sbr closed. It is then made again.
    fn cut_short(&self, tag: &str, began: Instant) -> bool {
        self.health.with(tag, |r| r.excused(Instant::now(), began))
    }

    /// A passive signal from a connection carried by `leaf`, dialed at `began`.
    pub(crate) fn report(
        self: &Arc<Self>,
        leaf: &str,
        signal: Signal,
        dest: &Destination,
        conn: Option<u64>,
        began: Instant,
    ) {
        let carrying = signal == Signal::Closed && self.tracker.carrying(leaf, conn);
        let generation = self.health.generation();
        let reported = self.health.in_generation(generation, leaf, |r| {
            let now = Instant::now();
            if carrying {
                r.carrying(now);
            }
            let out = if r.excused(now, began) {
                Outcome {
                    ignored: true,
                    ..Outcome::default()
                }
            } else {
                r.report(now, signal, &dest.to_string(), conn)
            };
            let suspects = out.confirm.then(|| r.suspects().join(", "));
            (out, suspects)
        });
        // The network changed under the report, which says nothing of this one.
        let Some((out, suspects)) = reported else { return };
        debug!(outbound = leaf, signal = signal.as_str(), %dest, ignored = out.ignored, "suspect connection");
        if let Some(dests) = suspects {
            debug!(outbound = leaf, %dests, "closed before any data from several destinations; confirming with a probe");
            match self.leaf(leaf) {
                Some(o) => {
                    let url = self.probe_url(leaf);
                    let env = self.clone();
                    self.spawn(async move {
                        if env.measure(&o, url.as_ref()).await.is_ok() {
                            env.check(o, url, Probe::Signalled, generation).await;
                        } else {
                            env.probed(o.tag(), Verdict::Unreachable, Probe::Signalled, generation);
                        }
                    });
                }
                None => self.probed(leaf, Verdict::Inconclusive, Probe::Signalled, generation),
            }
        }
        if out.degraded {
            self.on_degraded(leaf);
        }
        if out.probe {
            match self.leaf(leaf) {
                Some(o) => {
                    let url = self.probe_url(leaf);
                    let env = self.clone();
                    self.spawn(async move { env.check(o, url, Probe::Signalled, generation).await });
                }
                None => self.probed(leaf, Verdict::Inconclusive, Probe::Signalled, generation),
            }
        }
        // A failure that starts no probe of `leaf`, which was probed lately
        // or is degraded and still in use, may be the first sign that what
        // it dials through has begun to fail. Not one a probe of `leaf` has
        // covered: that went through the same members.
        if !(out.ignored || out.probe || out.confirm || out.degraded || out.answered) {
            self.ask_entries(leaf);
        }
    }

    /// A stalled connection on `leaf` started receiving again.
    pub(crate) fn retract(&self, leaf: &str, conn: u64) {
        self.health.with(leaf, |r| r.retract(conn));
    }

    /// A relay on `leaf` ended. Its connection was dialed at `began`, and
    /// `certain` says that it was `leaf` that carried it.
    pub(crate) fn finished(
        self: &Arc<Self>,
        leaf: &str,
        conn: &Conn,
        dest: &Destination,
        began: Instant,
        certain: bool,
    ) {
        match health::finish(conn) {
            Some(Finish::Proven) => self
                .health
                .with(leaf, |r| r.success(Instant::now(), certain.then_some(began))),
            Some(Finish::Failed(s)) => self.report(leaf, s, dest, Some(conn.id), began),
            None => {}
        }
    }

    /// The `url` a probe of `leaf` fetches, if a group it is in has one.
    fn probe_url(&self, leaf: &str) -> Option<Url> {
        self.containing(leaf).iter().find_map(|g| g.url.clone())
    }

    /// Data-probe `leaf`. The caller already holds the record's probe slot,
    /// taken in `generation`, except for a scheduled probe, which a leaf
    /// proven within `proof_ttl` skips. Dropping the future mid-probe
    /// releases the slot. A probe that outlives its network changes nothing.
    async fn check(self: &Arc<Self>, leaf: Arc<dyn Outbound>, url: Option<Url>, probe: Probe, generation: u64) {
        let tag = leaf.tag().to_owned();
        let target = match url {
            Some(u) => Some(Target::Url(u)),
            None => self
                .targets
                .get()
                .and_then(|m| m.get(&tag))
                .cloned()
                .map(Target::Server),
        };
        if probe == Probe::Scheduled {
            let begin = |r: &mut Record| r.begin_probe(Instant::now(), self.proof_ttl);
            if self.health.in_generation(generation, &tag, begin) != Some(true) {
                return;
            }
        }
        let Some(target) = target else {
            self.probed(&tag, Verdict::Inconclusive, probe, generation);
            return;
        };
        debug!(outbound = %tag, ?target, "data probe started");
        let slot = ProbeSlot {
            health: &self.health,
            tag: &tag,
            generation,
        };
        let v = loop {
            let opened = Instant::now();
            let v = self.http.data_probe(leaf.as_ref(), &target).await;
            debug!(outbound = %tag, verdict = ?v, "data probe");
            if v == Verdict::Pass {
                self.health.in_generation(generation, &tag, |r| r.prove(opened));
            } else if self.cut_short(&tag, opened) {
                continue;
            }
            break v;
        };
        std::mem::forget(slot);
        self.probed(&tag, v, probe, generation);
    }

    /// The probe of `tag` that began in `generation` ended with `v`.
    fn probed(self: &Arc<Self>, tag: &str, v: Verdict, probe: Probe, generation: u64) {
        let now = Instant::now();
        let done = |r: &mut Record| {
            let change = r.probe_done(now, v);
            if probe == Probe::Asked && change != Change::Degraded {
                r.checked(now, self.ask_wait);
            }
            change
        };
        let Some(change) = self.health.in_generation(generation, tag, done) else {
            return;
        };
        match change {
            Change::Degraded => self.on_degraded(tag),
            Change::Readmitted => {
                info!(outbound = tag, "outbound readmitted");
                self.recheck_containing(tag);
            }
            // What `tag` dials through may be why its traffic looks wrong.
            Change::None if probe != Probe::Scheduled && v != Verdict::Pass => self.ask_entries(tag),
            Change::None => {}
        }
    }

    fn on_degraded(self: &Arc<Self>, tag: &str) {
        let Some(d) = self.health.degraded(tag) else { return };
        let closed = self.tracker.close_broken(tag);
        warn!(
            outbound = tag,
            reason = d.reason.as_str(),
            retry_in = ?d.until.saturating_duration_since(Instant::now()),
            closed,
            "outbound degraded"
        );
        self.recheck_containing(tag);
        // After the switch, so that what is dialled again takes the new member.
        self.leave(tag);
        self.ask_entries(tag);
        // Connections that were carrying data get the grace a WAN stall
        // needs to pass; those still stalled after it are frozen.
        let env = self.clone();
        let leaf = tag.to_owned();
        let mut stop = self.shutdown.subscribe();
        self.spawn(async move {
            tokio::select! {
                _ = tokio::time::sleep(FREEZE_GRACE) => {
                    let closed = env.tracker.close_frozen(&leaf, FREEZE_GRACE);
                    if closed > 0 {
                        info!(outbound = %leaf, closed, "closed connections still frozen after the grace period");
                    }
                }
                _ = stop.wait_for(|s| *s) => {}
            }
        });
        // One deadline per demotion, not a polling timer.
        let env = self.clone();
        let tag = tag.to_owned();
        let mut stop = self.shutdown.subscribe();
        self.spawn(async move {
            let due = tokio::select! {
                _ = tokio::time::sleep_until(d.until.into()) => true,
                _ = stop.wait_for(|s| *s) => false,
            };
            if due {
                env.retry(&tag).await;
            }
        });
    }

    /// The back-off for `tag` ran out: probe it again, unless every group
    /// it belongs to is idle (they re-probe due members when next used).
    async fn retry(self: &Arc<Self>, tag: &str) {
        let (idle, url) = {
            let groups = self.containing(tag);
            (
                !groups.is_empty() && !groups.iter().any(|g| g.probing()),
                groups.iter().find_map(|g| g.url.clone()),
            )
        };
        // Asleep, the next use after waking checks members that are due.
        if idle || self.asleep() {
            return;
        }
        let Some(o) = self.leaf(tag) else { return };
        if self.measure(&o, url.as_ref()).await.is_ok() {
            self.check(o, url, Probe::Scheduled, self.health.generation()).await;
        }
    }

    /// See `Engine::network_changed`.
    pub fn network_changed(&self) {
        self.health.clear();
        // Delays measured on the old path: none may count as fresh, so the
        // next check of any group measures every member on the new one.
        self.history.lock().unwrap().clear();
        for g in self.urltests() {
            g.network_changed();
        }
    }
}

/// Why a probe runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    Scheduled,
    /// The leaf's own traffic looks wrong.
    Signalled,
    /// An outbound that dials through the leaf fails.
    Asked,
}

/// Frees a leaf's probe slot if a probe is dropped before it finishes (a
/// delay test that timed out), unless the network has changed since
/// `generation`: the slot is then another probe's.
struct ProbeSlot<'a> {
    health: &'a Health,
    tag: &'a str,
    generation: u64,
}

impl Drop for ProbeSlot<'_> {
    fn drop(&mut self) {
        self.health
            .in_generation(self.generation, self.tag, Record::abort_probe);
    }
}

fn contains(g: &dyn Outbound, tag: &str, seen: &mut HashSet<String>) -> bool {
    let Some(group) = g.as_group() else { return false };
    for m in group.members() {
        if m.tag() == tag || real_tag(m.as_ref()) == tag {
            return true;
        }
        if m.as_group().is_some() && seen.insert(m.tag().to_owned()) && contains(m.as_ref(), tag, seen) {
            return true;
        }
    }
    false
}

/// sing-box `group.RealTag`: the leaf a group currently uses.
pub fn real_tag(o: &dyn Outbound) -> String {
    let mut cur = match o.as_group() {
        Some(g) => g.selected(),
        None => return o.tag().to_owned(),
    };
    for _ in 0..32 {
        let next = match cur.as_group() {
            Some(g) => g.selected(),
            None => break,
        };
        cur = next;
    }
    cur.tag().to_owned()
}

fn real_leaf(o: &Arc<dyn Outbound>) -> Arc<dyn Outbound> {
    let mut cur = o.clone();
    for _ in 0..32 {
        let next = match cur.as_group() {
            Some(g) => g.selected(),
            None => break,
        };
        cur = next;
    }
    cur
}

// ---------------------------------------------------------------------------

pub struct Selector {
    tag: String,
    members: Vec<Arc<dyn Outbound>>,
    selected: AtomicUsize,
    interrupt: bool,
    env: Arc<GroupEnv>,
}

impl Selector {
    /// The cached choice wins over `default`, like sing-box.
    pub fn new(
        tag: String,
        members: Vec<Arc<dyn Outbound>>,
        default: Option<&str>,
        interrupt: bool,
        env: Arc<GroupEnv>,
    ) -> Self {
        let cached = env.cache.as_ref().and_then(|c| c.load_selected(&tag));
        let selected = cached
            .as_deref()
            .and_then(|d| members.iter().position(|m| m.tag() == d))
            .or_else(|| default.and_then(|d| members.iter().position(|m| m.tag() == d)))
            .unwrap_or(0);
        Self {
            tag,
            members,
            selected: AtomicUsize::new(selected),
            interrupt,
            env,
        }
    }

    fn current(&self) -> Arc<dyn Outbound> {
        self.members[self.selected.load(Ordering::Relaxed)].clone()
    }
}

impl Group for Selector {
    fn members(&self) -> Vec<Arc<dyn Outbound>> {
        self.members.clone()
    }
    fn selected(&self) -> Arc<dyn Outbound> {
        self.current()
    }
    fn select(&self, tag: &str) -> bool {
        let Some(i) = self.members.iter().position(|m| m.tag() == tag) else {
            return false;
        };
        if self.selected.swap(i, Ordering::Relaxed) == i {
            return true;
        }
        info!(group = %self.tag, outbound = tag, "selector switched");
        self.env.switched(&self.tag);
        if let Some(c) = &self.env.cache {
            c.store_selected(&self.tag, tag);
        }
        if self.interrupt {
            let n = self.env.tracker.close_through(&self.tag);
            debug!(group = %self.tag, closed = n, "interrupted existing connections");
        }
        true
    }
}

impl Outbound for Selector {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &'static str {
        "selector"
    }
    fn connect<'a>(&'a self, dest: &'a Destination) -> BoxFuture<'a, io::Result<Stream>> {
        let member = self.current();
        Box::pin(async move { member.connect(dest).await })
    }
    fn connect_udp<'a>(&'a self, dest: &'a Destination) -> BoxFuture<'a, io::Result<BoxPacketConn>> {
        let member = self.current();
        Box::pin(async move { member.connect_udp(dest).await })
    }
    fn refuses_quic(&self) -> bool {
        self.current().refuses_quic()
    }
    fn as_group(&self) -> Option<&dyn Group> {
        Some(self)
    }
}

// ---------------------------------------------------------------------------

pub struct UrlTest {
    tag: String,
    members: Vec<Arc<dyn Outbound>>,
    url: Option<Url>,
    interval: Duration,
    tolerance: u16,
    idle_timeout: Duration,
    interrupt: bool,
    env: Arc<GroupEnv>,
    me: Weak<UrlTest>,
    /// `usize::MAX` until the first check picks something.
    selected: AtomicUsize,
    started: AtomicBool,
    looping: AtomicBool,
    checking: tokio::sync::Mutex<()>,
    update: Mutex<()>,
    epoch: Instant,
    /// Milliseconds since `epoch`.
    last_active: AtomicU64,
    /// A network change came while nothing probed, or while asleep: check
    /// everything, fresh or not, at the next chance.
    stale: AtomicBool,
    /// Network changes seen. A check that starts after one and measures a
    /// member reselects as if nothing were selected, so member order decides
    /// between members within `tolerance` of each other, instead of keeping
    /// the member the old network chose.
    changes: AtomicU64,
    /// The last of `changes` a check has reselected for.
    reordered: AtomicU64,
    /// How idle the group was when the device went to sleep, in ms.
    idle_at_sleep: AtomicU64,
}

impl UrlTest {
    pub fn new(
        tag: String,
        members: Vec<Arc<dyn Outbound>>,
        cfg: &sbr_config::UrlTest,
        env: Arc<GroupEnv>,
    ) -> Result<Arc<Self>, String> {
        let interval = cfg.interval.filter(|d| !d.is_zero()).unwrap_or(DEFAULT_INTERVAL);
        let idle_timeout = cfg
            .idle_timeout
            .filter(|d| !d.is_zero())
            .unwrap_or(DEFAULT_IDLE_TIMEOUT);
        if interval > idle_timeout {
            return Err("interval must be less or equal than idle_timeout".into());
        }
        let url = match &cfg.url {
            Some(u) => Some(Url::parse(u).ok_or_else(|| format!("invalid url {u:?}"))?),
            None => None,
        };
        Ok(Arc::new_cyclic(|me| Self {
            tag,
            members,
            url,
            interval,
            tolerance: if cfg.tolerance == 0 {
                DEFAULT_TOLERANCE
            } else {
                cfg.tolerance
            },
            idle_timeout,
            interrupt: cfg.interrupt_exist_connections,
            env,
            me: me.clone(),
            selected: AtomicUsize::new(usize::MAX),
            started: AtomicBool::new(false),
            looping: AtomicBool::new(false),
            checking: tokio::sync::Mutex::new(()),
            update: Mutex::new(()),
            epoch: Instant::now(),
            last_active: AtomicU64::new(0),
            stale: AtomicBool::new(false),
            changes: AtomicU64::new(0),
            reordered: AtomicU64::new(0),
            idle_at_sleep: AtomicU64::new(0),
        }))
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    fn idle_for(&self) -> Duration {
        Duration::from_millis(self.now_ms().saturating_sub(self.last_active.load(Ordering::Relaxed)))
    }

    fn current(&self) -> Arc<dyn Outbound> {
        match self.selected.load(Ordering::Relaxed) {
            usize::MAX => self.members[self.select().0].clone(),
            i => self.members[i].clone(),
        }
    }

    /// Whether the background probe loop is running (false while idle).
    pub fn probing(&self) -> bool {
        self.looping.load(Ordering::Acquire)
    }

    fn post_start(&self) {
        self.started.store(true, Ordering::Relaxed);
        self.last_active.store(self.now_ms(), Ordering::Relaxed);
        if let Some(me) = self.me.upgrade() {
            tokio::spawn(async move { me.url_test(false).await });
        }
    }

    /// Called on every use. Starts the probe loop if it went idle. While the
    /// group is unused the loop is gone: no timers, no wakeups.
    fn touch(&self) {
        if !self.started.load(Ordering::Relaxed) {
            return;
        }
        // Asleep: traffic the system lets through while the device sleeps
        // starts no probing; the first use after waking does.
        if self.env.asleep() {
            return;
        }
        if self.looping.swap(true, Ordering::AcqRel) {
            self.last_active.store(self.now_ms(), Ordering::Relaxed);
            return;
        }
        let Some(me) = self.me.upgrade() else { return };
        tokio::spawn(me.probe_loop());
    }

    async fn probe_loop(self: Arc<Self>) {
        let mut stop = self.env.shutdown.subscribe();
        // Resuming after a long idle (the history is stale), or with members
        // whose back-off ran out while the group was idle: check now.
        let stale = self.stale.swap(false, Ordering::AcqRel);
        if stale || self.idle_for() > self.interval || self.members_due() {
            self.last_active.store(self.now_ms(), Ordering::Relaxed);
            self.url_test(stale).await;
        }
        loop {
            tokio::select! {
                _ = tokio::time::sleep(jittered(self.interval)) => {}
                _ = stop.wait_for(|s| *s) => return,
            }
            let seen = self.last_active.load(Ordering::Relaxed);
            if self.idle_for() > self.idle_timeout || self.env.asleep() {
                debug!(group = %self.tag, "idle or asleep, pausing probes");
                self.looping.store(false, Ordering::Release);
                // A use that came in between, after waking, saw the loop
                // still running and left it to this one: carry on.
                let used = self.last_active.load(Ordering::Relaxed) != seen;
                if !(used && !self.env.asleep() && !self.looping.swap(true, Ordering::AcqRel)) {
                    return;
                }
                continue;
            }
            let stale = self.stale.swap(false, Ordering::AcqRel);
            self.url_test(stale).await;
        }
    }

    /// sing-box `Select`: keep the current member unless another beats it by
    /// more than `tolerance`. Returns (index, measured).
    /// Degraded members are skipped while any healthy member has answered.
    fn select(&self) -> (usize, bool) {
        self.pick(None, true)
    }

    /// [`Self::select`] with member `skip` treated as unmeasured; without
    /// `sticky`, the current member gets no preference.
    fn pick(&self, skip: Option<usize>, sticky: bool) -> (usize, bool) {
        let state: Vec<(Option<Delay>, bool)> = self
            .members
            .iter()
            .enumerate()
            .map(|(i, m)| {
                if skip == Some(i) {
                    return (None, false);
                }
                let t = real_tag(m.as_ref());
                (self.env.history(&t), self.env.health.degraded(&t).is_some())
            })
            .collect();
        let skip_degraded = state.iter().any(|(h, d)| h.is_some() && !d);
        let usable = |i: usize| match state[i] {
            (Some(h), degraded) if !(skip_degraded && degraded) => Some(h),
            _ => None,
        };
        let mut best: Option<(usize, u16)> = None;
        let cur = self.selected.load(Ordering::Relaxed);
        if sticky
            && cur != usize::MAX
            && let Some(h) = usable(cur)
        {
            best = Some((cur, h.delay));
        }
        for i in 0..self.members.len() {
            let Some(h) = usable(i) else {
                continue;
            };
            if best.is_none_or(|(_, d)| d > h.delay.saturating_add(self.tolerance)) {
                best = Some((i, h.delay));
            }
        }
        match best {
            Some((i, _)) => (i, true),
            None => (0, false),
        }
    }

    /// The measured member selection would pick with `failed` left out.
    fn select_without(&self, failed: usize) -> Option<usize> {
        match self.pick(Some(failed), true) {
            (i, true) => Some(i),
            _ => None,
        }
    }

    /// Select member `i` in place of a set one. Callers hold `update`.
    fn switch_to(&self, i: usize) {
        if self.selected.swap(i, Ordering::Relaxed) == i {
            return;
        }
        info!(group = %self.tag, outbound = self.members[i].tag(), "urltest switched");
        self.env.switched(&self.tag);
        if self.interrupt {
            self.env.tracker.close_through(&self.tag);
        }
    }

    /// Re-select; true if the group switched.
    pub fn perform_update_check(&self) -> bool {
        self.update_check(true).0
    }

    /// Re-select; (switched, measured).
    fn update_check(&self, sticky: bool) -> (bool, bool) {
        let _g = self.update.lock().unwrap();
        let (i, measured) = self.pick(None, sticky);
        let cur = self.selected.load(Ordering::Relaxed);
        if cur == usize::MAX {
            self.selected.store(i, Ordering::Relaxed);
            self.env.end_proofs(&self.tag);
        } else if measured && i != cur {
            self.switch_to(i);
            return (true, measured);
        }
        (false, measured)
    }

    fn network_changed(&self) {
        if !self.started.load(Ordering::Relaxed) {
            return;
        }
        self.changes.fetch_add(1, Ordering::AcqRel);
        if self.probing() && !self.env.asleep() {
            if let Some(me) = self.me.upgrade() {
                self.env.spawn(async move {
                    me.url_test(true).await;
                });
            }
        } else {
            // Stale: the next use, after waking, re-probes before anything else.
            self.stale.store(true, Ordering::Release);
        }
    }

    fn members_due(&self) -> bool {
        let now = Instant::now();
        self.members.iter().any(|m| self.env.health.due(m.tag(), now))
    }

    /// Probe all members (recursing into groups) and re-select.
    /// `force` re-probes members whose history is still fresh.
    pub fn url_test(&self, force: bool) -> BoxFuture<'_, HashMap<String, u16>> {
        Box::pin(async move {
            // sing-box returns an empty result when a check is already running;
            // waiting for it instead means a parent group testing this one
            // sees its results (fresh members are then skipped, so it's cheap).
            let _running = self.checking.lock().await;
            let change = self.changes.load(Ordering::Acquire);
            // Before the group has picked anything, take the first member
            // that answers rather than waiting for the slowest.
            let first = || {
                if self.selected.load(Ordering::Relaxed) == usize::MAX {
                    self.perform_update_check();
                }
            };
            let r = test_outbounds(
                &self.env,
                &self.members,
                self.url.as_ref(),
                self.interval,
                force,
                &first,
            )
            .await;
            let sticky = change == self.reordered.load(Ordering::Acquire);
            if self.update_check(sticky).1 && !sticky {
                self.reordered.fetch_max(change, Ordering::AcqRel);
            }
            r
        })
    }
}

/// sing-box `URLTestOutbounds`. `measured` runs after each member answers.
pub async fn test_outbounds(
    env: &Arc<GroupEnv>,
    outbounds: &[Arc<dyn Outbound>],
    url: Option<&Url>,
    interval: Duration,
    force: bool,
    measured: &(dyn Fn() + Sync),
) -> HashMap<String, u16> {
    let mut seen = HashSet::new();
    let mut groups = Vec::new();
    let mut leaves = Vec::new();
    let mut nested = Vec::new();
    let now = Instant::now();
    let mut stack: Vec<Arc<dyn Outbound>> = outbounds.iter().rev().cloned().collect();
    while let Some(o) = stack.pop() {
        if !seen.insert(o.tag().to_owned()) {
            continue;
        }
        if let Some(u) = env.urltest(o.tag()) {
            groups.push(o.clone());
            nested.push(u.clone());
        } else if let Some(g) = o.as_group() {
            groups.push(o.clone());
            stack.extend(g.members().into_iter().rev());
        } else {
            // Half the interval: a jittered period can be shorter than it.
            let fresh = env
                .history(o.tag())
                .is_some_and(|h| h.time.elapsed().is_ok_and(|e| e < interval / 2));
            if force || !fresh || env.health.due(o.tag(), now) {
                leaves.push(o);
            }
        }
    }
    // One queue per server address, in member order.
    let mut queues: Vec<(String, Vec<Arc<dyn Outbound>>)> = Vec::new();
    for o in leaves {
        let key = env
            .servers
            .get()
            .and_then(|m| m.get(o.tag()))
            .map_or_else(|| o.tag().to_owned(), |(_, d)| format!("{:?}", d.host));
        match queues.iter_mut().find(|(k, _)| *k == key) {
            Some((_, q)) => q.push(o),
            None => queues.push((key, vec![o])),
        }
    }
    let sem = tokio::sync::Semaphore::new(CONCURRENCY);
    let leaf_results = futures_util::future::join_all(queues.iter().map(|(_, q)| async {
        let _p = sem.acquire().await;
        let mut out = Vec::with_capacity(q.len());
        for (i, o) in q.iter().enumerate() {
            if i > 0 {
                tokio::time::sleep(Duration::from_millis(fastrand::u64(PROBE_GAP))).await;
            }
            // The data probe runs inside the check, so a group's check (and
            // its radio use) ends when the last probe does.
            let r = env.measure(o, url).await;
            if r.is_ok() {
                measured();
                env.check(real_leaf(o), url.cloned(), Probe::Scheduled, env.health.generation())
                    .await;
            }
            out.push((o.tag().to_owned(), r));
        }
        out
    }));
    let nested_results = futures_util::future::join_all(nested.iter().map(|g| g.url_test(force)));
    let (leaf_results, nested_results) = tokio::join!(leaf_results, nested_results);
    let mut out: HashMap<String, u16> = leaf_results
        .into_iter()
        .flatten()
        .filter_map(|(t, r)| r.ok().map(|d| (t, d)))
        .collect();
    for r in nested_results {
        out.extend(r);
    }
    for g in groups {
        if let Some(h) = env.history(&real_tag(g.as_ref())) {
            out.insert(g.tag().to_owned(), h.delay);
        }
    }
    out
}

impl Group for UrlTest {
    fn members(&self) -> Vec<Arc<dyn Outbound>> {
        self.members.clone()
    }
    fn selected(&self) -> Arc<dyn Outbound> {
        self.current()
    }
    fn select(&self, _: &str) -> bool {
        false
    }
}

/// Forgets a member's delay history when dropped while still armed.
struct ForgetOnDrop<'a>(Option<(&'a GroupEnv, &'a str)>);

impl Drop for ForgetOnDrop<'_> {
    fn drop(&mut self) {
        if let Some((env, tag)) = self.0 {
            env.forget(tag);
        }
    }
}

impl Outbound for UrlTest {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &'static str {
        "urltest"
    }
    fn connect<'a>(&'a self, dest: &'a Destination) -> BoxFuture<'a, io::Result<Stream>> {
        self.touch();
        let member = self.current();
        Box::pin(async move {
            let began = Instant::now();
            // sing-box drops the member's history so the next check re-probes
            // it. A connect cut short by the caller's deadline counts too.
            let mut failed = ForgetOnDrop(Some((&self.env, member.tag())));
            let err = match member.connect(dest).await {
                Ok(s) => {
                    failed.0 = None;
                    return Ok(s);
                }
                Err(e) => e,
            };
            drop(failed);
            // A blocked member would otherwise fail every connection until the
            // next check. One more attempt goes to the member the group would
            // pick without it; the group moves there only if that works, so a
            // dead destination, which fails on both, does not rotate the group.
            // The fallback's history is left alone either way: its failure may
            // be the destination's, and the caller's deadline may cut it short.
            let Some(failed_at) = self.members.iter().position(|m| Arc::ptr_eq(m, &member)) else {
                return Err(err);
            };
            let Some(i) = self.select_without(failed_at) else {
                return Err(err);
            };
            // The leaf that failed, before a nested group can move on.
            let failed_leaf = real_tag(member.as_ref());
            detour::falls_back_to(self.members[i].as_ref());
            match self.members[i].connect(dest).await {
                Ok(s) => {
                    // The member that failed is not otherwise reported: the
                    // connection as a whole succeeded.
                    self.env.report(&failed_leaf, Signal::Connect, dest, None, began);
                    // Before the caller registers the connection, whose chain
                    // is read from the group's selection.
                    let _g = self.update.lock().unwrap();
                    if self.selected.load(Ordering::Relaxed) == failed_at {
                        self.switch_to(i);
                    }
                    Ok(s)
                }
                Err(_) => Err(err),
            }
        })
    }
    fn connect_udp<'a>(&'a self, dest: &'a Destination) -> BoxFuture<'a, io::Result<BoxPacketConn>> {
        self.touch();
        let member = self.current();
        Box::pin(async move { member.connect_udp(dest).await })
    }
    fn refuses_quic(&self) -> bool {
        self.current().refuses_quic()
    }
    fn as_group(&self) -> Option<&dyn Group> {
        Some(self)
    }
}
