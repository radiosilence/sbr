//! The firewall's state: rules, open flows, meters and daily totals, and the
//! decisions and snapshots made from them. It knows no platform: the
//! extension feeds it what NetworkExtension reports, with the time, and
//! carries out the drops it asks for.
//!
//! **Decisions.** With the app firewall off everything is allowed and only
//! measured. With it on, a flow is allowed when its process's app is, and an
//! app with no rule of its own follows the nearest app it runs under that
//! has one: allowing a terminal allows what runs in it, until one of those
//! gets a rule of its own. A macOS service nothing runs under follows its
//! group (`services`), and a group with no rule is allowed when macOS
//! services are, unless it moves a lot of data. An app nothing decides is
//! blocked. Essential apps are never blocked.
//!
//! **Expiring rules.** A rule set for a while remembers the rule it
//! replaced, which comes back when it lapses. The engine lifts it itself,
//! on the extension's tick and before any decision, so a block set by a
//! script cannot outlive the script; the expiry is wall-clock time and is
//! saved, so it holds across restarts.
//!
//! **Totals.** Statistics reports carry each flow's bytes so far; the
//! difference since the last report is added to the flow's app, to the
//! second it arrived in (for rates and history) and to the day (for today's
//! and the month's totals). Bytes an app sent through sbr's tunnel are also
//! counted by the tunnel's own connections, so the metered totals count
//! them once.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use crate::identity::{Identity, TUNNEL};
use crate::proto::{
    AppEntry, AppKind, Diagnostics, FirewallRequest, FirewallResponse, FirewallSnapshot, FlowEntry, Rate, Totals, Usage,
};
use crate::services::{self, Group};
use crate::store::{Expiry, Meta, Saved};

/// The time, as the engine needs it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Now {
    /// Milliseconds on a monotonic clock.
    pub mono_ms: u64,
    /// Unix milliseconds.
    pub unix_ms: i64,
    /// The local date as `yyyymmdd`.
    pub day: u32,
}

impl Now {
    fn second(self) -> u64 {
        self.mono_ms / 1000
    }
}

pub type FlowId = u128;

/// A flow NetworkExtension asks about.
#[derive(Clone, Debug)]
pub struct NewFlow {
    pub id: FlowId,
    /// The app of the process that opened it, then the apps of its
    /// ancestors, nearest first.
    pub chain: Vec<Identity>,
    /// The process's name and pid.
    pub process: String,
    pub remote: String,
    pub host: Option<String>,
    pub protocol: String,
    pub inbound: bool,
    /// Into sbr's tunnel, as far as is known yet.
    pub tunneled: bool,
    /// Never refused or dropped, whatever the rules: the filter could not
    /// look up the process that opened it, and fails open. A property of
    /// the flow, not of its app, so it is neither kept nor shown.
    pub exempt: bool,
}

/// Seconds of per-second history kept for each app.
const HISTORY: usize = 60;
/// Days of totals kept: this month's and the last, enough for a billing
/// period that starts mid-month. No more, since the record says which apps
/// used the network on which days.
const DAYS: usize = 62;
/// A drop counts as done when its flow closes within this.
const DROP_GRACE_MS: u64 = 5_000;
/// A flow without a report for this long is idle.
const STALE_MS: u64 = 3_000;
/// Open flows kept track of at most: NetworkExtension may not report every
/// flow's close, and the least recently active go first.
const MAX_FLOWS: usize = 16_384;

#[derive(Default)]
struct AppState {
    /// The apps it last ran under, nearest first.
    chain: Vec<String>,
    session: Usage,
    tunneled: Usage,
    /// Bytes by monotonic second, oldest first.
    seconds: VecDeque<(u64, Usage)>,
    open: u32,
    blocked: u32,
    last_seen: i64,
}

struct FlowState {
    app: String,
    chain: Vec<String>,
    process: String,
    remote: String,
    host: Option<String>,
    protocol: String,
    inbound: bool,
    tunneled: bool,
    exempt: bool,
    usage: Usage,
    start: i64,
    /// The last report's time and counts, and the rate since the one before.
    last: Option<(u64, Usage)>,
    rate: Rate,
    drop_requested: Option<u64>,
    /// When it opened or last reported, on the monotonic clock.
    active: u64,
}

pub struct Engine {
    trip: bool,
    services: bool,
    rules: BTreeMap<String, bool>,
    known: BTreeMap<String, Meta>,
    days: BTreeMap<u32, BTreeMap<String, [u64; 4]>>,
    aliases: BTreeMap<String, String>,
    expiring: BTreeMap<String, Expiry>,
    /// Open flows an alias or a lapsed rule left blocked, for the extension
    /// to drop.
    drops: Vec<FlowId>,
    apps: HashMap<String, AppState>,
    flows: HashMap<FlowId, FlowState>,
    session_start: i64,
    pub diagnostics: Diagnostics,
    dirty: bool,
}

impl Engine {
    pub fn new(saved: Saved, now: Now) -> Self {
        Engine {
            trip: saved.trip,
            services: saved.services,
            rules: saved.rules,
            known: saved.known,
            days: saved.days,
            aliases: saved.aliases,
            expiring: saved.expiring,
            drops: Vec::new(),
            apps: HashMap::new(),
            flows: HashMap::new(),
            session_start: now.unix_ms,
            diagnostics: Diagnostics::default(),
            dirty: false,
        }
    }

    pub fn trip(&self) -> bool {
        self.trip
    }

    /// Whether a new flow may go ahead. A refused flow is counted against
    /// its app and forgotten.
    pub fn open(&mut self, mut flow: NewFlow, now: Now) -> bool {
        self.diagnostics.flows += 1;
        self.expire(now);
        for id in &flow.chain {
            if let Some(signed) = &id.signed {
                self.remember(id);
                self.alias(signed, &id.key, now);
            }
        }
        for id in &mut flow.chain {
            if let Some((key, meta)) = self.aliases.get(&id.key).and_then(|k| Some((k, self.known.get(k)?))) {
                *id = Identity {
                    key: key.clone(),
                    name: meta.name.clone(),
                    path: meta.path.clone(),
                    kind: meta.kind,
                    essential: meta.essential || id.essential,
                    signed: None,
                    service: meta.service.clone(),
                };
            }
        }
        let Some(me) = flow.chain.first().cloned() else {
            return true;
        };
        for id in &flow.chain {
            self.remember(id);
        }
        let mut chain: Vec<String> = Vec::new();
        for a in &flow.chain[1..] {
            if a.key != me.key && !chain.contains(&a.key) {
                chain.push(a.key.clone());
            }
        }
        // Listed under the nearest app, or the nearest that has a rule; with
        // neither above it, under the outermost tool, such as the tmux
        // server a shell runs in, so its sessions can be allowed together.
        let others = || flow.chain[1..].iter().filter(|a| a.key != me.key);
        let parent = others()
            .find(|a| a.kind == AppKind::App || self.rules.contains_key(&a.key))
            .or_else(|| others().rfind(|a| a.kind == AppKind::Tool))
            .map(|a| a.key.clone());
        if let Some(meta) = self.known.get_mut(&me.key)
            && parent.is_some()
            && meta.parent != parent
        {
            meta.parent = parent;
            self.dirty = true;
        }
        let allowed = flow.exempt || me.essential || !self.trip || self.decide(&me.key, &chain).0;
        let app = self.apps.entry(me.key.clone()).or_default();
        app.chain = chain.clone();
        app.last_seen = now.unix_ms;
        if !allowed {
            app.blocked += 1;
            return false;
        }
        app.open += 1;
        self.flows.insert(
            flow.id,
            FlowState {
                app: me.key,
                chain,
                process: flow.process,
                remote: flow.remote,
                host: flow.host,
                protocol: flow.protocol,
                inbound: flow.inbound,
                tunneled: flow.tunneled,
                exempt: flow.exempt,
                usage: Usage::default(),
                start: now.unix_ms,
                last: None,
                rate: Rate::default(),
                drop_requested: None,
                active: now.mono_ms,
            },
        );
        true
    }

    /// Forgets the least recently active flows beyond `MAX_FLOWS`, down to
    /// three quarters of it; answers which, so their owner lets go of them.
    pub fn prune(&mut self) -> Vec<FlowId> {
        if self.flows.len() <= MAX_FLOWS {
            return Vec::new();
        }
        let mut by_age: Vec<(u64, FlowId)> = self.flows.iter().map(|(id, f)| (f.active, *id)).collect();
        by_age.sort_unstable();
        let gone: Vec<FlowId> = by_age
            .iter()
            .take(self.flows.len() - MAX_FLOWS * 3 / 4)
            .map(|(_, id)| *id)
            .collect();
        for id in &gone {
            if let Some(f) = self.flows.remove(id)
                && let Some(app) = self.apps.get_mut(&f.app)
            {
                app.open = app.open.saturating_sub(1);
            }
        }
        gone
    }

    /// A flow's bytes so far, and whether it is now known to go through
    /// the tunnel.
    pub fn counts(&mut self, id: FlowId, total: Usage, tunneled: Option<bool>, now: Now) {
        let Some(f) = self.flows.get_mut(&id) else { return };
        if let Some(t) = tunneled {
            f.tunneled = t;
        }
        if total.up < f.usage.up || total.down < f.usage.down {
            self.diagnostics.shrinking_reports += 1;
        }
        f.active = now.mono_ms;
        let delta = Usage {
            up: total.up.saturating_sub(f.usage.up),
            down: total.down.saturating_sub(f.usage.down),
        };
        f.usage = Usage {
            up: f.usage.up.max(total.up),
            down: f.usage.down.max(total.down),
        };
        match f.last {
            Some((t0, u0)) if now.mono_ms > t0 + 200 => {
                let dt = (now.mono_ms - t0) as f64 / 1000.0;
                f.rate = Rate {
                    up: f.usage.up.saturating_sub(u0.up) as f64 / dt,
                    down: f.usage.down.saturating_sub(u0.down) as f64 / dt,
                };
                f.last = Some((now.mono_ms, f.usage));
            }
            Some(_) => {}
            None => f.last = Some((now.mono_ms, f.usage)),
        }
        let (app, tunneled) = (f.app.clone(), f.tunneled);
        self.account(&app, delta, tunneled, now);
    }

    /// Whether a flow goes through sbr's tunnel, once its local address is
    /// known.
    pub fn tunneled(&mut self, id: FlowId, tunneled: bool) {
        if let Some(f) = self.flows.get_mut(&id) {
            f.tunneled = tunneled;
        }
    }

    /// A flow ended, with its final counts.
    pub fn close(&mut self, id: FlowId, total: Usage, now: Now) {
        self.counts(id, total, None, now);
        let Some(f) = self.flows.remove(&id) else { return };
        if let Some(app) = self.apps.get_mut(&f.app) {
            app.open = app.open.saturating_sub(1);
        }
        if f.drop_requested.is_some_and(|at| now.mono_ms <= at + DROP_GRACE_MS) {
            self.diagnostics.drops_closed += 1;
        }
    }

    /// Whether a flow is still open, as far as the engine knows.
    pub fn is_open(&self, id: FlowId) -> bool {
        self.flows.contains_key(&id)
    }

    /// Whether the flow has been asked to drop: its next verdict drops it
    /// too, in case it was not yet past its first data when asked.
    pub fn dropping(&self, id: FlowId) -> bool {
        self.flows.get(&id).is_some_and(|f| f.drop_requested.is_some())
    }

    fn account(&mut self, key: &str, delta: Usage, tunneled: bool, now: Now) {
        if delta.total() == 0 {
            return;
        }
        let app = self.apps.entry(key.to_owned()).or_default();
        app.session += delta;
        if tunneled {
            app.tunneled += delta;
        }
        app.last_seen = now.unix_ms;
        let second = now.second();
        match app.seconds.back_mut() {
            Some((s, u)) if *s == second => *u += delta,
            _ => {
                app.seconds.push_back((second, delta));
                while app.seconds.len() > HISTORY + 2 {
                    app.seconds.pop_front();
                }
            }
        }
        let day = self.days.entry(now.day).or_default().entry(key.to_owned()).or_default();
        day[0] += delta.up;
        day[1] += delta.down;
        if tunneled {
            day[2] += delta.up;
            day[3] += delta.down;
        }
        self.dirty = true;
    }

    /// The rule that decides `key`, which runs under `chain`: whether it is
    /// allowed, and the app whose rule that is when not its own.
    fn decide(&self, key: &str, chain: &[String]) -> (bool, Option<String>) {
        match self.rules.get(key) {
            Some(&allowed) => (allowed, None),
            None => self.inherit(key, chain),
        }
    }

    /// The rule `key`, running under `chain`, follows without one of its
    /// own: the nearest app's that has one, or else its group's. With
    /// neither, it is not allowed.
    fn inherit(&self, key: &str, chain: &[String]) -> (bool, Option<String>) {
        if let Some(found) = chain.iter().find_map(|a| Some((*self.rules.get(a)?, Some(a.clone())))) {
            return found;
        }
        let by_default = |g: &Group| self.services && !g.heavy;
        match self.group_of(key) {
            Some(g) if g.key == key => (by_default(g), None),
            Some(g) => (
                self.rules.get(g.key).copied().unwrap_or_else(|| by_default(g)),
                Some(g.key.to_owned()),
            ),
            None => (false, None),
        }
    }

    /// The group of macOS services `key` is, or belongs to: a catalogued
    /// service's own, and `OTHER` for any other macOS service that runs
    /// under nothing listed.
    fn group_of(&self, key: &str) -> Option<&'static Group> {
        if let Some(g) = services::group(key) {
            return Some(g);
        }
        let meta = self.known.get(key).filter(|m| !m.essential)?;
        match &meta.service {
            Some(id) => services::service(id).map(|s| s.group),
            None => (meta.kind == AppKind::System && meta.parent.is_none()).then_some(&services::OTHER),
        }
    }

    fn remember(&mut self, id: &Identity) {
        let meta = self.known.entry(id.key.clone()).or_insert_with(|| Meta {
            name: id.name.clone(),
            path: id.path.clone(),
            kind: id.kind,
            essential: id.essential,
            parent: None,
            service: id.service.clone(),
        });
        if meta.name != id.name
            || meta.path != id.path
            || meta.kind != id.kind
            || meta.essential != id.essential
            || meta.service != id.service
        {
            meta.name = id.name.clone();
            meta.path = id.path.clone();
            meta.kind = id.kind;
            meta.essential = id.essential;
            meta.service = id.service.clone();
            self.dirty = true;
        }
    }

    /// Open flows to drop that no request asked about: those an alias left
    /// blocked.
    pub fn take_drops(&mut self) -> Vec<FlowId> {
        std::mem::take(&mut self.drops)
    }

    /// Notes that `signed`, a bare executable's key, is the app `key`, and
    /// moves what was kept under it to the app: its totals, the flows and
    /// apps that refer to it, and a block, which the app takes unless it has
    /// a rule or a rule set for a while of its own. An allow is not moved,
    /// since it would let the whole app and what runs in it through. A rule
    /// set for a while moves the same way twice over: the block it is now,
    /// and the block it will lapse back to. The first app to claim a key
    /// keeps it.
    fn alias(&mut self, signed: &str, key: &str, now: Now) {
        if signed == key || self.aliases.contains_key(signed) {
            return;
        }
        self.aliases.insert(signed.to_owned(), key.to_owned());
        self.dirty = true;
        self.known.remove(signed);
        let expiry = self.expiring.remove(signed);
        let rule = self.rules.remove(signed);
        if !self.rules.contains_key(key) && !self.expiring.contains_key(key) {
            let block = |r: Option<bool>| (r == Some(false)).then_some(false);
            let now_rule = block(rule);
            set_rule(&mut self.rules, key, now_rule);
            if let Some(x) = expiry {
                let later = block(x.previous);
                if later != now_rule {
                    self.expiring.insert(
                        key.to_owned(),
                        Expiry {
                            at: x.at,
                            previous: later,
                        },
                    );
                }
            }
        }
        for apps in self.days.values_mut() {
            if let Some(old) = apps.remove(signed) {
                let day = apps.entry(key.to_owned()).or_default();
                for (d, o) in day.iter_mut().zip(old) {
                    *d += o;
                }
            }
        }
        if let Some(old) = self.apps.remove(signed) {
            let app = self.apps.entry(key.to_owned()).or_default();
            app.session += old.session;
            app.tunneled += old.tunneled;
            app.open += old.open;
            app.blocked += old.blocked;
            app.last_seen = app.last_seen.max(old.last_seen);
            let mut seconds: Vec<(u64, Usage)> = app.seconds.drain(..).chain(old.seconds).collect();
            seconds.sort_by_key(|(t, _)| *t);
            for (t, u) in seconds {
                match app.seconds.back_mut() {
                    Some((last, sum)) if *last == t => *sum += u,
                    _ => app.seconds.push_back((t, u)),
                }
            }
        }
        let rename = |chain: &mut Vec<String>, own: &str| {
            for k in chain.iter_mut().filter(|k| *k == signed) {
                *k = key.to_owned();
            }
            let mut seen = BTreeSet::new();
            chain.retain(|k| k != own && seen.insert(k.clone()));
        };
        for f in self.flows.values_mut() {
            if f.app == signed {
                f.app = key.to_owned();
            }
            rename(&mut f.chain, &f.app);
        }
        for (k, a) in self.apps.iter_mut() {
            rename(&mut a.chain, k);
        }
        for (k, m) in self.known.iter_mut() {
            if m.parent.as_deref() == Some(signed) {
                m.parent = (k != key).then(|| key.to_owned());
            }
        }
        let blocked = self.enforce(now);
        self.drops.extend(blocked);
    }

    /// Sets an app's own rule, for `for_secs` or for good; answers the open
    /// flows that must now drop. A rule set for a while replaces any other
    /// such rule of the app's, but what comes back when it lapses is still
    /// the rule from before the first.
    pub fn set_allowed(&mut self, key: &str, allowed: Option<bool>, for_secs: Option<u64>, now: Now) -> Vec<FlowId> {
        match for_secs {
            Some(secs) => {
                let previous = match self.expiring.get(key) {
                    Some(x) => x.previous,
                    None => self.rules.get(key).copied(),
                };
                let at = now
                    .unix_ms
                    .saturating_add(i64::try_from(secs.saturating_mul(1000)).unwrap_or(i64::MAX));
                self.expiring.insert(key.to_owned(), Expiry { at, previous });
            }
            None => {
                self.expiring.remove(key);
            }
        }
        set_rule(&mut self.rules, key, allowed);
        self.dirty = true;
        self.enforce(now)
    }

    /// Puts back the rules that lapsed by `now`; the open flows that must
    /// drop as a result are left for `take_drops`. Answers whether any did.
    pub fn expire(&mut self, now: Now) -> bool {
        if !self.expiring.values().any(|x| x.at <= now.unix_ms) {
            return false;
        }
        let lapsed: Vec<(String, Expiry)> = self
            .expiring
            .iter()
            .filter(|(_, x)| x.at <= now.unix_ms)
            .map(|(k, x)| (k.clone(), *x))
            .collect();
        for (key, x) in lapsed {
            self.expiring.remove(&key);
            set_rule(&mut self.rules, &key, x.previous);
        }
        self.dirty = true;
        let blocked = self.enforce(now);
        self.drops.extend(blocked);
        true
    }

    pub fn set_trip(&mut self, on: bool, now: Now) -> Vec<FlowId> {
        self.trip = on;
        self.dirty = true;
        self.enforce(now)
    }

    pub fn set_services(&mut self, on: bool, now: Now) -> Vec<FlowId> {
        self.services = on;
        self.dirty = true;
        self.enforce(now)
    }

    /// The open flows the rules no longer allow, marked as being dropped.
    fn enforce(&mut self, now: Now) -> Vec<FlowId> {
        if !self.trip {
            return Vec::new();
        }
        let blocked: Vec<FlowId> = self
            .flows
            .iter()
            .filter(|(_, f)| f.drop_requested.is_none() && !f.exempt)
            .filter(|(_, f)| !self.known.get(&f.app).is_some_and(|m| m.essential))
            .filter(|(_, f)| !self.decide(&f.app, &f.chain).0)
            .map(|(id, _)| *id)
            .collect();
        for id in &blocked {
            if let Some(f) = self.flows.get_mut(id) {
                f.drop_requested = Some(now.mono_ms);
                if let Some(app) = self.apps.get_mut(&f.app) {
                    app.blocked += 1;
                }
            }
        }
        self.diagnostics.drops_requested += blocked.len() as u64;
        blocked
    }

    pub fn reset_session(&mut self, now: Now) {
        self.session_start = now.unix_ms;
        for app in self.apps.values_mut() {
            app.session = Usage::default();
            app.tunneled = Usage::default();
            app.blocked = 0;
        }
    }

    /// Answers a request from the app, with the flows to drop.
    pub fn handle(&mut self, request: FirewallRequest, now: Now) -> (FirewallResponse, Vec<FlowId>) {
        self.expire(now);
        let mut drops = self.take_drops();
        let mut response = FirewallResponse::default();
        match request {
            FirewallRequest::Snapshot {} => {}
            FirewallRequest::Flows { app } => {
                response.flows = Some(self.flows_of(&app, now));
                return (response, drops);
            }
            FirewallRequest::SetAllowed { app, allowed, for_secs } => {
                drops.extend(self.set_allowed(&app, allowed, for_secs, now))
            }
            FirewallRequest::SetTrip { on } => drops.extend(self.set_trip(on, now)),
            FirewallRequest::SetServices { on } => drops.extend(self.set_services(on, now)),
            FirewallRequest::ResetSession {} => self.reset_session(now),
            // Answered by the extension, which keeps the log lines.
            FirewallRequest::Logs {} => return (response, drops),
            FirewallRequest::Erase {} => *self = Engine::new(Saved::default(), now),
        }
        response.snapshot = Some(self.snapshot(now));
        (response, drops)
    }

    pub fn snapshot(&self, now: Now) -> FirewallSnapshot {
        let month = now.day / 100;
        let mut keys: BTreeSet<&String> = self.apps.keys().collect();
        keys.extend(self.rules.keys());
        for (day, apps) in &self.days {
            if day / 100 == month {
                keys.extend(apps.keys());
            }
        }
        // The apps they run under, even with no traffic of their own.
        let parents: Vec<&String> = keys
            .iter()
            .filter_map(|k| self.known.get(*k)?.parent.as_ref())
            .collect();
        keys.extend(parents);
        // macOS services are listed under their groups.
        let group_keys: BTreeSet<String> = keys
            .iter()
            .filter_map(|k| Some(self.group_of(k)?.key.to_owned()))
            .collect();
        keys.extend(group_keys.iter());

        let second = now.second();
        let mut metered = Totals::default();
        let mut apps = Vec::with_capacity(keys.len());
        for key in keys {
            let meta = self.known.get(key);
            let state = self.apps.get(key);
            let day = |d: &u32| self.days.get(d).and_then(|a| a.get(key)).copied().unwrap_or_default();
            let today = day(&now.day);
            let mut this_month = [0u64; 4];
            for apps in self.days.range(month * 100..month * 100 + 100).map(|(_, a)| a) {
                if let Some(u) = apps.get(key) {
                    for (sum, n) in this_month.iter_mut().zip(u) {
                        *sum += n;
                    }
                }
            }
            let session = state.map(|s| s.session).unwrap_or_default();
            let tunneled = state.map(|s| s.tunneled).unwrap_or_default();
            metered.session += minus(session, tunneled);
            metered.today += minus(usage(today), usage([today[2], today[3], 0, 0]));
            metered.month += minus(usage(this_month), usage([this_month[2], this_month[3], 0, 0]));

            let chain: Vec<String> = match state {
                Some(s) => s.chain.clone(),
                None => meta.and_then(|m| m.parent.clone()).into_iter().collect(),
            };
            let essential = meta.is_some_and(|m| m.essential);
            let (allowed, decided_by) = self.decide(key, &chain);
            let (rate, history) = state.map_or_else(
                || (Rate::default(), Vec::new()),
                |s| {
                    let bucket = |sec: u64| {
                        s.seconds
                            .iter()
                            .rev()
                            .find(|(t, _)| *t == sec)
                            .map(|(_, u)| *u)
                            .unwrap_or_default()
                    };
                    let mut recent = bucket(second.saturating_sub(1));
                    recent += bucket(second.saturating_sub(2));
                    let rate = Rate {
                        up: recent.up as f64 / 2.0,
                        down: recent.down as f64 / 2.0,
                    };
                    let active = s.seconds.back().is_some_and(|(t, _)| t + HISTORY as u64 >= second);
                    let history = if active {
                        (1..=HISTORY as u64)
                            .rev()
                            .map(|ago| bucket(second.saturating_sub(ago)).total() as f32)
                            .collect()
                    } else {
                        Vec::new()
                    };
                    (rate, history)
                },
            );
            let group = self.group_of(key);
            let own_group = group.filter(|g| g.key == key.as_str());
            let parent = meta
                .and_then(|m| m.parent.clone())
                .or_else(|| group.filter(|g| g.key != key.as_str()).map(|g| g.key.to_owned()));
            let about = match own_group {
                Some(g) => Some(g.about.to_owned()),
                None => meta
                    .and_then(|m| services::service(m.service.as_deref()?))
                    .map(|s| s.about.to_owned()),
            };
            apps.push(AppEntry {
                key: key.clone(),
                name: own_group.map_or_else(
                    || meta.map_or_else(|| key.clone(), |m| m.name.clone()),
                    |g| g.name.to_owned(),
                ),
                about,
                group: own_group.is_some(),
                path: meta.and_then(|m| m.path.clone()),
                kind: meta.map_or(
                    if own_group.is_some() {
                        AppKind::System
                    } else {
                        AppKind::Tool
                    },
                    |m| m.kind,
                ),
                parent,
                rule: self.rules.get(key).copied(),
                expires: self.expiring.get(key).map(|x| x.at),
                allowed: essential || allowed,
                decided_by,
                inherited: self.inherit(key, &chain).0,
                essential,
                rate,
                history,
                totals: Totals {
                    session,
                    today: usage(today),
                    month: usage(this_month),
                },
                tunneled,
                open: state.map_or(0, |s| s.open),
                blocked: state.map_or(0, |s| s.blocked),
                last_seen: state.map_or(0, |s| s.last_seen),
            });
        }
        apps.sort_by(|a, b| {
            let rate = |e: &AppEntry| e.rate.up + e.rate.down;
            rate(b)
                .total_cmp(&rate(a))
                .then(b.last_seen.cmp(&a.last_seen))
                .then(b.totals.today.total().cmp(&a.totals.today.total()))
                .then(a.name.cmp(&b.name))
        });
        FirewallSnapshot {
            trip: self.trip,
            services: self.services,
            apps,
            metered,
            session_start: self.session_start,
            diagnostics: self.diagnostics.clone(),
        }
    }

    /// `key`'s open flows and those of everything running under it.
    pub fn flows_of(&self, key: &str, now: Now) -> Vec<FlowEntry> {
        let mut flows: Vec<(&FlowId, &FlowState)> = self
            .flows
            .iter()
            .filter(|(_, f)| f.app == key || f.chain.iter().any(|a| a == key))
            .collect();
        let rate = |f: &FlowState| match f.last {
            Some((t, _)) if now.mono_ms <= t + STALE_MS => f.rate,
            _ => Rate::default(),
        };
        flows.sort_by(|(_, a), (_, b)| {
            let r = |f: &FlowState| {
                let r = rate(f);
                r.up + r.down
            };
            r(b).total_cmp(&r(a)).then(b.start.cmp(&a.start))
        });
        flows
            .into_iter()
            .map(|(id, f)| FlowEntry {
                id: format!("{id:032x}"),
                process: f.process.clone(),
                remote: f.remote.clone(),
                host: f.host.clone(),
                protocol: f.protocol.clone(),
                inbound: f.inbound,
                usage: f.usage,
                rate: rate(f),
                start: f.start,
                tunneled: f.tunneled,
            })
            .collect()
    }

    /// What to keep on disk, when anything changed since last asked.
    pub fn save(&mut self) -> Option<Saved> {
        if !std::mem::take(&mut self.dirty) {
            return None;
        }
        while self.days.len() > DAYS {
            self.days.pop_first();
        }
        // Metadata only for apps something still refers to.
        let mut used: BTreeSet<String> = self.rules.keys().cloned().collect();
        used.extend(self.apps.keys().cloned());
        for apps in self.days.values() {
            used.extend(apps.keys().cloned());
        }
        let parents: Vec<String> = used.iter().filter_map(|k| self.known.get(k)?.parent.clone()).collect();
        used.extend(parents);
        used.insert(TUNNEL.to_owned());
        self.known.retain(|k, _| used.contains(k));
        Some(Saved {
            trip: self.trip,
            services: self.services,
            rules: self.rules.clone(),
            known: self.known.clone(),
            days: self.days.clone(),
            aliases: self.aliases.clone(),
            expiring: self.expiring.clone(),
        })
    }
}

fn set_rule(rules: &mut BTreeMap<String, bool>, key: &str, allowed: Option<bool>) {
    match allowed {
        Some(a) => rules.insert(key.to_owned(), a),
        None => rules.remove(key),
    };
}

fn usage(u: [u64; 4]) -> Usage {
    Usage { up: u[0], down: u[1] }
}

fn minus(a: Usage, b: Usage) -> Usage {
    Usage {
        up: a.up.saturating_sub(b.up),
        down: a.down.saturating_sub(b.down),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now(secs: u64) -> Now {
        Now {
            mono_ms: secs * 1000,
            unix_ms: 1_700_000_000_000 + secs as i64 * 1000,
            day: 20261204,
        }
    }

    fn id(key: &str, kind: AppKind) -> Identity {
        Identity {
            key: key.into(),
            name: key.rsplit('/').next().unwrap_or(key).into(),
            path: None,
            kind,
            essential: false,
            signed: None,
            service: None,
        }
    }

    fn flow(n: u128, chain: &[&Identity]) -> NewFlow {
        NewFlow {
            id: n,
            chain: chain.iter().map(|i| (*i).clone()).collect(),
            process: "p (1)".into(),
            remote: "1.2.3.4:443".into(),
            host: None,
            protocol: "tcp".into(),
            inbound: false,
            tunneled: false,
            exempt: false,
        }
    }

    #[test]
    fn trip_mode_blocks_what_is_not_allowed() {
        let mut e = Engine::new(Saved::default(), now(0));
        let curl = id("path:/opt/homebrew/bin/curl", AppKind::Tool);
        assert!(
            e.open(flow(1, &[&curl]), now(0)),
            "the app firewall off allows everything"
        );
        e.set_trip(true, now(1));
        assert!(!e.open(flow(2, &[&curl]), now(1)), "nothing allows curl");
        e.set_allowed(&curl.key, Some(true), None, now(2));
        assert!(e.open(flow(3, &[&curl]), now(2)));
        let snap = e.snapshot(now(3));
        let entry = snap.apps.iter().find(|a| a.key == curl.key).unwrap();
        // Flow 1, dropped as the app firewall came on, and flow 2.
        assert_eq!(entry.blocked, 2);
        assert_eq!(entry.open, 2);
        assert!(entry.allowed);
    }

    #[test]
    fn the_least_recently_active_flows_are_forgotten_past_the_limit() {
        let mut e = Engine::new(Saved::default(), now(0));
        let curl = id("path:/opt/homebrew/bin/curl", AppKind::Tool);
        for n in 0..=MAX_FLOWS as u128 {
            assert!(e.open(flow(n, &[&curl]), now(0)));
        }
        // The first flow is the only one heard from since it opened.
        e.counts(0, Usage { up: 1, down: 1 }, None, now(5));
        let gone = e.prune();
        assert_eq!(e.flows.len(), MAX_FLOWS * 3 / 4);
        assert_eq!(gone.len(), MAX_FLOWS + 1 - MAX_FLOWS * 3 / 4);
        assert!(e.is_open(0), "the active flow is kept");
        let snap = e.snapshot(now(5));
        assert_eq!(snap.apps[0].open as usize, MAX_FLOWS * 3 / 4);
        assert!(e.prune().is_empty());
    }

    #[test]
    fn tools_with_no_app_above_them_follow_the_outermost_tool() {
        let mut e = Engine::new(Saved::default(), now(0));
        let claude = id("Q6L2SF6YDW/com.anthropic.claude-code", AppKind::Tool);
        let zsh = id("apple/com.apple.zsh", AppKind::System);
        let tmux = id("path:/opt/homebrew/Cellar/tmux/*/bin/tmux", AppKind::Tool);
        let chain = [&claude, &zsh, &tmux];
        assert!(e.open(flow(1, &chain), now(1)));
        let snap = e.snapshot(now(1));
        let c = snap.apps.iter().find(|a| a.key == claude.key).unwrap();
        assert_eq!(c.parent.as_deref(), Some(tmux.key.as_str()));
        e.set_allowed(&tmux.key, Some(true), None, now(2));
        e.set_trip(true, now(2));
        assert!(e.open(flow(2, &chain), now(3)), "allowing tmux allows what runs in it");
    }

    #[test]
    fn children_follow_the_app_they_run_under() {
        let mut e = Engine::new(Saved::default(), now(0));
        let claude = id("Q6L2SF6YDW/com.anthropic.claude-code", AppKind::Tool);
        let zsh = id("apple/com.apple.zsh", AppKind::System);
        let herdr = id("2W9652Q7QR/Herdr Core.app", AppKind::App);
        let launcher = id("2W9652Q7QR/dev.herdr.core", AppKind::Tool);
        e.set_trip(true, now(0));
        e.set_allowed(&herdr.key, Some(true), None, now(0));
        let chain = [&claude, &zsh, &claude, &herdr, &launcher];
        assert!(e.open(flow(1, &chain), now(1)));
        let snap = e.snapshot(now(1));
        let c = snap.apps.iter().find(|a| a.key == claude.key).unwrap();
        assert_eq!(c.parent.as_deref(), Some(herdr.key.as_str()));
        assert_eq!(c.decided_by.as_deref(), Some(herdr.key.as_str()));
        assert!(c.allowed);
        // The herdr app is listed although it sent nothing itself.
        assert!(snap.apps.iter().any(|a| a.key == herdr.key));

        // Its own rule beats the parent's, and blocking drops its flows.
        assert!(!e.dropping(1));
        let drops = e.set_allowed(&claude.key, Some(false), None, now(2));
        assert_eq!(drops, vec![1]);
        assert!(e.dropping(1));
        assert!(!e.open(flow(2, &chain), now(2)));
        // Unallowing the parent drops nothing more: its own rule decides.
        assert!(e.set_allowed(&herdr.key, Some(false), None, now(3)).is_empty());
    }

    #[test]
    fn essential_apps_are_never_blocked() {
        let mut e = Engine::new(Saved::default(), now(0));
        let dns = Identity {
            essential: true,
            ..id("apple/com.apple.mDNSResponder", AppKind::System)
        };
        e.set_trip(true, now(0));
        e.set_allowed(&dns.key, Some(false), None, now(0));
        assert!(e.open(flow(1, &[&dns]), now(0)));
        assert!(e.set_trip(true, now(1)).is_empty());
    }

    #[test]
    fn a_flow_the_filter_cannot_place_is_let_through_without_exempting_its_app() {
        let mut e = Engine::new(Saved::default(), now(0));
        let app = id("T/app.app", AppKind::App);
        e.handle(FirewallRequest::SetTrip { on: true }, now(0));
        let mut unplaced = flow(1, &[&app]);
        unplaced.exempt = true;
        assert!(e.open(unplaced, now(1)));
        assert!(!e.open(flow(2, &[&app]), now(1)));
        e.handle(
            FirewallRequest::SetAllowed {
                app: app.key.clone(),
                allowed: Some(false),
                for_secs: None,
            },
            now(2),
        );
        assert!(!e.dropping(1));
        let snap = e.snapshot(now(3));
        assert!(!snap.apps[0].essential);
        assert!(!snap.apps[0].allowed);
    }

    #[test]
    fn what_an_app_inherits_comes_from_its_whole_chain() {
        let mut e = Engine::new(Saved::default(), now(0));
        let claude = id("T/claude", AppKind::Tool);
        let zsh = id("apple/zsh", AppKind::Tool);
        let terminal = id("apple/Terminal.app", AppKind::App);
        e.open(flow(1, &[&claude, &zsh, &terminal]), now(0));
        for (app, allowed) in [(&terminal, true), (&zsh, false), (&claude, true)] {
            e.handle(
                FirewallRequest::SetAllowed {
                    app: app.key.clone(),
                    allowed: Some(allowed),
                    for_secs: None,
                },
                now(1),
            );
        }
        let snap = e.snapshot(now(2));
        let c = snap.apps.iter().find(|a| a.key == claude.key).unwrap();
        // Listed under the terminal, which was the nearest app when it
        // last connected, but zsh's rule is the one it would follow.
        assert_eq!(c.parent.as_deref(), Some(terminal.key.as_str()));
        assert!(c.allowed);
        assert!(!c.inherited);
    }

    #[test]
    fn a_bare_copy_of_an_apps_executable_counts_as_the_app() {
        let mut e = Engine::new(Saved::default(), now(0));
        let bare = id("T/dev.herdr.core", AppKind::Tool);
        let bundled = Identity {
            signed: Some("T/dev.herdr.core".into()),
            ..id("T/Herdr Core.app", AppKind::App)
        };
        let claude = id("T/claude", AppKind::Tool);
        e.open(flow(1, &[&bare]), now(0));
        e.counts(1, Usage { up: 10, down: 100 }, None, now(1));
        e.set_allowed(&bare.key, Some(false), None, now(1));
        // The bundled copy, started by the bare one, shows they are one app.
        e.open(flow(2, &[&claude, &bundled, &bare]), now(2));
        e.open(flow(3, &[&bare]), now(2));
        let snap = e.snapshot(now(3));
        assert!(snap.apps.iter().all(|a| a.key != bare.key), "listed once");
        let app = snap.apps.iter().find(|a| a.key == bundled.key).unwrap();
        assert_eq!(app.rule, Some(false), "the bare copy's block moved to the app");
        assert_eq!(app.totals.today, Usage { up: 10, down: 100 });
        assert_eq!(app.open, 2);
        let c = snap.apps.iter().find(|a| a.key == claude.key).unwrap();
        assert_eq!(c.parent.as_deref(), Some(bundled.key.as_str()));
        let other = Identity {
            signed: Some(bare.key.clone()),
            ..id("T/Other.app", AppKind::App)
        };
        e.open(flow(5, &[&other]), now(3));
        let saved = e.save().unwrap();
        assert_eq!(
            saved.aliases.get(&bare.key),
            Some(&bundled.key),
            "the first app keeps it"
        );
        // Remembered: after a restart the bare copy alone is the app too.
        let mut e = Engine::new(saved, now(4));
        e.open(flow(4, &[&bare]), now(4));
        assert!(e.snapshot(now(5)).apps.iter().all(|a| a.key != bare.key));
    }

    #[test]
    fn an_alias_neither_spreads_an_allow_nor_keeps_flows_it_blocks() {
        let mut e = Engine::new(Saved::default(), now(0));
        let bare = id("T/dev.herdr.core", AppKind::Tool);
        let bundled = Identity {
            signed: Some(bare.key.clone()),
            ..id("T/Herdr Core.app", AppKind::App)
        };
        e.set_trip(true, now(0));
        e.set_allowed(&bare.key, Some(true), None, now(0));
        assert!(e.open(flow(1, &[&bare]), now(0)));
        assert!(!e.open(flow(2, &[&bundled]), now(1)), "the app has no rule");
        assert_eq!(e.take_drops(), vec![1], "the launcher's flow is the app's now");
        assert!(e.take_drops().is_empty());
    }

    #[test]
    fn macos_services_follow_their_group() {
        let mut e = Engine::new(Saved::default(), now(0));
        let service = |key: &str, service: Option<&str>| Identity {
            service: service.map(Into::into),
            ..id(key, AppKind::System)
        };
        let apsd = service("apple/com.apple.apsd", Some("com.apple.apsd"));
        let updates = service("apple/com.apple.softwareupdated", Some("com.apple.softwareupdated"));
        let unknown = service("apple/com.apple.whatd", None);
        let terminal = id("T/Terminal.app", AppKind::App);
        let nslookup = service("apple/com.apple.nslookup", None);
        e.set_trip(true, now(0));
        assert!(e.open(flow(1, &[&apsd]), now(0)), "a light group is allowed");
        assert!(!e.open(flow(2, &[&updates]), now(0)), "a heavy one is not");
        assert!(e.open(flow(3, &[&unknown]), now(0)), "nor is the rest");
        assert!(
            !e.open(flow(4, &[&nslookup, &terminal]), now(0)),
            "a tool follows its app, not a group"
        );

        let snap = e.snapshot(now(1));
        let entry = |k: &str| snap.apps.iter().find(|a| a.key == k).unwrap();
        assert_eq!(entry(&apsd.key).parent.as_deref(), Some(services::MESSAGES.key));
        assert_eq!(entry(&apsd.key).decided_by.as_deref(), Some(services::MESSAGES.key));
        assert!(entry(&apsd.key).about.is_some());
        assert_eq!(entry(&unknown.key).parent.as_deref(), Some(services::OTHER.key));
        let group = entry(services::UPDATES.key);
        assert!(group.group && !group.allowed && group.name == services::UPDATES.name);
        assert_eq!(entry(&nslookup.key).parent.as_deref(), Some(terminal.key.as_str()));

        e.set_allowed(services::UPDATES.key, Some(true), None, now(1));
        assert!(
            e.open(flow(5, &[&updates]), now(1)),
            "a ticked group lets its services through"
        );
        e.set_allowed(&updates.key, Some(false), None, now(1));
        assert!(!e.open(flow(6, &[&updates]), now(1)), "a service's own rule wins");

        let drops = e.set_services(false, now(2));
        assert_eq!(drops.len(), 2, "apsd's and the unknown service's flows drop");
        assert!(!e.open(flow(7, &[&apsd]), now(2)));
        assert!(!e.open(flow(8, &[&updates]), now(2)));
        assert!(!e.save().unwrap().services);
    }

    #[test]
    fn erasing_forgets_rules_totals_and_trip_mode() {
        let mut e = Engine::new(Saved::default(), now(0));
        let app = id("T/app.app", AppKind::App);
        e.open(flow(1, &[&app]), now(0));
        e.counts(1, Usage { up: 100, down: 1000 }, None, now(1));
        e.handle(
            FirewallRequest::SetAllowed {
                app: app.key.clone(),
                allowed: Some(false),
                for_secs: None,
            },
            now(2),
        );
        let (_, drops) = e.handle(FirewallRequest::SetTrip { on: true }, now(2));
        assert_eq!(drops, vec![1]);

        let (r, drops) = e.handle(FirewallRequest::Erase {}, now(3));
        assert!(drops.is_empty());
        let snap = r.snapshot.unwrap();
        assert!(!snap.trip);
        assert!(snap.apps.is_empty());
        assert_eq!(snap.metered, Totals::default());
        assert!(!e.dropping(1));
        // The flow it forgot reports again and is counted nowhere.
        e.counts(1, Usage { up: 200, down: 2000 }, None, now(4));
        assert!(e.snapshot(now(4)).apps.is_empty());
        assert!(e.save().is_none());
    }

    #[test]
    fn counts_rates_and_totals() {
        let mut e = Engine::new(Saved::default(), now(0));
        let app = id("T/app.app", AppKind::App);
        e.open(flow(1, &[&app]), now(0));
        e.counts(1, Usage { up: 100, down: 1000 }, None, now(10));
        e.counts(1, Usage { up: 300, down: 5000 }, None, now(11));
        let snap = e.snapshot(now(12));
        let a = &snap.apps[0];
        assert_eq!(a.totals.session, Usage { up: 300, down: 5000 });
        assert_eq!(a.totals.today, a.totals.session);
        assert_eq!(a.totals.month, a.totals.session);
        // Seconds 10 and 11, over two seconds.
        assert_eq!(
            a.rate,
            Rate {
                up: 150.0,
                down: 2500.0
            }
        );
        assert_eq!(a.history.len(), HISTORY);
        assert_eq!(*a.history.last().unwrap(), 4200.0);
        let flows = e.flows_of(&app.key, now(11));
        assert_eq!(
            flows[0].rate,
            Rate {
                up: 200.0,
                down: 4000.0
            }
        );
        assert_eq!(e.flows_of(&app.key, now(20))[0].rate, Rate::default(), "stale");
        // Counts never go backwards; the final count closes it.
        e.counts(1, Usage { up: 10, down: 10 }, None, now(13));
        e.close(1, Usage { up: 400, down: 5000 }, now(14));
        let snap = e.snapshot(now(15));
        assert_eq!(snap.apps[0].totals.session, Usage { up: 400, down: 5000 });
        assert_eq!(snap.apps[0].open, 0);
        assert_eq!(snap.metered.session, Usage { up: 400, down: 5000 });
    }

    #[test]
    fn tunneled_bytes_are_metered_once() {
        let mut e = Engine::new(Saved::default(), now(0));
        let app = id("T/app.app", AppKind::App);
        let tunnel = Identity {
            essential: true,
            ..id(TUNNEL, AppKind::Tunnel)
        };
        e.open(flow(1, &[&app]), now(0));
        e.counts(1, Usage { up: 100, down: 1000 }, Some(true), now(1));
        e.open(flow(2, &[&tunnel]), now(0));
        e.counts(2, Usage { up: 150, down: 1100 }, None, now(1));
        let snap = e.snapshot(now(2));
        assert_eq!(snap.metered.session, Usage { up: 150, down: 1100 });
        assert_eq!(snap.metered.today, Usage { up: 150, down: 1100 });
        let a = snap.apps.iter().find(|a| a.key == app.key).unwrap();
        assert_eq!(a.tunneled, Usage { up: 100, down: 1000 });
        assert_eq!(a.totals.session, Usage { up: 100, down: 1000 });
    }

    #[test]
    fn days_and_months() {
        let mut e = Engine::new(Saved::default(), now(0));
        let app = id("T/app.app", AppKind::App);
        e.open(flow(1, &[&app]), now(0));
        let mut yesterday = now(1);
        yesterday.day = 20261203;
        e.counts(1, Usage { up: 1, down: 10 }, None, yesterday);
        let mut last_month = now(2);
        last_month.day = 20261130;
        e.counts(1, Usage { up: 2, down: 20 }, None, last_month);
        e.counts(1, Usage { up: 3, down: 30 }, None, now(3));
        let a = e.snapshot(now(4)).apps.remove(0);
        assert_eq!(a.totals.today, Usage { up: 1, down: 10 });
        assert_eq!(a.totals.month, Usage { up: 2, down: 20 });
        assert_eq!(a.totals.session, Usage { up: 3, down: 30 });
    }

    #[test]
    fn saves_and_restores() {
        let mut e = Engine::new(Saved::default(), now(0));
        let app = id("T/app.app", AppKind::App);
        e.open(flow(1, &[&app]), now(0));
        e.counts(1, Usage { up: 5, down: 50 }, None, now(1));
        e.set_allowed(&app.key, Some(true), None, now(1));
        e.set_trip(true, now(1));
        let saved = e.save().expect("dirty");
        assert!(e.save().is_none(), "nothing changed since");
        let restored = Engine::new(saved, now(100));
        assert!(restored.trip());
        let a = restored.snapshot(now(100)).apps.remove(0);
        assert_eq!(a.key, app.key);
        assert_eq!(a.rule, Some(true));
        assert_eq!(a.totals.today, Usage { up: 5, down: 50 });
        assert_eq!(a.totals.session, Usage::default());
        assert_eq!(a.name, "app.app");
    }

    #[test]
    fn requests() {
        let mut e = Engine::new(Saved::default(), now(0));
        let app = id("T/app.app", AppKind::App);
        e.open(flow(7, &[&app]), now(0));
        let (r, drops) = e.handle(FirewallRequest::SetTrip { on: true }, now(1));
        assert_eq!(drops, vec![7]);
        assert!(r.snapshot.unwrap().trip);
        let (r, _) = e.handle(FirewallRequest::Flows { app: app.key.clone() }, now(1));
        assert_eq!(r.flows.unwrap()[0].id, format!("{:032x}", 7));
        e.close(7, Usage::default(), now(2));
        assert_eq!(e.diagnostics.drops_requested, 1);
        assert_eq!(e.diagnostics.drops_closed, 1);
    }

    #[test]
    fn a_rule_set_for_a_while_puts_the_one_before_back() {
        let mut e = Engine::new(Saved::default(), now(0));
        let leech = id("path:/opt/homebrew/bin/leech", AppKind::Tool);
        let ssh = id("apple/com.apple.ssh", AppKind::System);
        e.set_trip(true, now(0));
        e.set_allowed(&leech.key, Some(true), None, now(0));
        assert!(e.open(flow(1, &[&ssh, &leech]), now(0)));
        let drops = e.set_allowed(&leech.key, Some(false), Some(600), now(1));
        assert_eq!(drops, vec![1], "what runs under it drops too");
        assert!(!e.open(flow(2, &[&ssh, &leech]), now(2)));
        let entry = e
            .snapshot(now(2))
            .apps
            .into_iter()
            .find(|a| a.key == leech.key)
            .unwrap();
        assert_eq!(entry.rule, Some(false));
        assert_eq!(entry.expires, Some(now(601).unix_ms));

        assert!(!e.expire(now(600)), "not yet");
        assert!(e.expire(now(601)));
        assert!(e.take_drops().is_empty());
        assert!(e.open(flow(3, &[&ssh, &leech]), now(601)), "the allow is back");
        let entry = e
            .snapshot(now(602))
            .apps
            .into_iter()
            .find(|a| a.key == leech.key)
            .unwrap();
        assert_eq!((entry.rule, entry.expires), (Some(true), None));
    }

    #[test]
    fn a_lapsing_allow_drops_what_it_let_through() {
        let mut e = Engine::new(Saved::default(), now(0));
        let curl = id("path:/usr/bin/curl", AppKind::Tool);
        e.set_trip(true, now(0));
        e.handle(
            FirewallRequest::SetAllowed {
                app: curl.key.clone(),
                allowed: Some(true),
                for_secs: Some(60),
            },
            now(0),
        );
        assert!(e.open(flow(1, &[&curl]), now(1)));
        // A new flow after the expiry is decided on the rule from before,
        // and the open one is handed over to be dropped.
        assert!(!e.open(flow(2, &[&curl]), now(61)));
        assert_eq!(e.take_drops(), vec![1]);
        assert_eq!(e.snapshot(now(61)).apps[0].rule, None);
    }

    #[test]
    fn a_rule_for_good_cancels_the_expiry_and_a_second_keeps_the_first_rule() {
        let mut e = Engine::new(Saved::default(), now(0));
        let app = id("T/app.app", AppKind::App);
        e.set_allowed(&app.key, Some(true), None, now(0));
        e.set_allowed(&app.key, Some(false), Some(10), now(0));
        e.set_allowed(&app.key, None, Some(100), now(5));
        assert!(e.expire(now(105)));
        assert_eq!(
            e.snapshot(now(105)).apps[0].rule,
            Some(true),
            "the rule from before the first"
        );

        e.set_allowed(&app.key, Some(false), Some(10), now(200));
        e.set_allowed(&app.key, Some(false), None, now(201));
        assert!(!e.expire(now(300)));
        let entry = &e.snapshot(now(300)).apps[0];
        assert_eq!((entry.rule, entry.expires), (Some(false), None));
    }

    #[test]
    fn an_expiry_survives_a_restart() {
        let mut e = Engine::new(Saved::default(), now(0));
        let app = id("T/app.app", AppKind::App);
        e.set_trip(true, now(0));
        e.set_allowed(&app.key, Some(true), None, now(0));
        e.set_allowed(&app.key, Some(false), Some(60), now(0));
        let saved = e.save().unwrap();
        assert_eq!(saved.expiring[&app.key].at, now(60).unix_ms);
        assert_eq!(saved.expiring[&app.key].previous, Some(true));

        // Restarted before it lapses: still blocked until then.
        let restarted = |s: &Saved| Engine::new(s.clone(), now(30));
        let mut e = restarted(&saved);
        assert!(!e.open(flow(1, &[&app]), now(30)));
        let (r, _) = e.handle(FirewallRequest::Snapshot {}, now(59));
        assert_eq!(r.snapshot.unwrap().apps[0].rule, Some(false));
        let (r, _) = e.handle(FirewallRequest::Snapshot {}, now(60));
        assert_eq!(r.snapshot.unwrap().apps[0].rule, Some(true));
        assert!(e.save().unwrap().expiring.is_empty());

        // Restarted after it lapsed, with the monotonic clock back at zero:
        // lifted at the first decision.
        let mut e = restarted(&saved);
        let mut later = now(90);
        later.mono_ms = 0;
        assert!(e.open(flow(2, &[&app]), later));
    }

    #[test]
    fn a_timed_allow_over_a_block_on_a_bare_copy_lapses_back_to_the_block_on_its_app() {
        let mut e = Engine::new(Saved::default(), now(0));
        let bare = id("T/dev.herdr.core", AppKind::Tool);
        let bundled = Identity {
            signed: Some(bare.key.clone()),
            ..id("T/Herdr Core.app", AppKind::App)
        };
        e.set_trip(true, now(0));
        e.set_allowed(&bare.key, Some(false), None, now(0));
        e.set_allowed(&bare.key, Some(true), Some(60), now(1));
        // Aliased mid-way: the allow stays behind, the block it lapses to
        // goes with the app.
        e.open(flow(1, &[&bundled]), now(30));
        let entry = e
            .snapshot(now(30))
            .apps
            .into_iter()
            .find(|a| a.key == bundled.key)
            .unwrap();
        assert_eq!((entry.rule, entry.expires), (None, Some(now(61).unix_ms)));
        assert!(e.expire(now(61)));
        let entry = e
            .snapshot(now(61))
            .apps
            .into_iter()
            .find(|a| a.key == bundled.key)
            .unwrap();
        assert_eq!((entry.rule, entry.expires), (Some(false), None));
        assert!(!e.open(flow(2, &[&bundled]), now(62)));
    }

    #[test]
    fn an_app_keeps_its_own_timed_rule_when_a_bare_copy_is_aliased_to_it() {
        let mut e = Engine::new(Saved::default(), now(0));
        let bare = id("T/dev.herdr.core", AppKind::Tool);
        let bundled = Identity {
            signed: Some(bare.key.clone()),
            ..id("T/Herdr Core.app", AppKind::App)
        };
        e.set_allowed(&bundled.key, None, Some(100), now(0));
        e.set_allowed(&bare.key, Some(false), Some(10), now(0));
        e.open(flow(1, &[&bundled]), now(1));
        let entry = e
            .snapshot(now(1))
            .apps
            .into_iter()
            .find(|a| a.key == bundled.key)
            .unwrap();
        assert_eq!((entry.rule, entry.expires), (None, Some(now(100).unix_ms)));
    }

    #[test]
    fn an_expiring_block_follows_a_bare_copy_to_its_app() {
        let mut e = Engine::new(Saved::default(), now(0));
        let bare = id("T/dev.herdr.core", AppKind::Tool);
        let bundled = Identity {
            signed: Some(bare.key.clone()),
            ..id("T/Herdr Core.app", AppKind::App)
        };
        e.set_allowed(&bare.key, Some(false), Some(60), now(0));
        e.open(flow(1, &[&bundled]), now(1));
        let entry = e
            .snapshot(now(1))
            .apps
            .into_iter()
            .find(|a| a.key == bundled.key)
            .unwrap();
        assert_eq!((entry.rule, entry.expires), (Some(false), Some(now(60).unix_ms)));
        e.expire(now(60));
        assert!(e.snapshot(now(60)).apps.iter().all(|a| a.rule.is_none()));
    }
}
