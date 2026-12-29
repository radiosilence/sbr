//! The content filter (macOS): what NetworkExtension asks of
//! `SbrFilterProvider` (`lib.rs`), answered by the firewall engine in
//! `sbr-filter`, and the XPC service the app and `sbrctl` read and change it
//! through.
//!
//! **Verdicts.** A new flow is attributed to its app (the process that
//! opened it, or the app it acted for) and the apps above it, and the engine
//! decides. An allowed flow is filtered with one byte peeked each way; its
//! first data in each direction is then passed whole. That keeps it attached,
//! so it gets statistics reports, which an allowed flow does not, and a rule
//! that blocks its app later can drop it. Essential apps (name resolution,
//! the network configuration, sbr itself) are treated alike, so their bytes
//! are counted, but are never refused. Every error, and every panic
//! (`lib.rs`), allows the flow: a filter that fails closed takes the Mac
//! offline.
//!
//! **Locks.** NetworkExtension is never called with a lock held: a call that
//! waited on the queue delivering new flows, while a callback there waited on
//! the lock, would stall every new connection on the Mac.

#![allow(deprecated)] // NWHostEndpoint: the flow's endpoints are only offered as one.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use objc2::Message as _;
use objc2::rc::{Retained, Weak};
use objc2_foundation::{NSBundle, NSData, NSDictionary, NSNumber, NSString};
use objc2_network_extension::{
    NEFilterDataProvider, NEFilterDataVerdict, NEFilterFlow, NEFilterNewFlowVerdict, NEFilterReport,
    NEFilterReportEvent, NEFilterReportFrequency, NEFilterSocketFlow, NEProviderStopReason, NETrafficDirection,
    NWEndpoint, NWHostEndpoint,
};
use sbr_filter::process::{self, AuditToken};
use sbr_filter::proto::{ERASE_ON_START, FirewallRequest, FirewallResponse, Usage};
use sbr_filter::store as saved;
use sbr_filter::{Engine, FlowId, Identity, NewFlow, Now, Own, identify, xpc};

use crate::{logs, store};

/// `NEFilterFlowBytesMax`: pass everything that follows.
const ALL_BYTES: usize = usize::MAX;
/// How often an attached flow reports its counts: as often as
/// NetworkExtension offers, so each app's speed is current.
const FREQUENCY: NEFilterReportFrequency = NEFilterReportFrequency::High;
/// How often rules set for a while are checked for having lapsed.
const TICK: Duration = Duration::from_secs(1);
/// Ticks between saves: thirty seconds.
const SAVE_EVERY: u32 = 30;
/// Processes remembered before the cache starts again.
const CACHED: usize = 4096;

/// The tunnel's interface networks while it is up, set by `settings.rs`:
/// a flow whose local address is in one goes through the tunnel.
static TUNNEL: RwLock<Vec<(IpAddr, u8)>> = RwLock::new(Vec::new());

pub fn set_tunnel_networks(networks: Vec<(IpAddr, u8)>) {
    *TUNNEL.write().unwrap_or_else(|e| e.into_inner()) = networks;
}

fn tunneled(ip: IpAddr) -> bool {
    TUNNEL
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .any(|&(net, prefix)| contains(net, prefix, ip))
}

fn contains(net: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix.min(32))).unwrap_or(0);
            u32::from(n) & mask == u32::from(a) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix.min(128))).unwrap_or(0);
            u128::from(n) & mask == u128::from(a) & mask
        }
        _ => false,
    }
}

/// The filter running in this process, for the XPC service to answer from.
static CURRENT: Mutex<Option<Arc<Filter>>> = Mutex::new(None);

struct SendFlow(Retained<NEFilterSocketFlow>);
// SAFETY: NetworkExtension's flow objects are immutable once handed to the
// provider, and updateFlow may be called from any thread.
unsafe impl Send for SendFlow {}

struct FilterProvider(Weak<NEFilterDataProvider>);
// SAFETY: the weak reference is thread-safe, and NetworkExtension's provider
// methods may be called from any thread.
unsafe impl Send for FilterProvider {}
unsafe impl Sync for FilterProvider {}

/// A process's app and the apps above it, nearest first, and how its flows
/// name it.
struct Chain {
    apps: Vec<Identity>,
    process: String,
    /// Its executable could not be looked up: its flows fail open.
    exempt: bool,
}

#[derive(Default)]
struct Processes {
    /// By audit token: pid and pid version.
    chains: HashMap<(i32, u32), Arc<Chain>>,
    /// Ancestors, by pid and start time: their app and their parent.
    parents: HashMap<(i32, u64), (Identity, i32)>,
}

pub struct Filter {
    provider: FilterProvider,
    engine: Mutex<Engine>,
    /// Attached flows, for dropping.
    flows: Mutex<HashMap<FlowId, SendFlow>>,
    processes: Mutex<Processes>,
    own: Own,
    started: Instant,
    path: Option<PathBuf>,
    /// Held across a save and across an erase, so a save under way cannot
    /// write the file again after an erase deletes it.
    saving: Mutex<()>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether the app started this filter only to have it erase what it keeps:
/// `ERASE_ON_START` in its configuration, asked for no longer ago than
/// this. An older one was left behind by an erase cut short.
fn erase_on_start(provider: &NEFilterDataProvider) -> bool {
    const RECENT_MS: i64 = 120_000;
    // SAFETY: the provider's own configuration, read while it starts.
    let config = unsafe { provider.filterConfiguration() };
    let Some(asked) = unsafe { config.vendorConfiguration() }
        .and_then(|v| v.objectForKey(&NSString::from_str(ERASE_ON_START)))
        .and_then(|v| v.downcast::<NSNumber>().ok())
        .map(|n| n.as_i64())
    else {
        return false;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64);
    (now - asked).abs() <= RECENT_MS
}

/// Deletes the saved state, and the copy a save may have left half written.
fn forget(path: Option<&Path>) {
    let Some(path) = path else { return };
    for file in [path.to_path_buf(), path.with_extension("tmp")] {
        match std::fs::remove_file(&file) {
            Ok(()) => logs::filter().notice("erased the filter's rules and totals"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => logs::filter().notice(&format!("cannot erase the filter's state: {e}")),
        }
    }
}

impl Filter {
    pub fn new(provider: &NEFilterDataProvider) -> Self {
        let path = store::private_file(store::FILTER_DIR).map(|d| d.join("firewall.json"));
        let started = Instant::now();
        let erasing = erase_on_start(provider);
        if erasing {
            forget(path.as_deref());
        }
        let saved = path
            .as_deref()
            .filter(|_| !erasing)
            .map(saved::load)
            .unwrap_or_default();
        Filter {
            provider: FilterProvider(Weak::from(provider)),
            engine: Mutex::new(Engine::new(saved, now(started))),
            flows: Mutex::new(HashMap::new()),
            processes: Mutex::new(Processes::default()),
            own: Own {
                pid: std::process::id() as i32,
                team: process::own_signing().team,
            },
            started,
            path,
            saving: Mutex::new(()),
        }
    }

    fn now(&self) -> Now {
        now(self.started)
    }

    pub fn start(self: &Arc<Self>) {
        // Before the first line, which would keep the log's earlier ones from
        // being read back.
        if let Some(dir) = store::private_dir() {
            logs::keep_file(dir);
        }
        logs::filter().notice(&format!(
            "filter starting in pid {} (sbr {}), app firewall {}",
            self.own.pid,
            sbr_apple::api::version(),
            if lock(&self.engine).trip() { "on" } else { "off" }
        ));
        *lock(&CURRENT) = Some(self.clone());
        listen();
        let weak = Arc::downgrade(self);
        let _ = std::thread::Builder::new()
            .name("sbr-filter-tick".into())
            .spawn(move || {
                for tick in 1u32.. {
                    std::thread::sleep(TICK);
                    let Some(filter) = weak.upgrade() else { return };
                    filter.expire();
                    if tick % SAVE_EVERY != 0 {
                        continue;
                    }
                    filter.save();
                    let forgotten = lock(&filter.engine).prune();
                    if !forgotten.is_empty() {
                        logs::filter().notice(&format!("forgot {} flows never reported closed", forgotten.len()));
                        let mut flows = lock(&filter.flows);
                        for id in forgotten {
                            flows.remove(&id);
                        }
                    }
                }
            });
    }

    pub fn stop(&self, reason: isize) {
        logs::filter().notice(&format!("filter stopping (reason {reason})"));
        let mut current = lock(&CURRENT);
        if current.as_ref().is_some_and(|c| std::ptr::eq(Arc::as_ptr(c), self)) {
            *current = None;
        }
        drop(current);
        // Removing the filter, rather than turning it off, takes its record
        // with it.
        if reason == NEProviderStopReason::ConfigurationRemoved.0 {
            self.erase();
        }
        self.save();
        lock(&self.flows).clear();
    }

    /// Puts back the rules set for a while that have lapsed, drops what
    /// that blocks, and saves at once, so a restart cannot bring them back.
    fn expire(&self) {
        let drops = {
            let mut engine = lock(&self.engine);
            if !engine.expire(self.now()) {
                return;
            }
            engine.take_drops()
        };
        logs::filter().notice("a rule set for a while lapsed");
        self.drop_flows(&drops);
        self.save();
    }

    /// Writes what changed since the last save.
    fn save(&self) {
        let Some(path) = &self.path else { return };
        let _saving = lock(&self.saving);
        let Some(state) = lock(&self.engine).save() else { return };
        if let Err(e) = saved::write(path, &state) {
            logs::filter().notice(&format!("cannot save the firewall's state: {e}"));
        }
    }

    pub fn new_flow(&self, flow: &NEFilterFlow) -> Retained<NEFilterNewFlowVerdict> {
        // SAFETY: NetworkExtension's verdict constructors.
        let allow = || unsafe { NEFilterNewFlowVerdict::allowVerdict() };
        let Ok(socket) = flow.retain().downcast::<NEFilterSocketFlow>() else {
            return allow();
        };
        // The app a daemon acts for, where there is one.
        let Some(token) =
            token(unsafe { flow.sourceAppAuditToken() }).or_else(|| token(unsafe { flow.sourceProcessAuditToken() }))
        else {
            return allow();
        };
        let chain = self.chain(&token);
        let id = flow_id(flow);
        let local = endpoint(unsafe { socket.localEndpoint() });
        let remote = endpoint(unsafe { socket.remoteEndpoint() });
        let new = NewFlow {
            id,
            chain: chain.apps.clone(),
            process: chain.process.clone(),
            remote: remote
                .as_ref()
                .map_or_else(|| "-".to_owned(), |(host, port)| join(host, port)),
            host: unsafe { socket.remoteHostname() }.map(|h| h.to_string()),
            protocol: match unsafe { socket.socketProtocol() } {
                libc::IPPROTO_TCP => "tcp".into(),
                libc::IPPROTO_UDP => "udp".into(),
                p => p.to_string(),
            },
            inbound: unsafe { flow.direction() } == NETrafficDirection::Inbound,
            tunneled: local.as_ref().and_then(|(h, _)| h.parse().ok()).is_some_and(tunneled),
            exempt: chain.exempt,
        };
        logs::filter().debug(&format!(
            "new {:032x} {} {} -> {}",
            id,
            chain.process,
            chain.apps.first().map_or("?", |a| &a.key),
            new.remote
        ));
        let (allowed, drops) = {
            let mut engine = lock(&self.engine);
            let allowed = engine.open(new, self.now());
            (allowed, engine.take_drops())
        };
        self.drop_flows(&drops);
        if !allowed {
            // SAFETY: as above.
            return unsafe { NEFilterNewFlowVerdict::dropVerdict() };
        }
        lock(&self.flows).insert(id, SendFlow(socket));
        // SAFETY: a verdict constructor, and setters on the verdict made here.
        unsafe {
            let verdict = NEFilterNewFlowVerdict::filterDataVerdictWithFilterInbound_peekInboundBytes_filterOutbound_peekOutboundBytes(
                true, 1, true, 1,
            );
            verdict.setShouldReport(true);
            verdict.setStatisticsReportFrequency(FREQUENCY);
            verdict
        }
    }

    /// The first data each way of an allowed flow: let everything pass,
    /// unless its app was blocked since. By now its local address is bound,
    /// which says whether it goes through the tunnel.
    pub fn data(&self, flow: &NEFilterFlow) -> Retained<NEFilterDataVerdict> {
        let id = flow_id(flow);
        let tunneled = flow_tunneled(flow);
        let dropping = {
            let mut engine = lock(&self.engine);
            if let Some(t) = tunneled {
                engine.tunneled(id, t);
            }
            engine.dropping(id)
        };
        if dropping {
            // SAFETY: a verdict constructor.
            return unsafe { NEFilterDataVerdict::dropVerdict() };
        }
        // SAFETY: a verdict constructor, and setters on the verdict made here.
        unsafe {
            let v = NEFilterDataVerdict::dataVerdictWithPassBytes_peekBytes(ALL_BYTES, 0);
            v.setShouldReport(true);
            v.setStatisticsReportFrequency(FREQUENCY);
            v
        }
    }

    pub fn data_complete(&self) -> Retained<NEFilterDataVerdict> {
        // SAFETY: a verdict constructor.
        unsafe { NEFilterDataVerdict::allowVerdict() }
    }

    pub fn report(&self, report: &NEFilterReport) {
        // SAFETY: reading a report NetworkExtension handed us.
        let (flow, event, usage) = unsafe {
            let Some(flow) = report.flow() else { return };
            let usage = Usage {
                up: report.bytesOutboundCount() as u64,
                down: report.bytesInboundCount() as u64,
            };
            (flow, report.event(), usage)
        };
        let id = flow_id(&flow);
        let now = self.now();
        match event {
            NEFilterReportEvent::Statistics => {
                let t = flow_tunneled(&flow);
                let mut engine = lock(&self.engine);
                engine.diagnostics.statistics_reports += 1;
                if usage.total() > 0 {
                    engine.diagnostics.counted_reports += 1;
                }
                engine.counts(id, usage, t, now);
            }
            NEFilterReportEvent::FlowClosed => {
                {
                    let mut engine = lock(&self.engine);
                    engine.diagnostics.closed_reports += 1;
                    engine.close(id, usage, now);
                }
                lock(&self.flows).remove(&id);
            }
            _ => {}
        }
    }

    /// Forgets every rule and total and deletes what is kept on disk. What
    /// it sees afterwards is saved as usual.
    fn erase(&self) -> FirewallResponse {
        let _saving = lock(&self.saving);
        let (response, _) = lock(&self.engine).handle(FirewallRequest::Erase {}, self.now());
        forget(self.path.as_deref());
        response
    }

    /// Answers the app or `sbrctl`.
    fn handle(&self, request: FirewallRequest) -> FirewallResponse {
        match request {
            FirewallRequest::Erase {} => self.erase(),
            request => {
                let changes = matches!(
                    request,
                    FirewallRequest::SetAllowed { .. } | FirewallRequest::SetTrip { .. }
                );
                let (response, drops) = lock(&self.engine).handle(request, self.now());
                self.drop_flows(&drops);
                if changes {
                    self.save();
                }
                response
            }
        }
    }

    fn drop_flows(&self, ids: &[FlowId]) {
        if ids.is_empty() {
            return;
        }
        let flows: Vec<Retained<NEFilterSocketFlow>> = {
            let flows = lock(&self.flows);
            ids.iter().filter_map(|id| flows.get(id)).map(|f| f.0.clone()).collect()
        };
        let Some(provider) = self.provider.0.load() else { return };
        logs::filter().notice(&format!("dropping {} flows", flows.len()));
        for flow in flows {
            // SAFETY: an attached flow of this provider, and a drop verdict;
            // the direction is ignored for a drop.
            unsafe {
                provider.updateFlow_usingVerdict_forDirection(
                    &flow,
                    &NEFilterDataVerdict::dropVerdict(),
                    NETrafficDirection::Any,
                )
            };
        }
    }

    /// The apps of the process `token` names and of the processes above it.
    fn chain(&self, token: &AuditToken) -> Arc<Chain> {
        let key = (token.pid(), token.pidversion());
        if let Some(chain) = lock(&self.processes).chains.get(&key) {
            return chain.clone();
        }
        // Looked up without the lock: these are system calls.
        let p = process::by_token(token);
        self.note_errors(&p.errors);
        let mut apps = vec![identify(&p.facts(), &self.own)];
        apps.extend(self.ancestors(p.ppid));
        let name = p
            .path
            .as_deref()
            .and_then(|path| path.rsplit('/').next())
            .unwrap_or(&p.name);
        // A process the filter cannot place is never refused: it fails open,
        // and is looked up again at its next flow rather than cached.
        let exempt = p.path.is_none();
        let chain = Arc::new(Chain {
            apps,
            process: format!("{name} ({})", p.pid),
            exempt,
        });
        if exempt {
            return chain;
        }
        let mut processes = lock(&self.processes);
        if processes.chains.len() >= CACHED {
            *processes = Processes::default();
        }
        processes.chains.insert(key, chain.clone());
        chain
    }

    fn ancestors(&self, mut pid: i32) -> Vec<Identity> {
        let mut apps = Vec::new();
        let mut seen = HashSet::new();
        while pid > 1 && apps.len() < 32 && seen.insert(pid) {
            let Some((ppid, started)) = process::parent(pid) else {
                break;
            };
            let cached = lock(&self.processes).parents.get(&(pid, started)).cloned();
            let (app, ppid) = match cached {
                Some(c) => c,
                None => {
                    let p = process::by_pid(pid);
                    self.note_errors(&p.errors);
                    let app = identify(&p.facts(), &self.own);
                    lock(&self.processes)
                        .parents
                        .insert((pid, started), (app.clone(), ppid));
                    (app, ppid)
                }
            };
            apps.push(app);
            pid = ppid;
        }
        apps
    }

    fn note_errors(&self, errors: &[String]) {
        if errors.is_empty() {
            return;
        }
        let mut engine = lock(&self.engine);
        let known = &mut engine.diagnostics.lookup_errors;
        for e in errors {
            if known.len() < 20 && !known.contains(e) {
                known.push(e.clone());
            }
        }
    }
}

fn now(started: Instant) -> Now {
    let unix = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    Now {
        mono_ms: started.elapsed().as_millis() as u64,
        unix_ms: unix.as_millis() as i64,
        day: saved::local_day(unix.as_secs() as i64),
    }
}

/// Starts the XPC service the app and `sbrctl` talk to, once per process,
/// from whichever of the filter and the tunnel starts first: the log lines
/// are answered whenever the extension runs, the filter's requests while
/// the filter does. It answers only code signed by this extension's team
/// with the app's or `sbrctl`'s signing identifier.
pub fn listen() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static STARTED: AtomicBool = AtomicBool::new(false);
    if !STARTED.swap(true, Ordering::SeqCst) {
        offer(0);
    }
}

/// Checks the service in with launchd, the `attempt`th time. A refusal,
/// as while an older extension waiting to be removed still holds the name,
/// is tried again later, waiting longer each time up to five minutes.
fn offer(attempt: u32) {
    let bundle = NSBundle::mainBundle();
    let info = |key: &str| {
        bundle
            .objectForInfoDictionaryKey(&NSString::from_str(key))
            .and_then(|s| s.downcast::<NSString>().ok())
            .map(|s| s.to_string())
    };
    let service = bundle
        .objectForInfoDictionaryKey(&NSString::from_str("NetworkExtension"))
        .and_then(|d| d.downcast::<NSDictionary>().ok())
        .and_then(|d| d.objectForKey(&NSString::from_str("NEMachServiceName")))
        .and_then(|s| s.downcast::<NSString>().ok())
        .map(|s| s.to_string());
    let peers: Vec<String> = ["SbrAppIdentifier", "SbrCtlIdentifier"]
        .into_iter()
        .filter_map(info)
        .collect();
    let (Some(service), Some(team)) = (service, process::own_signing().team) else {
        logs::filter().notice("not listening for the app: no Mach service or team");
        return;
    };
    if peers.is_empty() {
        logs::filter().notice("not listening for the app: no app identifier");
        return;
    }
    let ids: Vec<&str> = peers.iter().map(String::as_str).collect();
    let name = service.clone();
    let failed = move |e: String| {
        let wait = Duration::from_secs((5u64 << attempt.min(6)).min(300));
        logs::filter().log(
            logs::Level::Error,
            &format!(
                "the service {name} failed, so the app and sbrctl cannot reach the extension; trying again in \
                 {}s: {e}",
                wait.as_secs()
            ),
            "",
        );
        std::thread::spawn(move || {
            std::thread::sleep(wait);
            offer(attempt + 1);
        });
    };
    match xpc::listen(&service, &xpc::requirement(&team, &ids), answer, failed) {
        // Not yet listening: launchd answers the check-in later, and a
        // refusal comes to `failed`.
        Ok(_) => logs::filter().notice(&format!("offering {service} to {}", peers.join(", "))),
        Err(e) => logs::filter().notice(&format!("cannot listen on {service}: {e}")),
    }
}

fn answer(body: &[u8]) -> Vec<u8> {
    let response = match serde_json::from_slice::<FirewallRequest>(body) {
        Err(e) => FirewallResponse {
            error: Some(e.to_string()),
            ..FirewallResponse::default()
        },
        Ok(FirewallRequest::Logs {}) => FirewallResponse {
            logs: Some(logs::snapshot()),
            ..FirewallResponse::default()
        },
        Ok(request) => match lock(&CURRENT).clone() {
            Some(filter) => filter.handle(request),
            None => FirewallResponse {
                error: Some(sbr_filter::proto::FILTER_OFF.into()),
                ..FirewallResponse::default()
            },
        },
    };
    serde_json::to_vec(&response).unwrap_or_else(|_| b"{}".to_vec())
}

fn token(data: Option<Retained<NSData>>) -> Option<AuditToken> {
    AuditToken::from_bytes(&data?.to_vec())
}

fn flow_id(flow: &NEFilterFlow) -> FlowId {
    // SAFETY: a flow's identifier.
    let uuid = unsafe { flow.identifier() }.UUIDString().to_string();
    u128::from_str_radix(&uuid.replace('-', ""), 16).unwrap_or_default()
}

/// Whether the flow goes through the tunnel, once its local address is known.
fn flow_tunneled(flow: &NEFilterFlow) -> Option<bool> {
    let socket = flow.retain().downcast::<NEFilterSocketFlow>().ok()?;
    let (host, _) = endpoint(unsafe { socket.localEndpoint() })?;
    let ip: IpAddr = host.parse().ok()?;
    (!ip.is_unspecified()).then(|| tunneled(ip))
}

/// An endpoint's host, without any scope, and port.
fn endpoint(e: Option<Retained<NWEndpoint>>) -> Option<(String, String)> {
    let h = e?.downcast::<NWHostEndpoint>().ok()?;
    // SAFETY: a host endpoint's accessors.
    let (host, port) = unsafe { (h.hostname().to_string(), h.port().to_string()) };
    let host = host.split('%').next().unwrap_or_default().to_owned();
    Some((host, port))
}

fn join(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks_contain_their_addresses() {
        let v4: IpAddr = "172.19.0.1".parse().unwrap();
        assert!(contains(v4, 30, "172.19.0.2".parse().unwrap()));
        assert!(!contains(v4, 30, "172.19.0.5".parse().unwrap()));
        assert!(contains(v4, 0, "8.8.8.8".parse().unwrap()));
        let v6: IpAddr = "fdfe:dcba:9876::1".parse().unwrap();
        assert!(contains(v6, 126, "fdfe:dcba:9876::2".parse().unwrap()));
        assert!(!contains(v6, 126, "fdfe:dcba:9876::9".parse().unwrap()));
        assert!(!contains(v4, 8, "::1".parse().unwrap()));
    }
}
