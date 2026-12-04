//! The content filter's behaviour (macOS), apart from the Objective-C class
//! NetworkExtension instantiates (`lib.rs`).
//!
//! This first version allows every flow and logs what the filter can see,
//! to establish on a real Mac what the design relies on: process lookups
//! from inside the sandboxed system extension, per-flow statistics reports,
//! dropping a flow already under way, and the extension's own flows.
//! Processes whose executable is named `sbr-fw-*` get the verdicts under
//! test (see `Probe`).

#![allow(deprecated)] // NWHostEndpoint: the flow's endpoints are only offered as one.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use objc2::Message as _;
use objc2::rc::{Retained, Weak};
use objc2_foundation::NSString;
use objc2_network_extension::{
    NEFilterDataProvider, NEFilterDataVerdict, NEFilterFlow, NEFilterNewFlowVerdict, NEFilterReport,
    NEFilterReportEvent, NEFilterReportFrequency, NEFilterSocketFlow, NETrafficDirection, NWEndpoint, NWHostEndpoint,
};

use crate::logs;
use crate::process::{self, AuditToken, Process};

/// `NEFilterFlowBytesMax`: pass everything that follows.
const ALL_BYTES: usize = usize::MAX;

/// How a test process's flows are handled, by its executable's name.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Probe {
    /// `sbr-fw-block`: dropped at once.
    Block,
    /// `sbr-fw-a`: allowed outright, with statistics; dropped after 3 s.
    Allow,
    /// `sbr-fw-b`: filtered, the first byte each way peeked and then all
    /// passed, with statistics; dropped after 3 s.
    Pass,
    /// `sbr-fw-c`: filtered without asking for data, with statistics;
    /// dropped after 3 s.
    Quiet,
}

impl Probe {
    fn of(path: Option<&str>) -> Option<Probe> {
        let name = path?.rsplit('/').next()?;
        match name {
            "sbr-fw-block" => Some(Probe::Block),
            "sbr-fw-a" => Some(Probe::Allow),
            "sbr-fw-b" => Some(Probe::Pass),
            "sbr-fw-c" => Some(Probe::Quiet),
            _ => None,
        }
    }
}

/// A flow kept to be dropped later or reported on.
struct Tracked {
    flow: SendFlow,
    label: String,
    probe: Option<Probe>,
    opened: Instant,
    reports: u32,
}

struct SendFlow(Retained<NEFilterSocketFlow>);
// SAFETY: NetworkExtension's flow objects are immutable once handed to the
// provider, and updateFlow may be called from any thread.
unsafe impl Send for SendFlow {}

pub struct Filter {
    provider: FilterProvider,
    flows: Mutex<HashMap<String, Tracked>>,
    /// Processes already described in the log, by pid and pid version.
    described: Mutex<HashMap<(i32, u32), ()>>,
    own_pid: i32,
}

struct FilterProvider(Weak<NEFilterDataProvider>);
// SAFETY: the weak reference is thread-safe, and NetworkExtension's provider
// methods may be called from any thread.
unsafe impl Send for FilterProvider {}
unsafe impl Sync for FilterProvider {}

impl Filter {
    pub fn new(provider: &NEFilterDataProvider) -> Self {
        Filter {
            provider: FilterProvider(Weak::from(provider)),
            flows: Mutex::new(HashMap::new()),
            described: Mutex::new(HashMap::new()),
            own_pid: std::process::id() as i32,
        }
    }

    pub fn start(&self) {
        logs::filter().notice(&format!(
            "filter starting in pid {} (sbr {})",
            self.own_pid,
            sbr_apple::api::version()
        ));
    }

    pub fn stop(&self, reason: isize) {
        logs::filter().notice(&format!("filter stopping (reason {reason})"));
        self.flows.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub fn new_flow(self: &std::sync::Arc<Self>, flow: &NEFilterFlow) -> Retained<NEFilterNewFlowVerdict> {
        let Ok(socket) = flow.retain().downcast::<NEFilterSocketFlow>() else {
            return unsafe { NEFilterNewFlowVerdict::allowVerdict() };
        };
        let app = token(unsafe { flow.sourceAppAuditToken() });
        let proc_token = token(unsafe { flow.sourceProcessAuditToken() });
        let app_proc = app.as_ref().map(process::by_token);
        let real = match (&proc_token, &app) {
            (Some(p), Some(a)) if p != a => Some(process::by_token(p)),
            _ => None,
        };
        if let Some(p) = &app_proc {
            self.describe(app.as_ref(), p);
        }
        if let (Some(p), Some(t)) = (&real, &proc_token) {
            self.describe(Some(t), p);
        }
        let id = unsafe { flow.identifier().UUIDString() }.to_string();
        let remote = endpoint(unsafe { socket.remoteEndpoint() });
        let local = endpoint(unsafe { socket.localEndpoint() });
        let host = unsafe { socket.remoteHostname() }.map(|h| h.to_string());
        let direction = match unsafe { flow.direction() } {
            NETrafficDirection::Inbound => "in",
            NETrafficDirection::Outbound => "out",
            _ => "any",
        };
        let proto = unsafe { socket.socketProtocol() };
        let own = app_proc.as_ref().is_some_and(|p| p.pid == self.own_pid);
        let who = |p: &Option<Process>| {
            p.as_ref()
                .map_or_else(|| "?".to_owned(), |p| format!("{}:{}", p.pid, short(p)))
        };
        let label = format!(
            "{} {} {direction} p{proto} {remote} host={} local={local}{}{}",
            &id[..8],
            who(&app_proc),
            host.as_deref().unwrap_or("-"),
            real.as_ref()
                .map_or(String::new(), |p| format!(" via={}:{}", p.pid, short(p))),
            if own { " OWN" } else { "" },
        );
        let probe = Probe::of(app_proc.as_ref().and_then(|p| p.path.as_deref()));
        logs::filter().notice(&format!(
            "new {label}{}",
            probe.map_or(String::new(), |p| format!(" probe={p:?}"))
        ));

        let verdict = match probe {
            Some(Probe::Block) => return unsafe { NEFilterNewFlowVerdict::dropVerdict() },
            None | Some(Probe::Allow) => unsafe { NEFilterNewFlowVerdict::allowVerdict() },
            Some(Probe::Pass) => unsafe {
                NEFilterNewFlowVerdict::filterDataVerdictWithFilterInbound_peekInboundBytes_filterOutbound_peekOutboundBytes(
                    true, 1, true, 1,
                )
            },
            Some(Probe::Quiet) => unsafe {
                NEFilterNewFlowVerdict::filterDataVerdictWithFilterInbound_peekInboundBytes_filterOutbound_peekOutboundBytes(
                    false, 0, false, 0,
                )
            },
        };
        unsafe {
            verdict.setShouldReport(true);
            verdict.setStatisticsReportFrequency(if probe.is_some() {
                NEFilterReportFrequency::High
            } else {
                NEFilterReportFrequency::Medium
            });
        }
        self.flows.lock().unwrap_or_else(|e| e.into_inner()).insert(
            id.clone(),
            Tracked {
                flow: SendFlow(socket),
                label,
                probe,
                opened: Instant::now(),
                reports: 0,
            },
        );
        if probe.is_some() {
            let this = self.clone();
            std::thread::Builder::new()
                .name("sbr-filter-probe".into())
                .spawn(move || {
                    std::thread::sleep(Duration::from_secs(3));
                    this.drop_flow(&id);
                })
                .ok();
        }
        verdict
    }

    /// Data a filtered flow sent or received: let everything after it pass.
    pub fn data(&self, flow: &NEFilterFlow, inbound: bool, offset: usize, len: usize) -> Retained<NEFilterDataVerdict> {
        let id = unsafe { flow.identifier().UUIDString() }.to_string();
        logs::filter().notice(&format!(
            "data {} {} offset {offset} len {len}",
            &id[..8],
            if inbound { "in" } else { "out" }
        ));
        let v = unsafe { NEFilterDataVerdict::dataVerdictWithPassBytes_peekBytes(ALL_BYTES, 0) };
        unsafe {
            v.setShouldReport(true);
            v.setStatisticsReportFrequency(NEFilterReportFrequency::High);
        }
        v
    }

    pub fn data_complete(&self, flow: &NEFilterFlow, inbound: bool) -> Retained<NEFilterDataVerdict> {
        let id = unsafe { flow.identifier().UUIDString() }.to_string();
        logs::filter().notice(&format!(
            "data complete {} {}",
            &id[..8],
            if inbound { "in" } else { "out" }
        ));
        unsafe { NEFilterDataVerdict::allowVerdict() }
    }

    pub fn report(&self, report: &NEFilterReport) {
        let Some(flow) = (unsafe { report.flow() }) else { return };
        let id = unsafe { flow.identifier().UUIDString() }.to_string();
        let event = unsafe { report.event() };
        let (bytes_in, bytes_out) = unsafe { (report.bytesInboundCount(), report.bytesOutboundCount()) };
        let mut flows = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        let Some(t) = flows.get_mut(&id) else {
            logs::filter().notice(&format!(
                "report for untracked {} event {} in {bytes_in} out {bytes_out}",
                &id[..8],
                event.0
            ));
            return;
        };
        match event {
            NEFilterReportEvent::Statistics => {
                t.reports += 1;
                if t.probe.is_some() {
                    logs::filter().notice(&format!(
                        "stats {} at {:.1}s in {bytes_in} out {bytes_out}",
                        &id[..8],
                        t.opened.elapsed().as_secs_f64()
                    ));
                }
            }
            NEFilterReportEvent::FlowClosed => {
                let local = flow
                    .downcast::<NEFilterSocketFlow>()
                    .ok()
                    .map(|s| endpoint(unsafe { s.localEndpoint() }))
                    .unwrap_or_default();
                logs::filter().notice(&format!(
                    "closed {} after {:.1}s, {} reports, in {bytes_in} out {bytes_out}, local now {local}",
                    t.label,
                    t.opened.elapsed().as_secs_f64(),
                    t.reports
                ));
                flows.remove(&id);
            }
            other => logs::filter().notice(&format!(
                "report {} event {} action {} in {bytes_in} out {bytes_out}",
                &id[..8],
                other.0,
                unsafe { report.action() }.0
            )),
        }
    }

    fn drop_flow(&self, id: &str) {
        // The lock is released before NetworkExtension is called: were the
        // call to wait on the queue that delivers new flows, a callback
        // waiting on this lock there would stall every new connection.
        let (flow, probe) = {
            let flows = self.flows.lock().unwrap_or_else(|e| e.into_inner());
            let Some(t) = flows.get(id) else {
                logs::filter().notice(&format!("drop {}: already closed", &id[..8]));
                return;
            };
            (t.flow.0.clone(), t.probe)
        };
        let Some(provider) = self.provider.0.load() else { return };
        logs::filter().notice(&format!("dropping {} ({probe:?})", &id[..8]));
        unsafe {
            provider.updateFlow_usingVerdict_forDirection(
                &flow,
                &NEFilterDataVerdict::dropVerdict(),
                NETrafficDirection::Any,
            )
        };
    }

    /// Logs a process and its ancestry, once per process.
    fn describe(&self, token: Option<&AuditToken>, p: &Process) {
        let key = (p.pid, token.map_or(0, AuditToken::pidversion));
        if self
            .described
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, ())
            .is_some()
        {
            return;
        }
        let chain: Vec<String> = process::ancestors(p.pid, p.ppid)
            .iter()
            .map(|a| {
                format!(
                    "{}:{}{}",
                    a.pid,
                    short(a),
                    if a.errors.is_empty() {
                        String::new()
                    } else {
                        format!(" [{}]", a.errors.join(", "))
                    }
                )
            })
            .collect();
        logs::filter().notice(&format!(
            "process {} path={} id={} team={} platform={} started={} errors=[{}] parents=[{}]",
            p.pid,
            p.path.as_deref().unwrap_or("-"),
            p.signing.identifier.as_deref().unwrap_or("-"),
            p.signing.team.as_deref().unwrap_or("-"),
            p.signing.platform,
            p.started,
            p.errors.join(", "),
            chain.join(" < "),
        ));
    }
}

fn token(data: Option<Retained<objc2_foundation::NSData>>) -> Option<AuditToken> {
    AuditToken::from_bytes(&data?.to_vec())
}

fn short(p: &Process) -> String {
    let name = p
        .path
        .as_deref()
        .and_then(|path| path.rsplit('/').next())
        .unwrap_or(&p.name);
    match &p.signing.identifier {
        Some(id) if id != name => format!("{name}({id})"),
        _ => name.to_owned(),
    }
}

fn endpoint(e: Option<Retained<NWEndpoint>>) -> String {
    e.and_then(|e| e.downcast::<NWHostEndpoint>().ok())
        .map(|h| {
            let host: Retained<NSString> = unsafe { h.hostname() };
            let port: Retained<NSString> = unsafe { h.port() };
            format!("{host}:{port}")
        })
        .unwrap_or_else(|| "-".to_owned())
}
