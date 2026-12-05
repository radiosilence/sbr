//! The messages between the app (or `sbrctl`) and sbr's content filter, which runs in the
//! macOS system extension beside the tunnel. They travel over XPC on the
//! extension's Mach service, as JSON, since the filter has no
//! `sendProviderMessage` of its own and runs whether or not the tunnel does.

use serde::{Deserialize, Serialize};

/// App or `sbrctl` → filter.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum FirewallRequest {
    /// Every app seen this month, with its rates and totals.
    Snapshot {},
    /// One app's open flows, its child processes' included.
    Flows { app: String },
    /// An app's own rule: allowed (true) or not (false) while the app firewall is
    /// on. None removes it, so the app follows the one it runs under. With
    /// `for_secs`, the filter puts back the rule the app had before once
    /// that many seconds have passed, even across restarts; without it, the
    /// rule stands and any pending expiry is cancelled.
    SetAllowed {
        app: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allowed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        for_secs: Option<u64>,
    },
    /// The app firewall: block every app that is not allowed.
    SetTrip { on: bool },
    /// Whether the app firewall lets macOS's own services through without a
    /// rule, those that move a lot of data aside.
    SetServices { on: bool },
    /// Zero the session totals.
    ResetSession {},
    /// The extension's recent log lines, oldest first: the tunnel's, the
    /// core's and the filter's, as `MM-dd HH:mm:ss level message`. Answered
    /// whether or not the filter or the tunnel runs, as long as the
    /// extension does.
    Logs {},
    /// Forget every rule and total and turn the app firewall off. The filter
    /// deletes what it keeps on disk and saves nothing more until it next
    /// starts: part of erasing everything.
    Erase {},
}

/// The key in the filter configuration's vendor configuration with which
/// the app starts a filter that is off, only to have it erase what it
/// keeps: it starts with nothing kept, so the app firewall blocks nothing. Its
/// value is when the erase was asked for, in Unix milliseconds, and a
/// filter starting long after that ignores it, so a configuration an
/// interrupted erase left behind does not erase again at a later start.
pub const ERASE_ON_START: &str = "erase";

/// The error the extension answers a filter request with while the filter
/// is off.
pub const FILTER_OFF: &str = "the app filter is off";

#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq)]
pub struct FirewallResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<FirewallSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flows: Option<Vec<FlowEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FirewallSnapshot {
    pub trip: bool,
    /// Whether macOS's own services are allowed without a rule.
    #[serde(default)]
    pub services: bool,
    pub apps: Vec<AppEntry>,
    /// What crossed the network, rather than what apps sent: traffic that
    /// went through sbr's tunnel is counted once, as the tunnel's.
    pub metered: Totals,
    /// Unix milliseconds.
    pub session_start: i64,
    pub diagnostics: Diagnostics,
}

/// Bytes each way.
#[derive(Serialize, Deserialize, Debug, Default, Clone, Copy, PartialEq)]
pub struct Usage {
    pub up: u64,
    pub down: u64,
}

impl Usage {
    pub fn total(self) -> u64 {
        self.up + self.down
    }
}

impl std::ops::AddAssign for Usage {
    fn add_assign(&mut self, o: Usage) {
        self.up += o.up;
        self.down += o.down;
    }
}

#[derive(Serialize, Deserialize, Debug, Default, Clone, Copy, PartialEq)]
pub struct Totals {
    pub session: Usage,
    pub today: Usage,
    pub month: Usage,
}

/// Bytes a second each way.
#[derive(Serialize, Deserialize, Debug, Default, Clone, Copy, PartialEq)]
pub struct Rate {
    pub up: f64,
    pub down: f64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "camelCase")]
pub enum AppKind {
    /// An application bundle, helpers included.
    App,
    /// A command-line tool or other bare executable.
    #[default]
    Tool,
    /// Part of macOS.
    System,
    /// sbr's tunnel: its connections to the proxy servers.
    Tunnel,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct AppEntry {
    /// What rules and totals are kept by.
    pub key: String,
    pub name: String,
    /// The bundle or executable, for its icon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub kind: AppKind,
    /// The app it last ran under, when that app is listed too, or the group
    /// of macOS services it belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Its own rule; none follows `parent`'s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<bool>,
    /// When its own rule lapses and the one before comes back, in Unix
    /// milliseconds; none for a rule that stands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
    /// Whether the app firewall lets it through.
    pub allowed: bool,
    /// The app whose rule decided `allowed`, when not its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    /// Whether it would be allowed without a rule of its own: what the
    /// nearest app above it with a rule says, or not at all.
    #[serde(default)]
    pub inherited: bool,
    /// What a macOS service or group of them is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub about: Option<String>,
    /// A group of macOS services: the services in it list it as `parent`,
    /// and follow its rule.
    #[serde(default)]
    pub group: bool,
    /// Never blocked: what keeps the Mac on the network, and sbr itself.
    pub essential: bool,
    pub rate: Rate,
    /// Bytes a second, both ways together, for each of the last seconds,
    /// oldest first.
    pub history: Vec<f32>,
    pub totals: Totals,
    /// Of the session's bytes, those that went through sbr's tunnel.
    pub tunneled: Usage,
    /// Open flows.
    pub open: u32,
    /// Flows refused this session.
    pub blocked: u32,
    /// Unix milliseconds.
    pub last_seen: i64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct FlowEntry {
    pub id: String,
    /// The process that opened it: its name and pid.
    pub process: String,
    pub remote: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// `tcp` or `udp`.
    pub protocol: String,
    pub inbound: bool,
    pub usage: Usage,
    pub rate: Rate,
    /// Unix milliseconds.
    pub start: i64,
    pub tunneled: bool,
}

/// What the filter has been able to see, for telling a broken lookup or
/// an OS that withholds statistics from an idle Mac.
#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Diagnostics {
    pub flows: u64,
    pub statistics_reports: u64,
    /// Statistics reports that carried byte counts.
    pub counted_reports: u64,
    /// Statistics reports with lower counts than the flow's last: counts
    /// taken for totals so far that are in fact deltas would show here.
    #[serde(default)]
    pub shrinking_reports: u64,
    pub closed_reports: u64,
    pub drops_requested: u64,
    /// Flows closed within five seconds of a drop being requested.
    pub drops_closed: u64,
    /// Distinct process lookup failures, as `what: errno`.
    pub lookup_errors: Vec<String>,
}
