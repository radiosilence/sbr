//! What automation can do with sbr on a Mac, in one place: the commands the
//! Mac app's App Intents send it (through `sbr_gui_control`) and the
//! `sbrctl` helper runs, with the answers both return. The intents and the
//! helper only translate their arguments into a [`Command`] and the
//! [`Outcome`] back, so they cannot drift apart.
//!
//! The app firewall's commands and the log lines are answered by the system
//! extension over its XPC service ([`Ask`]), which the helper reaches on its
//! own. The rest need the app's NetworkExtension configurations (the app
//! filter's and the tunnel's) and its profiles, so only the app answers them
//! ([`Command::needs_app`]).

use serde::{Deserialize, Serialize};

use sbr_filter::proto::{AppEntry, AppKind, FILTER_OFF, FirewallRequest, FirewallResponse, FirewallSnapshot};

#[cfg(target_os = "macos")]
pub mod xpc;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Command {
    /// Whether the app filter and the app firewall are on, and the apps the
    /// filter knows whose key or name contains `matching`, or all of them.
    Status {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        matching: Option<String>,
    },
    /// Allows, blocks or clears one app's own rule, for `for_secs` or for
    /// good. The extension puts the rule from before back when it lapses.
    SetRule {
        app: String,
        rule: Rule,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        for_secs: Option<u64>,
    },
    /// Turns the app firewall on or off. Turning it on blocks every app
    /// without an allow rule, so it is refused unless `confirm` is set,
    /// with the apps it would block.
    SetFirewall {
        on: bool,
        #[serde(default)]
        confirm: bool,
    },
    /// Whether macOS's own services are allowed without a rule.
    SetServices { on: bool },
    /// The extension's last `count` log lines at `level` or above, oldest
    /// first.
    Logs {
        #[serde(default = "default_count")]
        count: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        level: Option<Level>,
    },
    /// Turns the app filter (its NetworkExtension configuration) on or off.
    SetFilter { on: bool },
    /// Connects or disconnects the tunnel.
    SetTunnel { on: bool },
    /// The tunnel's state, without asking the app filter.
    Tunnel {},
    /// Asks macOS to activate the system extension the app ships, replacing
    /// an older one.
    UpdateExtension {},
    /// The profiles, and which is active.
    Profiles {},
    /// Makes a profile, by id or name, the one the tunnel runs.
    SelectProfile { profile: String },
    /// The running tunnel's selector groups and their outbounds.
    Outbounds {},
    /// Chooses the outbound a selector group routes through.
    SelectOutbound { group: String, outbound: String },
}

fn default_count() -> usize {
    100
}

impl Command {
    /// Whether only the app can answer it: the helper reaches the extension
    /// alone.
    pub fn needs_app(&self) -> bool {
        matches!(
            self,
            Command::SetFilter { .. }
                | Command::SetTunnel { .. }
                | Command::Tunnel {}
                | Command::UpdateExtension {}
                | Command::Profiles {}
                | Command::SelectProfile { .. }
                | Command::Outbounds {}
                | Command::SelectOutbound { .. }
        )
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Rule {
    Allow,
    Block,
    /// No rule of its own: the app follows the one it runs under.
    Clear,
}

impl Rule {
    fn allowed(self) -> Option<bool> {
        match self {
            Rule::Allow => Some(true),
            Rule::Block => Some(false),
            Rule::Clear => None,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl std::str::FromStr for Level {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        Ok(match s {
            "trace" => Level::Trace,
            "debug" => Level::Debug,
            "info" => Level::Info,
            "warn" => Level::Warn,
            "error" => Level::Error,
            other => return Err(format!("no log level {other}: trace, debug, info, warn or error")),
        })
    }
}

/// The answer to a command, as JSON for the helper and the intents.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(untagged)]
pub enum Outcome {
    Status(Status),
    Rule(RuleChange),
    Firewall(FirewallChange),
    Logs(Logs),
    Filter(FilterChange),
    Tunnel(TunnelState),
    Extension(ExtensionState),
    Profiles(Profiles),
    Outbounds(Outbounds),
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum FilterState {
    On,
    Off,
    /// The extension did not answer: not installed, not running, or this
    /// copy of the helper is not signed by sbr's team.
    Unreachable,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub filter: FilterState,
    /// Why the filter could not be asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Whether the app firewall is on: with it on, only allowed apps reach
    /// the network.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services: Option<bool>,
    /// What the app firewall's state means, in a sentence.
    pub note: String,
    /// Filled in by the app; the helper cannot see the tunnel.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<TunnelState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_extension: Option<ExtensionState>,
    pub apps: Vec<App>,
}

/// The system extension hosting the tunnel and the filter: the version the
/// app ships, and what the app knows of the one macOS runs. Versions are
/// `CFBundleVersion`, the build number.
#[derive(Serialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionState {
    /// The extension inside the app.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub embedded: Option<String>,
    /// The extension macOS has enabled. Only the app can ask macOS, so
    /// `sbrctl` leaves it out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active: Option<String>,
    /// An activation not finished: `activating`, `approval` (the user has
    /// to allow it in System Settings) or `restart` (macOS finishes it at
    /// the next restart).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending: Option<String>,
    /// Why the last activation failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// An app the filter knows, and what decides whether it may connect.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct App {
    /// What rules are kept by, and what `SetRule` takes.
    pub key: String,
    pub name: String,
    pub kind: AppKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The app it runs under, or its group of macOS services.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Its own rule, `allow` or `block`; none follows `decidedBy`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<Rule>,
    /// Whether the app firewall lets it through when on.
    pub allowed: bool,
    /// The app or group whose rule decides it, when not its own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    /// When its own rule lapses, in Unix milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
    /// Never blocked.
    pub essential: bool,
    /// A group of macOS services.
    pub group: bool,
    /// Bytes both ways.
    pub today: u64,
    pub month: u64,
    pub open: u32,
    pub blocked: u32,
    /// Unix milliseconds; 0 when not seen since the filter started.
    pub last_seen: i64,
}

impl From<&AppEntry> for App {
    fn from(a: &AppEntry) -> Self {
        App {
            key: a.key.clone(),
            name: a.name.clone(),
            kind: a.kind,
            path: a.path.clone(),
            parent: a.parent.clone(),
            rule: a.rule.map(|r| if r { Rule::Allow } else { Rule::Block }),
            allowed: a.allowed,
            decided_by: a.decided_by.clone(),
            expires: a.expires,
            essential: a.essential,
            group: a.group,
            today: a.totals.today.total(),
            month: a.totals.month.total(),
            open: a.open,
            blocked: a.blocked,
            last_seen: a.last_seen,
        }
    }
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RuleChange {
    pub app: App,
    pub firewall: bool,
    /// Whether the filter has seen the app: a rule for a key it has not
    /// seen waits for it, and a mistyped key never matches.
    pub known: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FirewallChange {
    /// Whether it is on now.
    pub on: bool,
    pub changed: bool,
    /// Turning it on was refused for want of `confirm`.
    pub confirm_needed: bool,
    /// The apps it blocks (or, refused, would block): every app the filter
    /// knows that has neither an allow rule nor one to follow.
    pub blocks: Vec<App>,
    pub note: String,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Logs {
    pub lines: Vec<LogLine>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct LogLine {
    /// Local time, `MM-dd HH:mm:ss`.
    pub time: String,
    pub level: Level,
    pub message: String,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct FilterChange {
    pub on: bool,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TunnelState {
    /// `off`, `connecting`, `on`, `reconnecting`, `disconnecting` or
    /// `invalid`.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Profiles {
    pub profiles: Vec<Profile>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub active: bool,
    /// Downloaded from a link, and refreshed from it.
    pub remote: bool,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Outbounds {
    pub groups: Vec<OutboundGroup>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct OutboundGroup {
    pub tag: String,
    /// What it routes through now.
    pub selected: String,
    pub outbounds: Vec<String>,
}

/// The JSON `sbr_gui_control` answers with: `{"ok": …}` or `{"error": …}`.
pub fn reply(result: Result<Outcome, String>) -> String {
    let value = match result {
        Ok(o) => serde_json::json!({ "ok": o }),
        Err(e) => serde_json::json!({ "error": e }),
    };
    value.to_string()
}

/// A request to the extension's XPC service, and its answer.
pub trait Ask {
    fn ask(&self, request: &FirewallRequest) -> Result<FirewallResponse, String>;
}

/// Answers a command the extension can answer. One that needs the app is
/// refused.
pub fn run(filter: &impl Ask, command: Command) -> Result<Outcome, String> {
    match command {
        Command::Status { matching } => Ok(Outcome::Status(status(filter, matching.as_deref()))),
        Command::SetRule { app, rule, for_secs } => {
            if for_secs == Some(0) {
                return Err("a rule for no time at all would lapse at once".into());
            }
            let snapshot = snapshot(filter.ask(&FirewallRequest::SetAllowed {
                app: app.clone(),
                allowed: rule.allowed(),
                for_secs,
            })?)?;
            Ok(Outcome::Rule(rule_change(&snapshot, &app)))
        }
        Command::SetFirewall { on, confirm } => {
            let before = snapshot(filter.ask(&FirewallRequest::Snapshot {})?)?;
            if on && !before.trip && !confirm {
                return Ok(Outcome::Firewall(FirewallChange {
                    on: false,
                    changed: false,
                    confirm_needed: true,
                    blocks: blocks(&before),
                    note: "not turned on: it would block the apps listed; confirm to go ahead".into(),
                }));
            }
            let after = snapshot(filter.ask(&FirewallRequest::SetTrip { on })?)?;
            Ok(Outcome::Firewall(FirewallChange {
                on: after.trip,
                changed: after.trip != before.trip,
                confirm_needed: false,
                blocks: if after.trip { blocks(&after) } else { Vec::new() },
                note: firewall_note(after.trip).into(),
            }))
        }
        Command::SetServices { on } => {
            snapshot(filter.ask(&FirewallRequest::SetServices { on })?)?;
            Ok(Outcome::Status(status(filter, None)))
        }
        Command::Logs { count, level } => {
            let response = filter.ask(&FirewallRequest::Logs {})?;
            if let Some(e) = response.error {
                return Err(e);
            }
            Ok(Outcome::Logs(logs(response.logs.unwrap_or_default(), count, level)))
        }
        other => Err(format!(
            "{} needs the sbr app: use its App Intents",
            serde_json::to_value(&other)
                .ok()
                .and_then(|v| v.get("op")?.as_str().map(str::to_owned))
                .unwrap_or_default()
        )),
    }
}

fn snapshot(response: FirewallResponse) -> Result<FirewallSnapshot, String> {
    if let Some(e) = response.error {
        return Err(e);
    }
    response
        .snapshot
        .ok_or_else(|| "the app filter answered without its state".into())
}

fn firewall_note(on: bool) -> &'static str {
    if on {
        "the app firewall is on: apps without an allow rule (their own or one they follow) are blocked"
    } else {
        "the app firewall is off: every app is allowed, and rules apply only once it is on"
    }
}

impl Status {
    /// The filter could not be asked, and why.
    pub fn unreachable(reason: String) -> Self {
        Status::without_filter(FilterState::Unreachable, Some(reason), "the extension did not answer")
    }

    /// The app filter is off.
    pub fn filter_off() -> Self {
        Status::without_filter(FilterState::Off, None, "the app filter is off: nothing is filtered")
    }

    fn without_filter(filter: FilterState, reason: Option<String>, note: &str) -> Self {
        Status {
            filter,
            reason,
            firewall: None,
            services: None,
            note: note.into(),
            tunnel: None,
            system_extension: None,
            apps: Vec::new(),
        }
    }
}

fn status(filter: &impl Ask, matching: Option<&str>) -> Status {
    let snapshot = match filter.ask(&FirewallRequest::Snapshot {}) {
        Err(e) => return Status::unreachable(e),
        Ok(r) if r.error.as_deref() == Some(FILTER_OFF) => return Status::filter_off(),
        Ok(r) => match snapshot(r) {
            Ok(s) => s,
            Err(e) => return Status::unreachable(e),
        },
    };
    let wanted = matching.map(str::to_lowercase);
    Status {
        filter: FilterState::On,
        reason: None,
        firewall: Some(snapshot.trip),
        services: Some(snapshot.services),
        note: firewall_note(snapshot.trip).into(),
        tunnel: None,
        system_extension: None,
        apps: snapshot
            .apps
            .iter()
            .filter(|a| {
                wanted
                    .as_deref()
                    .is_none_or(|w| a.key.to_lowercase().contains(w) || a.name.to_lowercase().contains(w))
            })
            .map(App::from)
            .collect(),
    }
}

fn rule_change(snapshot: &FirewallSnapshot, key: &str) -> RuleChange {
    let entry = snapshot.apps.iter().find(|a| a.key == key);
    let known = entry.is_some_and(|a| a.last_seen > 0 || a.totals.month.total() > 0 || a.group);
    let app = entry.map(App::from).unwrap_or_else(|| App {
        key: key.to_owned(),
        name: key.to_owned(),
        kind: AppKind::Tool,
        path: None,
        parent: None,
        rule: None,
        allowed: false,
        decided_by: None,
        expires: None,
        essential: false,
        group: false,
        today: 0,
        month: 0,
        open: 0,
        blocked: 0,
        last_seen: 0,
    });
    let notes: Vec<&str> = [
        (!snapshot.trip).then_some("the app firewall is off, so the rule takes effect only once it is on"),
        app.essential.then_some("an essential app is never blocked"),
        (!known).then_some("the filter has not seen this key this month; the rule applies once it does"),
    ]
    .into_iter()
    .flatten()
    .collect();
    let note = (!notes.is_empty()).then(|| notes.join("; "));
    RuleChange {
        app,
        firewall: snapshot.trip,
        known,
        note,
    }
}

fn blocks(snapshot: &FirewallSnapshot) -> Vec<App> {
    snapshot
        .apps
        .iter()
        .filter(|a| !a.allowed && !a.essential)
        .map(App::from)
        .collect()
}

/// The last `count` of `lines` at `level` or above. A line the extension
/// wrote is `MM-dd HH:mm:ss level message`; one that does not parse counts
/// as info.
fn logs(lines: Vec<String>, count: usize, level: Option<Level>) -> Logs {
    let mut parsed: Vec<LogLine> = lines
        .iter()
        .map(|line| {
            let mut parts = line.splitn(4, ' ');
            let (date, time, lvl, rest) = (parts.next(), parts.next(), parts.next(), parts.next());
            match (date, time, lvl.and_then(|l| l.parse::<Level>().ok()), rest) {
                (Some(d), Some(t), Some(l), Some(m)) => LogLine {
                    time: format!("{d} {t}"),
                    level: l,
                    message: m.to_owned(),
                },
                _ => LogLine {
                    time: String::new(),
                    level: Level::Info,
                    message: line.clone(),
                },
            }
        })
        .filter(|l| level.is_none_or(|min| l.level >= min))
        .collect();
    let skip = parsed.len().saturating_sub(count);
    parsed.drain(..skip);
    Logs { lines: parsed }
}

/// A duration as the helper takes it: seconds, or a number with `s`, `m`,
/// `h` or `d`, such as `90`, `10m` or `1h30m`.
pub fn parse_duration(s: &str) -> Result<u64, String> {
    let bad = || format!("not a duration: {s} (try 90, 10m or 1h30m)");
    if let Ok(secs) = s.parse::<u64>() {
        return Ok(secs);
    }
    let mut total: u64 = 0;
    let mut number = String::new();
    for c in s.chars() {
        if c.is_ascii_digit() {
            number.push(c);
            continue;
        }
        let unit = match c {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            _ => return Err(bad()),
        };
        let n: u64 = number.parse().map_err(|_| bad())?;
        total = n.checked_mul(unit).and_then(|n| total.checked_add(n)).ok_or_else(bad)?;
        number.clear();
    }
    if !number.is_empty() || total == 0 {
        return Err(bad());
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use sbr_filter::store::Saved;
    use sbr_filter::{Engine, Identity, NewFlow, Now};

    use super::*;

    fn now(secs: u64) -> Now {
        Now {
            mono_ms: secs * 1000,
            unix_ms: 1_700_000_000_000 + secs as i64 * 1000,
            day: 20261205,
        }
    }

    /// The extension, as far as the commands see it: the real engine, and
    /// a filter that may be off.
    struct Fake {
        engine: RefCell<Engine>,
        on: bool,
        clock: RefCell<u64>,
    }

    impl Fake {
        fn new() -> Self {
            Fake {
                engine: RefCell::new(Engine::new(Saved::default(), now(0))),
                on: true,
                clock: RefCell::new(0),
            }
        }

        fn seen(&self, key: &str) {
            let id = Identity {
                key: key.into(),
                name: key.rsplit('/').next().unwrap_or(key).into(),
                path: None,
                kind: AppKind::Tool,
                essential: false,
                signed: None,
                service: None,
            };
            let mut e = self.engine.borrow_mut();
            e.open(
                NewFlow {
                    id: 1,
                    chain: vec![id],
                    process: "p (1)".into(),
                    remote: "192.0.2.1:443".into(),
                    host: None,
                    protocol: "tcp".into(),
                    inbound: false,
                    tunneled: false,
                    exempt: false,
                },
                now(0),
            );
        }
    }

    impl Ask for Fake {
        fn ask(&self, request: &FirewallRequest) -> Result<FirewallResponse, String> {
            if let FirewallRequest::Logs {} = request {
                return Ok(FirewallResponse {
                    logs: Some(vec![
                        "12-05 10:00:00 info filter: listening".into(),
                        "12-05 10:00:01 warn profile refresh failed".into(),
                        "12-05 10:00:02 error start failed: no route".into(),
                        "not a line the extension wrote".into(),
                    ]),
                    ..FirewallResponse::default()
                });
            }
            if !self.on {
                return Ok(FirewallResponse {
                    error: Some(FILTER_OFF.into()),
                    ..FirewallResponse::default()
                });
            }
            let t = *self.clock.borrow();
            Ok(self.engine.borrow_mut().handle(request.clone(), now(t)).0)
        }
    }

    fn status_of(o: Outcome) -> Status {
        match o {
            Outcome::Status(s) => s,
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn commands_read_as_the_intents_write_them() {
        let c: Command = serde_json::from_str(r#"{"op":"setRule","app":"T/x","rule":"block","forSecs":600}"#).unwrap();
        assert_eq!(
            c,
            Command::SetRule {
                app: "T/x".into(),
                rule: Rule::Block,
                for_secs: Some(600)
            }
        );
        let c: Command = serde_json::from_str(r#"{"op":"logs"}"#).unwrap();
        assert_eq!(
            c,
            Command::Logs {
                count: 100,
                level: None
            }
        );
        assert!(
            serde_json::from_str::<Command>(r#"{"op":"selectProfile","profile":"home"}"#)
                .unwrap()
                .needs_app()
        );
    }

    #[test]
    fn a_block_for_a_while_is_reported_with_its_expiry() {
        let f = Fake::new();
        f.seen("path:/usr/local/bin/leech");
        let o = run(
            &f,
            Command::SetRule {
                app: "path:/usr/local/bin/leech".into(),
                rule: Rule::Block,
                for_secs: Some(600),
            },
        )
        .unwrap();
        let Outcome::Rule(r) = o else { panic!("{o:?}") };
        assert_eq!(r.app.rule, Some(Rule::Block));
        assert_eq!(r.app.expires, Some(now(600).unix_ms));
        assert!(r.known && !r.firewall);
        assert!(r.note.unwrap().contains("off"), "the firewall being off is said");
        let json = serde_json::to_value(Outcome::Rule(rule_change(
            &f.engine.borrow().snapshot(now(1)),
            "path:/usr/local/bin/leech",
        )))
        .unwrap();
        assert_eq!(json["app"]["rule"], "block");
        assert_eq!(json["app"]["decidedBy"], serde_json::Value::Null);

        *f.clock.borrow_mut() = 600;
        let s = status_of(
            run(
                &f,
                Command::Status {
                    matching: Some("LEECH".into()),
                },
            )
            .unwrap(),
        );
        assert_eq!(s.apps.len(), 1);
        assert_eq!((s.apps[0].rule, s.apps[0].expires), (None, None), "lapsed");
    }

    #[test]
    fn a_key_the_filter_has_not_seen_is_flagged() {
        let f = Fake::new();
        let Outcome::Rule(r) = run(
            &f,
            Command::SetRule {
                app: "path:/nowhere".into(),
                rule: Rule::Allow,
                for_secs: None,
            },
        )
        .unwrap() else {
            panic!()
        };
        assert!(!r.known);
        let note = r.note.unwrap();
        assert!(note.contains("off") && note.contains("not seen"), "{note}");
        assert!(
            run(
                &f,
                Command::SetRule {
                    app: "x".into(),
                    rule: Rule::Block,
                    for_secs: Some(0)
                }
            )
            .is_err()
        );
    }

    #[test]
    fn turning_the_firewall_on_needs_confirming_and_names_what_it_blocks() {
        let f = Fake::new();
        f.seen("path:/usr/bin/curl");
        f.seen("path:/usr/local/bin/leech");
        run(
            &f,
            Command::SetRule {
                app: "path:/usr/bin/curl".into(),
                rule: Rule::Allow,
                for_secs: None,
            },
        )
        .unwrap();
        let Outcome::Firewall(c) = run(
            &f,
            Command::SetFirewall {
                on: true,
                confirm: false,
            },
        )
        .unwrap() else {
            panic!()
        };
        assert!(c.confirm_needed && !c.on && !c.changed);
        let names: Vec<&str> = c.blocks.iter().map(|a| a.key.as_str()).collect();
        assert_eq!(names, ["path:/usr/local/bin/leech"]);
        assert!(!f.engine.borrow().trip(), "nothing changed");

        let Outcome::Firewall(c) = run(
            &f,
            Command::SetFirewall {
                on: true,
                confirm: true,
            },
        )
        .unwrap() else {
            panic!()
        };
        assert!(c.on && c.changed && !c.confirm_needed);
        assert_eq!(c.blocks.len(), 1);
        let Outcome::Firewall(c) = run(
            &f,
            Command::SetFirewall {
                on: false,
                confirm: false,
            },
        )
        .unwrap() else {
            panic!()
        };
        assert!(!c.on && c.changed && c.blocks.is_empty());
    }

    #[test]
    fn a_filter_that_is_off_or_away_is_a_status_not_a_failure() {
        let mut f = Fake::new();
        f.on = false;
        let s = status_of(run(&f, Command::Status { matching: None }).unwrap());
        assert_eq!(s.filter, FilterState::Off);
        assert!(
            run(
                &f,
                Command::SetFirewall {
                    on: false,
                    confirm: false
                }
            )
            .is_err()
        );

        struct Away;
        impl Ask for Away {
            fn ask(&self, _: &FirewallRequest) -> Result<FirewallResponse, String> {
                Err("the firewall is not running".into())
            }
        }
        let s = status_of(run(&Away, Command::Status { matching: None }).unwrap());
        assert_eq!(s.filter, FilterState::Unreachable);
        assert_eq!(s.reason.as_deref(), Some("the firewall is not running"));
        assert!(
            run(&Away, Command::Outbounds {})
                .unwrap_err()
                .contains("outbounds needs the sbr app")
        );
    }

    #[test]
    fn logs_are_filtered_by_level_then_counted() {
        let mut f = Fake::new();
        f.on = false;
        let Outcome::Logs(l) = run(
            &f,
            Command::Logs {
                count: 100,
                level: Some(Level::Warn),
            },
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(l.lines.len(), 2);
        assert_eq!(l.lines[1].level, Level::Error);
        assert_eq!(l.lines[1].time, "12-05 10:00:02");
        assert_eq!(l.lines[1].message, "start failed: no route");
        let Outcome::Logs(l) = run(&f, Command::Logs { count: 1, level: None }).unwrap() else {
            panic!()
        };
        assert_eq!(l.lines[0].message, "not a line the extension wrote");
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90"), Ok(90));
        assert_eq!(parse_duration("10m"), Ok(600));
        assert_eq!(parse_duration("1h30m"), Ok(5400));
        assert_eq!(parse_duration("2d"), Ok(172_800));
        for bad in ["", "m", "10x", "5m3", "0m"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn replies_wrap_the_outcome() {
        assert_eq!(
            reply(Ok(Outcome::Filter(FilterChange { on: true }))),
            r#"{"ok":{"on":true}}"#
        );
        assert_eq!(reply(Err("no".into())), r#"{"error":"no"}"#);
    }
}
