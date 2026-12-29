//! The tunnel's behaviour, apart from the Objective-C class that NetworkExtension
//! instantiates (`lib.rs`), which forwards each callback here on a thread of
//! its own.
//!
//! Start-up: read the sing-box config (from the Keychain item named by
//! `providerConfiguration["stored"]`, else `providerConfiguration["config"]`,
//! or `config.json` in the App Group named by `providerConfiguration["appGroup"]`),
//! derive the network settings from its `tun` inbound, apply them, find the
//! utun NetworkExtension created for the session and start sbr on it. Path
//! changes and wake-ups reset path-bound state; app messages expose groups,
//! selection, stats, connections and reload.

mod heartbeat;
mod messages;
mod remote;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use sbr_apple::api::{Applied, Sbr, StartOptions, session_utun, utuns};
use sbr_message::{PersonalRule, ProfileSecret, RemoteProfile, StoredProfile};

use crate::logs::{self, Level};
use crate::provider::{Provider, ProviderConfig, StopReason};
use crate::rules;
use crate::store::{self, Keychain};
use crate::watch::{MemoryPressure, PathMonitor};
use heartbeat::{Beat, HEARTBEAT, MB, record_end, report_previous_session};

/// The app-chosen state that outlives one config: the remote profile being
/// refreshed, the log level override and the personal rules.
#[derive(Clone, Default)]
struct State {
    remote: Option<RemoteProfile>,
    log_level: Option<String>,
    rules: Vec<PersonalRule>,
}

pub struct Tunnel {
    provider: Provider,
    core: RwLock<Option<Arc<Sbr>>>,
    state: Mutex<State>,
    /// Bumped to cancel the pending refresh.
    refresh: (Mutex<u64>, Condvar),
    heartbeat: Mutex<Option<(Arc<Beat>, std::thread::JoinHandle<()>)>>,
    memory_pressure: Mutex<Option<MemoryPressure>>,
    path_monitor: Mutex<Option<PathMonitor>>,
    last_path: Mutex<Option<String>>,
    /// This start only erased (`start_option::ERASE`).
    erasing: AtomicBool,
    /// When the device went to sleep, by the wall clock, which counts the
    /// time asleep, under the number of sleeps so far: a wake runs on a
    /// thread of its own and applies only if no sleep came after it.
    power: Mutex<(u64, Option<SystemTime>)>,
}

impl Tunnel {
    pub fn new(provider: Provider) -> Self {
        Tunnel {
            provider,
            core: RwLock::new(None),
            state: Mutex::new(State::default()),
            refresh: (Mutex::new(0), Condvar::new()),
            heartbeat: Mutex::new(None),
            memory_pressure: Mutex::new(None),
            path_monitor: Mutex::new(None),
            last_path: Mutex::new(None),
            erasing: AtomicBool::new(false),
            power: Mutex::new((0, None)),
        }
    }

    fn core(&self) -> Option<Arc<Sbr>> {
        self.core.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn swap_core(&self, new: Option<Sbr>) -> Option<Arc<Sbr>> {
        std::mem::replace(
            &mut *self.core.write().unwrap_or_else(|e| e.into_inner()),
            new.map(Arc::new),
        )
    }

    fn state(&self) -> State {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn set_state(&self, s: State) {
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = s;
    }

    pub fn start(self: &Arc<Self>, erase: bool) -> Result<(), String> {
        if let Some(dir) = store::private_dir() {
            logs::open_file(dir);
        }
        logs::forward_core_logs();
        logs::tunnel().info(&format!("starting sbr {}", sbr_apple::api::version()));
        // The log lines are asked for over the filter's XPC service, which
        // the tunnel starts too when the filter is off.
        #[cfg(target_os = "macos")]
        crate::filter::listen();
        if erase {
            self.erasing.store(true, Ordering::SeqCst);
            self.erase();
            return Err("erased".into());
        }
        report_previous_session();
        self.start_inner().inspect_err(|e| {
            logs::tunnel().log(Level::Error, "start failed: ", e);
            logs::append(Level::Error, &format!("start failed: {e}"));
        })
    }

    fn start_inner(self: &Arc<Self>) -> Result<(), String> {
        let pc = self.provider.config();
        let saved = saved_state(&pc);
        let (text, remote) = self.newest(load_configuration(&pc)?, saved.remote, &pc);
        let state = State { remote, ..saved };
        let config = prepared(&text, state.log_level.as_deref(), &state.rules, &pc);
        self.set_state(state);
        // The utun exists once the settings are applied; one that was open
        // before belongs to an earlier session of this process.
        let before = utuns();
        self.provider.set_network_settings(&config)?;
        let after = utuns();
        let utun = session_utun(&before, &after).ok_or("utun file descriptor not found")?;
        for u in after.iter().filter(|u| *u != utun) {
            let line = format!("{u} was already open; using {utun}");
            logs::tunnel().log(Level::Warn, &line, "");
            logs::append(Level::Warn, &line);
        }
        let base_dir = pc
            .app_group
            .as_deref()
            .and_then(store::app_group_dir)
            .or_else(|| store::private_dir().map(Into::into));
        let core = Sbr::start(
            &config,
            StartOptions {
                base_dir,
                tun_fd: Some(utun.fd),
                ..StartOptions::default()
            },
        )?;
        self.swap_core(Some(core));
        self.start_path_monitor();
        self.schedule_refresh(None);
        self.start_heartbeat();
        logs::tunnel().info(&format!("tunnel up, {utun}"));
        Ok(())
    }

    pub fn stop(self: &Arc<Self>, reason: StopReason) {
        logs::tunnel().info(&format!("stopping (reason {})", reason.0));
        // An erase-only start: leave nothing behind in the wiped directory.
        if self.erasing.load(Ordering::SeqCst) {
            return;
        }
        self.stop_heartbeat();
        if let Some(path) = store::private_file(HEARTBEAT) {
            let _ = std::fs::remove_file(path);
        }
        // The system stopping us (rather than the user, sleep or an update)
        // reads as "plugin failed" in the app; keep the reason for next start.
        if !reason.is_expected() {
            let mb = self.core().map_or(0, |c| c.stats().memory_footprint) as f64 / MB;
            record_end(&format!(
                "stopped by the system: {} (reason {}) with {mb:.1} MB in use",
                reason.describe(),
                reason.0
            ));
        }
        *self.path_monitor.lock().unwrap_or_else(|e| e.into_inner()) = None;
        #[cfg(target_os = "macos")]
        crate::filter::set_tunnel_networks(Vec::new());
        self.set_state(State::default());
        self.schedule_refresh(None);
        drop(self.swap_core(None));
    }

    /// Run `config` on the core: validated first, a no-op when unchanged, and
    /// new interface settings applied when its tun inbound asks for them.
    fn run(&self, config: &str, log_level: Option<&str>, rules: &[PersonalRule]) -> Result<(), String> {
        let core = self.core().ok_or("sbr is not running")?;
        let config = prepared(config, log_level, rules, &self.provider.config());
        if core.apply(&config)? == Applied::NeedsNetworkSettings {
            self.provider.set_network_settings(&config)?;
            core.reload(&config)?;
        }
        Ok(())
    }

    /// Delete everything the tunnel keeps on disk: the cache file,
    /// rule-sets, the downloaded profile and the session logs. The app filter
    /// erases its own record. The app stops the tunnel next.
    fn erase(&self) {
        self.stop_heartbeat();
        logs::close_file();
        let Some(dir) = store::private_dir() else { return };
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for e in entries.flatten() {
            if e.file_name().to_str() == Some(store::FILTER_DIR) {
                continue;
            }
            let p = e.path();
            let _ = if p.is_dir() {
                std::fs::remove_dir_all(&p)
            } else {
                std::fs::remove_file(&p)
            };
        }
    }

    /// The device is going to sleep: scheduled probing and the heartbeat
    /// stop until it wakes, so the extension arms no timers of its own.
    pub fn sleep(&self) {
        logs::tunnel().debug("sleep");
        let mut power = self.power.lock().unwrap_or_else(|e| e.into_inner());
        *power = (power.0 + 1, Some(SystemTime::now()));
        if let Some(c) = self.core() {
            c.sleep();
        }
        self.beat_asleep(true);
    }

    /// How many times the device has gone to sleep: what a wake, which runs
    /// later on a thread of its own, is checked against.
    pub fn sleeps(&self) -> u64 {
        self.power.lock().unwrap_or_else(|e| e.into_inner()).0
    }

    /// Back from sleep. Nothing is re-probed: doing so at every wake (each
    /// notification, each unlock) kept a phone's radio busy with handshakes
    /// and data probes. After a long sleep, pooled connections and UDP
    /// sessions are dropped, since their NAT mappings have likely lapsed. A
    /// different network arrives from the path monitor, which resets and
    /// re-probes as before.
    ///
    /// `sleeps` is [`Self::sleeps`] when the system called wake: a sleep that
    /// came after it, before this thread ran, makes it stale.
    pub fn wake(self: &Arc<Self>, sleeps: u64) {
        {
            let mut power = self.power.lock().unwrap_or_else(|e| e.into_inner());
            if power.0 != sleeps {
                logs::tunnel().debug("wake overtaken by a sleep: ignored");
                return;
            }
            let slept = power.1.take().and_then(|t| t.elapsed().ok());
            let long = slept.is_none_or(|d| d >= LONG_SLEEP);
            logs::tunnel().debug(&format!("wake after {:?}", slept.unwrap_or_default()));
            if let Some(c) = self.core() {
                c.wake(long);
            }
            self.beat_asleep(false);
        }
        // The refresh wait may have been suspended along with the extension.
        self.schedule_refresh(None);
    }

    fn start_path_monitor(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let monitor = PathMonitor::start(move |path| {
            let Some(t) = weak.upgrade() else { return };
            let mut seen = t.last_path.lock().unwrap_or_else(|e| e.into_inner());
            let signature = path_signature(&path, seen.as_deref());
            let last = seen.replace(signature.clone());
            drop(seen);
            // With includeAllNetworks the extension's own sockets are not
            // reliably exempt from its tunnel, so pin them to the physical
            // path, as desktop auto_route does.
            if path.satisfied && t.provider.config().include_all_networks {
                sbr_apple::api::set_default_interface(path.interfaces.first().map(String::as_str));
                if last.is_none()
                    && let Some(c) = t.core()
                {
                    c.network_changed();
                }
            }
            // The first report, or no change.
            let Some(last) = last.filter(|l| *l != signature) else {
                return;
            };
            logs::tunnel().info(&format!("network changed: {last} -> {signature}"));
            if path.satisfied
                && let Some(c) = t.core()
            {
                c.network_migrate();
            }
        });
        *self.path_monitor.lock().unwrap_or_else(|e| e.into_inner()) = Some(monitor);
    }
}

fn stored_secret(stored: &StoredProfile) -> Result<ProfileSecret, String> {
    Keychain {
        access_group: &stored.access_group,
    }
    .value(&stored.account())?
    .ok_or_else(|| "the profile is not in the Keychain".to_owned())
}

/// The config the provider configuration points at.
fn load_configuration(pc: &ProviderConfig) -> Result<String, String> {
    if let Some(stored) = &pc.stored {
        return stored_secret(stored)?
            .config
            .ok_or_else(|| "the profile has not been downloaded".to_owned());
    }
    if let Some(inline) = &pc.config {
        return Ok(inline.clone());
    }
    if let Some(group) = &pc.app_group {
        return store::load_app_group_config(group);
    }
    Err(r#"no config: set providerConfiguration["stored"], ["config"] or ["appGroup"]"#.into())
}

/// What the app saved in the provider configuration.
fn saved_state(pc: &ProviderConfig) -> State {
    let remote = match &pc.stored {
        Some(stored) => stored_secret(stored).ok().and_then(|s| s.url).map(|url| RemoteProfile {
            url,
            refresh_minutes: stored.refresh_minutes,
            updated: stored.updated,
        }),
        None => pc.remote.clone(),
    };
    State {
        remote,
        log_level: pc.log_level.clone(),
        rules: pc.rules.clone(),
    }
}

/// The config as the tunnel runs it: overrides applied, then the personal
/// rules. A rule naming an outbound the profile lacks is skipped; rules that
/// make the config invalid are dropped as a whole, with a warning.
fn prepared(config: &str, log_level: Option<&str>, rules: &[PersonalRule], pc: &ProviderConfig) -> String {
    let base = rules::with_overrides(
        config,
        rules::Overrides {
            level: log_level,
            stack: pc.tun_stack.as_deref(),
            ipv6: pc.ipv6,
        },
    );
    let (with_rules, skipped) = rules::apply(rules, &base);
    for r in skipped {
        logs::append(
            Level::Warn,
            &format!(
                "personal rule for {} skipped: no outbound {}",
                r.domains.join(" "),
                r.outbound
            ),
        );
    }
    if with_rules == base {
        return base;
    }
    if let Some(problem) = sbr_apple::api::check(&with_rules) {
        logs::tunnel().log(Level::Error, "personal rules rejected: ", &problem);
        logs::append(Level::Warn, "personal rules are invalid; running without them");
        return base;
    }
    with_rules
}

/// What tells one network from another: the physical interfaces and their
/// IPv4 gateways, since moving from one Wi-Fi to another keeps `en0`. A
/// report without gateways on the same interfaces as `last`, as while DHCP
/// is still answering, keeps the gateways `last` had, so it does not read as
/// a change and then another.
fn path_signature(path: &crate::watch::Path, last: Option<&str>) -> String {
    if !path.satisfied {
        return "unsatisfied".to_owned();
    }
    let interfaces = path.interfaces.join(",");
    let gateways = if path.gateways.is_empty() {
        last.and_then(|l| l.strip_prefix(&format!("{interfaces} via ")))
            .unwrap_or_default()
            .to_owned()
    } else {
        path.gateways.join(",")
    };
    format!("{interfaces} via {gateways}")
}

/// A sleep after which NAT mappings have likely lapsed: past typical UDP
/// timeouts and the shortest carrier TCP ones.
const LONG_SLEEP: Duration = Duration::from_secs(120);
