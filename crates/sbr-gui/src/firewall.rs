//! The app filter: sbr's content filter, `SbrFilterProvider`, which runs in
//! the Developer ID build's system extension beside the tunnel. Whether it
//! runs is NetworkExtension's filter configuration (`NEFilterManager`),
//! separate from the VPN's, so it filters whether or not the tunnel is up.
//! What it saw, and its rules, are asked for over XPC on the extension's
//! Mach service, once a second while the apps page or the menu shows them.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::channel::oneshot;
use futures::future::{Either, select};
use koan_kit::app::*;
use objc2::runtime::AnyObject;
use objc2_foundation::{NSBundle, NSDictionary, NSNumber, NSString};
use objc2_network_extension::{NEFilterManager, NEFilterProviderConfiguration};
use sbr_filter::proto::{AppEntry, ERASE_ON_START, FirewallRequest, FirewallResponse, FirewallSnapshot};
use sbr_filter::xpc;

use crate::ne::completed;

const POLL: Duration = Duration::from_secs(1);
/// The most apps the menu lists.
const MENU: usize = 8;
/// An answer later than this is no answer: the extension is not running.
const PATIENCE: Duration = Duration::from_secs(3);
/// How long erasing waits for a filter it started to answer.
const STARTING: Duration = Duration::from_secs(10);

/// Who is looking at the filter's figures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Watcher {
    Page,
    Menu,
}

pub struct Firewall {
    /// Whether the filter is on, once the configuration has been read.
    pub enabled: Option<bool>,
    pub error: Option<String>,
    /// A change is being saved.
    pub busy: bool,
    /// The filter's last answer.
    pub snapshot: Option<FirewallSnapshot>,
    /// Why the last poll had no answer.
    pub unreachable: Option<String>,
    /// The menu's apps in the order they had when it opened, so a line
    /// does not change app under the pointer.
    menu_order: Option<Vec<String>>,
    /// The extension's XPC client, or why there is none.
    client: Result<Arc<xpc::Client>, String>,
    demo: bool,
    watchers: BTreeSet<Watcher>,
    poll: Option<Task<()>>,
}

/// Whether this build can filter: only its system extension hosts the
/// filter provider.
pub fn supported() -> bool {
    crate::install::system_extension() || demo()
}

fn demo() -> bool {
    std::env::var_os("SBR_GUI_DEMO").is_some()
}

/// The extension's XPC service, which answers only sbr's app and `sbrctl`;
/// the app in turn talks only to sbr's extension, signed by the same team.
fn client() -> Result<xpc::Client, String> {
    sbr_control::xpc::client(&NSBundle::mainBundle())
}

impl Firewall {
    pub fn new(cx: &mut Context<Self>) -> Self {
        let demo = demo();
        let mut firewall = Firewall {
            enabled: demo.then_some(true),
            error: None,
            busy: false,
            snapshot: None,
            unreachable: None,
            menu_order: None,
            client: Err("this build has no app filter".into()),
            demo,
            watchers: BTreeSet::new(),
            poll: None,
        };
        if supported() && !demo {
            firewall.client = client().map(Arc::new);
            if let Err(e) = &firewall.client {
                firewall.unreachable = Some(e.clone());
            }
            firewall.reload(cx);
        }
        firewall
    }

    /// Reads the filter configuration again.
    pub fn reload(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            let manager = unsafe { NEFilterManager::sharedManager() };
            let loaded = completed(|b| unsafe { manager.loadFromPreferencesWithCompletionHandler(b) }).await;
            let enabled = unsafe { manager.isEnabled() };
            let _ = this.update(cx, |f, cx| {
                match loaded {
                    Ok(()) => f.enabled = Some(enabled),
                    Err(e) => f.error = Some(e),
                }
                f.repoll(cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// Turns the filter on or off. Turning it on the first time asks the
    /// user to allow sbr to filter network content.
    pub fn set_enabled(&mut self, on: bool, cx: &mut Context<Self>) {
        self.enable(on, cx).detach();
    }

    /// `set_enabled`, for an App Intent to wait on: whether it went through.
    pub fn enable(&mut self, on: bool, cx: &mut Context<Self>) -> Task<Result<(), String>> {
        if self.busy {
            return Task::ready(Err("the app filter is being changed".into()));
        }
        if !supported() || self.demo {
            return Task::ready(Err("this build has no app filter".into()));
        }
        self.busy = true;
        self.error = None;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = save(on).await;
            let _ = this.update(cx, |f, cx| {
                f.busy = false;
                match &result {
                    Ok(()) => f.enabled = Some(on),
                    Err(e) => f.error = Some(e.clone()),
                }
                if !on {
                    f.snapshot = None;
                }
                f.repoll(cx);
                cx.notify();
            });
            result
        })
    }

    /// The extension's XPC client, for App Intents to run `sbr-control`'s
    /// commands with, or why there is none.
    pub fn client(&self) -> Result<Arc<xpc::Client>, String> {
        self.client.clone()
    }

    /// Asks the filter for its state again, after something other than
    /// this model changed it.
    pub fn refresh(&mut self, cx: &mut Context<Self>) {
        if self.enabled == Some(true) {
            self.change(FirewallRequest::Snapshot {}, cx);
        }
    }

    /// Part of erasing everything: the filter forgets its rules and totals
    /// and deletes what it keeps, then its configuration is removed. A
    /// filter that is off is started for that alone, told to erase as it
    /// starts, so the app firewall has nothing to block while it runs.
    pub fn erase(&mut self, cx: &mut Context<Self>) {
        self.snapshot = None;
        self.menu_order = None;
        self.unreachable = None;
        self.error = None;
        cx.notify();
        if self.demo {
            crate::demo::firewall(&FirewallRequest::Erase {});
            return;
        }
        if !supported() {
            return;
        }
        self.busy = true;
        cx.spawn(async move |this, cx| {
            let result = erase(&this, cx).await;
            let _ = this.update(cx, |f, cx| {
                f.busy = false;
                f.snapshot = None;
                match result {
                    Ok(()) => f.enabled = Some(false),
                    Err(e) => f.error = Some(e),
                }
                f.repoll(cx);
                cx.notify();
            });
        })
        .detach();
    }

    pub fn dismiss_error(&mut self, cx: &mut Context<Self>) {
        self.error = None;
        cx.notify();
    }

    /// Polls while anything watches and the filter is on.
    pub fn watch(&mut self, who: Watcher, on: bool, cx: &mut Context<Self>) {
        let changed = if on {
            self.watchers.insert(who)
        } else {
            self.watchers.remove(&who)
        };
        if who == Watcher::Menu {
            self.menu_order = None;
            self.pin_menu();
        }
        if changed {
            self.repoll(cx);
        }
    }

    fn pin_menu(&mut self) {
        if self.watchers.contains(&Watcher::Menu) && self.menu_order.is_none() && self.snapshot.is_some() {
            self.menu_order = Some(self.top(MENU).into_iter().map(|a| a.key.clone()).collect());
        }
    }

    fn repoll(&mut self, cx: &mut Context<Self>) {
        let wanted = !self.watchers.is_empty() && self.enabled == Some(true);
        if !wanted {
            self.poll = None;
            return;
        }
        if self.poll.is_some() {
            return;
        }
        self.poll = Some(cx.spawn(async move |this, cx| {
            loop {
                let Ok(ask) = this.update(cx, |f, cx| f.ask(FirewallRequest::Snapshot {}, cx)) else {
                    return;
                };
                let answer = ask.await;
                let alive = this.update(cx, |f, cx| {
                    f.take(answer);
                    cx.notify();
                });
                if alive.is_err() {
                    return;
                }
                cx.background_executor().timer(POLL).await;
            }
        }));
    }

    /// Sends a request; the answer, or why there is none.
    fn ask(&self, request: FirewallRequest, cx: &mut Context<Self>) -> Task<Result<FirewallResponse, String>> {
        if self.demo {
            let snapshot = crate::demo::firewall(&request);
            return Task::ready(Ok(FirewallResponse {
                snapshot: Some(snapshot),
                ..FirewallResponse::default()
            }));
        }
        let client = match self.client.clone() {
            Ok(c) => c,
            Err(e) => return Task::ready(Err(e)),
        };
        let body = match serde_json::to_vec(&request) {
            Ok(b) => b,
            Err(e) => return Task::ready(Err(e.to_string())),
        };
        let timer = cx.background_executor().timer(PATIENCE);
        cx.background_spawn(async move {
            let (tx, rx) = oneshot::channel();
            client.request(&body, move |r| {
                let _ = tx.send(r);
            });
            match select(rx, timer).await {
                Either::Left((Ok(Ok(reply)), _)) => {
                    serde_json::from_slice::<FirewallResponse>(&reply).map_err(|e| e.to_string())
                }
                Either::Left((Ok(Err(e)), _)) => Err(e),
                Either::Left((Err(_), _)) => Err("the app filter went away".into()),
                Either::Right(_) => Err("the app filter is not answering".into()),
            }
        })
    }

    fn take(&mut self, answer: Result<FirewallResponse, String>) {
        match answer {
            Ok(r) => {
                self.unreachable = r.error;
                if let Some(s) = r.snapshot {
                    self.snapshot = Some(s);
                }
            }
            Err(e) => self.unreachable = Some(e),
        }
        self.pin_menu();
    }

    fn change(&mut self, request: FirewallRequest, cx: &mut Context<Self>) {
        let ask = self.ask(request, cx);
        cx.spawn(async move |this, cx| {
            let answer = ask.await;
            let _ = this.update(cx, |f, cx| {
                if let Err(e) = &answer {
                    f.error = Some(e.clone());
                }
                f.take(answer);
                cx.notify();
            });
        })
        .detach();
    }

    /// Ticks or unticks an app. One that would get the same without a rule
    /// of its own goes back to following the apps it runs under.
    pub fn toggle(&mut self, key: &str, cx: &mut Context<Self>) {
        let Some(snapshot) = &self.snapshot else { return };
        let Some(app) = snapshot.apps.iter().find(|a| a.key == key) else {
            return;
        };
        if app.essential {
            return;
        }
        let allowed = !app.allowed;
        let rule = (allowed != app.inherited).then_some(allowed);
        self.change(
            FirewallRequest::SetAllowed {
                app: key.to_owned(),
                allowed: rule,
                for_secs: None,
            },
            cx,
        );
    }

    pub fn set_trip(&mut self, on: bool, cx: &mut Context<Self>) {
        self.change(FirewallRequest::SetTrip { on }, cx);
    }

    pub fn set_services(&mut self, on: bool, cx: &mut Context<Self>) {
        self.change(FirewallRequest::SetServices { on }, cx);
    }

    pub fn reset_session(&mut self, cx: &mut Context<Self>) {
        self.change(FirewallRequest::ResetSession {}, cx);
    }

    /// The apps the menu lists: in the order they had when it opened, while
    /// it is open.
    pub fn menu_apps(&self) -> Vec<&AppEntry> {
        let Some(s) = &self.snapshot else { return Vec::new() };
        match &self.menu_order {
            Some(order) => order
                .iter()
                .filter_map(|k| s.apps.iter().find(|a| &a.key == k))
                .collect(),
            None => self.top(MENU),
        }
    }

    /// Those moving data now, then the rest of today's busiest, at most `n`.
    fn top(&self, n: usize) -> Vec<&AppEntry> {
        let Some(s) = &self.snapshot else { return Vec::new() };
        let mut apps: Vec<&AppEntry> = s
            .apps
            .iter()
            .filter(|a| a.totals.today.total() > 0 || a.open > 0)
            .collect();
        apps.sort_by(|a, b| {
            let rate = |e: &AppEntry| e.rate.up + e.rate.down;
            rate(b)
                .total_cmp(&rate(a))
                .then(b.totals.today.total().cmp(&a.totals.today.total()))
        });
        apps.truncate(n);
        apps
    }
}

async fn erase(this: &WeakEntity<Firewall>, cx: &mut AsyncApp) -> Result<(), String> {
    let manager = unsafe { NEFilterManager::sharedManager() };
    completed(|b| unsafe { manager.loadFromPreferencesWithCompletionHandler(b) }).await?;
    let Some(config) = (unsafe { manager.providerConfiguration() }) else {
        return Ok(());
    };
    if !unsafe { manager.isEnabled() } {
        let asked = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        let asked = NSNumber::new_i64(asked);
        let asked: &AnyObject = &asked;
        let marker = NSDictionary::from_slices(&[&*NSString::from_str(ERASE_ON_START)], &[asked]);
        unsafe {
            config.setVendorConfiguration(Some(&marker));
            manager.setProviderConfiguration(Some(&config));
            manager.setEnabled(true);
        }
        completed(|b| unsafe { manager.saveToPreferencesWithCompletionHandler(b) }).await?;
    }
    // A filter just started takes a moment to answer.
    let deadline = Instant::now() + STARTING;
    let answered = loop {
        let ask = this
            .update(cx, |f, cx| f.ask(FirewallRequest::Erase {}, cx))
            .map_err(|_| "the app closed while erasing".to_owned())?;
        match ask.await {
            Ok(r) if r.error.is_none() => break true,
            _ if Instant::now() >= deadline => break false,
            _ => cx.background_executor().timer(POLL).await,
        }
    };
    // Removing it stops it, and a filter whose configuration is removed
    // deletes its record as it stops.
    completed(|b| unsafe { manager.removeFromPreferencesWithCompletionHandler(b) }).await?;
    if answered {
        Ok(())
    } else {
        Err("the app filter did not answer, so its rules and totals may not be erased".into())
    }
}

async fn save(on: bool) -> Result<(), String> {
    let bundle = crate::ne::tunnel_bundle_id().ok_or("this build names no system extension")?;
    if on {
        // The extension that hosts the filter may be an older version, or
        // not yet allowed.
        crate::install::sysext::activate(&bundle).await?;
    }
    let manager = unsafe { NEFilterManager::sharedManager() };
    completed(|b| unsafe { manager.loadFromPreferencesWithCompletionHandler(b) }).await?;
    let config = unsafe { manager.providerConfiguration() }.unwrap_or_else(|| {
        let config = unsafe { NEFilterProviderConfiguration::new() };
        unsafe {
            config.setFilterSockets(true);
            config.setFilterPackets(false);
            config.setFilterDataProviderBundleIdentifier(Some(&NSString::from_str(&bundle)));
        }
        config
    });
    unsafe {
        // An erase cut short leaves its marker, which would erase again at
        // every start.
        config.setVendorConfiguration(None);
        manager.setProviderConfiguration(Some(&config));
        manager.setLocalizedDescription(Some(&NSString::from_str("sbr")));
        manager.setEnabled(on);
    }
    completed(|b| unsafe { manager.saveToPreferencesWithCompletionHandler(b) }).await
}
