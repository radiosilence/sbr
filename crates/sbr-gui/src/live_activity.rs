//! The Live Activity on the lock screen and in the Dynamic Island while the
//! tunnel is up: the profile, where traffic leaves and enters, the public
//! address and how long it has been connected.
//!
//! ActivityKit is Swift only, so this hands a [`Report`] to the Swift class
//! `SbrLiveActivity` (`apple/App/LiveActivity`), found by name at run time:
//! a build without it, such as a development run, shows nothing.
//!
//! Only the running app can start or update an activity, so it shows what
//! the app last saw. A tunnel stopped while the app is suspended (from
//! Control Center, say) leaves it standing until the app next runs, which
//! ends it; one brought up without the app gets its activity when the app is
//! next opened.

use std::cell::RefCell;
use std::rc::Rc;

use koan_kit::app::*;
use objc2::msg_send;
use objc2::runtime::AnyClass;
use objc2_foundation::NSString;

use crate::Models;
use crate::live::{Report, route};
use crate::ne::Status;
use crate::swift::Uuid;

/// What a report was worked out from, so the active profile's config is
/// parsed again only when something that changes the route changed, not on
/// every poll.
#[derive(Clone, PartialEq)]
struct Key {
    state: &'static str,
    profile: Option<Uuid>,
    name: Option<String>,
    /// Which config text the profile holds: a new download or edit replaces
    /// the string, so its address and length change, without hashing the
    /// whole of it on every poll.
    config: Option<(usize, usize)>,
    /// Every running group's resolved member: any of them can be on the
    /// route, the entry's as well as the exit's.
    now: Vec<(String, String)>,
    since: Option<i64>,
}

#[derive(Default)]
struct Shown {
    key: Option<Key>,
    report: Option<Report>,
    /// Whether an activity may be standing, as far as this run knows: true
    /// at launch, so one left by an earlier run is ended if the tunnel is
    /// down.
    up: bool,
    /// When the tunnel came up, kept while it reasserts, when
    /// NetworkExtension reports no connected date.
    since: Option<f64>,
}

pub fn install(models: &Models, cx: &mut App) {
    if AnyClass::get(c"SbrLiveActivity").is_none() {
        return;
    }
    let shown = Rc::new(RefCell::new(Shown {
        up: true,
        ..Shown::default()
    }));
    let (tunnel, profiles) = (models.tunnel.clone(), models.profiles.clone());
    let refresh = {
        let (tunnel, profiles) = (tunnel.clone(), profiles.clone());
        move |cx: &mut App| refresh(&tunnel, &profiles, &shown, cx)
    };
    let again = refresh.clone();
    cx.observe(&tunnel, move |_, cx| refresh(cx)).detach();
    cx.observe(&profiles, move |_, cx| again(cx)).detach();
}

fn refresh(
    tunnel: &Entity<crate::tunnel::Tunnel>,
    profiles: &Entity<crate::profiles::Profiles>,
    shown: &RefCell<Shown>,
    cx: &mut App,
) {
    let t = tunnel.read(cx);
    let state = match t.status {
        Status::On => "on",
        Status::Reasserting => "reconnecting",
        // On its way up: nothing to show yet, and nothing to take down.
        Status::Connecting => return,
        // Not loaded yet, at launch: nothing is known either way.
        Status::Invalid if t.manager().is_none() => return,
        Status::Off | Status::Disconnecting | Status::Invalid => {
            let mut shown = shown.borrow_mut();
            if std::mem::take(&mut shown.up) {
                *shown = Shown::default();
                end();
            }
            return;
        }
    };
    let p = profiles.read(cx);
    let mut shown = shown.borrow_mut();
    let since = match t.manager().and_then(|m| m.connected_since()) {
        Some(s) => Some(s),
        None if t.status == Status::Reasserting => shown.since,
        None => None,
    };
    shown.since = since;
    let key = Key {
        state,
        profile: p.active_id,
        name: p.active().map(|p| p.name.clone()),
        config: p.active_text.as_ref().map(|t| (t.as_ptr() as usize, t.len())),
        now: t.groups.iter().map(|g| (g.tag.clone(), g.now.clone())).collect(),
        since: since.map(|s| s as i64),
    };
    if shown.key.as_ref() == Some(&key) {
        return;
    }
    let Some(r) = route(p.active_text.as_deref(), &t.groups) else {
        return;
    };
    let report = Report {
        state,
        profile: p.active().map(|p| p.name.clone()).unwrap_or_default(),
        exit: r.exit,
        entry: r.entry,
        entry_tag: r.entry_tag,
        since,
    };
    shown.key = Some(key);
    if shown.report.as_ref() == Some(&report) {
        return;
    }
    let Ok(json) = serde_json::to_string(&report) else {
        return;
    };
    shown.report = Some(report);
    shown.up = true;
    show(&json);
}

fn show(json: &str) {
    let Some(class) = AnyClass::get(c"SbrLiveActivity") else {
        return;
    };
    let json = NSString::from_str(json);
    unsafe {
        let _: () = msg_send![class, show: &*json];
    }
}

fn end() {
    let Some(class) = AnyClass::get(c"SbrLiveActivity") else {
        return;
    };
    unsafe {
        let _: () = msg_send![class, end];
    }
}
