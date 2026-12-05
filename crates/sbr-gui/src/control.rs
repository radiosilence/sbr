//! The Mac app's App Intents come in here: `sbr_gui_control` takes one of
//! `sbr-control`'s commands as JSON and answers with its outcome, as
//! `sbrctl` would print it. The commands the extension answers run through
//! `sbr_control::run`, as they do for `sbrctl`; the rest work on the app's
//! models, as the menu and the window do, so what they show stays current.
//!
//! An intent can arrive before the app has finished starting: commands wait
//! in a channel until `install` takes them.

use std::ffi::{CStr, CString, c_char, c_void};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use futures::StreamExt as _;
use futures::channel::mpsc;
use koan_kit::app::*;
use sbr_control::{
    Command, FilterChange, OutboundGroup, Outbounds, Outcome, Profile, Profiles, Status as Overview, TunnelState, reply,
};

use crate::Models;
use crate::ne::Status;
use crate::proto::Request;

/// How long `SetTunnel` waits for the tunnel to come up or go down.
const SETTLING: Duration = Duration::from_secs(20);

/// Called once with the reply's JSON, on any thread; `context` is the
/// caller's.
pub type Done = extern "C" fn(context: *mut c_void, reply: *const c_char);

struct Job {
    command: Result<Command, String>,
    context: usize,
    done: Done,
}

impl Job {
    fn answer(self, result: Result<Outcome, String>) {
        let text = CString::new(reply(result)).unwrap_or_default();
        (self.done)(self.context as *mut c_void, text.as_ptr());
    }
}

type Jobs = (mpsc::UnboundedSender<Job>, Mutex<Option<mpsc::UnboundedReceiver<Job>>>);

fn jobs() -> &'static Jobs {
    static JOBS: OnceLock<Jobs> = OnceLock::new();
    JOBS.get_or_init(|| {
        let (tx, rx) = mpsc::unbounded();
        (tx, Mutex::new(Some(rx)))
    })
}

/// Runs `request`, a `sbr_control::Command` as JSON, and calls `done` with
/// `{"ok": outcome}` or `{"error": why}`.
///
/// # Safety
/// `request` is a NUL-terminated string valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sbr_gui_control(request: *const c_char, context: *mut c_void, done: Done) {
    let command = if request.is_null() {
        Err("no request".to_owned())
    } else {
        // SAFETY: as the caller promises.
        let text = unsafe { CStr::from_ptr(request) }.to_string_lossy();
        serde_json::from_str::<Command>(&text).map_err(|e| e.to_string())
    };
    let job = Job {
        command,
        context: context as usize,
        done,
    };
    if let Err(e) = jobs().0.unbounded_send(job) {
        e.into_inner().answer(Err("sbr is quitting".into()));
    }
}

/// Answers the commands, those that came before it included.
pub fn install(models: &Models, cx: &mut App) {
    let Some(mut rx) = jobs().1.lock().unwrap_or_else(|e| e.into_inner()).take() else {
        return;
    };
    let models = models.clone();
    cx.spawn(async move |cx| {
        while let Some(job) = rx.next().await {
            let models = models.clone();
            cx.spawn(async move |cx| {
                let result = match job.command.clone() {
                    Ok(command) => handle(command, &models, cx).await,
                    Err(e) => Err(e),
                };
                job.answer(result);
            })
            .detach();
        }
    })
    .detach();
}

async fn handle(command: Command, models: &Models, cx: &mut AsyncApp) -> Result<Outcome, String> {
    match command {
        Command::SetFilter { on } => {
            let task = models.firewall.update(cx, |f, cx| f.enable(on, cx));
            task.await?;
            Ok(Outcome::Filter(FilterChange { on }))
        }
        Command::SetTunnel { on } => set_tunnel(on, models, cx).await,
        Command::Tunnel {} => Ok(Outcome::Tunnel(tunnel_state(models, cx))),
        Command::UpdateExtension {} => {
            if !crate::install::system_extension() {
                return Err("this build has no system extension".into());
            }
            let update = models.vpn.update(cx, |v, cx| v.update_extension(true, cx));
            // Approval and a restart still to come are states, not failures.
            let result = update.await;
            let state = crate::install::sysext::state();
            match result {
                Err(e) if state.pending.is_none() => Err(e),
                _ => Ok(Outcome::Extension(state)),
            }
        }
        Command::Profiles {} => Ok(Outcome::Profiles(profiles(models, cx))),
        Command::SelectProfile { profile } => {
            let id = models.profiles.read_with(cx, |p, _| {
                p.profiles
                    .iter()
                    .find(|q| q.id.to_string().eq_ignore_ascii_case(&profile))
                    .or_else(|| p.profiles.iter().find(|q| q.name.eq_ignore_ascii_case(&profile)))
                    .map(|q| q.id)
            });
            let id = id.ok_or_else(|| format!("no profile named {profile}"))?;
            models.profiles.update(cx, |p, cx| {
                p.problem = None;
                p.activate(id, cx);
            });
            if let Some(problem) = models.profiles.read_with(cx, |p, _| p.problem.clone()) {
                return Err(problem);
            }
            Ok(Outcome::Profiles(profiles(models, cx)))
        }
        Command::Outbounds {} => Ok(Outcome::Outbounds(outbounds(models, cx).await?)),
        Command::SelectOutbound { group, outbound } => {
            let current = outbounds(models, cx).await?;
            let g = current
                .groups
                .iter()
                .find(|g| g.tag == group)
                .ok_or_else(|| format!("no selector group named {group}"))?;
            if !g.outbounds.contains(&outbound) {
                return Err(format!("{group} has no outbound named {outbound}"));
            }
            let manager = connected(models, cx)?;
            let response = manager
                .send(&Request::Select {
                    group,
                    member: outbound,
                })
                .await?;
            let groups = response.groups.unwrap_or_default();
            models.tunnel.update(cx, |t, cx| {
                t.groups = groups.clone();
                cx.notify();
            });
            Ok(Outcome::Outbounds(selectable(&groups)))
        }
        command => {
            let status = matches!(command, Command::Status { .. });
            let (client, enabled) = models.firewall.read_with(cx, |f, _| (f.client(), f.enabled));
            // The status needs no answer from an extension that has none to
            // give: the tunnel's half is the app's own.
            let without_filter = match (&client, enabled) {
                (Err(e), _) => Some(Overview::unreachable(e.clone())),
                (Ok(_), Some(false)) => Some(Overview::filter_off()),
                _ => None,
            };
            if status && let Some(mut s) = without_filter {
                s.tunnel = Some(tunnel_state(models, cx));
                s.system_extension = extension_state(cx).await;
                return Ok(Outcome::Status(s));
            }
            let client = client?;
            let changes = !status && !matches!(command, Command::Logs { .. });
            let result = cx
                .background_spawn(async move { sbr_control::run(&*client, command) })
                .await;
            if changes {
                models.firewall.update(cx, |f, cx| f.refresh(cx));
            }
            match result {
                Ok(Outcome::Status(mut s)) if status => {
                    s.tunnel = Some(tunnel_state(models, cx));
                    s.system_extension = extension_state(cx).await;
                    Ok(Outcome::Status(s))
                }
                other => other,
            }
        }
    }
}

fn tunnel_state(models: &Models, cx: &mut AsyncApp) -> TunnelState {
    let status = models.tunnel.read_with(cx, |t, _| t.status);
    let profile = models.profiles.read_with(cx, |p, _| p.active().map(|a| a.name.clone()));
    TunnelState {
        status: match status {
            Status::Invalid => "invalid",
            Status::Off => "off",
            Status::Connecting => "connecting",
            Status::On => "on",
            Status::Reasserting => "reconnecting",
            Status::Disconnecting => "disconnecting",
        }
        .into(),
        profile,
    }
}

/// The system extension's versions, asking macOS for the one enabled; none
/// in a build without one. Runs on the main thread, as the app's tasks do;
/// macOS gets three seconds to answer, after which the last answer stands.
async fn extension_state(cx: &mut AsyncApp) -> Option<sbr_control::ExtensionState> {
    if !crate::install::system_extension() {
        return None;
    }
    if let Some(id) = crate::ne::tunnel_bundle_id() {
        let ask = std::pin::pin!(crate::install::sysext::installed(&id));
        let timer = cx.background_executor().timer(Duration::from_secs(3));
        let _ = futures::future::select(ask, timer).await;
    }
    Some(crate::install::sysext::state())
}

/// Connects or disconnects as the menu does, then waits for the tunnel to
/// get there, or to fail. On the Mac a connect goes through the VPN
/// configuration (`install::Vpn`), which reports its failures, and a system
/// extension still to be allowed, as its own.
async fn set_tunnel(on: bool, models: &Models, cx: &mut AsyncApp) -> Result<Outcome, String> {
    models.vpn.update(cx, |v, cx| v.dismiss_error(cx));
    models.tunnel.update(cx, |t, cx| {
        t.error = None;
        t.set_on(on, cx);
    });
    let started = Instant::now();
    loop {
        let (status, error) = models.tunnel.read_with(cx, |t, _| (t.status, t.error.clone()));
        let (vpn_error, approval) = models.vpn.read_with(cx, |v, _| (v.error.clone(), v.needs_approval));
        if let Some(e) = error.or(vpn_error) {
            return Err(e);
        }
        if on && approval {
            return Err(crate::install::sysext::APPROVAL_NEEDED.into());
        }
        if (on && status == Status::On) || (!on && matches!(status, Status::Off | Status::Invalid)) {
            return Ok(Outcome::Tunnel(tunnel_state(models, cx)));
        }
        if started.elapsed() > SETTLING {
            return Err(format!(
                "the tunnel is still {} after {}s",
                status.label(),
                SETTLING.as_secs()
            ));
        }
        cx.background_executor().timer(Duration::from_millis(250)).await;
    }
}

fn profiles(models: &Models, cx: &mut AsyncApp) -> Profiles {
    models.profiles.read_with(cx, |p, _| Profiles {
        profiles: p
            .profiles
            .iter()
            .map(|q| Profile {
                id: q.id.to_string(),
                name: q.name.clone(),
                active: p.active_id == Some(q.id),
                remote: q.remote_url.is_some(),
            })
            .collect(),
    })
}

fn connected(models: &Models, cx: &mut AsyncApp) -> Result<std::rc::Rc<crate::ne::Manager>, String> {
    let (status, manager) = models.tunnel.read_with(cx, |t, _| (t.status, t.manager()));
    match manager {
        Some(m) if status == Status::On => Ok(m),
        _ => Err("sbr is not connected".into()),
    }
}

async fn outbounds(models: &Models, cx: &mut AsyncApp) -> Result<Outbounds, String> {
    let manager = connected(models, cx)?;
    let groups = manager.send(&Request::Groups {}).await?.groups.unwrap_or_default();
    Ok(selectable(&groups))
}

fn selectable(groups: &[crate::proto::Group]) -> Outbounds {
    Outbounds {
        groups: groups
            .iter()
            .filter(|g| g.selectable())
            .map(|g| OutboundGroup {
                tag: g.tag.clone(),
                selected: g.selected.clone(),
                outbounds: g.members.iter().map(|m| m.tag.clone()).collect(),
            })
            .collect(),
    }
}
