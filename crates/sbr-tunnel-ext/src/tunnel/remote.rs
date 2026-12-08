//! The remote profile, refreshed by the tunnel itself on its interval:
//! downloaded through its own outbounds, validated, then hot-reloaded. A
//! profile that fails validation leaves the running config untouched. The
//! last good download is kept (in the Keychain beside a stored profile, else
//! in the extension's directory), survives restarts, and is what the
//! `profile` request returns for the app to store.

use std::sync::mpsc;
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};

use sbr_message::{Date, ProfileSnapshot, RemoteProfile};

use super::Tunnel;
use crate::logs::{self, Level};
use crate::provider::ProviderConfig;
use crate::store::{self, Keychain};

const SNAPSHOT: &str = "remote-profile.json";

impl Tunnel {
    /// Re-arm the refresh timer from the profile's `updated` time: one sleep,
    /// no polling. `retry_in` overrides it after a failed attempt.
    pub(super) fn schedule_refresh(self: &Arc<Self>, retry_in: Option<Duration>) {
        let generation = {
            let mut g = self.refresh.0.lock().unwrap_or_else(|e| e.into_inner());
            *g += 1;
            self.refresh.1.notify_all();
            *g
        };
        let Some(remote) = self.state().remote else {
            return;
        };
        let interval = Duration::from_secs(remote.refresh_minutes.max(5) as u64 * 60);
        let due = match retry_in {
            Some(d) => SystemTime::now() + d,
            None => remote.updated.map_or(SystemTime::UNIX_EPOCH, Date::to_system_time) + interval,
        };
        let weak = Arc::downgrade(self);
        std::thread::Builder::new()
            .name("sbr-refresh".into())
            .spawn(move || {
                if wait_until(&weak, generation, due)
                    && let Some(t) = weak.upgrade()
                {
                    t.refresh_remote();
                }
            })
            .ok();
    }

    fn refresh_remote(self: &Arc<Self>) {
        let (Some(core), Some(remote)) = (self.core(), self.state().remote) else {
            return;
        };
        let (tx, rx) = mpsc::channel();
        let fetched = core
            .fetch_profile(&remote.url, move |r| {
                let _ = tx.send(r);
            })
            .and_then(|()| rx.recv().unwrap_or_else(|_| Err("cancelled: sbr stopped".into())));
        drop(core);
        let text = match fetched {
            Ok(t) => t,
            Err(e) => {
                logs::tunnel().log(Level::Error, "profile refresh failed: ", &e);
                logs::append(Level::Warn, &format!("profile refresh failed: {e}"));
                self.schedule_refresh(Some(RETRY));
                return;
            }
        };
        let state = self.state();
        if let Err(e) = self.run(&text, state.log_level.as_deref(), &state.rules) {
            // The error can quote the profile; keep it out of the app's log view.
            logs::tunnel().log(Level::Error, "downloaded profile rejected: ", &e);
            logs::append(Level::Warn, "downloaded profile is invalid; keeping the running one");
            self.schedule_refresh(Some(RETRY));
            return;
        }
        let now = Date::now();
        self.save_snapshot(
            &self.provider.config(),
            &ProfileSnapshot {
                url: remote.url.clone(),
                text,
                updated: now,
            },
        );
        {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(r) = s.remote.as_mut().filter(|r| r.url == remote.url) {
                r.updated = Some(now);
            }
        }
        logs::tunnel().info("profile refreshed");
        logs::append(Level::Info, "profile refreshed");
        self.schedule_refresh(None);
    }

    /// `config` for `remote`, or the tunnel's own later download of it.
    pub(super) fn newest(
        &self,
        config: String,
        remote: Option<RemoteProfile>,
        pc: &ProviderConfig,
    ) -> (String, Option<RemoteProfile>) {
        let Some(mut remote) = remote else {
            return (config, None);
        };
        match self.load_snapshot(pc) {
            Some(snap) if snap.url == remote.url && remote.updated.is_none_or(|u| snap.updated > u) => {
                remote.updated = Some(snap.updated);
                (snap.text, Some(remote))
            }
            _ => (config, Some(remote)),
        }
    }

    pub(super) fn load_snapshot(&self, pc: &ProviderConfig) -> Option<ProfileSnapshot> {
        if let Some(stored) = &pc.stored {
            // A file left by a build that kept the download on disk.
            if let Some(path) = store::private_file(SNAPSHOT) {
                let _ = std::fs::remove_file(path);
            }
            return Keychain {
                access_group: &stored.access_group,
            }
            .value(ProfileSnapshot::ACCOUNT)
            .ok()
            .flatten();
        }
        let data = std::fs::read(store::private_file(SNAPSHOT)?).ok()?;
        serde_json::from_slice(&data).ok()
    }

    /// Holds server credentials: in the Keychain with a stored profile, so
    /// erasing the app's items removes it too; otherwise in the private
    /// directory, protected until first unlock and out of backups.
    fn save_snapshot(&self, pc: &ProviderConfig, snapshot: &ProfileSnapshot) {
        if let Some(stored) = &pc.stored {
            let _ = Keychain {
                access_group: &stored.access_group,
            }
            .set_value(ProfileSnapshot::ACCOUNT, snapshot);
            return;
        }
        if let (Some(path), Ok(data)) = (store::private_file(SNAPSHOT), serde_json::to_vec(snapshot)) {
            let _ = store::write_atomic(&path, &data);
        }
    }
}

/// After a failed refresh.
const RETRY: Duration = Duration::from_secs(5 * 60);

/// Wait until `due` (wall clock, so time asleep counts) unless the refresh
/// generation moves on first. True when the refresh should run.
fn wait_until(tunnel: &Weak<Tunnel>, generation: u64, due: SystemTime) -> bool {
    loop {
        let Some(t) = tunnel.upgrade() else { return false };
        let (lock, cv) = &t.refresh;
        let g = lock.lock().unwrap_or_else(|e| e.into_inner());
        if *g != generation {
            return false;
        }
        let Ok(left) = due.duration_since(SystemTime::now()) else {
            return true;
        };
        // Re-check the wall clock now and then, since the wait's own clock
        // stops while the device sleeps; rarely, as each check wakes the CPU.
        let (g, _) = cv
            .wait_timeout(g, left.min(Duration::from_secs(15 * 60)))
            .unwrap_or_else(|e| e.into_inner());
        if *g != generation {
            return false;
        }
    }
}
