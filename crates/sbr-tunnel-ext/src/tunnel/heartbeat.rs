//! The heartbeat and the previous session's report: iOS kills an extension
//! for memory or CPU without a report the extension can see, so the tunnel
//! leaves breadcrumbs for the next start to read.

use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime};

use super::Tunnel;
use crate::logs::{self, Level};
use crate::store;
use crate::watch::MemoryPressure;

pub(super) const MB: f64 = 1_048_576.0;

impl Tunnel {
    pub(super) fn beat_asleep(&self, asleep: bool) {
        if let Some((beat, _)) = self.heartbeat.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            beat.set(|s| s.asleep = asleep);
        }
    }

    /// Stops the heartbeat and waits for its thread, so no beat is written
    /// after the caller removes the file (which would read as an abnormal
    /// end at the next start).
    pub(super) fn stop_heartbeat(&self) {
        *self.memory_pressure.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let running = self.heartbeat.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some((beat, thread)) = running {
            beat.set(|s| s.stopped = true);
            let _ = thread.join();
        }
    }

    /// Records the extension's state for the next start to report: iOS
    /// kills an extension for memory or CPU without a report the extension
    /// can see. Sampled every second while traffic moves, with the interval's
    /// peak memory and CPU share saved every 5 s; idle, the samples spread
    /// out to one a minute, and while the device sleeps there are none, the
    /// state at sleep saved. A second-by-second timer all day kept a phone
    /// from idling.
    pub(super) fn start_heartbeat(self: &Arc<Self>) {
        self.stop_heartbeat();
        let beat = Arc::new(Beat::default());
        let weak = Arc::downgrade(self);
        let thread = {
            let beat = beat.clone();
            std::thread::Builder::new()
                .name("sbr-heartbeat".into())
                .spawn(move || run_heartbeat(&beat, &weak))
        };
        if let Ok(thread) = thread {
            *self.heartbeat.lock().unwrap_or_else(|e| e.into_inner()) = Some((beat, thread));
        }
        // The system warns before it kills a process for memory; record when.
        let weak = Arc::downgrade(self);
        let watch = MemoryPressure::watch(move |critical| {
            let level = if critical { "critical" } else { "warning" };
            let mb = weak
                .upgrade()
                .and_then(|t| t.core())
                .map_or(0, |c| c.stats().memory_footprint) as f64
                / MB;
            let line = format!("memory pressure {level} at {mb:.1} MB");
            logs::tunnel().log(Level::Warn, &line, "");
            logs::append(Level::Warn, &line);
            // A beat now: the heartbeat may be in an idle minute's wait. Not
            // once it has stopped: the file is gone for a reason then.
            if let Some(t) = weak.upgrade()
                && t.heartbeat.lock().unwrap_or_else(|e| e.into_inner()).is_some()
                && let Some(c) = t.core()
            {
                let s = c.stats();
                save_beat(&s, s.memory_footprint, &mut None, Instant::now());
            }
            save_recent();
        });
        *self.memory_pressure.lock().unwrap_or_else(|e| e.into_inner()) = Some(watch);
    }
}

const CRASH: &str = "crash.log";
pub(super) const HEARTBEAT: &str = "heartbeat";
const END: &str = "end";
const RECENT: &str = "recent.log";

/// The last process's end or crash breadcrumbs, or, if it left none but
/// never stopped cleanly, its last heartbeat: a memory kill leaves no other
/// trace. Then arm the crash file for this process.
pub(super) fn report_previous_session() {
    let read = |name| store::private_file(name).and_then(|p| std::fs::read_to_string(p).ok());
    let remove = |name| {
        if let Some(p) = store::private_file(name) {
            let _ = std::fs::remove_file(p);
        }
    };
    let mut abnormal = false;
    if let Some(end) = read(END) {
        logs::append(Level::Error, &format!("previous session {end}"));
        remove(END);
        abnormal = true;
    }
    if let Some(path) = store::private_file(CRASH) {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let lines: Vec<&str> = text.split('\n').filter(|l| !l.is_empty()).collect();
        let tail = &lines[lines.len().saturating_sub(5)..];
        for line in tail {
            logs::append(Level::Error, &format!("previous session: {line}"));
        }
        let _ = std::fs::remove_file(&path);
        sbr_apple::api::set_crash_file(&path.to_string_lossy());
        abnormal = abnormal || !tail.is_empty();
    }
    if let Some(beat) = read(HEARTBEAT) {
        if !abnormal {
            logs::append(
                Level::Warn,
                &format!("previous session ended without stopping; last seen {beat}"),
            );
        }
        remove(HEARTBEAT);
        abnormal = true;
    }
    // What the tunnel was doing just before, oldest first.
    if abnormal && let Some(text) = read(RECENT) {
        for line in text.split('\n').filter(|l| !l.is_empty()) {
            logs::append(Level::Info, &format!("prev │ {line}"));
        }
    }
    remove(RECENT);
}

pub(super) fn record_end(text: &str) {
    if let Some(p) = store::private_file(END) {
        let _ = store::write_atomic(&p, text.as_bytes());
    }
    save_recent();
}

/// The last 40 log lines, so an abnormal end can show its lead-up.
fn save_recent() {
    let Some(p) = store::private_file(RECENT) else { return };
    let _ = store::write_atomic(&p, logs::tail(40).join("\n").as_bytes());
}

/// The heartbeat thread's controls.
#[derive(Default)]
pub(super) struct Beat {
    state: Mutex<BeatState>,
    cv: Condvar,
}

#[derive(Default)]
struct BeatState {
    stopped: bool,
    asleep: bool,
}

impl Beat {
    fn set(&self, f: impl FnOnce(&mut BeatState)) {
        f(&mut self.state.lock().unwrap_or_else(|e| e.into_inner()));
        self.cv.notify_all();
    }
}

/// Sampling while traffic moves.
const BEAT_ACTIVE: Duration = Duration::from_secs(1);
/// The longest gap between samples while awake and idle.
const BEAT_IDLE: Duration = Duration::from_secs(60);
/// Saving a beat at most this often while traffic moves.
const BEAT_SAVE: Duration = Duration::from_secs(5);

fn run_heartbeat(beat: &Beat, tunnel: &Weak<Tunnel>) {
    let mut period = BEAT_ACTIVE;
    let mut peak = 0u64;
    let mut last_cpu: Option<(u64, Instant)> = None;
    let mut last_bytes: Option<u64> = None;
    let mut last_save: Option<Instant> = None;
    let mut saved_logs = None;
    loop {
        let asleep = {
            let g = beat.state.lock().unwrap_or_else(|e| e.into_inner());
            let (g, _) = beat.cv.wait_timeout(g, period).unwrap_or_else(|e| e.into_inner());
            if g.stopped {
                return;
            }
            g.asleep
        };
        if let Some(core) = tunnel.upgrade().and_then(|t| t.core()) {
            let s = core.stats();
            peak = peak.max(s.memory_footprint);
            let bytes = s.uplink_bytes.wrapping_add(s.downlink_bytes);
            let moving = last_bytes.is_some_and(|b| b != bytes);
            last_bytes = Some(bytes);
            // Back off while nothing moves.
            period = if moving {
                BEAT_ACTIVE
            } else {
                (period * 2).min(BEAT_IDLE)
            };
            let now = Instant::now();
            if asleep || last_save.is_none_or(|t| now.duration_since(t) >= BEAT_SAVE) {
                save_beat(&s, peak, &mut last_cpu, now);
                last_save = Some(now);
                peak = 0;
                // The log lines only when there are new ones.
                let g = logs::generation();
                if saved_logs != Some(g) {
                    save_recent();
                    saved_logs = Some(g);
                }
            }
        }
        if asleep {
            // Nothing to sample until the device wakes.
            let mut g = beat.state.lock().unwrap_or_else(|e| e.into_inner());
            while g.asleep && !g.stopped {
                g = beat.cv.wait(g).unwrap_or_else(|e| e.into_inner());
            }
            if g.stopped {
                return;
            }
            period = BEAT_ACTIVE;
        }
    }
}

fn save_beat(s: &sbr_apple::api::RuntimeStats, peak: u64, last_cpu: &mut Option<(u64, Instant)>, now: Instant) {
    let Some(path) = store::private_file(HEARTBEAT) else {
        return;
    };
    let cpu = last_cpu.map_or(String::new(), |(micros, at)| {
        let secs = now.duration_since(at).as_secs_f64().max(0.001);
        let share = s.cpu_time_us.wrapping_sub(micros) as f64 / 1e6 / secs;
        format!(", cpu {:.0}%", share * 100.0)
    });
    *last_cpu = Some((s.cpu_time_us, now));
    let beat = format!(
        "{} with {:.1} MB in use (peak {:.1} MB, {:.0} MB left){cpu}, {} tcp",
        logs::iso8601(SystemTime::now()),
        s.memory_footprint as f64 / MB,
        peak.max(s.memory_footprint) as f64 / MB,
        s.memory_available as f64 / MB,
        s.active_connections,
    );
    let _ = store::write_atomic(&path, beat.as_bytes());
}
