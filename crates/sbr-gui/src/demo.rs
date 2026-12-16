//! Made-up tunnel figures for `SBR_GUI_DEMO=1`, so the app's screens can be
//! run and looked at without an installed tunnel.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::proto::{Group, Member, Stats};
use crate::tunnel::{KEPT, POLL, Sample};

fn noise(seed: u64) -> f64 {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= x >> 31;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    (x >> 11) as f64 / (1u64 << 53) as f64
}

/// Ticks of `POLL` since the epoch.
fn tick() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    (since.as_millis() / POLL.as_millis()) as u64
}

/// Noise that moves smoothly from one second to the next.
fn smooth(seed: u64, tick: u64) -> f64 {
    let per = 1000 / POLL.as_millis() as u64;
    let (s, f) = (tick / per, (tick % per) as f64 / per as f64);
    let f = f * f * (3.0 - 2.0 * f);
    noise(seed ^ s) * (1.0 - f) + noise(seed ^ (s + 1)) * f
}

/// The demo's figures at `tick`, as a sample would report them.
fn sample_at(tick: u64) -> Sample {
    let secs = tick as f64 * POLL.as_secs_f64();
    let wave = (secs / 9.0).sin() * 0.5 + 0.5;
    let burst = 1.0 + 5.0 * (smooth(7, tick / 6) - 0.55).max(0.0) / 0.45;
    // A gigabit line, less its overhead.
    let down = (2_000_000.0 + 36_000_000.0 * wave * burst * smooth(1, tick)).min(117_000_000.0);
    let up = 400_000.0 + 6_000_000.0 * smooth(99, tick);
    Sample {
        down,
        up,
        // On an M1 Pro, 41 connections through trojan over TLS take 0.8
        // CPU-seconds a gigabyte and 14 to 16 MB; the rest is for the TUN.
        cpu: 0.002 + (down + up) / 1e9,
        memory: 14_000_000 + (smooth(5, tick / 8) * 2_000_000.0) as u64,
        connections: 20 + (smooth(3, tick / 4) * 30.0) as u64,
    }
}

/// The next stats report, counting on from `last`.
pub fn stats(last: Option<&Stats>) -> Stats {
    let s = sample_at(tick());
    let dt = POLL.as_secs_f64();
    let prev = last.copied().unwrap_or_default();
    Stats {
        memory_footprint: s.memory,
        memory_available: 0,
        active_connections: s.connections,
        udp_sessions: 4,
        uplink_bytes: prev.uplink_bytes + (s.up * dt) as u64,
        downlink_bytes: prev.downlink_bytes + (s.down * dt) as u64,
        cpu_time_micros: prev.cpu_time_micros + (s.cpu * dt * 1e6) as u64,
    }
}

/// The history before now, as the graphs would have drawn it.
pub fn history() -> Vec<Sample> {
    let end = tick();
    (end - KEPT as u64 + 1..=end).map(sample_at).collect()
}

fn member(tag: &str, kind: &str, delay: Option<u32>) -> Member {
    Member {
        tag: tag.into(),
        kind: kind.into(),
        delay,
        degraded: None,
        reason: None,
        retry_in: None,
    }
}

pub fn groups() -> Vec<Group> {
    vec![
        Group {
            tag: "proxy".into(),
            kind: "selector".into(),
            selected: "auto".into(),
            now: "hk-02".into(),
            delay: Some(48),
            members: vec![
                member("auto", "urltest", Some(48)),
                member("hk-01", "vless", Some(62)),
                member("hk-02", "vless", Some(48)),
                member("jp-01", "hysteria2", Some(91)),
                member("sg-01", "trojan", Some(140)),
                Member {
                    degraded: Some(true),
                    reason: Some("no_response".into()),
                    retry_in: Some(24),
                    ..member("us-01", "shadowsocks", None)
                },
            ],
        },
        Group {
            tag: "streaming".into(),
            kind: "selector".into(),
            selected: "jp-01".into(),
            now: "jp-01".into(),
            delay: Some(91),
            members: vec![
                member("hk-01", "vless", Some(62)),
                member("jp-01", "hysteria2", Some(91)),
                member("direct", "direct", None),
            ],
        },
    ]
}

/// A latency test: fresh numbers for the group's members.
pub fn test(groups: &mut [Group], tag: &str) {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    if let Some(g) = groups.iter_mut().find(|g| g.tag == tag) {
        for (i, m) in g.members.iter_mut().enumerate() {
            if m.delay.is_some() {
                m.delay = Some(30 + (noise(t + i as u64) * 150.0) as u32);
            }
        }
    }
}

/// The demo's profile, as far as its route choices read it: selector groups
/// in profile order, the route's final one last.
pub const CONFIG: &str = r#"{"outbounds":[
    {"type":"selector","tag":"entry-select","outbounds":["auto","hk-01","hk-02","jp-01","sg-01","us-01"]},
    {"type":"selector","tag":"streaming","outbounds":["hk-01","jp-01","direct"]},
    {"type":"selector","tag":"exit-select","outbounds":["exit-direct","exit-lon","exit-ams"]}],
  "route":{"final":"exit-select"}}"#;

/// The app filter's demo: the real engine, fed made-up flows from made-up
/// apps, so rules, the app firewall, blocking and the totals behave as on a Mac.
#[cfg(target_os = "macos")]
pub fn firewall(request: &sbr_filter::proto::FirewallRequest) -> sbr_filter::proto::FirewallSnapshot {
    use std::sync::Mutex;
    static DEMO: Mutex<Option<filter::Demo>> = Mutex::new(None);
    let mut demo = DEMO.lock().unwrap_or_else(|e| e.into_inner());
    demo.get_or_insert_with(filter::Demo::new).answer(request)
}

#[cfg(target_os = "macos")]
mod filter {
    use std::collections::BTreeMap;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    use sbr_filter::proto::{AppKind, FirewallRequest, FirewallSnapshot, Usage};
    use sbr_filter::store::{Saved, local_day};
    use sbr_filter::{Engine, FlowId, Identity, NewFlow, Now};

    use super::{noise, smooth};

    struct App {
        key: &'static str,
        name: &'static str,
        kind: AppKind,
        essential: bool,
        /// The app it runs under, by index.
        under: Option<usize>,
        /// Bytes a second each way at its busiest.
        down: f64,
        up: f64,
        tunneled: bool,
    }

    const fn app(key: &'static str, name: &'static str, kind: AppKind, down: f64, up: f64) -> App {
        App {
            key,
            name,
            kind,
            essential: false,
            under: None,
            down,
            up,
            tunneled: false,
        }
    }

    const APPS: [App; 11] = [
        App {
            tunneled: true,
            ..app("apple/Safari.app", "Safari", AppKind::App, 900_000.0, 40_000.0)
        },
        app("DEMO000001/Ghostty.app", "Ghostty", AppKind::App, 0.0, 0.0),
        App {
            under: Some(1),
            tunneled: true,
            ..app(
                "DEMO000002/com.anthropic.claude-code",
                "claude",
                AppKind::Tool,
                40_000.0,
                14_000.0,
            )
        },
        App {
            under: Some(1),
            ..app(
                "path:/Users/demo/.cargo/bin/cargo",
                "cargo",
                AppKind::Tool,
                1_200_000.0,
                6_000.0,
            )
        },
        app("apple/Mail.app", "Mail", AppKind::App, 25_000.0, 5_000.0),
        app("DEMO000003/Slack.app", "Slack", AppKind::App, 60_000.0, 9_000.0),
        app("DEMO000004/Dropbox.app", "Dropbox", AppKind::App, 50_000.0, 700_000.0),
        app(
            "apple/com.apple.cloudd",
            "cloudd",
            AppKind::System,
            300_000.0,
            200_000.0,
        ),
        app(
            "apple/com.apple.softwareupdated",
            "softwareupdated",
            AppKind::System,
            3_000_000.0,
            2_000.0,
        ),
        App {
            essential: true,
            ..app(
                "apple/com.apple.mDNSResponder",
                "mDNSResponder",
                AppKind::System,
                600.0,
                300.0,
            )
        },
        App {
            essential: true,
            ..app("sbr/tunnel", "sbr tunnel", AppKind::Tunnel, 0.0, 0.0)
        },
    ];

    fn identity(a: &App) -> Identity {
        Identity {
            key: a.key.into(),
            name: a.name.into(),
            path: None,
            kind: a.kind,
            essential: a.essential,
            signed: None,
            service: None,
        }
    }

    fn chain(i: usize) -> Vec<Identity> {
        let mut chain = vec![identity(&APPS[i])];
        let mut at = APPS[i].under;
        while let Some(p) = at {
            chain.push(identity(&APPS[p]));
            at = APPS[p].under;
        }
        chain
    }

    struct Flow {
        id: FlowId,
        app: usize,
        total: Usage,
    }

    /// The demo opens this far into a session, so its lines and totals have
    /// something to show.
    const WARM_MS: u64 = 120_000;

    pub struct Demo {
        engine: Engine,
        started: Instant,
        /// Unix milliseconds when the session began.
        epoch: i64,
        /// The demo's clock when the traffic last moved.
        last: u64,
        flows: Vec<Flow>,
        next: FlowId,
    }

    impl Demo {
        pub fn new() -> Self {
            let unix = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
            let epoch = unix.as_millis() as i64 - WARM_MS as i64;
            let today = local_day(epoch / 1000);
            // The month so far: each app's share of a few hours a day, and
            // less of today's.
            let mut days: BTreeMap<u32, BTreeMap<String, [u64; 4]>> = BTreeMap::new();
            for day in today / 100 * 100 + 1..=today {
                let part = if day == today { 0.4 } else { 1.0 };
                let apps = days.entry(day).or_default();
                let mut tunnel = [0u64; 2];
                for (i, a) in APPS.iter().enumerate() {
                    let busy = part * (600.0 + 3_000.0 * noise(u64::from(day) * 31 + i as u64));
                    let (up, down) = ((a.up * busy) as u64, (a.down * busy) as u64);
                    let t = if a.tunneled { [up, down] } else { [0, 0] };
                    tunnel = [tunnel[0] + t[0], tunnel[1] + t[1]];
                    apps.insert(a.key.into(), [up, down, t[0], t[1]]);
                }
                // What went through the tunnel crossed the network again as
                // its own connections, and a little more.
                let more = |n: u64| n + n / 20;
                apps.insert("sbr/tunnel".into(), [more(tunnel[0]), more(tunnel[1]), 0, 0]);
            }
            let rules = [
                "apple/Safari.app",
                "DEMO000001/Ghostty.app",
                "apple/Mail.app",
                "DEMO000003/Slack.app",
            ];
            let saved = Saved {
                trip: true,
                rules: rules.into_iter().map(|k| (k.to_owned(), true)).collect(),
                days,
                ..Saved::default()
            };
            let mut demo = Demo {
                engine: Engine::new(saved, at(epoch, 0)),
                started: Instant::now(),
                epoch,
                last: 0,
                flows: Vec::new(),
                next: 1,
            };
            demo.open_all(0);
            for t in (250..=WARM_MS).step_by(250) {
                demo.move_to(t);
            }
            demo
        }

        fn clock(&self) -> u64 {
            WARM_MS + self.started.elapsed().as_millis() as u64
        }

        /// Each app without an open flow tries one; the rules may refuse it.
        fn open_all(&mut self, t: u64) {
            let now = at(self.epoch, t);
            for (i, a) in APPS.iter().enumerate() {
                let tunnel = a.kind == AppKind::Tunnel;
                if (a.down + a.up == 0.0 && !tunnel) || self.flows.iter().any(|f| f.app == i) {
                    continue;
                }
                let id = self.next;
                self.next += 1;
                let flow = NewFlow {
                    id,
                    chain: chain(i),
                    process: format!("{} ({})", a.name, 400 + i),
                    remote: format!("203.0.113.{}:443", 10 + i),
                    host: tunnel.then(|| "hk-02.example.net".into()),
                    protocol: if tunnel { "udp" } else { "tcp" }.into(),
                    inbound: false,
                    tunneled: a.tunneled,
                    exempt: false,
                };
                if self.engine.open(flow, now) {
                    self.flows.push(Flow {
                        id,
                        app: i,
                        total: Usage::default(),
                    });
                }
            }
        }

        /// Moves the made-up traffic on to `t` on the demo's clock.
        fn move_to(&mut self, t: u64) {
            let dt = t.saturating_sub(self.last) as f64 / 1000.0;
            self.last = t;
            let now = at(self.epoch, t);
            let tick = t / 250;
            let mut tunnel = Usage::default();
            for f in &mut self.flows {
                let a = &APPS[f.app];
                let pace = smooth(f.app as u64 * 7 + 1, tick) * (0.4 + smooth(f.app as u64 * 13, tick / 8));
                let moved = Usage {
                    up: (a.up * pace * dt) as u64,
                    down: (a.down * pace * dt) as u64,
                };
                f.total += moved;
                if a.tunneled {
                    tunnel += moved;
                }
                if a.kind != AppKind::Tunnel {
                    self.engine.counts(f.id, f.total, None, now);
                }
            }
            // The tunnel's own connection carries what the apps sent through
            // it, and a little more.
            if let Some(f) = self.flows.iter_mut().find(|f| APPS[f.app].kind == AppKind::Tunnel) {
                f.total.up += tunnel.up + tunnel.up / 20;
                f.total.down += tunnel.down + tunnel.down / 20;
                self.engine.counts(f.id, f.total, None, now);
            }
        }

        pub fn answer(&mut self, request: &FirewallRequest) -> FirewallSnapshot {
            let t = self.clock();
            self.move_to(t);
            let now = at(self.epoch, t);
            let (_, drops) = self.engine.handle(request.clone(), now);
            for id in drops {
                if let Some(i) = self.flows.iter().position(|f| f.id == id) {
                    let f = self.flows.remove(i);
                    self.engine.close(f.id, f.total, now);
                }
            }
            self.open_all(t);
            self.engine.snapshot(now)
        }
    }

    /// The demo's time `t` milliseconds into its session.
    fn at(epoch: i64, t: u64) -> Now {
        let unix = epoch + t as i64;
        Now {
            mono_ms: t,
            unix_ms: unix,
            day: local_day(unix / 1000),
        }
    }
}
