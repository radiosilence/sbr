//! The apps page (macOS): the app filter's switch and the app firewall, what
//! crossed the network this session, today and this month, and every app
//! the filter has seen, each tool and helper under the app it runs in, and
//! macOS's own services under the group they belong to. A
//! row's box says whether the app may use the network while the app firewall is
//! on; an app with no rule of its own follows the app above it. At the foot,
//! what the filter has been able to see, which tells a filter that sees
//! nothing from a quiet Mac.

use std::collections::{HashMap, HashSet};

use koan_kit::app::*;
use koan_kit::components::{CheckBox, DetailGroup, FieldState, FilterField, InputEvent, Segmented, Sparkline, Toggle};
use koan_kit::raw::{Role, Toggled, size};
use koan_kit::theme::{DISABLED_OPACITY, Look, Space, Tone, TypeRole, label};
use sbr_filter::proto::{AppEntry, AppKind, FirewallSnapshot, Totals, Usage};

use crate::firewall::Firewall;
use crate::graph::{bytes, rate};
use crate::ui::{Chrome, age, chrome, column, narrow, page, problem, row_height, text};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Period {
    Session,
    Today,
    Month,
}

impl Period {
    const ALL: [Period; 3] = [Period::Session, Period::Today, Period::Month];

    fn name(self) -> &'static str {
        match self {
            Period::Session => "session",
            Period::Today => "today",
            Period::Month => "this month",
        }
    }

    fn of(self, t: &Totals) -> Usage {
        match self {
            Period::Session => t.session,
            Period::Today => t.today,
            Period::Month => t.month,
        }
    }
}

pub struct AppsPage {
    firewall: Entity<Firewall>,
    filter: Entity<FieldState>,
    period: Period,
    _subscriptions: Vec<Subscription>,
}

impl AppsPage {
    pub fn new(firewall: Entity<Firewall>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let filter = cx.new(|cx| FieldState::new(window, cx).placeholder("filter"));
        let _subscriptions = vec![
            cx.observe(&firewall, |_, _, cx| cx.notify()),
            cx.subscribe(&filter, |_, _, e: &InputEvent, cx| {
                if *e == InputEvent::Change {
                    cx.notify();
                }
            }),
        ];
        Self {
            firewall,
            filter,
            period: Period::Today,
            _subscriptions,
        }
    }
}

/// Every word of `filter` is in the app's name or key.
fn matches(a: &AppEntry, filter: &str) -> bool {
    let hay = format!("{} {}", a.name, a.key).to_lowercase();
    filter.to_lowercase().split_whitespace().all(|w| hay.contains(w))
}

/// The apps to list, with how deep each sits: every app under the one it
/// runs in, at each level the most used in `period` first, counting what
/// ran under it, so a terminal sits where its tools' traffic puts it. An app
/// is listed when it used the network, was refused, has a rule or has an
/// app under it that is listed; with a filter, when it or an app under it
/// matches.
pub fn listed<'a>(apps: &'a [AppEntry], period: Period, filter: &str) -> Vec<(usize, &'a AppEntry)> {
    let keys: HashSet<&str> = apps.iter().map(|a| a.key.as_str()).collect();
    let mut under: HashMap<&str, Vec<&AppEntry>> = HashMap::new();
    let mut roots = Vec::new();
    for a in apps {
        match a.parent.as_deref().filter(|p| *p != a.key && keys.contains(p)) {
            Some(p) => under.entry(p).or_default().push(a),
            None => roots.push(a),
        }
    }
    fn weigh<'a>(
        a: &'a AppEntry,
        period: Period,
        under: &HashMap<&'a str, Vec<&'a AppEntry>>,
        weights: &mut HashMap<&'a str, u64>,
    ) -> u64 {
        if let Some(w) = weights.get(a.key.as_str()) {
            return *w;
        }
        // Zero while it is being weighed, so parents in a ring end.
        weights.insert(a.key.as_str(), 0);
        let mut w = period.of(&a.totals).total();
        for c in under.get(a.key.as_str()).into_iter().flatten() {
            w += weigh(c, period, under, weights);
        }
        weights.insert(a.key.as_str(), w);
        w
    }
    let mut weights = HashMap::new();
    for a in apps {
        weigh(a, period, &under, &mut weights);
    }
    let order = |list: &mut Vec<&AppEntry>| {
        list.sort_by(|a, b| {
            let w = |e: &AppEntry| weights.get(e.key.as_str()).copied().unwrap_or_default();
            w(b).cmp(&w(a))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        })
    };
    struct Walk<'a, 'b> {
        under: &'b HashMap<&'a str, Vec<&'a AppEntry>>,
        seen: HashSet<&'a str>,
        out: Vec<(usize, &'a AppEntry)>,
    }
    fn walk<'a>(
        w: &mut Walk<'a, '_>,
        a: &'a AppEntry,
        depth: usize,
        keep: &dyn Fn(&AppEntry) -> bool,
        order: &dyn Fn(&mut Vec<&'a AppEntry>),
    ) -> bool {
        if !w.seen.insert(a.key.as_str()) {
            return false;
        }
        let at = w.out.len();
        w.out.push((depth, a));
        let mut children = w.under.get(a.key.as_str()).cloned().unwrap_or_default();
        order(&mut children);
        let mut any = false;
        for c in children {
            any |= walk(w, c, depth + 1, keep, order);
        }
        let shown = any || keep(a);
        if !shown {
            w.out.truncate(at);
        }
        shown
    }
    let keep = |a: &AppEntry| {
        let used = period.of(&a.totals).total() > 0 || a.open > 0 || a.blocked > 0 || a.rule.is_some();
        used && matches(a, filter)
    };
    let mut w = Walk {
        under: &under,
        seen: HashSet::new(),
        out: Vec::new(),
    };
    order(&mut roots);
    for a in roots {
        walk(&mut w, a, 0, &keep, &order);
    }
    // Apps whose parents name each other in a ring: at the top level.
    let mut rest: Vec<&AppEntry> = apps.iter().filter(|a| !w.seen.contains(a.key.as_str())).collect();
    order(&mut rest);
    for a in rest {
        walk(&mut w, a, 0, &keep, &order);
    }
    w.out
}

/// What a row says under the app's name.
fn detail(a: &AppEntry, names: &HashMap<&str, &str>, trip: bool) -> String {
    let mut parts = Vec::new();
    if let Some(about) = &a.about {
        parts.push(about.clone());
    }
    if a.essential {
        parts.push("always allowed".to_owned());
    } else if a.rule.is_none() {
        match a.decided_by.as_deref() {
            Some(k) => parts.push(format!("follows {}", names.get(k).copied().unwrap_or(k))),
            None if trip && a.group && a.allowed => parts.push("allowed with macOS services".to_owned()),
            None if trip && a.group => parts.push("blocked until ticked".to_owned()),
            None if trip => parts.push("blocked: no rule".to_owned()),
            None => {}
        }
    }
    match a.kind {
        AppKind::System if !a.essential && !a.group && a.about.is_none() => parts.push("macOS".to_owned()),
        AppKind::Tunnel => parts.push("sbr's connections to its servers".to_owned()),
        _ => {}
    }
    if a.open > 0 {
        parts.push(format!("{} open", a.open));
    }
    if a.blocked > 0 {
        parts.push(format!("{} refused", a.blocked));
    }
    let session = a.totals.session.total();
    if a.tunneled.total() > 0 && session > 0 {
        let share = (a.tunneled.total() as f64 / session as f64 * 100.0).round();
        parts.push(format!("{share}% through the tunnel"));
    }
    parts.join(" · ")
}

fn figure(name: &str, usage: Usage, note: Option<String>, look: &Look) -> Div {
    let mut under = format!("↓ {}  ↑ {}", bytes(usage.down as f64), bytes(usage.up as f64));
    if let Some(n) = note {
        under = format!("{under} · {n}");
    }
    div()
        .flex()
        .flex_col()
        .child(text(label(name), TypeRole::Meta, Tone::Muted, look))
        .child(text(bytes(usage.total() as f64), TypeRole::Title, Tone::Strong, look))
        .child(text(under, TypeRole::Meta, Tone::Muted, look))
}

impl Render for AppsPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let look = Look::of(window, cx);
        let f = self.firewall.read(cx);
        let on = f.enabled == Some(true);
        let snapshot = f.snapshot.clone().filter(|_| on);
        let mut verbs = Vec::new();
        if snapshot.is_some() {
            let firewall = self.firewall.clone();
            verbs.push(
                koan_kit::components::Button::new("reset-session", koan_kit::components::ButtonKind::Compact)
                    .label("reset session")
                    .on_click(move |_, _, cx| firewall.update(cx, |f, cx| f.reset_session(cx)))
                    .into_any_element(),
            );
        }
        let Chrome { toolbar, header } = chrome("apps", verbs, window, cx);
        let f = self.firewall.read(cx);
        let mut content = column(&look).child(header);
        if let Some(e) = f.error.clone() {
            let firewall = self.firewall.clone();
            content = content.child(problem("apps-problem", e, &look, move |cx| {
                firewall.update(cx, |f, cx| f.dismiss_error(cx))
            }));
        }

        let firewall = self.firewall.clone();
        let mut switches = div().flex().flex_col().gap(look.space(Space::S)).child(
            Toggle::new("app-filter", "app filter", on)
                .disabled(f.enabled.is_none() || f.busy)
                .on_change(move |on, _, cx| firewall.update(cx, |f, cx| f.set_enabled(*on, cx))),
        );
        switches = switches.child(text(
            label(if on {
                "counts what each app sends and receives, through the tunnel or not. on its own it \
                 blocks nothing: the app firewall does that."
            } else {
                "sees which app makes each connection, through the tunnel or not, and counts what \
                 each one uses. with the app firewall on, only the apps ticked here reach the network. macos may \
                 ask to allow it."
            }),
            TypeRole::Meta,
            Tone::Muted,
            &look,
        ));
        if let Some(s) = &snapshot {
            let firewall = self.firewall.clone();
            switches = switches
                .child(
                    Toggle::new("app-firewall", "app firewall", s.trip)
                        .on_change(move |on, _, cx| firewall.update(cx, |f, cx| f.set_trip(*on, cx))),
                )
                .child(text(
                    label(if s.trip {
                        "only ticked apps reach the network. the rest are refused until the app firewall is off."
                    } else {
                        "every app reaches the network. tick the apps to allow before turning the app firewall on."
                    }),
                    TypeRole::Meta,
                    Tone::Muted,
                    &look,
                ));
            let firewall = self.firewall.clone();
            switches = switches
                .child(
                    Toggle::new("macos-services", "allow macos services", s.services)
                        .on_change(move |on, _, cx| firewall.update(cx, |f, cx| f.set_services(*on, cx))),
                )
                .child(text(
                    label(
                        "lets macos's own background services through without ticking each one. updates, \
                         the app store, icloud, background downloads, media and analytics move the most \
                         data and stay blocked until their group below is ticked.",
                    ),
                    TypeRole::Meta,
                    Tone::Muted,
                    &look,
                ));
        }
        content = content.child(switches);

        if on && let Some(why) = f.unreachable.clone() {
            content = content.child(text(label(why), TypeRole::Meta, Tone::Bad, &look));
        }
        let Some(s) = snapshot else {
            if on && f.unreachable.is_none() {
                content = content.child(text(
                    label("asking the app filter…"),
                    TypeRole::Body,
                    Tone::Muted,
                    &look,
                ));
            }
            return page(toolbar, "apps", content);
        };
        content = content.child(self.totals(&s, &look));

        let this = cx.entity();
        let period = self.period;
        content = content.child(
            div()
                .flex()
                .flex_col()
                .gap(look.space(Space::S))
                .child(
                    Segmented::new(
                        "apps-period",
                        Period::ALL.map(Period::name),
                        Period::ALL.iter().position(|p| *p == period).unwrap_or_default(),
                    )
                    .named("totals for")
                    .on_change(move |i, _, cx| {
                        let i = *i;
                        this.update(cx, |p, cx| {
                            p.period = Period::ALL.get(i).copied().unwrap_or(Period::Today);
                            cx.notify();
                        })
                    }),
                )
                .child(FilterField::new(&self.filter).label("filter apps").fill()),
        );

        let filter = self.filter.read(cx).value().to_string();
        let rows = listed(&s.apps, period, &filter);
        let mut list = div().flex().flex_col();
        if rows.is_empty() {
            list = list.child(text(
                label(if filter.trim().is_empty() {
                    "nothing has used the network yet."
                } else {
                    "nothing matches."
                }),
                TypeRole::Body,
                Tone::Muted,
                &look,
            ));
        }
        let names: HashMap<&str, &str> = s.apps.iter().map(|a| (a.key.as_str(), a.name.as_str())).collect();
        // Every app's line is drawn on one scale, square-root so a quiet
        // app still shows.
        let peak = rows
            .iter()
            .flat_map(|(_, a)| a.history.iter().copied())
            .fold(1.0f32, f32::max);
        let narrow = narrow(window);
        for (depth, a) in &rows {
            list = list.child(self.row(a, *depth, &names, s.trip, peak, narrow, &look));
        }
        content = content.child(list).child(diagnostics(&s));
        page(toolbar, "apps", content)
    }
}

impl AppsPage {
    fn totals(&self, s: &FirewallSnapshot, look: &Look) -> Div {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        let since = age(((now - s.session_start).max(0) / 1000) as u64);
        div()
            .flex()
            .flex_col()
            .gap(look.space(Space::S))
            .child(text(
                label("what crossed the network, counting tunneled traffic once"),
                TypeRole::Meta,
                Tone::Muted,
                look,
            ))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(look.space(Space::Xl))
                    .child(figure("this month", s.metered.month, None, look))
                    .child(figure("today", s.metered.today, None, look))
                    .child(figure("session", s.metered.session, Some(since), look)),
            )
    }

    #[allow(clippy::too_many_arguments)]
    fn row(
        &self,
        a: &AppEntry,
        depth: usize,
        names: &HashMap<&str, &str>,
        trip: bool,
        peak: f32,
        narrow: bool,
        look: &Look,
    ) -> Stateful<Div> {
        let active = a.rate.up + a.rate.down > 0.0;
        let used = self.period.of(&a.totals);
        let id = SharedString::from(format!("allow-{}", a.key));
        let mut check = div()
            .id(id.clone())
            .flex_none()
            .role(Role::CheckBox)
            .aria_label(SharedString::from(format!("allow {}", a.name)))
            .aria_toggled(if a.allowed { Toggled::True } else { Toggled::False })
            .p(look.space(Space::Xs))
            .child(CheckBox::new(id, a.allowed));
        if a.essential {
            check = check.opacity(DISABLED_OPACITY);
        } else {
            let (firewall, key) = (self.firewall.clone(), a.key.clone());
            check = check
                .cursor_pointer()
                .on_click(move |_, _, cx| firewall.update(cx, |f, cx| f.toggle(&key, cx)));
        }
        let rates = format!("↓ {}  ↑ {}", rate(a.rate.down), rate(a.rate.up));
        let mut about = detail(a, names, trip);
        if narrow {
            about = if about.is_empty() {
                rates.clone()
            } else {
                format!("{rates} · {about}")
            };
        }
        let line = (!narrow && !a.history.is_empty()).then(|| {
            let values = a
                .history
                .iter()
                .map(|v| f64::from((v / peak).sqrt()) * 2.0 - 1.0)
                .collect();
            Sparkline::new(
                values,
                1.0,
                if active {
                    look.color(Tone::Accent)
                } else {
                    look.color(Tone::Muted)
                },
            )
            .size(size(look.sized(72.0), look.sized(22.0)))
        });
        div()
            .id(SharedString::from(format!("app-{}", a.key)))
            .flex()
            .items_center()
            .gap(look.space(Space::M))
            .py(look.space(Space::S))
            .pl(look.space(Space::L) * depth.min(4) as f32)
            .min_h(row_height(look))
            .border_b(look.hairline)
            .border_color(look.palette.rule.hsla())
            .child(check)
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .child(
                        text(
                            a.name.clone(),
                            TypeRole::Body,
                            if a.allowed || !trip { Tone::Strong } else { Tone::Muted },
                            look,
                        )
                        .truncate(),
                    )
                    .when(!about.is_empty(), |d| {
                        d.child(text(about, TypeRole::Meta, Tone::Muted, look).truncate())
                    }),
            )
            .children(line)
            .when(!narrow, |row| {
                row.child(div().w(look.sized(150.0)).flex().justify_end().child(text(
                    rates,
                    TypeRole::Meta,
                    if active { Tone::Accent } else { Tone::Muted },
                    look,
                )))
            })
            .child(div().w(look.sized(80.0)).flex().justify_end().child(text(
                bytes(used.total() as f64),
                TypeRole::Body,
                Tone::Ink,
                look,
            )))
    }
}

fn diagnostics(s: &FirewallSnapshot) -> DetailGroup {
    let d = &s.diagnostics;
    let mut group = DetailGroup::new("what the filter saw")
        .row("connections", d.flows.to_string())
        .row(
            "counts",
            format!("{} reports, {} with bytes", d.statistics_reports, d.counted_reports),
        )
        .row("closed", d.closed_reports.to_string())
        .row("shrinking counts", d.shrinking_reports.to_string())
        .row(
            "blocked",
            format!("{} asked to close, {} closed", d.drops_requested, d.drops_closed),
        );
    if !d.lookup_errors.is_empty() {
        group = group.row("lookups failed", d.lookup_errors.join(", "));
    }
    group
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(key: &str, parent: Option<&str>, today: u64) -> AppEntry {
        AppEntry {
            key: key.into(),
            name: key.into(),
            parent: parent.map(Into::into),
            totals: Totals {
                today: Usage { up: 0, down: today },
                ..Totals::default()
            },
            ..AppEntry::default()
        }
    }

    fn keys(rows: &[(usize, &AppEntry)]) -> Vec<(usize, String)> {
        rows.iter().map(|(d, a)| (*d, a.key.clone())).collect()
    }

    #[test]
    fn apps_sit_under_the_app_they_run_in_busiest_first() {
        let apps = vec![
            app("mail", None, 10),
            app("claude", Some("terminal"), 5),
            app("terminal", None, 0),
            app("cargo", Some("terminal"), 50),
            app("idle", None, 0),
            app("music", None, 20),
        ];
        let rows = listed(&apps, Period::Today, "");
        // The terminal counts its tools' 55.
        assert_eq!(
            keys(&rows),
            vec![
                (0, "terminal".into()),
                (1, "cargo".into()),
                (1, "claude".into()),
                (0, "music".into()),
                (0, "mail".into()),
            ]
        );
    }

    #[test]
    fn a_filter_keeps_the_apps_above_a_match() {
        let apps = vec![
            app("terminal", None, 0),
            app("claude", Some("terminal"), 5),
            app("mail", None, 10),
        ];
        let rows = listed(&apps, Period::Today, "clau");
        assert_eq!(keys(&rows), vec![(0, "terminal".into()), (1, "claude".into())]);
    }

    #[test]
    fn parents_in_a_ring_are_still_listed() {
        let apps = vec![app("a", Some("b"), 1), app("b", Some("a"), 2)];
        let rows = listed(&apps, Period::Today, "");
        assert_eq!(keys(&rows).len(), 2);
        assert_eq!(rows[0].0, 0);
        assert_eq!(rows[1].0, 1);
    }
}
