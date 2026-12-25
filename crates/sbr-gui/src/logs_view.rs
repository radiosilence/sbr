//! The logs page: the tunnel's recent log lines, newest first, errors in
//! the bad tone and warnings in ink; the last session's lines while the
//! tunnel is down. They come from the extension, which keeps them across
//! its restarts in its private directory, and stay on this device unless
//! copied.

use koan_kit::app::*;
use koan_kit::components::{Button, ButtonKind, Toggle};
use koan_kit::theme::{Look, Space, Tone, TypeRole, label};

use crate::install::Vpn;
use crate::logs::{Level, Logs, level};
use crate::ui::{column, header, page, text};

pub struct LogsPage {
    logs: Entity<Logs>,
    vpn: Entity<Vpn>,
    _subscriptions: Vec<Subscription>,
}

impl LogsPage {
    pub fn new(logs: Entity<Logs>, vpn: Entity<Vpn>, cx: &mut Context<Self>) -> Self {
        let _subscriptions = vec![
            cx.observe(&logs, |_, _, cx| cx.notify()),
            cx.observe(&vpn, |_, _, cx| cx.notify()),
        ];
        Self {
            logs,
            vpn,
            _subscriptions,
        }
    }
}

impl Render for LogsPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let look = Look::of(window, cx);
        let (all, empty) = {
            let logs = self.logs.read(cx);
            (logs.lines.join("\n"), logs.lines.is_empty())
        };
        let copy = Button::new("copy-logs", ButtonKind::Bordered)
            .label("copy")
            .disabled(empty)
            .on_click(move |_, _, cx| {
                cx.write_clipboard(ClipboardKind::Standard, ClipboardItem::new_string(all.clone()))
            });
        let header = header("logs", vec![copy.into_any_element()]);
        let logs = self.logs.read(cx);
        let connected = logs.connected(cx);

        let vpn = self.vpn.clone();
        let verbose =
            Toggle::new("verbose", "verbose", self.vpn.read(cx).settings.verbose).on_change(move |on, _, cx| {
                let on = *on;
                vpn.update(cx, |v, cx| v.set_verbose(on, cx))
            });
        let mut content = column(&look).child(header).child(verbose);

        let note = match (connected, logs.lines.is_empty()) {
            (true, true) => Some("nothing yet."),
            (false, true) => Some("connect to see the tunnel's logs."),
            (false, false) => Some("from the last session."),
            (true, false) => None,
        };
        if let Some(note) = note {
            content = content.child(text(label(note), TypeRole::Meta, Tone::Muted, &look));
        }
        let mut lines = div().flex().flex_col().gap(look.space(Space::Xs));
        for line in logs.lines.iter().rev() {
            let tone = match level(line) {
                Level::Error => Tone::Bad,
                Level::Warn => Tone::Ink,
                Level::Other => Tone::Muted,
            };
            lines = lines.child(text(line.clone(), TypeRole::Meta, tone, &look));
        }
        content = content.child(lines);
        page("logs", content)
    }
}
