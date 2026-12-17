//! The sbr app on macOS and iOS. `SBR_GUI_DEMO=1` runs it on made-up
//! figures, without a tunnel.

pub mod live;
pub mod profile;
/// The app's side of the tunnel messages; the tunnel extension shares them.
pub use sbr_message as proto;
pub mod rules;

pub mod swift;

#[cfg(target_os = "macos")]
pub mod apps_view;
#[cfg(target_vendor = "apple")]
pub mod connections;
#[cfg(target_vendor = "apple")]
pub mod connections_view;
#[cfg(target_os = "macos")]
pub mod control;
#[cfg(target_vendor = "apple")]
pub mod demo;
#[cfg(target_vendor = "apple")]
pub mod diagnose;
#[cfg(target_os = "macos")]
pub mod firewall;
#[cfg(target_vendor = "apple")]
pub mod graph;
#[cfg(target_vendor = "apple")]
pub mod install;
#[cfg(target_vendor = "apple")]
pub mod keychain;
#[cfg(target_os = "ios")]
pub mod live_activity;
#[cfg(target_vendor = "apple")]
pub mod logs;
#[cfg(target_vendor = "apple")]
pub mod logs_view;
#[cfg(target_os = "macos")]
pub mod menubar;
#[cfg(target_vendor = "apple")]
pub mod ne;
#[cfg(target_vendor = "apple")]
pub mod profiles;
#[cfg(target_vendor = "apple")]
pub mod profiles_view;
#[cfg(target_vendor = "apple")]
pub mod settings_view;
#[cfg(target_vendor = "apple")]
pub mod shell;
#[cfg(target_os = "macos")]
pub mod status_item;
#[cfg(target_vendor = "apple")]
pub mod tunnel;
#[cfg(target_vendor = "apple")]
pub mod ui;
#[cfg(target_os = "macos")]
pub mod update;
#[cfg(target_vendor = "apple")]
pub mod view;

/// What the app holds whether or not its window is open: the tunnel, the
/// profiles and the VPN configuration that joins them. On macOS the menu bar
/// works on them with the window closed.
#[cfg(target_vendor = "apple")]
#[derive(Clone)]
pub struct Models {
    pub tunnel: koan_kit::app::Entity<tunnel::Tunnel>,
    pub profiles: koan_kit::app::Entity<profiles::Profiles>,
    pub vpn: koan_kit::app::Entity<install::Vpn>,
    #[cfg(target_os = "macos")]
    pub firewall: koan_kit::app::Entity<firewall::Firewall>,
}

#[cfg(target_vendor = "apple")]
impl Models {
    pub fn new(cx: &mut koan_kit::app::App) -> Self {
        use koan_kit::app::AppContext as _;
        let tunnel = cx.new(tunnel::Tunnel::new);
        let profiles = cx.new(profiles::Profiles::new);
        let vpn = cx.new(|cx| install::Vpn::new(tunnel.clone(), profiles.clone(), cx));
        vpn.update(cx, |v, cx| v.refresh_profiles(cx));
        Models {
            tunnel,
            profiles,
            vpn,
            #[cfg(target_os = "macos")]
            firewall: cx.new(firewall::Firewall::new),
        }
    }
}

/// The app's models, and its window and the window's shell while one is
/// open.
#[cfg(target_vendor = "apple")]
pub struct AppModels(
    pub Models,
    Option<koan_kit::app::AnyWindowHandle>,
    // Read only by the window-opening macOS commands (Settings, All Apps),
    // which iOS has no use for.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))] Option<koan_kit::app::WeakEntity<shell::Shell>>,
    // The tab a window on its way starts on: a window opens as the app next
    // turns, and until then another request to open it changes this alone.
    Option<shell::Tab>,
);

#[cfg(target_vendor = "apple")]
impl koan_kit::app::Global for AppModels {}

/// Brings the window to the front, opening it if it is closed. While it is
/// open the tunnel is polled four times a second for its graphs, and on
/// macOS the app shows in the Dock and the app switcher.
#[cfg(target_vendor = "apple")]
pub fn open_window(models: &Models, cx: &mut koan_kit::app::App) {
    use koan_kit::app::*;
    use koan_kit::components::{MainWindow, ToolbarMetrics};

    if let Some(handle) = cx.try_global::<AppModels>().and_then(|m| m.1) {
        let shown = handle.update(cx, |_, window, _| window.activate_window());
        if shown.is_ok() {
            #[cfg(target_os = "macos")]
            dock::show(true);
            cx.activate(true);
            return;
        }
    }
    if cx.global::<AppModels>().3.is_some() {
        return;
    }
    cx.update_global::<AppModels, _>(|m, _| m.3 = Some(shell::Tab::Tunnel));
    #[cfg(target_os = "macos")]
    dock::show(true);
    models.tunnel.update(cx, |t, cx| t.watch(true, cx));
    let opening = models.clone();
    let opened = MainWindow::new("sbr", "cc.blit.sbr")
        .size(880.0, 720.0)
        .buttons_at(ToolbarMetrics::WINDOW_BUTTONS_ORIGIN)
        .open(cx, move |window, cx| {
            let closing = opening.clone();
            window.on_window_should_close(cx, move |_, cx| {
                closing.tunnel.update(cx, |t, cx| t.watch(false, cx));
                #[cfg(target_os = "macos")]
                closing
                    .firewall
                    .update(cx, |f, cx| f.watch(firewall::Watcher::Page, false, cx));
                cx.update_global::<AppModels, _>(|m, _| (m.1, m.2) = (None, None));
                #[cfg(target_os = "macos")]
                dock::show(false);
                true
            });
            let tab = cx.global::<AppModels>().3.unwrap_or(shell::Tab::Tunnel);
            let shell = cx.new(|cx| shell::Shell::new(opening, tab, window, cx));
            let weak = shell.downgrade();
            cx.update_global::<AppModels, _>(|m, _| m.2 = Some(weak));
            shell
        });
    cx.spawn(async move |cx| {
        let opened = opened.await;
        cx.update(|cx| {
            cx.update_global::<AppModels, _>(|m, _| m.3 = None);
            match opened {
                Ok(handle) => {
                    cx.update_global::<AppModels, _>(|m, _| m.1 = Some(handle));
                    cx.activate(true);
                }
                Err(e) => eprintln!("sbr's window did not open: {e}"),
            }
        });
    })
    .detach();
}

/// Opens the window on `tab`: sbr → Settings… and ⌘, on settings, the menu
/// bar's All Apps… on the apps. A sheet or question up in the window keeps
/// its page under it: the window only comes forward.
#[cfg(target_os = "macos")]
pub fn open_tab(tab: shell::Tab, cx: &mut koan_kit::app::App) {
    use koan_kit::app::BorrowAppContext as _;

    let models = cx.global::<AppModels>().0.clone();
    open_window(&models, cx);
    if koan_kit::components::sheet::showing(cx) {
        return;
    }
    if let Some(shell) = cx.global::<AppModels>().2.as_ref().and_then(|s| s.upgrade()) {
        shell.update(cx, |s, cx| s.show(tab, cx));
    } else {
        cx.update_global::<AppModels, _>(|m, _| m.3 = m.3.and(Some(tab)));
    }
}

/// Adds the profiles that links name, with the window open on them.
#[cfg(target_vendor = "apple")]
fn open_links(urls: Vec<String>, cx: &mut koan_kit::app::App) {
    let links: Vec<String> = urls
        .into_iter()
        .filter(|u| profile::ProfileLink::parse(u).is_some())
        .collect();
    if links.is_empty() {
        return;
    }
    let models = cx.global::<AppModels>().0.clone();
    open_window(&models, cx);
    for link in links {
        models.profiles.update(cx, |p, cx| p.add_input(&link, cx));
    }
}

/// The entry point of the Xcode app targets, whose `main` calls it: the app
/// is this library, linked into a bundle Xcode signs and packages.
#[cfg(target_vendor = "apple")]
#[unsafe(no_mangle)]
pub extern "C" fn sbr_gui_main() {
    run();
}

/// Whether sbr shows in the Dock and the app switcher: while its window is
/// open. With it closed, sbr is in the menu bar alone.
#[cfg(target_os = "macos")]
mod dock {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};

    pub fn show(shown: bool) {
        let Some(mtm) = MainThreadMarker::new() else { return };
        let policy = if shown {
            NSApplicationActivationPolicy::Regular
        } else {
            NSApplicationActivationPolicy::Accessory
        };
        NSApplication::sharedApplication(mtm).setActivationPolicy(policy);
    }
}

#[cfg(target_vendor = "apple")]
pub fn run() {
    use koan_kit::app::*;
    use koan_kit::theme;

    // First: a process started to finish an update does that and exits here.
    // A release reads what a build from main keeps, so nothing is copied.
    #[cfg(target_os = "macos")]
    let entered = koan_kit::update::enter(None);
    let application = koan_kit::raw::application().with_assets(theme::icons::Assets);
    // `sing-box://` and `sbr://` profile links, and https links handed to
    // sbr, arrive here before the app is running as often as after.
    let (links, mut opened) = futures::channel::mpsc::unbounded::<Vec<String>>();
    application.on_open_urls(move |urls| {
        let _ = links.unbounded_send(urls);
    });
    // Opening sbr again while it runs brings its window back.
    application.on_reopen(|cx| {
        if let Some(models) = cx.try_global::<AppModels>().map(|m| m.0.clone()) {
            open_window(&models, cx);
        }
    });
    application.run(move |cx: &mut App| {
        theme::init(cx);
        let models = Models::new(cx);
        cx.set_global(AppModels(models.clone(), None, None, None));
        cx.spawn(async move |cx| {
            use futures::StreamExt as _;
            while let Some(urls) = opened.next().await {
                cx.update(|cx| open_links(urls, cx));
            }
        })
        .detach();
        #[cfg(target_os = "macos")]
        {
            // In the menu bar with the window closed, until it quits.
            cx.set_quit_mode(QuitMode::Explicit);
            dock::show(false);
            menubar::install(&models, cx);
            control::install(&models, cx);
            let mut menus = koan_kit::menu_bar::MenuBar::new("sbr").version(update::VERSION);
            // The store updates its copies, so they offer no check.
            if !update::from_store() {
                menus = menus.updates();
            }
            menus.settings().install(cx);
            update::init(entered, cx);
            // Answered once GPUI hands back the window the action came
            // through, which `open_window` brings to the front.
            cx.on_action(|_: &koan_kit::menu_bar::Settings, cx| cx.defer(|cx| open_tab(shell::Tab::Settings, cx)));
            // Opened at launch only when there is nothing to connect yet,
            // or for the demo; otherwise from the menu bar, or by opening
            // sbr again.
            let first_run = models.profiles.read(cx).profiles.is_empty();
            if first_run || std::env::var_os("SBR_GUI_DEMO").is_some() {
                open_window(&models, cx);
            }
        }
        #[cfg(target_os = "ios")]
        live_activity::install(&models, cx);
        #[cfg(not(target_os = "macos"))]
        open_window(&models, cx);
    });
}
