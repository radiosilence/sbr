//! sbr on koan-kit's updater. The Mac app is sandboxed, so it can neither
//! write over its own bundle nor run the tools that check and swap one: the
//! updater finds that, and tells of a new version and how to take it (the
//! cask, or the release's disk image) rather than installing it. A copy from
//! the App Store or TestFlight is updated by the store, so the updater is
//! left out there.
//!
//! The one preference, whether to look for new versions, is a file in the
//! app's container: present, sbr does not look.

use std::path::PathBuf;

use koan_kit::app::*;
use koan_kit::update::{self, Cask, Prefs, Updater};

/// This build's version: the crate's, or `SBR_VERSION` where CD builds from
/// main (`0.15.1-main.412`), which the updater orders between the releases.
pub const VERSION: &str = env!("SBR_VERSION");

fn library() -> PathBuf {
    // The sandbox points HOME at the app's container.
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join("Library")
}

fn state() -> PathBuf {
    library().join("Application Support/sbr")
}

fn off() -> PathBuf {
    state().join("updates-off")
}

/// Whether the store installed this copy: its receipt is in the bundle.
pub fn from_store() -> bool {
    std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.parent()?.join("_MASReceipt/receipt")))
        .is_some_and(|receipt| receipt.exists())
}

pub fn init(cx: &mut App) {
    if from_store() {
        return;
    }
    update::init(
        Updater {
            name: "sbr",
            repo: "radiosilence/sbr",
            version: VERSION,
            build: env!("SBR_BUILD"),
            dmg: "sbr-{version}.dmg",
            appimage: "",
            // A sandboxed copy is told the first cask's command, so a build
            // from main names its own cask first.
            casks: if VERSION.contains("-main.") {
                &[MAIN, STABLE]
            } else {
                &[STABLE, MAIN]
            },
            cache: library().join("Caches/sbr"),
            state: state(),
            window: |cx| cx.try_global::<crate::AppModels>().and_then(|m| m.1),
            // sbr has no line to say a thing in passing, and lives in the
            // menu bar: with its window open the settings tab shows what the
            // check found, and with it closed nothing is opened unasked.
            notice: |_, cx| {
                if cx.try_global::<crate::AppModels>().is_some_and(|m| m.1.is_some()) {
                    crate::open_tab(crate::shell::Tab::Settings, cx)
                }
            },
        },
        cx,
    );
    update::follow(prefs(), cx);
}

const STABLE: Cask = Cask {
    token: "sbr",
    upgrade: "brew upgrade --cask radiosilence/tap/sbr",
};

const MAIN: Cask = Cask {
    token: "sbr@main",
    upgrade: "brew upgrade --cask radiosilence/tap/sbr@main",
};

pub fn prefs() -> Prefs {
    Prefs {
        auto: !off().exists(),
        channel: None,
    }
}

/// Settings' updates section, or nothing where the updater is left out.
pub fn section(look: &koan_kit::theme::Look, cx: &App) -> Option<AnyElement> {
    update::section(
        prefs(),
        |on, cx| {
            let wrote = if on {
                std::fs::remove_file(off()).or_else(|e| match e.kind() {
                    std::io::ErrorKind::NotFound => Ok(()),
                    _ => Err(e),
                })
            } else {
                std::fs::create_dir_all(state()).and_then(|()| std::fs::write(off(), b""))
            };
            if let Err(e) = wrote {
                eprintln!("cannot keep the update preference: {e}");
            }
            update::follow(prefs(), cx);
            cx.refresh_windows();
        },
        // A sandboxed copy is only told, and the kit offers no channel then:
        // main is followed by installing its cask.
        |_, _| {},
        look,
        cx,
    )
}
