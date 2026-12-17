//! sbr on koan-kit's updater. The Mac app is sandboxed, so it can neither
//! write over its own bundle nor run the tools that check and swap one: the
//! helper inside it (crates/sbr-updater), which is not, does that. A copy
//! from the App Store or TestFlight is updated by the store, so the updater
//! is left out there.
//!
//! The two preferences are files in the app's container: `updates-off`,
//! present when sbr does not look for new versions, and `updates-channel`,
//! holding `main` or `stable` once the person has chosen.

use std::path::PathBuf;

use koan_kit::app::*;
use koan_kit::update::{self, Channel, Entered, Prefs, Updater};

pub use sbr_updater::VERSION;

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

fn chosen() -> PathBuf {
    state().join("updates-channel")
}

/// Whether the store installed this copy: its receipt is in the bundle.
pub fn from_store() -> bool {
    std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.parent()?.join("_MASReceipt/receipt")))
        .is_some_and(|receipt| receipt.exists())
}

pub fn init(entered: Entered, cx: &mut App) {
    if from_store() {
        return;
    }
    update::init(
        Updater {
            product: sbr_updater::PRODUCT,
            build: env!("SBR_BUILD"),
            entered,
            helper: Some(sbr_updater::HELPER_ID),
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

pub fn prefs() -> Prefs {
    Prefs {
        auto: !off().exists(),
        channel: match std::fs::read_to_string(chosen()).as_deref().map(str::trim) {
            Ok("main") => Some(Channel::Main),
            Ok("stable") => Some(Channel::Stable),
            _ => None,
        },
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
        |channel, cx| {
            let name = match channel {
                Channel::Main => "main",
                Channel::Stable => "stable",
            };
            if let Err(e) = std::fs::create_dir_all(state()).and_then(|()| std::fs::write(chosen(), name)) {
                eprintln!("cannot keep the update channel: {e}");
            }
            update::follow(prefs(), cx);
            cx.refresh_windows();
        },
        look,
        cx,
    )
}
