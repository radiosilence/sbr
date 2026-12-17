//! What sbr's Mac app and the helper that updates it must agree on.
#![cfg(target_os = "macos")]

use koan_update::{Cask, Product};

/// This build's version: the crate's, or `SBR_VERSION` where CD builds from
/// main (`0.15.1-main.412`), which the updater orders between the releases.
pub const VERSION: &str = env!("SBR_VERSION");

pub const PRODUCT: Product = Product {
    name: "sbr",
    repo: "radiosilence/sbr",
    version: VERSION,
    dmg: "sbr-{version}.dmg",
    appimage: "",
    cask: Some(Cask {
        token: "sbr",
        upgrade: "brew upgrade --cask radiosilence/tap/sbr",
    }),
};

/// The Developer ID Mac app's signing identifier.
pub const APP_ID: &str = "cc.blit.sbr.mac";

/// The helper's bundle identifier, as apple/App/project.yml embeds it.
pub const HELPER_ID: &str = "cc.blit.sbr.mac.updater";

pub const TEAM: &str = "2256Q92VF2";
