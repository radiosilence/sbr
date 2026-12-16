//! The version the updater orders this build by: the crate's, or
//! `SBR_VERSION` where CD builds from main (`0.15.1-main.412`); and the
//! commit it was built from, or `SBR_BUILD` where CD sets one.

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=SBR_VERSION");
    println!("cargo:rerun-if-env-changed=SBR_BUILD");
    let version = std::env::var("SBR_VERSION")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").expect("cargo sets it"));
    println!("cargo:rustc-env=SBR_VERSION={version}");
    let build = std::env::var("SBR_BUILD")
        .ok()
        .filter(|b| !b.is_empty())
        .or_else(|| {
            let out = Command::new("git")
                .args(["rev-parse", "--short=10", "HEAD"])
                .output()
                .ok()?;
            out.status
                .success()
                .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        })
        .unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=SBR_BUILD={build}");
}
