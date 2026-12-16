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
    // A commit or a checkout moves the worktree's HEAD log.
    if let Some(dir) = git(&["rev-parse", "--absolute-git-dir"]) {
        println!("cargo:rerun-if-changed={dir}/HEAD");
        println!("cargo:rerun-if-changed={dir}/logs/HEAD");
    }
    let build = std::env::var("SBR_BUILD")
        .ok()
        .filter(|b| !b.is_empty())
        .or_else(|| git(&["rev-parse", "--short=10", "HEAD"]))
        .unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=SBR_BUILD={build}");
}

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}
