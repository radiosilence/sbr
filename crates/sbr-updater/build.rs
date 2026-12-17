//! The version the updater orders this build by: the crate's, or
//! `SBR_VERSION` where CD builds from main (`0.15.1-main.412`).

fn main() {
    println!("cargo:rerun-if-env-changed=SBR_VERSION");
    let version = std::env::var("SBR_VERSION")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").expect("cargo sets it"));
    println!("cargo:rustc-env=SBR_VERSION={version}");
}
