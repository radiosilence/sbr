//! Profile downloads for the CLI and the Apple apps.
use std::sync::Arc;

use crate::fetch::Url;
use crate::sbr_config::Options;
use crate::{Engine, Settings};

/// Profiles with inline rule-sets run to a few hundred KiB; anything this
/// large is not a profile.
pub const MAX_SIZE: usize = 8 << 20;

/// Outside a running tunnel there are no route rules to follow: the engine
/// of an empty config dials directly, by whatever route the system gives.
pub fn fetch_direct(url: Url) -> Result<String, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        let options = Options::parse("{}").map_err(|e| e.to_string())?;
        let engine = Engine::new(&options, &Settings::default()).map_err(|e| e.to_string())?;
        fetch(&engine, ("".into(), "tun"), &url).await
    })
}

pub async fn fetch(engine: &Engine, inbound: (Arc<str>, &'static str), url: &Url) -> Result<String, String> {
    let via = engine.routed(inbound.0, inbound.1);
    let r = engine
        .http()
        .anonymous()
        .get(&via, url, &[], MAX_SIZE)
        .await
        .map_err(|e| format!("profile download failed: {}", redact(&e)))?;
    String::from_utf8(r.body.to_vec()).map_err(|_| "profile is not UTF-8".to_owned())
}

/// The URL is a credential, and errors from the dial, DNS and TLS layers can
/// name the host (or a redirect target's). Only the HTTP client's own fixed
/// messages pass through; everything else is reduced to its kind.
pub fn redact(e: &std::io::Error) -> String {
    use std::io::ErrorKind;
    let msg = e.to_string();
    let fixed = msg.starts_with("unexpected status: ")
        || msg.starts_with("bad redirect from ")
        || [
            "too many redirects",
            "refusing a redirect from https to http",
            "HTTP request timed out",
        ]
        .contains(&msg.as_str());
    match e.kind() {
        _ if fixed => msg,
        ErrorKind::PermissionDenied => "rejected by route rules".to_owned(),
        ErrorKind::InvalidData => "TLS or HTTP protocol error".to_owned(),
        kind => kind.to_string(),
    }
}
