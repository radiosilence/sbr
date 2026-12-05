//! The extension's XPC service, as the app and `sbrctl` reach it: the Mach
//! service and the extension's signing identifier come from the app's
//! Info.plist (`SBR_TUNNEL_BUNDLE_ID` overrides the extension's, for an
//! unbundled development run of the app), and the team from the caller's
//! own signature (or else the app group's prefix, which on macOS is the
//! team).

use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use objc2_foundation::{NSBundle, NSString};
use sbr_filter::proto::{FirewallRequest, FirewallResponse};
use sbr_filter::xpc::{Client, requirement};

use crate::Ask;

/// An answer later than this is no answer: the extension is not running.
const PATIENCE: Duration = Duration::from_secs(3);

/// A client for the extension's service, talking only to sbr's extension,
/// signed by the same team as `bundle`'s caller.
pub fn client(bundle: &NSBundle) -> Result<Client, String> {
    let info = |key: &str| {
        bundle
            .objectForInfoDictionaryKey(&NSString::from_str(key))
            .and_then(|s| s.downcast::<NSString>().ok())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("the app's Info.plist has no {key}: not the Developer ID build"))
    };
    let group = info("SbrAppGroup")?;
    let extension = match std::env::var("SBR_TUNNEL_BUNDLE_ID") {
        Ok(id) if !id.is_empty() => id,
        _ => info("SbrTunnelBundleIdentifier")?,
    };
    let team = sbr_filter::process::own_signing()
        .team
        .or_else(|| group.split('.').next().map(str::to_owned))
        .ok_or("cannot tell sbr's team")?;
    Client::new(&format!("{group}.tunnel"), &requirement(&team, &[&extension]))
}

/// The client for the app bundle at `app`, for `sbrctl`.
pub fn client_at(app: &Path) -> Result<Client, String> {
    let bundle = NSBundle::bundleWithPath(&NSString::from_str(&app.to_string_lossy()))
        .ok_or_else(|| format!("no app bundle at {}", app.display()))?;
    client(&bundle)
}

impl Ask for Client {
    fn ask(&self, request: &FirewallRequest) -> Result<FirewallResponse, String> {
        let body = serde_json::to_vec(request).map_err(|e| e.to_string())?;
        let (tx, rx) = mpsc::channel();
        self.request(&body, move |r| {
            let _ = tx.send(r);
        });
        match rx.recv_timeout(PATIENCE) {
            Ok(Ok(reply)) => serde_json::from_slice(&reply).map_err(|e| e.to_string()),
            Ok(Err(e)) => Err(e),
            Err(_) => Err("the extension is not answering".into()),
        }
    }
}
