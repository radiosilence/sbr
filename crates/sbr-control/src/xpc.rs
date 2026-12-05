//! The extension's XPC service, as the app and `sbrctl` reach it: the
//! extension's signing identifier comes from the app's Info.plist
//! (`SBR_TUNNEL_BUNDLE_ID` overrides it, for an unbundled development run of
//! the app), the Mach service from the Info.plist of the extension embedded
//! in the app, which is where the extension reads the name it listens on,
//! and the team from the caller's own signature (or else the app group's
//! prefix, which on macOS is the team). The name changes with each build,
//! so it is read rather than built.

use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use objc2_foundation::{NSBundle, NSDictionary, NSString};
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
    let service = mach_service(bundle, &extension)?;
    Client::new(&service, &requirement(&team, &[&extension]))
}

/// The extension's `NetworkExtension.NEMachServiceName`, from its copy in
/// the app: `Contents/Library/SystemExtensions/<id>.systemextension`.
fn mach_service(app: &NSBundle, extension: &str) -> Result<String, String> {
    let path = std::path::PathBuf::from(app.bundlePath().to_string())
        .join("Contents/Library/SystemExtensions")
        .join(format!("{extension}.systemextension"));
    let bundle = NSBundle::bundleWithPath(&NSString::from_str(&path.to_string_lossy()))
        .ok_or_else(|| format!("the app has no system extension at {}", path.display()))?;
    bundle
        .objectForInfoDictionaryKey(&NSString::from_str("NetworkExtension"))
        .and_then(|d| d.downcast::<NSDictionary>().ok())
        .and_then(|d| d.objectForKey(&NSString::from_str("NEMachServiceName")))
        .and_then(|s| s.downcast::<NSString>().ok())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("the system extension at {} names no Mach service", path.display()))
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
