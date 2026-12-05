//! The extension's XPC service, as the app and `sbrctl` reach it.
//!
//! The Mach service is named in the Info.plist of the extension embedded in
//! the app (found by the app's `SbrTunnelBundleIdentifier`), which is where
//! the extension reads the name it listens on. The name changes with each
//! build, so it is read rather than built. Until macOS has activated the
//! app's copy, the extension running is an older one: the client then
//! tries `<app group>.tunnel`, the name every build before the change
//! used. An older extension from a build that already used a name per
//! build cannot be reached until the new one is activated.
//!
//! The extension's signing identifier is the app's `SbrTunnelBundleIdentifier`
//! too, and the team comes from the caller's own signature (or else the app
//! group's prefix, which on macOS is the team). For an unbundled development
//! run of the app, `SBR_TUNNEL_BUNDLE_ID` overrides the identifier and
//! `SBR_MACH_SERVICE` the service.

use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use objc2::rc::Retained;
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
    let env = |key: &str| std::env::var(key).ok().filter(|s| !s.is_empty());
    let group = info("SbrAppGroup")?;
    let embedded = info("SbrTunnelBundleIdentifier");
    let extension = match env("SBR_TUNNEL_BUNDLE_ID") {
        Some(id) => id,
        None => embedded.clone()?,
    };
    let team = sbr_filter::process::own_signing()
        .team
        .or_else(|| group.split('.').next().map(str::to_owned))
        .ok_or("cannot tell sbr's team")?;
    let service = match env("SBR_MACH_SERVICE") {
        Some(s) => s,
        None => mach_service(bundle, &embedded?)?,
    };
    let legacy = format!("{group}.tunnel");
    let services: Vec<&str> = if service == legacy {
        vec![&service]
    } else {
        vec![&service, &legacy]
    };
    Client::new(&services, &requirement(&team, &[&extension]))
}

/// The extension `extension` as the app at `app` ships it:
/// `Contents/Library/SystemExtensions/<id>.systemextension`.
pub fn embedded(app: &NSBundle, extension: &str) -> Result<Retained<NSBundle>, String> {
    let path = std::path::PathBuf::from(app.bundlePath().to_string())
        .join("Contents/Library/SystemExtensions")
        .join(format!("{extension}.systemextension"));
    NSBundle::bundleWithPath(&NSString::from_str(&path.to_string_lossy()))
        .ok_or_else(|| format!("the app has no system extension at {}", path.display()))
}

/// The `CFBundleVersion` of the extension the app at `app` ships, named by
/// its `SbrTunnelBundleIdentifier`.
pub fn embedded_version(app: &NSBundle) -> Option<String> {
    let info = |b: &NSBundle, key: &str| {
        b.objectForInfoDictionaryKey(&NSString::from_str(key))
            .and_then(|s| s.downcast::<NSString>().ok())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
    };
    let id = info(app, "SbrTunnelBundleIdentifier")?;
    let extension = embedded(app, &id).ok()?;
    info(&extension, "CFBundleVersion")
}

/// The extension's `NetworkExtension.NEMachServiceName`, from its copy in
/// the app.
fn mach_service(app: &NSBundle, extension: &str) -> Result<String, String> {
    let bundle = embedded(app, extension)?;
    let path = bundle.bundlePath().to_string();
    bundle
        .objectForInfoDictionaryKey(&NSString::from_str("NetworkExtension"))
        .and_then(|d| d.downcast::<NSDictionary>().ok())
        .and_then(|d| d.objectForKey(&NSString::from_str("NEMachServiceName")))
        .and_then(|s| s.downcast::<NSString>().ok())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("the system extension at {path} names no Mach service"))
}

/// The client for the app bundle at `app`, for `sbrctl`.
pub fn client_at(app: &Path) -> Result<Client, String> {
    let bundle = bundle_at(app)?;
    client(&bundle)
}

/// The app bundle at `app`.
pub fn bundle_at(app: &Path) -> Result<Retained<NSBundle>, String> {
    NSBundle::bundleWithPath(&NSString::from_str(&app.to_string_lossy()))
        .ok_or_else(|| format!("no app bundle at {}", app.display()))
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
