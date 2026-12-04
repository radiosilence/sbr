//! The per-app firewall: sbr's content filter, `SbrFilterProvider`, which
//! runs in the Developer ID build's system extension beside the tunnel. Its
//! configuration is NetworkExtension's filter configuration
//! (`NEFilterManager`), separate from the VPN's, so it runs whether or not
//! the tunnel does.

use koan_kit::app::*;
use objc2_foundation::NSString;
use objc2_network_extension::{NEFilterManager, NEFilterProviderConfiguration};

use crate::ne::completed;

pub struct Firewall {
    /// Whether the filter is on, once the configuration has been read.
    pub enabled: Option<bool>,
    pub error: Option<String>,
    /// A change is being saved.
    pub busy: bool,
}

/// Whether this build can filter: only its system extension hosts the
/// filter provider.
pub fn supported() -> bool {
    crate::install::system_extension()
}

impl Firewall {
    pub fn new(cx: &mut Context<Self>) -> Self {
        let mut firewall = Firewall {
            enabled: None,
            error: None,
            busy: false,
        };
        if supported() {
            firewall.reload(cx);
        }
        firewall
    }

    /// Reads the filter configuration again.
    pub fn reload(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            let manager = unsafe { NEFilterManager::sharedManager() };
            let loaded = completed(|b| unsafe { manager.loadFromPreferencesWithCompletionHandler(b) }).await;
            let enabled = unsafe { manager.isEnabled() };
            let _ = this.update(cx, |f, cx| {
                match loaded {
                    Ok(()) => f.enabled = Some(enabled),
                    Err(e) => f.error = Some(e),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Turns the filter on or off. Turning it on the first time asks the
    /// user to allow sbr to filter network content.
    pub fn set_enabled(&mut self, on: bool, cx: &mut Context<Self>) {
        if self.busy || !supported() {
            return;
        }
        self.busy = true;
        self.error = None;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = save(on).await;
            let _ = this.update(cx, |f, cx| {
                f.busy = false;
                match result {
                    Ok(()) => f.enabled = Some(on),
                    Err(e) => f.error = Some(e),
                }
                cx.notify();
            });
        })
        .detach();
    }
}

async fn save(on: bool) -> Result<(), String> {
    let bundle = crate::ne::tunnel_bundle_id().ok_or("this build names no system extension")?;
    if on {
        // The extension that hosts the filter may be an older version, or
        // not yet allowed.
        crate::install::sysext::activate(&bundle).await?;
    }
    let manager = unsafe { NEFilterManager::sharedManager() };
    completed(|b| unsafe { manager.loadFromPreferencesWithCompletionHandler(b) }).await?;
    if unsafe { manager.providerConfiguration() }.is_none() {
        let config = unsafe { NEFilterProviderConfiguration::new() };
        unsafe {
            config.setFilterSockets(true);
            config.setFilterPackets(false);
            config.setFilterDataProviderBundleIdentifier(Some(&NSString::from_str(&bundle)));
            manager.setProviderConfiguration(Some(&config));
            manager.setLocalizedDescription(Some(&NSString::from_str("sbr")));
        }
    }
    unsafe { manager.setEnabled(on) };
    completed(|b| unsafe { manager.saveToPreferencesWithCompletionHandler(b) }).await
}
