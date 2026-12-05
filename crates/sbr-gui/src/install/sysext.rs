//! The Developer ID build ships the tunnel as a system extension, which is
//! activated (and approved by the user in System Settings) before the VPN
//! configuration can use it: SystemExtensionActivator.swift. Activating an
//! extension already active is cheap, so it runs before every install.
//!
//! macOS keeps running the extension it has until an app asks for another,
//! and only the containing app may ask. At launch the app compares the
//! version macOS has enabled with the one it ships, and asks for its own
//! when they differ (`install::Vpn::update_extension`).
//!
//! The build says so at run time with `SbrSystemExtension` in its
//! Info.plist, since one library serves both macOS apps.
//!
//! The delegate runs on the main queue, as the app's code does, so the
//! state is the main thread's own.

use std::cell::RefCell;
use std::time::{Duration, Instant};

use futures::channel::{mpsc, oneshot};
use futures::future::{self, Either};
use objc2::rc::Retained;
use objc2::runtime::{NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{MainThreadMarker, MainThreadOnly, Message as _, define_class, msg_send};
use objc2_foundation::{NSArray, NSBundle, NSError, NSNumber, NSString, NSURL};
use objc2_system_extensions::{
    OSSystemExtensionErrorCode, OSSystemExtensionErrorDomain, OSSystemExtensionManager, OSSystemExtensionProperties,
    OSSystemExtensionReplacementAction, OSSystemExtensionRequest, OSSystemExtensionRequestDelegate,
    OSSystemExtensionRequestResult,
};

pub const APPROVAL_NEEDED: &str = "allow sbr's network extension in System Settings, then connect again";
const REBOOT_NEEDED: &str = "restart your Mac to finish installing sbr's network extension";
/// macOS found no notarisation ticket for the extension, offline or online.
/// A fresh copy from the disk image carries one.
const NOT_VERIFIED: &str = "macOS could not verify sbr's network extension. move sbr to the bin, install it again from the disk image, then connect";

/// Whether this build runs its tunnel as a system extension: Info.plist's
/// `SbrSystemExtension`, or `SBR_SYSTEM_EXTENSION` for an unbundled run.
pub fn enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        if let Some(v) = std::env::var_os("SBR_SYSTEM_EXTENSION") {
            return v == "1";
        }
        let key = NSString::from_str("SbrSystemExtension");
        NSBundle::mainBundle()
            .objectForInfoDictionaryKey(&key)
            .and_then(|v| v.downcast::<NSNumber>().ok())
            .is_some_and(|v| v.boolValue())
    })
}

/// Opens System Settings where the user allows the extension.
pub fn open_settings() {
    let url = NSString::from_str("x-apple.systempreferences:com.apple.LoginItems-Settings.extension");
    if let Some(url) = NSURL::URLWithString(&url) {
        objc2_app_kit::NSWorkspace::sharedWorkspace().openURL(&url);
    }
}

#[derive(Default)]
struct State {
    /// The request waiting for the user's approval. It stays submitted and
    /// finishes by itself once they allow it, so no other is submitted.
    pending: Option<Retained<Activator>>,
    /// The request under way, kept alive: a request holds its delegate
    /// weakly.
    current: Option<(Retained<Activator>, Retained<OSSystemExtensionRequest>)>,
    /// Who waits on the request under way.
    waiting: Vec<oneshot::Sender<Result<(), String>>>,
    /// Told whenever `awaiting_approval` changes, with the error if the
    /// request then failed: nobody waits on a request once it asked.
    watchers: Vec<mpsc::UnboundedSender<Option<String>>>,
    /// The properties request under way, with who waits on it.
    probe: Option<Probe>,
    /// The version macOS had enabled when last asked.
    active: Option<String>,
    /// How the last activation ended.
    last: Option<Result<(), String>>,
}

struct Probe {
    prober: Retained<Prober>,
    /// Kept alive: a request holds its delegate weakly.
    _request: Retained<OSSystemExtensionRequest>,
    since: Instant,
    waiters: Vec<oneshot::Sender<Result<Vec<Installed>, String>>>,
}

/// How long a properties request may go unanswered before the next caller
/// submits a fresh one.
const STALE: Duration = Duration::from_secs(10);

/// An extension macOS knows, as a properties request answers.
#[derive(Clone, Debug)]
pub struct Installed {
    /// `CFBundleVersion`.
    pub version: String,
    pub enabled: bool,
    pub awaiting_approval: bool,
    pub uninstalling: bool,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
}

pub fn awaiting_approval() -> bool {
    STATE.with(|s| s.borrow().pending.is_some())
}

/// Changes to `awaiting_approval`, each with the error a request that had
/// waited for approval then failed with.
pub fn watch() -> mpsc::UnboundedReceiver<Option<String>> {
    let (tx, rx) = mpsc::unbounded();
    STATE.with(|s| s.borrow_mut().watchers.push(tx));
    rx
}

fn tell_watchers(state: &mut State, error: Option<String>) {
    state.watchers.retain(|w| w.unbounded_send(error.clone()).is_ok());
}

/// The `CFBundleVersion` of the extension this app ships, named as
/// `ne::tunnel_bundle_id` names it; none in an unbundled run.
pub fn embedded_version() -> Option<String> {
    let id = crate::ne::tunnel_bundle_id()?;
    sbr_control::xpc::embedded_version(&NSBundle::mainBundle(), &id)
}

/// Whether build `embedded` is newer than build `active`. Build numbers are
/// timestamps, compared as numbers; anything else is not newer.
pub fn newer(embedded: &str, active: &str) -> bool {
    match (embedded.parse::<u64>(), active.parse::<u64>()) {
        (Ok(e), Ok(a)) => e > a,
        _ => false,
    }
}

/// The versions of `identifier` macOS knows: the one enabled, and any
/// waiting for approval or a restart to be removed. Callers asking while a
/// request is under way share it, so repeated status reads do not pile up
/// requests; one unanswered for `STALE` is replaced. Gives up when `limit`
/// ends first, as when sysextd does not answer.
pub async fn installed(identifier: &str, limit: impl Future<Output = ()>) -> Result<Vec<Installed>, String> {
    let mtm = MainThreadMarker::new().ok_or("system extensions are asked about from the main thread")?;
    let (tx, rx) = oneshot::channel();
    let submit = STATE.with(|s| match &mut s.borrow_mut().probe {
        Some(p) if p.since.elapsed() < STALE => {
            p.waiters.push(tx);
            None
        }
        _ => Some(tx),
    });
    if let Some(tx) = submit {
        let prober: Retained<Prober> = unsafe { msg_send![Prober::alloc(mtm), init] };
        let request = unsafe {
            OSSystemExtensionRequest::propertiesRequestForExtension_queue(
                &NSString::from_str(identifier),
                dispatch2::DispatchQueue::main(),
            )
        };
        unsafe { request.setDelegate(Some(ProtocolObject::from_ref(&*prober))) };
        STATE.with(|s| {
            s.borrow_mut().probe = Some(Probe {
                prober,
                _request: request.clone(),
                since: Instant::now(),
                waiters: vec![tx],
            })
        });
        unsafe { OSSystemExtensionManager::sharedManager().submitRequest(&request) };
    }
    match future::select(rx, std::pin::pin!(limit)).await {
        Either::Left((Ok(found), _)) => found,
        Either::Left((Err(_), _)) => Err("the system extension request was dropped".into()),
        Either::Right(_) => Err("macOS did not say which system extension it runs".into()),
    }
}

/// The extension as automation reports it: the version shipped, the one
/// macOS had enabled when last asked, and an activation not finished.
pub fn state() -> sbr_control::ExtensionState {
    STATE.with(|s| {
        let s = s.borrow();
        let failed = s.last.as_ref().and_then(|r| r.clone().err());
        let pending = if s.pending.is_some() {
            Some("approval")
        } else if s.current.is_some() {
            Some("activating")
        } else if failed.as_deref() == Some(REBOOT_NEEDED) {
            Some("restart")
        } else {
            None
        };
        sbr_control::ExtensionState {
            embedded: embedded_version(),
            active: s.active.clone(),
            pending: pending.map(str::to_owned),
            error: failed.filter(|e| e != REBOOT_NEEDED && e != APPROVAL_NEEDED),
        }
    })
}

/// Activates the extension `identifier`, replacing an older version. Fails
/// with `APPROVAL_NEEDED` while the user has yet to allow it.
pub async fn activate(identifier: &str) -> Result<(), String> {
    let mtm = MainThreadMarker::new().ok_or("system extensions are activated from the main thread")?;
    let (tx, rx) = oneshot::channel();
    let submit = STATE.with(|s| {
        let mut s = s.borrow_mut();
        if s.pending.is_some() {
            return Err(APPROVAL_NEEDED.to_owned());
        }
        s.waiting.push(tx);
        Ok(s.current.is_none())
    })?;
    if submit {
        let activator: Retained<Activator> = unsafe { msg_send![Activator::alloc(mtm), init] };
        let request = unsafe {
            OSSystemExtensionRequest::activationRequestForExtension_queue(
                &NSString::from_str(identifier),
                dispatch2::DispatchQueue::main(),
            )
        };
        unsafe {
            request.setDelegate(Some(ProtocolObject::from_ref(&*activator)));
        }
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.current = Some((activator, request.clone()));
            s.last = None;
        });
        unsafe { OSSystemExtensionManager::sharedManager().submitRequest(&request) };
    }
    rx.await
        .unwrap_or_else(|_| Err("the system extension request was dropped".into()))
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements, and the class keeps
    // no state of its own.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "SbrSystemExtensionActivator"]
    struct Activator;

    unsafe impl NSObjectProtocol for Activator {}

    unsafe impl OSSystemExtensionRequestDelegate for Activator {
        #[unsafe(method(request:actionForReplacingExtension:withExtension:))]
        fn replacing(
            &self,
            _: &OSSystemExtensionRequest,
            _: &OSSystemExtensionProperties,
            _: &OSSystemExtensionProperties,
        ) -> OSSystemExtensionReplacementAction {
            OSSystemExtensionReplacementAction::Replace
        }

        #[unsafe(method(requestNeedsUserApproval:))]
        fn needs_approval(&self, _: &OSSystemExtensionRequest) {
            STATE.with(|s| {
                let mut s = s.borrow_mut();
                s.pending = Some(self.retain());
                s.last = None;
                for waiter in s.waiting.drain(..) {
                    let _ = waiter.send(Err(APPROVAL_NEEDED.to_owned()));
                }
                tell_watchers(&mut s, None);
            });
        }

        #[unsafe(method(request:didFinishWithResult:))]
        fn finished(&self, _: &OSSystemExtensionRequest, result: OSSystemExtensionRequestResult) {
            let r = if result == OSSystemExtensionRequestResult::WillCompleteAfterReboot {
                Err(REBOOT_NEEDED.to_owned())
            } else {
                Ok(())
            };
            self.finish(r);
        }

        #[unsafe(method(request:didFailWithError:))]
        fn failed(&self, _: &OSSystemExtensionRequest, error: &NSError) {
            let unverified = error.code() == OSSystemExtensionErrorCode::CodeSignatureInvalid.0
                && &*error.domain() == unsafe { OSSystemExtensionErrorDomain };
            self.finish(Err(if unverified {
                NOT_VERIFIED.to_owned()
            } else {
                error.localizedDescription().to_string()
            }));
        }
    }
);

impl Activator {
    fn finish(&self, result: Result<(), String>) {
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            if s.current.as_ref().is_some_and(|(a, _)| std::ptr::eq(&**a, self)) {
                s.current = None;
            }
            if s.pending.as_ref().is_some_and(|a| std::ptr::eq(&**a, self)) {
                s.pending = None;
                tell_watchers(&mut s, result.clone().err());
            }
            s.last = Some(result.clone());
            for waiter in s.waiting.drain(..) {
                let _ = waiter.send(result.clone());
            }
        });
    }
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements, and the class keeps
    // no state of its own.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "SbrSystemExtensionProber"]
    struct Prober;

    unsafe impl NSObjectProtocol for Prober {}

    unsafe impl OSSystemExtensionRequestDelegate for Prober {
        #[unsafe(method(request:actionForReplacingExtension:withExtension:))]
        fn replacing(
            &self,
            _: &OSSystemExtensionRequest,
            _: &OSSystemExtensionProperties,
            _: &OSSystemExtensionProperties,
        ) -> OSSystemExtensionReplacementAction {
            OSSystemExtensionReplacementAction::Cancel
        }

        #[unsafe(method(requestNeedsUserApproval:))]
        fn needs_approval(&self, _: &OSSystemExtensionRequest) {}

        #[unsafe(method(request:foundProperties:))]
        fn found(&self, _: &OSSystemExtensionRequest, properties: &NSArray<OSSystemExtensionProperties>) {
            let found = properties
                .iter()
                .map(|p| unsafe {
                    Installed {
                        version: p.bundleVersion().to_string(),
                        enabled: p.isEnabled(),
                        awaiting_approval: p.isAwaitingUserApproval(),
                        uninstalling: p.isUninstalling(),
                    }
                })
                .collect();
            self.finish(Ok(found));
        }

        #[unsafe(method(request:didFinishWithResult:))]
        fn finished(&self, _: &OSSystemExtensionRequest, _: OSSystemExtensionRequestResult) {
            self.finish(Ok(Vec::new()));
        }

        #[unsafe(method(request:didFailWithError:))]
        fn failed(&self, _: &OSSystemExtensionRequest, error: &NSError) {
            self.finish(Err(error.localizedDescription().to_string()));
        }
    }
);

impl Prober {
    /// Notes the version enabled and answers whoever waits on this request,
    /// once.
    fn finish(&self, result: Result<Vec<Installed>, String>) {
        let waiters = STATE.with(|s| {
            let mut s = s.borrow_mut();
            if !s.probe.as_ref().is_some_and(|p| std::ptr::eq(&*p.prober, self)) {
                return Vec::new();
            }
            if let Ok(found) = &result {
                s.active = found
                    .iter()
                    .find(|p| p.enabled && !p.uninstalling)
                    .map(|p| p.version.clone());
            }
            s.probe.take().map(|p| p.waiters).unwrap_or_default()
        });
        for tx in waiters {
            let _ = tx.send(result.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::newer;

    #[test]
    fn only_a_later_build_is_newer() {
        assert!(newer("202612051200", "202612011200"));
        assert!(!newer("202612011200", "202612051200"));
        assert!(!newer("202612051200", "202612051200"));
        assert!(newer("10", "9"));
        assert!(!newer("1", "unknown"));
    }
}
