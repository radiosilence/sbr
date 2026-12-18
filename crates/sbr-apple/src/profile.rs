//! Remote profile refresh from inside the tunnel.
//!
//! The download goes through the engine's own route rules (see
//! `sbr_engine::dispatch::Routed`), so it leaves through the tunnel's
//! outbounds like the device's other traffic: the profile host does not see
//! the device's address unless the rules send it `direct`, and a network
//! that blocks the host cannot block the update. It carries no
//! `User-Agent`. Applying a profile validates it before anything running is
//! touched.

use std::sync::Arc;

pub use sbr_engine::profile::{fetch, redact};
use sbr_engine::sbr_config::{InboundKind, Options};

use crate::tun_settings;

/// The inbound host-originated connections are routed as: the `tun` one,
/// which is where the device's own traffic arrives.
pub fn host_inbound(options: &Options) -> (Arc<str>, &'static str) {
    options
        .inbounds
        .iter()
        .find(|i| matches!(i.kind, InboundKind::Tun(_)))
        .or(options.inbounds.first())
        .map_or(("".into(), "tun"), |i| (i.tag.as_str().into(), i.kind.type_name()))
}

/// What applying a profile did. Values match `SBR_PROFILE_*` in sbr.h.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// Same text as the running config: nothing restarted.
    Unchanged = 0,
    Reloaded = 1,
    /// Valid, but its tun inbound asks for different interface settings:
    /// the host applies those, then calls `sbr_reload`. Nothing changed yet.
    NeedsNetworkSettings = 2,
}

/// True when `a` and `b` give the TUN different interface settings.
pub fn network_settings_differ(a: &Options, b: &Options) -> bool {
    tun_settings::network_settings(a).ok() != tun_settings::network_settings(b).ok()
}
