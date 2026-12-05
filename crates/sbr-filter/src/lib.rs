//! sbr's per-app firewall, as far as it needs no platform: which app a
//! process belongs to, the rules and the firewall's decisions, per-flow and per-app meters,
//! daily totals and what is kept of them on disk. The content filter in the
//! macOS system extension (`sbr-tunnel-ext`) feeds it NetworkExtension's
//! flows and reports; the app reads it over XPC (`xpc`, macOS only).

pub mod engine;
pub mod identity;
#[cfg(target_os = "macos")]
pub mod process;
pub mod services;
pub mod store;
#[cfg(target_os = "macos")]
pub mod xpc;

pub use engine::{Engine, FlowId, NewFlow, Now};
pub use identity::{Facts, Identity, Own, Signing, identify};
pub use sbr_message::firewall as proto;
