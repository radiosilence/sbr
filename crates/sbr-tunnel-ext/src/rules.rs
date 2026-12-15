//! What the tunnel does to a profile before running it: the app's log level,
//! tun stack and IPv6 overrides, then the user's personal rules.

pub use sbr_message::overrides::{Overrides, with_overrides};
pub use sbr_message::rules::{apply, changed_domains};
