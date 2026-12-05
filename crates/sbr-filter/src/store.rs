//! What the firewall keeps on disk: whether the app firewall is on, the rules, what each app is
//! called, and daily totals. One JSON file in the extension's private
//! directory, replaced whole.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::proto::AppKind;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Saved {
    #[serde(default)]
    pub trip: bool,
    /// Whether the app firewall lets macOS's own services through without a
    /// rule, the groups that move a lot of data aside.
    #[serde(default = "yes")]
    pub services: bool,
    /// Allowed (true) or not, by app key.
    #[serde(default)]
    pub rules: BTreeMap<String, bool>,
    #[serde(default)]
    pub known: BTreeMap<String, Meta>,
    /// By local date (`yyyymmdd`), each app's bytes up, down, and of those
    /// through sbr's tunnel, up and down.
    #[serde(default)]
    pub days: BTreeMap<u32, BTreeMap<String, [u64; 4]>>,
    /// The app each bare executable's key is the same program as.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub aliases: BTreeMap<String, String>,
    /// Rules set for a while, by app key.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub expiring: BTreeMap<String, Expiry>,
}

/// A rule set for a while: when it lapses, and the rule it replaced, which
/// comes back then.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq)]
pub struct Expiry {
    /// Unix milliseconds: wall-clock time, so it holds across restarts.
    pub at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<bool>,
}

impl Default for Saved {
    fn default() -> Self {
        Saved {
            trip: false,
            services: true,
            rules: BTreeMap::new(),
            known: BTreeMap::new(),
            days: BTreeMap::new(),
            aliases: BTreeMap::new(),
            expiring: BTreeMap::new(),
        }
    }
}

fn yes() -> bool {
    true
}

/// What an app is called, and the app it last ran under.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Meta {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default)]
    pub kind: AppKind,
    #[serde(default)]
    pub essential: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// For a catalogued macOS service, its signing identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
}

/// The saved state, or a fresh one if there is none or it does not parse.
pub fn load(path: &Path) -> Saved {
    std::fs::read(path)
        .ok()
        .and_then(|data| serde_json::from_slice(&data).ok())
        .unwrap_or_default()
}

/// Replaces the file atomically: written beside it, then renamed over it.
pub fn write(path: &Path, saved: &Saved) -> std::io::Result<()> {
    let data = serde_json::to_vec(saved).map_err(std::io::Error::other)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)
}

/// The local date of a Unix time, as `yyyymmdd`.
#[cfg(unix)]
pub fn local_day(unix_secs: i64) -> u32 {
    let t: libc::time_t = unix_secs as libc::time_t;
    // SAFETY: tm is plain data that localtime_r fills.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: valid pointers to a time and to the tm it fills.
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return 0;
    }
    (tm.tm_year as u32 + 1900) * 10_000 + (tm.tm_mon as u32 + 1) * 100 + tm.tm_mday as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let dir = std::env::temp_dir().join(format!("sbr-filter-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("firewall.json");
        assert_eq!(load(&path), Saved::default(), "missing reads as empty");
        let mut saved = Saved {
            trip: true,
            ..Saved::default()
        };
        saved.rules.insert("T/a.app".into(), true);
        saved
            .days
            .entry(20261204)
            .or_default()
            .insert("T/a.app".into(), [1, 2, 3, 4]);
        write(&path, &saved).unwrap();
        assert_eq!(load(&path), saved);
        std::fs::write(&path, b"{not json").unwrap();
        assert_eq!(load(&path), Saved::default(), "garbage reads as empty");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn local_days_look_like_dates() {
        let day = local_day(1_764_806_400); // 2025-12-04T00:00:00Z, give or take a zone
        assert!((20251203..=20251205).contains(&day), "{day}");
    }
}
