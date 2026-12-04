//! Which app a process belongs to: the key its rule and totals are kept
//! under, and how it is shown.
//!
//! A key should survive the app updating itself. A team-signed process is
//! keyed by its team and signing identifier, so a tool whose executable is
//! named after its version on every update (as Claude Code's is) stays one
//! app; a process inside an application bundle is keyed by its outermost
//! bundle, so helpers and XPC services count as the app. Unsigned tools fall
//! back to their path, with version-looking directories (`Cellar/wget/1.24.5`)
//! wildcarded so an upgrade keeps the rule.

use crate::proto::AppKind;

/// A process's code signature, as the kernel validated it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Signing {
    pub identifier: Option<String>,
    pub team: Option<String>,
    /// Part of the operating system.
    pub platform: bool,
}

/// What identifies a process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub pid: i32,
    pub path: Option<String>,
    /// The kernel's short name, for when the path is unknown.
    pub name: String,
    pub signing: Signing,
}

/// An app, as rules and totals know it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub key: String,
    pub name: String,
    /// The bundle, or the executable: what its icon is drawn from.
    pub path: Option<String>,
    pub kind: AppKind,
    /// Never blocked.
    pub essential: bool,
    /// For a team-signed app's main executable, the key the same executable
    /// has outside its bundle: a copy run from elsewhere, such as a
    /// command-line launcher, counts as the app. Helpers have none, since
    /// several apps may ship the same one.
    pub signed: Option<String>,
    /// A macOS service that uses little data and that the Mac is the worse
    /// without: allowed with the app firewall on until it is given a rule.
    pub quiet: bool,
}

/// The key of sbr's own tunnel connections.
pub const TUNNEL: &str = "sbr/tunnel";

/// What keeps a Mac on the network: name resolution, DHCP and the network
/// configuration, the clock, certificate checks and NetworkExtension
/// itself. The app firewall never blocks them, whatever their rule.
const ESSENTIAL: &[&str] = &[
    "com.apple.mDNSResponder",
    "com.apple.mDNSResponderHelper",
    "com.apple.configd",
    "com.apple.timed",
    "com.apple.trustd",
    "com.apple.nesessionmanager",
];

/// macOS services that use little data and that the app firewall allows unless
/// told otherwise: push notifications, iMessage and FaceTime, calendar and
/// contact sync, Apple Account sign-in, location, the captive portal check
/// for hotel and café Wi-Fi, and AirDrop, Handoff and iPhone pairing, which
/// mostly stay on the local network. Updates, iCloud Drive and Photos, and
/// downloaded assets are left out: they are where the data goes.
const QUIET: &[&str] = &[
    "com.apple.apsd",
    "com.apple.identityservicesd",
    "com.apple.imagent",
    "com.apple.dataaccess.dataaccessd",
    "com.apple.akd",
    "com.apple.locationd",
    "com.apple.captiveagent",
    "com.apple.sharingd",
    "com.apple.rapportd",
    "com.apple.CoreDevice.remotepairingd",
];

/// Who is asking: the filter's own process and its team.
#[derive(Clone, Debug, Default)]
pub struct Own {
    pub pid: i32,
    pub team: Option<String>,
}

pub fn identify(p: &Facts, own: &Own) -> Identity {
    if p.pid == own.pid {
        return Identity {
            key: TUNNEL.into(),
            name: "sbr tunnel".into(),
            path: None,
            kind: AppKind::Tunnel,
            essential: true,
            signed: None,
            quiet: false,
        };
    }
    let s = &p.signing;
    let ours =
        s.team.is_some() && s.team == own.team && s.identifier.as_deref().is_some_and(|i| i.starts_with("cc.blit.sbr"));
    let essential = ours || (s.platform && s.identifier.as_deref().is_some_and(|i| ESSENTIAL.contains(&i)));
    let quiet = s.platform && s.identifier.as_deref().is_some_and(|i| QUIET.contains(&i));
    let base = p.path.as_deref().and_then(basename).unwrap_or(&p.name);

    if let Some(bundle) = p.path.as_deref().and_then(outermost_bundle) {
        let file = basename(bundle).unwrap_or(bundle);
        let key = match (&s.team, s.platform) {
            (Some(team), _) => format!("{team}/{file}"),
            (None, true) => format!("apple/{file}"),
            (None, false) => format!("bundle:{}", stable_path(bundle)),
        };
        return Identity {
            key,
            name: file.trim_end_matches(".app").to_owned(),
            path: Some(bundle.to_owned()),
            kind: AppKind::App,
            essential,
            signed: p
                .path
                .as_deref()
                .and_then(|path| path.strip_prefix(bundle)?.strip_prefix("/Contents/MacOS/"))
                .filter(|exe| !exe.contains('/'))
                .and(s.team.as_ref().zip(s.identifier.as_ref()))
                .map(|(t, i)| format!("{t}/{i}")),
            quiet,
        };
    }

    let (key, name, kind) = match (&s.team, &s.identifier, s.platform) {
        (Some(team), Some(id), _) => {
            // A versioned executable name says nothing; the identifier's
            // last part does.
            let name = if base.starts_with(|c: char| c.is_ascii_digit()) {
                id.rsplit('.').next().unwrap_or(id)
            } else {
                base
            };
            (format!("{team}/{id}"), name, AppKind::Tool)
        }
        (None, Some(id), true) => (format!("apple/{id}"), base, AppKind::System),
        _ => match p.path.as_deref() {
            Some(path) => (format!("path:{}", stable_path(path)), base, AppKind::Tool),
            None if !p.name.is_empty() => (format!("name:{}", p.name), base, AppKind::Tool),
            None => ("unknown".into(), "unknown", AppKind::Tool),
        },
    };
    Identity {
        key,
        name: name.to_owned(),
        path: p.path.clone(),
        kind,
        essential,
        signed: None,
        quiet,
    }
}

fn basename(path: &str) -> Option<&str> {
    path.trim_end_matches('/').rsplit('/').next().filter(|s| !s.is_empty())
}

/// `/Applications/X.app` from anything inside it, helpers in nested
/// bundles included.
fn outermost_bundle(path: &str) -> Option<&str> {
    let end = path.find(".app/")?;
    Some(&path[..end + ".app".len()])
}

/// `path` with each version-looking directory (a digit, then at least one
/// dot) replaced by `*`.
pub fn stable_path(path: &str) -> String {
    let parts: Vec<&str> = path.split('/').collect();
    let last = parts.len().saturating_sub(1);
    parts
        .iter()
        .enumerate()
        .map(|(i, part)| {
            let versioned = part.starts_with(|c: char| c.is_ascii_digit()) && part.contains('.');
            // The executable's own name stays: it is what the user knows.
            if versioned && i != last { "*" } else { part }
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(path: &str, id: Option<&str>, team: Option<&str>, platform: bool) -> Facts {
        Facts {
            pid: 100,
            path: Some(path.into()),
            name: basename(path).unwrap_or_default().into(),
            signing: Signing {
                identifier: id.map(Into::into),
                team: team.map(Into::into),
                platform,
            },
        }
    }

    fn own() -> Own {
        Own {
            pid: 1,
            team: Some("2256Q92VF2".into()),
        }
    }

    #[test]
    fn versioned_tools_keep_one_key() {
        let a = identify(
            &facts(
                "/Users/jc/.local/share/claude/versions/2.1.336",
                Some("com.anthropic.claude-code"),
                Some("Q6L2SF6YDW"),
                false,
            ),
            &own(),
        );
        let b = identify(
            &facts(
                "/Users/jc/.local/share/claude/versions/2.1.340",
                Some("com.anthropic.claude-code"),
                Some("Q6L2SF6YDW"),
                false,
            ),
            &own(),
        );
        assert_eq!(a.key, "Q6L2SF6YDW/com.anthropic.claude-code");
        assert_eq!(a.key, b.key);
        assert_eq!(a.name, "claude-code");
        assert_eq!(a.kind, AppKind::Tool);
    }

    #[test]
    fn helpers_count_as_their_app() {
        let main = identify(
            &facts(
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                Some("com.google.Chrome"),
                Some("EQHXZ8M8AV"),
                false,
            ),
            &own(),
        );
        let helper = identify(
            &facts(
                "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/131.0.6778.86/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
                Some("com.google.Chrome.helper"),
                Some("EQHXZ8M8AV"),
                false,
            ),
            &own(),
        );
        assert_eq!(main.key, "EQHXZ8M8AV/Google Chrome.app");
        assert_eq!(helper.key, main.key);
        assert_eq!(helper.name, "Google Chrome");
        assert_eq!(helper.path.as_deref(), Some("/Applications/Google Chrome.app"));
        assert_eq!(main.kind, AppKind::App);
    }

    #[test]
    fn apple_tools_and_essentials() {
        let curl = identify(&facts("/usr/bin/curl", Some("com.apple.curl"), None, true), &own());
        assert_eq!(curl.key, "apple/com.apple.curl");
        assert_eq!(curl.name, "curl");
        assert_eq!(curl.kind, AppKind::System);
        assert!(!curl.essential);
        let dns = identify(
            &facts("/usr/sbin/mDNSResponder", Some("com.apple.mDNSResponder"), None, true),
            &own(),
        );
        assert!(dns.essential);
        let safari = identify(
            &facts(
                "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari",
                Some("com.apple.Safari"),
                None,
                true,
            ),
            &own(),
        );
        assert_eq!(safari.key, "apple/Safari.app");
        // Not essential just for being Apple's, and a lookalike is not ours.
        let fake = identify(
            &facts("/tmp/x", Some("com.apple.mDNSResponder"), Some("EVILTEAM00"), false),
            &own(),
        );
        assert!(!fake.essential);
    }

    #[test]
    fn unsigned_tools_survive_upgrades() {
        let wget = identify(
            &facts("/opt/homebrew/Cellar/wget/1.24.5/bin/wget", Some("wget"), None, false),
            &own(),
        );
        assert_eq!(wget.key, "path:/opt/homebrew/Cellar/wget/*/bin/wget");
        assert_eq!(wget.name, "wget");
        assert_eq!(
            stable_path("/usr/local/lib/python3.12/bin/x"),
            "/usr/local/lib/python3.12/bin/x"
        );
        assert_eq!(stable_path("/a/2.0/b/3.1.4"), "/a/*/b/3.1.4");
    }

    #[test]
    fn sbr_itself_is_essential() {
        let tunnel = identify(
            &Facts {
                pid: 1,
                ..Facts::default()
            },
            &own(),
        );
        assert_eq!(tunnel.key, TUNNEL);
        assert!(tunnel.essential);
        let app = identify(
            &facts(
                "/Applications/sbr.app/Contents/MacOS/sbr",
                Some("cc.blit.sbr.mac"),
                Some("2256Q92VF2"),
                false,
            ),
            &own(),
        );
        assert!(app.essential);
        assert_eq!(app.key, "2256Q92VF2/sbr.app");
    }

    #[test]
    fn unknown_processes() {
        let p = Facts {
            pid: 5,
            path: None,
            name: "mystery".into(),
            signing: Signing::default(),
        };
        assert_eq!(identify(&p, &own()).key, "name:mystery");
        assert_eq!(
            identify(
                &Facts {
                    pid: 5,
                    ..Facts::default()
                },
                &own()
            )
            .key,
            "unknown"
        );
    }

    #[test]
    fn a_bundled_executable_says_what_it_is_called_bare() {
        let own = Own::default();
        let bundled = identify(
            &facts(
                "/Users/u/.local/share/herdr-core/active/Herdr Core.app/Contents/MacOS/herdr-core",
                Some("dev.herdr.core"),
                Some("T"),
                false,
            ),
            &own,
        );
        let bare = identify(
            &facts(
                "/Users/u/.local/bin/herdr-core",
                Some("dev.herdr.core"),
                Some("T"),
                false,
            ),
            &own,
        );
        let helper = identify(
            &facts(
                "/A/Claude.app/Contents/Resources/bin/claude",
                Some("claude"),
                Some("T"),
                false,
            ),
            &own,
        );
        assert_eq!(helper.signed, None, "only the main executable");
        assert_eq!(bundled.key, "T/Herdr Core.app");
        assert_eq!(bundled.signed.as_deref(), Some(bare.key.as_str()));
        assert_eq!(bare.signed, None);
    }

    #[test]
    fn only_listed_macos_services_are_quiet() {
        let own = Own::default();
        let apsd = identify(&facts("/S/apsd", Some("com.apple.apsd"), None, true), &own);
        let assets = identify(
            &facts("/S/mobileassetd", Some("com.apple.mobileassetd"), None, true),
            &own,
        );
        let fake = identify(&facts("/u/apsd", Some("com.apple.apsd"), Some("T"), false), &own);
        assert!(apsd.quiet);
        assert!(!assets.quiet);
        assert!(!fake.quiet, "only the system's own copy");
    }
}
