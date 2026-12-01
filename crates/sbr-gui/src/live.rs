//! What the iOS Live Activity shows while the tunnel is up: the profile,
//! where traffic leaves (the outbound the outermost group resolves to) and
//! which server the device connects to first. The exit's public address is
//! looked up by the Swift side, through the tunnel (`apple/App/LiveActivity`).
//!
//! Plain data, worked out from the running groups and the active profile's
//! config, so it is tested here; `live_activity` hands it to Swift.

use serde::Serialize;
use serde_json::Value;

use crate::proto::Group;

/// The activity's content as the app reports it to Swift, which adds the
/// public address and renders it. `since` is Unix seconds.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    /// `on`, or `reconnecting` while the tunnel reasserts.
    pub state: &'static str,
    pub profile: String,
    /// The outbound traffic leaves by: its tag.
    pub exit: String,
    /// The server the device connects to: the first hop of the exit's
    /// detour chain, as `host` (no port). None for a direct exit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    /// The outbound the device connects to, when it is not the exit
    /// itself (a detour chain).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<f64>,
}

/// The route traffic takes: the exit outbound's tag, and the outbound and
/// server the device dials first.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Route {
    pub exit: String,
    pub entry_tag: Option<String>,
    pub entry: Option<String>,
}

/// Groups nested this deep are a loop in the config.
const DEPTH: usize = 16;

/// Where traffic goes. The running groups say what the outermost group
/// resolves to now (`now`, through nested groups); without any, the config
/// does: `route.final`, or the first outbound, followed through each group
/// to its default member. The exit's `detour` chain leads to the server
/// dialled first.
pub fn route(config: Option<&str>, groups: &[Group]) -> Option<Route> {
    let config: Option<Value> = config.and_then(|c| serde_json::from_str(c).ok());
    let config = config.as_ref();
    let exit = match groups.first() {
        Some(g) if !g.now.is_empty() => g.now.clone(),
        _ => {
            let c = config?;
            let start = c
                .pointer("/route/final")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| outbounds(c).next().and_then(tag).map(str::to_owned))?;
            leaf(c, &start)
        }
    };
    let mut route = Route {
        exit: exit.clone(),
        ..Route::default()
    };
    let Some(c) = config else { return Some(route) };
    // Follow the detour chain from the exit to the hop the device dials.
    let mut hop = exit.clone();
    for _ in 0..DEPTH {
        let Some(o) = find(c, &hop) else { break };
        match o.get("detour").and_then(Value::as_str) {
            Some(next) if !next.is_empty() => hop = leaf(c, next),
            _ => break,
        }
    }
    if let Some(o) = find(c, &hop) {
        route.entry = server(o);
    }
    if hop != exit {
        route.entry_tag = Some(hop);
    }
    Some(route)
}

/// A group's member as the config chooses it with nothing running: a
/// selector's `default`, else its first member; a urltest's first.
fn leaf(c: &Value, start: &str) -> String {
    let mut tag = start.to_owned();
    for _ in 0..DEPTH {
        let Some(o) = find(c, &tag) else { break };
        let kind = o.get("type").and_then(Value::as_str).unwrap_or_default();
        if !matches!(kind, "selector" | "urltest") {
            break;
        }
        let next = o
            .get("default")
            .and_then(Value::as_str)
            .filter(|_| kind == "selector")
            .or_else(|| o.get("outbounds")?.as_array()?.first()?.as_str());
        match next {
            Some(n) => tag = n.to_owned(),
            None => break,
        }
    }
    tag
}

fn outbounds(c: &Value) -> impl Iterator<Item = &Value> {
    ["outbounds", "endpoints"]
        .into_iter()
        .filter_map(|k| c.get(k)?.as_array())
        .flatten()
}

fn tag(o: &Value) -> Option<&str> {
    o.get("tag").and_then(Value::as_str)
}

fn find<'a>(c: &'a Value, wanted: &str) -> Option<&'a Value> {
    outbounds(c).find(|o| tag(o) == Some(wanted))
}

/// The host an outbound or endpoint dials: `server`, or a WireGuard
/// endpoint's first peer's `address`.
fn server(o: &Value) -> Option<String> {
    o.get("server")
        .and_then(Value::as_str)
        .or_else(|| o.get("peers")?.as_array()?.first()?.get("address")?.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::Member;

    fn group(tag: &str, now: &str) -> Group {
        Group {
            tag: tag.into(),
            kind: "selector".into(),
            selected: now.into(),
            now: now.into(),
            delay: None,
            members: vec![Member {
                tag: now.into(),
                kind: "vless".into(),
                delay: None,
                degraded: None,
                reason: None,
                retry_in: None,
            }],
        }
    }

    const CONFIG: &str = r#"{
        "outbounds": [
            {"type": "selector", "tag": "proxy", "outbounds": ["auto", "nl", "chain"], "default": "auto"},
            {"type": "urltest", "tag": "auto", "outbounds": ["nl", "de"]},
            {"type": "vless", "tag": "nl", "server": "nl.example.net", "server_port": 443},
            {"type": "hysteria2", "tag": "de", "server": "203.0.113.9", "server_port": 443},
            {"type": "trojan", "tag": "chain", "server": "exit.example.org", "server_port": 443, "detour": "hop"},
            {"type": "shadowsocks", "tag": "hop", "server": "hop.example.com", "server_port": 8388},
            {"type": "direct", "tag": "direct"}
        ],
        "endpoints": [
            {"type": "wireguard", "tag": "wg", "peers": [{"address": "wg.example.net", "port": 51820}]}
        ],
        "route": {"final": "proxy"}
    }"#;

    #[test]
    fn the_running_groups_name_the_exit() {
        let r = route(Some(CONFIG), &[group("proxy", "de")]).unwrap();
        assert_eq!(
            r,
            Route {
                exit: "de".into(),
                entry_tag: None,
                entry: Some("203.0.113.9".into()),
            }
        );
    }

    #[test]
    fn a_detour_chain_enters_at_its_first_hop() {
        let r = route(Some(CONFIG), &[group("proxy", "chain")]).unwrap();
        assert_eq!(r.exit, "chain");
        assert_eq!(r.entry_tag.as_deref(), Some("hop"));
        assert_eq!(r.entry.as_deref(), Some("hop.example.com"));
    }

    #[test]
    fn without_groups_the_config_decides() {
        // route.final → proxy → its default, auto → its first member, nl.
        let r = route(Some(CONFIG), &[]).unwrap();
        assert_eq!(r.exit, "nl");
        assert_eq!(r.entry.as_deref(), Some("nl.example.net"));
    }

    #[test]
    fn wireguard_endpoints_enter_at_their_peer() {
        let r = route(Some(CONFIG), &[group("proxy", "wg")]).unwrap();
        assert_eq!(r.entry.as_deref(), Some("wg.example.net"));
    }

    #[test]
    fn direct_has_no_server() {
        let r = route(Some(CONFIG), &[group("proxy", "direct")]).unwrap();
        assert_eq!(r.exit, "direct");
        assert_eq!(r.entry, None);
    }

    #[test]
    fn groups_alone_still_name_the_exit() {
        let r = route(None, &[group("proxy", "nl")]).unwrap();
        assert_eq!(r.exit, "nl");
        assert_eq!(r.entry, None);
        assert_eq!(route(None, &[]), None);
    }

    #[test]
    fn a_detour_loop_ends() {
        let c = r#"{"outbounds": [
            {"type": "vless", "tag": "a", "server": "a.example", "detour": "b"},
            {"type": "vless", "tag": "b", "server": "b.example", "detour": "a"}
        ]}"#;
        assert!(route(Some(c), &[]).is_some());
    }

    #[test]
    fn reports_encode_as_swift_reads_them() {
        let r = Report {
            state: "on",
            profile: "home".into(),
            exit: "nl".into(),
            entry: Some("nl.example.net".into()),
            entry_tag: None,
            since: Some(1_700_000_000.0),
        };
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"state":"on","profile":"home","exit":"nl","entry":"nl.example.net","since":1700000000.0}"#
        );
    }
}
