//! What the tunnel does to a profile before running it, besides the
//! personal rules: the app's log level, tun stack and IPv6 settings.

use serde_json::{Map, Value, json};

/// What the app overrides in every profile the tunnel runs.
#[derive(Clone, Copy, Debug, Default)]
pub struct Overrides<'a> {
    /// Replaces `log.level`.
    pub level: Option<&'a str>,
    /// Every tun inbound's `stack`.
    pub stack: Option<&'a str>,
    /// IPv6 through the tunnel. Off, a tun inbound loses its IPv6 addresses
    /// and IPv6 is refused inside the tunnel (`tun_settings` still routes it
    /// there, so it leaks nowhere). On, a tun inbound with `udp_mtu` runs at
    /// that MTU: an IPv6 datagram over the cap is otherwise dropped, since
    /// IPv6 cannot be fragmented on the way, and an app that does not find
    /// its own path MTU, such as a VPN nested in the tunnel, loses every one.
    /// At the smaller MTU the system fragments it instead.
    pub ipv6: bool,
}

/// The config with the overrides applied; unchanged if it is not plain JSON.
pub fn with_overrides(config: &str, o: Overrides) -> String {
    let Ok(Value::Object(mut root)) = serde_json::from_str::<Value>(config) else {
        return config.to_owned();
    };
    let before = root.clone();
    if let Some(level) = o.level {
        let log = root.entry("log").or_insert_with(|| Value::Object(Map::new()));
        if !log.is_object() {
            *log = Value::Object(Map::new());
        }
        log["level"] = json!(level);
    }
    if let Some(Value::Array(inbounds)) = root.get_mut("inbounds") {
        for i in inbounds.iter_mut() {
            if i.get("type").and_then(Value::as_str) == Some("tun")
                && let Some(i) = i.as_object_mut()
            {
                if let Some(stack) = o.stack {
                    i.insert("stack".into(), json!(stack));
                }
                if o.ipv6 {
                    cap_mtu(i);
                } else {
                    drop_ipv6(i);
                }
            }
        }
    }
    if root == before {
        return config.to_owned();
    }
    serde_json::to_string(&Value::Object(root)).unwrap_or_else(|_| config.to_owned())
}

/// `mtu` lowered to `udp_mtu`, when the inbound sets one.
fn cap_mtu(tun: &mut Map<String, Value>) {
    let Some(cap) = tun.get("udp_mtu").and_then(Value::as_u64).filter(|c| *c > 0) else {
        return;
    };
    // sbr's own default when unset or 0.
    let mtu = tun
        .get("mtu")
        .and_then(Value::as_u64)
        .filter(|m| *m > 0)
        .unwrap_or(9000);
    if mtu > cap {
        tun.insert("mtu".into(), json!(cap));
    }
}

/// The inbound's IPv6 addresses removed, in `address` and the legacy
/// `inet6_address`, unless the tunnel needs one: with no IPv4 address to give
/// the interface, or none wider than /31, which leaves the tunnel's DNS
/// server on the IPv6 address after it (`tun_settings`).
fn drop_ipv6(tun: &mut Map<String, Value>) {
    let v4 = |v: &Value| v.as_str().is_some_and(|a| !a.contains(':'));
    let list = |v: Option<&Value>| -> Vec<Value> {
        match v {
            Some(Value::Array(a)) => a.clone(),
            Some(s @ Value::String(_)) => vec![s.clone()],
            _ => Vec::new(),
        }
    };
    let kept: Vec<Value> = list(tun.get("address")).into_iter().filter(v4).collect();
    let has_dns = kept
        .iter()
        .chain(&list(tun.get("inet4_address")))
        .filter_map(Value::as_str)
        .any(|a| {
            a.split_once('/')
                .and_then(|(_, p)| p.parse::<u8>().ok())
                .is_some_and(|p| p < 32)
        });
    if !has_dns {
        return;
    }
    if tun.contains_key("address") {
        tun.insert("address".into(), Value::Array(kept));
    }
    tun.remove("inet6_address");
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = r#"{"inbounds":[{"type":"tun","tag":"tun-in"},{"type":"mixed"}],
        "outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy"}],
        "route":{"rules":[{"action":"sniff"},{"protocol":"dns","action":"hijack-dns"},{"ip_is_private":true,"outbound":"direct"}]}}"#;

    fn run(config: &str, o: Overrides) -> Value {
        serde_json::from_str(&with_overrides(config, o)).unwrap()
    }

    #[test]
    fn overrides_set_level_and_tun_stack() {
        let out = run(
            CONFIG,
            Overrides {
                level: Some("debug"),
                stack: Some("gvisor"),
                ipv6: true,
            },
        );
        assert_eq!(out["log"]["level"], "debug");
        assert_eq!(out["inbounds"][0]["stack"], "gvisor");
        assert!(out["inbounds"][1].get("stack").is_none());
    }

    #[test]
    fn no_overrides_leave_the_text_alone() {
        let on = Overrides {
            ipv6: true,
            ..Overrides::default()
        };
        assert_eq!(with_overrides("// comment\n{}", on), "// comment\n{}");
        let debug = Overrides {
            level: Some("debug"),
            ..on
        };
        assert_eq!(with_overrides("// comment\n{}", debug), "// comment\n{}");
        let plain = r#"{"inbounds":[{"type":"tun","address":["172.19.0.1/30","fdfe::1/126"]}]}"#;
        assert_eq!(with_overrides(plain, on), plain, "nothing to change, so the same text");
    }

    const TUN: &str = r#"{"inbounds":[{"type":"tun","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"],
        "inet6_address":"fdfe::1/126","mtu":9000,"udp_mtu":1280}]}"#;

    #[test]
    fn ipv6_off_leaves_the_tunnel_ipv4_at_its_mtu() {
        let t = &run(TUN, Overrides::default())["inbounds"][0];
        assert_eq!(t["address"], json!(["172.19.0.1/30"]));
        assert!(t.get("inet6_address").is_none());
        assert_eq!(t["mtu"], 9000);
    }

    #[test]
    fn ipv6_off_keeps_an_ipv6_only_tunnel_addressed() {
        let v6 = r#"{"inbounds":[{"type":"tun","address":"fdfe::1/126"}]}"#;
        assert_eq!(with_overrides(v6, Overrides::default()), v6);
    }

    #[test]
    fn ipv6_off_keeps_ipv6_when_it_holds_the_dns_address() {
        // A /32 leaves no IPv4 address after it for DNS, so DNS is on fdfe::2.
        let v4_32 = r#"{"inbounds":[{"type":"tun","address":["172.19.0.1/32","fdfe::1/126"]}]}"#;
        assert_eq!(with_overrides(v4_32, Overrides::default()), v4_32);
        let legacy = r#"{"inbounds":[{"type":"tun","inet4_address":"172.19.0.1/30","inet6_address":"fdfe::1/126"}]}"#;
        let t = &run(legacy, Overrides::default())["inbounds"][0];
        assert!(t.get("inet6_address").is_none());
        assert!(t.get("address").is_none());
    }

    #[test]
    fn ipv6_on_runs_at_udp_mtu() {
        let on = Overrides {
            ipv6: true,
            ..Overrides::default()
        };
        let t = &run(TUN, on)["inbounds"][0];
        assert_eq!(t["address"].as_array().unwrap().len(), 2);
        assert_eq!(t["mtu"], 1280);
        let unset = r#"{"inbounds":[{"type":"tun","address":"172.19.0.1/30","udp_mtu":1400}]}"#;
        assert_eq!(run(unset, on)["inbounds"][0]["mtu"], 1400, "from sbr's default of 9000");
        let small = r#"{"inbounds":[{"type":"tun","address":"172.19.0.1/30","mtu":1280,"udp_mtu":1400}]}"#;
        assert_eq!(with_overrides(small, on), small);
        let uncapped = r#"{"inbounds":[{"type":"tun","address":"172.19.0.1/30","mtu":9000}]}"#;
        assert_eq!(with_overrides(uncapped, on), uncapped);
    }
}
