//! `inbounds`.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use serde_json::Value;

use crate::obj::{Diag, Obj};
use crate::{Error, Network, Result, prefixes, proxies, tag_or_index, types};

#[derive(Debug, Clone)]
pub struct Inbound {
    pub tag: String,
    pub kind: InboundKind,
}

#[derive(Debug, Clone)]
pub enum InboundKind {
    Mixed(ProxyInbound),
    Socks(ProxyInbound),
    Http(ProxyInbound),
    Shadowsocks(ShadowsocksInbound),
    Tun(TunInbound),
}

impl InboundKind {
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Mixed(_) => "mixed",
            Self::Socks(_) => "socks",
            Self::Http(_) => "http",
            Self::Shadowsocks(_) => "shadowsocks",
            Self::Tun(_) => "tun",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TunInbound {
    pub interface_name: Option<String>,
    pub mtu: Option<u32>,
    /// sbr extension: the largest UDP packet relayed with DF set (any IPv6
    /// packet counts as DF), as if UDP crossed a link of this MTU. Lets a
    /// profile take a large `mtu` for TCP, which sbr ends on the device,
    /// while apps' own QUIC stays small enough to fit one hysteria2
    /// datagram. Unset means no cap.
    pub udp_mtu: Option<u32>,
    /// Interface prefixes, e.g. 172.19.0.1/30 and fdfe:dcba:9876::1/126.
    pub address: Vec<ipnet::IpNet>,
    pub auto_route: bool,
    pub strict_route: bool,
    pub route_address: Vec<ipnet::IpNet>,
    pub route_exclude_address: Vec<ipnet::IpNet>,
    pub loopback_address: Vec<IpAddr>,
    pub udp_timeout: Option<Duration>,
    pub stack: Option<TunStack>,
}

/// sing-box's `stack`. sbr has two TCP implementations, the kernel's (via
/// NAT) and its own userspace one; UDP takes the same path under every
/// value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunStack {
    /// TCP terminated by the kernel.
    System,
    /// TCP terminated by sbr's userspace stack (sing-box: gVisor).
    Gvisor,
    /// sing-box: system TCP with gVisor UDP. sbr runs system TCP.
    Mixed,
}

#[derive(Debug, Clone)]
pub struct Listen {
    pub listen: IpAddr,
    pub listen_port: u16,
    pub tcp_fast_open: bool,
    pub tcp_keep_alive: Option<Duration>,
    pub disable_tcp_keep_alive: bool,
    pub udp_timeout: Option<Duration>,
}

#[derive(Debug, Clone, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone)]
pub struct ProxyInbound {
    pub listen: Listen,
    pub users: Vec<User>,
}

/// A Shadowsocks server with one key. sbr's own clients can also resume
/// streams through it (`resume` on the outbound).
#[derive(Debug, Clone)]
pub struct ShadowsocksInbound {
    pub listen: Listen,
    /// `None`: TCP and UDP.
    pub network: Option<Network>,
    pub method: String,
    pub password: String,
}

fn parse_listen(o: &mut Obj, diag: &mut Diag) -> Result<Listen> {
    let listen = match o.string("listen")? {
        Some(s) => s
            .parse::<IpAddr>()
            .map_err(|_| Error::at(&o.sub("listen"), format!("invalid address {s:?}")))?,
        None => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    let listen_port = o.get("listen_port")?;
    let l = Listen {
        listen,
        listen_port,
        tcp_fast_open: o.bool("tcp_fast_open")?,
        tcp_keep_alive: o.duration("tcp_keep_alive")?,
        disable_tcp_keep_alive: o.bool("disable_tcp_keep_alive")?,
        udp_timeout: o.duration("udp_timeout")?,
    };
    o.tolerate(
        diag,
        &[
            "tcp_multi_path",
            "udp_fragment",
            "reuse_addr",
            "tcp_keep_alive_interval",
            "routing_mark",
            "bind_interface",
        ],
    );
    // Legacy inbound sniff/resolve fields, removed in sing-box 1.13. We refuse
    // them rather than pretend: they changed routing decisions.
    for legacy in [
        "sniff",
        "sniff_override_destination",
        "sniff_timeout",
        "domain_strategy",
        "udp_disable_domain_unmapping",
        "detour",
        "proxy_protocol",
        "netns",
    ] {
        if o.has(legacy) {
            return Err(Error::at(
                &o.sub(legacy),
                "not supported by sbr; use route rule actions instead",
            ));
        }
    }
    Ok(l)
}

pub(crate) fn parse_inbound(mut o: Obj, i: usize, diag: &mut Diag) -> Result<Inbound> {
    let ty: String = o.req("type")?;
    let tag = tag_or_index(&mut o, i)?;
    let kind = match ty.as_str() {
        "mixed" | "socks" | "http" => {
            let listen = parse_listen(&mut o, diag)?;
            let users = o.get("users")?;
            if o.raw("set_system_proxy").is_some() {
                diag.warnings
                    .push(format!("{}.set_system_proxy: ignored by sbr", o.path()));
            }
            if ty == "http" && o.has("tls") {
                return Err(Error::at(&o.sub("tls"), "not supported by sbr yet"));
            }
            let p = ProxyInbound { listen, users };
            match ty.as_str() {
                "mixed" => InboundKind::Mixed(p),
                "socks" => InboundKind::Socks(p),
                _ => InboundKind::Http(p),
            }
        }
        "shadowsocks" => {
            let listen = parse_listen(&mut o, diag)?;
            let network = proxies::parse_network_list(&mut o, "network")?;
            let method: String = o.req("method")?;
            let password = o.string("password")?.unwrap_or_default();
            for k in ["users", "destinations", "multiplex", "managed"] {
                if o.has(k) {
                    return Err(Error::at(&o.sub(k), "not supported by sbr yet"));
                }
            }
            InboundKind::Shadowsocks(ShadowsocksInbound {
                listen,
                network,
                method,
                password,
            })
        }
        "tun" => InboundKind::Tun(parse_tun(&mut o, diag)?),
        other => {
            return Err(Error::at(
                &o.sub("type"),
                format!("inbound type {other:?} not supported by sbr yet"),
            ));
        }
    };
    o.finish()?;
    Ok(Inbound { tag, kind })
}

fn parse_tun(o: &mut Obj, diag: &mut Diag) -> Result<TunInbound> {
    let mut t = TunInbound {
        interface_name: o.string("interface_name")?,
        mtu: o.opt::<u32>("mtu")?.filter(|m| *m != 0),
        udp_mtu: match o.opt::<u32>("udp_mtu")?.filter(|m| *m != 0) {
            // QUIC's first packets are 1200-byte datagrams: 1248 bytes on IPv6.
            Some(m) if m < 1280 => {
                return Err(Error::at(
                    &o.sub("udp_mtu"),
                    format!("{m} is under 1280, the IPv6 minimum, and would drop QUIC's first packets"),
                ));
            }
            m => m,
        },
        address: prefixes(o, "address")?,
        auto_route: o.bool("auto_route")?,
        strict_route: o.bool("strict_route")?,
        route_address: prefixes(o, "route_address")?,
        route_exclude_address: prefixes(o, "route_exclude_address")?,
        loopback_address: o.list("loopback_address")?,
        udp_timeout: match o.raw("udp_timeout") {
            // Legacy integer seconds or a duration string.
            Some(Value::Number(n)) => n.as_u64().map(Duration::from_secs),
            Some(Value::String(s)) if !s.is_empty() => {
                Some(types::parse_duration(&s).map_err(|e| Error::at(&o.sub("udp_timeout"), e))?)
            }
            _ => None,
        },
        stack: match o.string("stack")?.as_deref() {
            None | Some("") => None,
            Some("system") => Some(TunStack::System),
            Some("gvisor") => Some(TunStack::Gvisor),
            Some("mixed") => Some(TunStack::Mixed),
            Some(s) => return Err(Error::at(&o.sub("stack"), format!("unknown stack {s:?}"))),
        },
    };
    // Deprecated split fields, still accepted by sing-box.
    for (legacy, into_route, exclude) in [
        ("inet4_address", false, false),
        ("inet6_address", false, false),
        ("inet4_route_address", true, false),
        ("inet6_route_address", true, false),
        ("inet4_route_exclude_address", false, true),
        ("inet6_route_exclude_address", false, true),
    ] {
        let v = prefixes(o, legacy)?;
        match (into_route, exclude) {
            (true, _) => t.route_address.extend(v),
            (_, true) => t.route_exclude_address.extend(v),
            _ => t.address.extend(v),
        }
    }
    if t.address.is_empty() {
        return Err(Error::at(&o.sub("address"), "missing interface address"));
    }
    for k in [
        "route_address_set",
        "route_exclude_address_set",
        "auto_redirect",
        "netns",
    ] {
        if o.has(k) {
            return Err(Error::at(&o.sub(k), "not supported by sbr yet"));
        }
    }
    o.tolerate(
        diag,
        &[
            "dns_mode",
            "dns_address",
            "iproute2_table_index",
            "iproute2_rule_index",
            "auto_redirect_input_mark",
            "auto_redirect_output_mark",
            "auto_redirect_reset_mark",
            "auto_redirect_tproxy_mark",
            "auto_redirect_nfqueue",
            "auto_redirect_iproute2_fallback_rule_index",
            "exclude_mptcp",
            "include_interface",
            "exclude_interface",
            "include_uid",
            "include_uid_range",
            "exclude_uid",
            "exclude_uid_range",
            "include_android_user",
            "include_package",
            "exclude_package",
            "include_mac_address",
            "exclude_mac_address",
            "udp_mapping",
            "udp_filtering",
            "udp_nat_max",
            "multi_queue",
            "platform",
            "gso",
            "endpoint_independent_nat",
        ],
    );
    Ok(t)
}
