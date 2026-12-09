//! `outbounds` and `endpoints`, and the dialer and server fields every
//! protocol shares.

use std::time::Duration;

use crate::obj::{Diag, Obj};
use crate::tls::{self, Multiplex, TlsOutbound, headers};
use crate::{
    AnyTlsOutbound, DomainResolver, Error, Hysteria2Outbound, Result, ShadowTlsOutbound, SshOutbound, TrojanOutbound,
    TuicOutbound, UdpOverTcp, VlessOutbound, VmessOutbound, WireGuardEndpoint, dns, proxies, proxy, quic, tag_or_index,
    wireguard,
};

#[derive(Debug, Clone)]
pub struct Outbound {
    pub tag: String,
    pub kind: OutboundKind,
}

#[derive(Debug, Clone)]
pub enum OutboundKind {
    Direct(Dial),
    Block,
    Socks(SocksOutbound),
    Http(HttpOutbound),
    Shadowsocks(ShadowsocksOutbound),
    Trojan(TrojanOutbound),
    Vless(VlessOutbound),
    Vmess(VmessOutbound),
    Hysteria2(Hysteria2Outbound),
    Tuic(TuicOutbound),
    Selector(Selector),
    UrlTest(UrlTest),
    ShadowTls(ShadowTlsOutbound),
    AnyTls(AnyTlsOutbound),
    Ssh(SshOutbound),
    /// From `endpoints[]`; endpoints share the outbound tag namespace and
    /// are appended after the outbounds.
    WireGuard(Box<WireGuardEndpoint>),
}

impl OutboundKind {
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Direct(_) => "direct",
            Self::Block => "block",
            Self::Socks(_) => "socks",
            Self::Http(_) => "http",
            Self::Shadowsocks(_) => "shadowsocks",
            Self::Trojan(_) => "trojan",
            Self::Vless(_) => "vless",
            Self::Vmess(_) => "vmess",
            Self::Hysteria2(_) => "hysteria2",
            Self::Tuic(_) => "tuic",
            Self::Selector(_) => "selector",
            Self::UrlTest(_) => "urltest",
            Self::ShadowTls(_) => "shadowtls",
            Self::AnyTls(_) => "anytls",
            Self::Ssh(_) => "ssh",
            Self::WireGuard(_) => "wireguard",
        }
    }
}

/// Outbound dialer options shared by every protocol.
#[derive(Debug, Clone, Default)]
pub struct Dial {
    pub detour: Option<String>,
    pub connect_timeout: Option<Duration>,
    pub tcp_fast_open: bool,
    pub tcp_keep_alive: Option<Duration>,
    pub disable_tcp_keep_alive: bool,
    pub bind_interface: Option<String>,
    pub domain_strategy: Option<DomainStrategy>,
    /// DNS server (and query options) for resolving the domains this dialer
    /// connects to.
    pub domain_resolver: Option<DomainResolver>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainStrategy {
    #[serde(rename = "")]
    AsIs,
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerAddr {
    pub server: String,
    pub server_port: u16,
}

#[derive(Debug, Clone)]
pub struct SocksOutbound {
    pub server: ServerAddr,
    pub dial: Dial,
    pub version: String,
    pub username: Option<String>,
    pub password: Option<String>,
    /// `None`: TCP and UDP.
    pub network: Option<Network>,
    pub udp_over_tcp: Option<UdpOverTcp>,
    /// sbr extension: `resume.enabled`.
    pub resume: bool,
}

#[derive(Debug, Clone)]
pub struct HttpOutbound {
    pub server: ServerAddr,
    pub dial: Dial,
    pub username: Option<String>,
    pub password: Option<String>,
    pub path: Option<String>,
    pub headers: Vec<(String, String)>,
    pub tls: Option<TlsOutbound>,
    /// sbr extension: `resume.enabled`.
    pub resume: bool,
}

#[derive(Debug, Clone)]
pub struct ShadowsocksOutbound {
    pub server: ServerAddr,
    pub dial: Dial,
    pub method: String,
    pub password: String,
    /// `None`: TCP and UDP.
    pub network: Option<Network>,
    pub udp_over_tcp: Option<UdpOverTcp>,
    /// `multiplex`, when enabled.
    pub multiplex: Option<Multiplex>,
    /// sbr extension: `resume.enabled`.
    pub resume: bool,
}

#[derive(Debug, Clone)]
pub struct Selector {
    pub outbounds: Vec<String>,
    pub default: Option<String>,
    pub interrupt_exist_connections: bool,
}

#[derive(Debug, Clone)]
pub struct UrlTest {
    pub outbounds: Vec<String>,
    pub url: Option<String>,
    pub interval: Option<Duration>,
    pub tolerance: u16,
    pub idle_timeout: Option<Duration>,
    pub interrupt_exist_connections: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Tcp,
    Udp,
    Icmp,
}

pub(crate) fn parse_dial(o: &mut Obj, diag: &mut Diag) -> Result<Dial> {
    let d = Dial {
        detour: o.string("detour")?,
        connect_timeout: o.duration("connect_timeout")?,
        tcp_fast_open: o.bool("tcp_fast_open")?,
        tcp_keep_alive: o.duration("tcp_keep_alive")?,
        disable_tcp_keep_alive: o.bool("disable_tcp_keep_alive")?,
        bind_interface: o.string("bind_interface")?,
        domain_strategy: o.opt("domain_strategy")?,
        domain_resolver: dns::parse_domain_resolver(o, "domain_resolver")?,
    };
    o.tolerate(
        diag,
        &[
            "tcp_multi_path",
            "udp_fragment",
            "reuse_addr",
            "tcp_keep_alive_interval",
            "routing_mark",
            "fallback_delay",
        ],
    );
    Ok(d)
}

/// sbr extension: `"resume": {"enabled": true}` carries each TCP stream as a
/// session an sbr server can resume over a new connection.
pub(crate) fn parse_resume(o: &mut Obj) -> Result<bool> {
    let Some(v) = o.raw("resume") else { return Ok(false) };
    let mut r = Obj::new(v, o.sub("resume"))?;
    let enabled = r.bool("enabled")?;
    r.finish()?;
    Ok(enabled)
}

pub(crate) fn parse_server(o: &mut Obj) -> Result<ServerAddr> {
    let server: String = o.req("server")?;
    if server.is_empty() {
        return Err(Error::at(&o.sub("server"), "empty server address"));
    }
    let server_port: u16 = o.req("server_port")?;
    Ok(ServerAddr { server, server_port })
}

pub(crate) fn parse_outbound(mut o: Obj, i: usize, diag: &mut Diag) -> Result<Outbound> {
    let ty: String = o.req("type")?;
    let tag = tag_or_index(&mut o, i)?;
    let kind = match ty.as_str() {
        "direct" => {
            for k in ["override_address", "override_port", "proxy_protocol"] {
                if o.has(k) {
                    return Err(Error::at(
                        &o.sub(k),
                        "deprecated in sing-box and not supported by sbr; use route-options",
                    ));
                }
            }
            OutboundKind::Direct(parse_dial(&mut o, diag)?)
        }
        "block" => OutboundKind::Block,
        "socks" => {
            let server = parse_server(&mut o)?;
            let dial = parse_dial(&mut o, diag)?;
            let version = o.string("version")?.unwrap_or_else(|| "5".into());
            if !["4", "4a", "5"].contains(&version.as_str()) {
                return Err(Error::at(&o.sub("version"), format!("unknown version {version:?}")));
            }
            let network = proxies::parse_network_list(&mut o, "network")?;
            let udp_over_tcp = proxies::parse_uot(&mut o, "udp_over_tcp")?;
            let resume = parse_resume(&mut o)?;
            if resume && version == "4" {
                // SOCKS4 resolves the destination itself, and the resume
                // destination is a name only an sbr server answers.
                return Err(Error::at(&o.sub("resume"), "needs SOCKS version 4a or 5"));
            }
            OutboundKind::Socks(SocksOutbound {
                server,
                dial,
                version,
                username: o.string("username")?,
                password: o.string("password")?,
                network,
                udp_over_tcp,
                resume,
            })
        }
        "http" => {
            let server = parse_server(&mut o)?;
            let dial = parse_dial(&mut o, diag)?;
            let headers = headers(&mut o, "headers")?;
            let tls = tls::parse_tls(&mut o, "tls", diag)?;
            // sing-box 1.13 negotiates HTTP/2 CONNECT by default when TLS
            // offers it and falls back to HTTP/1.1; sbr always speaks
            // HTTP/1.1, which every such server also accepts.
            let version: u8 = o.get("version")?;
            let no_fallback = o.bool("disable_version_fallback")?;
            match version {
                0 | 1 => {}
                2 if !no_fallback => {}
                2 | 3 => {
                    return Err(Error::at(
                        &o.sub("version"),
                        "HTTP/2 and HTTP/3 proxies are not supported by sbr yet",
                    ));
                }
                v => return Err(Error::at(&o.sub("version"), format!("unknown HTTP version: {v}"))),
            }
            OutboundKind::Http(HttpOutbound {
                server,
                dial,
                username: o.string("username")?,
                password: o.string("password")?,
                path: o.string("path")?,
                headers,
                tls,
                resume: parse_resume(&mut o)?,
            })
        }
        "shadowsocks" => {
            let server = parse_server(&mut o)?;
            let dial = parse_dial(&mut o, diag)?;
            let method: String = o.req("method")?;
            let password = o.string("password")?.unwrap_or_default();
            let network = proxies::parse_network_list(&mut o, "network")?;
            let udp_over_tcp = proxies::parse_uot(&mut o, "udp_over_tcp")?;
            for k in ["plugin", "plugin_opts"] {
                if o.has(k) {
                    return Err(Error::at(&o.sub(k), "not supported by sbr yet"));
                }
            }
            let multiplex = tls::parse_multiplex(&mut o, "multiplex")?.filter(|m| m.enabled);
            let resume = parse_resume(&mut o)?;
            if resume && multiplex.is_some() {
                return Err(Error::at(&o.sub("resume"), "cannot be combined with multiplex"));
            }
            OutboundKind::Shadowsocks(ShadowsocksOutbound {
                server,
                dial,
                method,
                password,
                network,
                udp_over_tcp,
                multiplex,
                resume,
            })
        }
        "trojan" => OutboundKind::Trojan(proxy::parse_trojan(&mut o, diag)?),
        "vless" => OutboundKind::Vless(proxy::parse_vless(&mut o, diag)?),
        "vmess" => OutboundKind::Vmess(proxy::parse_vmess(&mut o, diag)?),
        "hysteria2" => OutboundKind::Hysteria2(quic::parse_hysteria2(&mut o, diag)?),
        "tuic" => OutboundKind::Tuic(quic::parse_tuic(&mut o, diag)?),
        "shadowtls" => OutboundKind::ShadowTls(proxies::parse_shadowtls(&mut o, diag)?),
        "anytls" => OutboundKind::AnyTls(proxies::parse_anytls(&mut o, diag)?),
        "ssh" => OutboundKind::Ssh(proxies::parse_ssh(&mut o, diag)?),
        "wireguard" => {
            return Err(Error::at(
                &o.sub("type"),
                "WireGuard outbound is deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, use WireGuard endpoint instead",
            ));
        }
        "selector" => OutboundKind::Selector(Selector {
            outbounds: nonempty(o.req("outbounds")?, &o.sub("outbounds"))?,
            default: o.string("default")?,
            interrupt_exist_connections: o.bool("interrupt_exist_connections")?,
        }),
        "urltest" => OutboundKind::UrlTest(UrlTest {
            outbounds: nonempty(o.req("outbounds")?, &o.sub("outbounds"))?,
            url: o.string("url")?,
            interval: o.duration("interval")?,
            tolerance: o.get("tolerance")?,
            idle_timeout: o.duration("idle_timeout")?,
            interrupt_exist_connections: o.bool("interrupt_exist_connections")?,
        }),
        other => {
            return Err(Error::at(
                &o.sub("type"),
                format!("outbound type {other:?} not supported by sbr yet"),
            ));
        }
    };
    o.finish()?;
    Ok(Outbound { tag, kind })
}

fn nonempty(v: Vec<String>, path: &str) -> Result<Vec<String>> {
    if v.is_empty() {
        Err(Error::at(path, "missing outbounds"))
    } else {
        Ok(v)
    }
}

pub(crate) fn parse_endpoint(mut o: Obj, i: usize, diag: &mut Diag) -> Result<Outbound> {
    let ty: String = o.req("type")?;
    let tag = tag_or_index(&mut o, i)?;
    let kind = match ty.as_str() {
        "wireguard" => OutboundKind::WireGuard(Box::new(wireguard::parse_wireguard(&mut o, diag)?)),
        other => {
            return Err(Error::at(
                &o.sub("type"),
                format!("endpoint type {other:?} not supported by sbr yet"),
            ));
        }
    };
    o.finish()?;
    Ok(Outbound { tag, kind })
}
