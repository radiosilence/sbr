//! sing-box compatible configuration.
//!
//! The parser is strict in the same way sing-box is (unknown fields are
//! errors) so a config that loads here means the same thing it means there.
//! Anything sing-box understands that sbr doesn't yet is rejected with the
//! exact JSON path, rather than silently changing routing behaviour. The
//! only exceptions are knobs that cannot change *where* traffic goes; those
//! are accepted and reported in [`Options::warnings`].

mod check;
mod dns;
mod experimental;
mod inbound;
mod obj;
mod outbound;
mod proxies;
mod proxy;
mod quic;
mod route;
pub mod srs;
mod tls;
pub mod types;
mod wireguard;
mod xhttp;

use std::net::IpAddr;

use obj::{Diag, Obj};
use serde_json::Value;

pub use dns::*;
pub use experimental::{CacheFileOptions, ClashApiOptions, Experimental, split_host_port};
pub use inbound::*;
pub use outbound::*;
pub use proxies::{AnyTlsOutbound, ShadowTlsOutbound, SshOutbound, UdpOverTcp};
pub use proxy::{PacketEncoding, TrojanOutbound, V2rayCommon, VlessOutbound, VmessOutbound};
pub use quic::{Hysteria2Outbound, QuicOptions, TuicCongestion, TuicOutbound, TuicUdpRelay};
pub use route::*;
pub use srs::parse_rule_set;
pub use tls::{Ech, FragmentSplit, Multiplex, Reality, TlsOutbound, Transport, Utls};
pub use wireguard::{WIREGUARD_DEFAULT_MTU, WireGuardEndpoint, WireGuardPeer};
pub use xhttp::{PaddingMethod, Placement, Range, Xhttp, XhttpDownload, XhttpMode, Xmux, predefined_table};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{path}: {msg}")]
    At { path: String, msg: String },
}

impl Error {
    pub(crate) fn at(path: &str, msg: impl Into<String>) -> Self {
        Self::At {
            path: path.to_owned(),
            msg: msg.into(),
        }
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub log: LogOptions,
    pub inbounds: Vec<Inbound>,
    pub outbounds: Vec<Outbound>,
    pub route: RouteOptions,
    /// The `dns` section; `None` means the system resolver.
    pub dns: Option<DnsOptions>,
    /// `experimental`: clash API and cache file.
    pub experimental: Experimental,
    /// Non-fatal notes about accepted-but-ignored settings.
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct LogOptions {
    pub disabled: bool,
    pub level: Option<String>,
    pub output: Option<String>,
    pub timestamp: bool,
}

impl Options {
    /// Parse a sing-box JSON config (comments allowed).
    pub fn parse(input: &str) -> Result<Self> {
        let value: Value = serde_json::from_str(&types::strip_comments(input))?;
        Self::from_value(value)
    }

    pub fn from_value(value: Value) -> Result<Self> {
        let mut diag = Diag { warnings: Vec::new() };
        let mut root = Obj::new(value, "")?;
        root.raw("$schema");

        let log = match root.raw("log") {
            Some(v) => parse_log(Obj::new(v, "log")?)?,
            None => LogOptions::default(),
        };

        let dns = match root.raw("dns") {
            Some(v) => Some(dns::parse_dns(Obj::new(v, "dns")?, &mut diag)?),
            None => None,
        };
        // Sections that exist in sing-box but that sbr doesn't run yet.
        if root.raw("ntp").is_some() {
            diag.warnings.push("ntp: ignored by sbr".into());
        }
        let experimental = match root.raw("experimental") {
            Some(v) => experimental::parse(Obj::new(v, "experimental")?, &mut diag)?,
            None => Experimental::default(),
        };
        for key in [
            "services",
            "certificate",
            "certificate_providers",
            "http_clients",
            "network_namespaces",
        ] {
            if let Some(v) = root.raw(key)
                && !matches!(&v, Value::Array(a) if a.is_empty())
                && !matches!(&v, Value::Object(o) if o.is_empty())
            {
                return Err(Error::at(key, "not supported by sbr yet"));
            }
        }

        let inbounds = array(root.raw("inbounds"), "inbounds")?
            .into_iter()
            .enumerate()
            .map(|(i, v)| parse_inbound(Obj::new(v, format!("inbounds[{i}]"))?, i, &mut diag))
            .collect::<Result<Vec<_>>>()?;

        let mut outbounds = array(root.raw("outbounds"), "outbounds")?
            .into_iter()
            .enumerate()
            .map(|(i, v)| parse_outbound(Obj::new(v, format!("outbounds[{i}]"))?, i, &mut diag))
            .collect::<Result<Vec<_>>>()?;

        let endpoints = array(root.raw("endpoints"), "endpoints")?
            .into_iter()
            .enumerate()
            .map(|(i, v)| parse_endpoint(Obj::new(v, format!("endpoints[{i}]"))?, i, &mut diag))
            .collect::<Result<Vec<_>>>()?;

        let route = match root.raw("route") {
            Some(v) => route::parse_route(Obj::new(v, "route")?, &mut diag)?,
            None => RouteOptions::default(),
        };
        root.finish()?;

        // sing-box adds an implicit `direct` when there are no outbounds.
        if outbounds.is_empty() {
            outbounds.push(Outbound {
                tag: "direct".into(),
                kind: OutboundKind::Direct(Dial::default()),
            });
        }
        // After the implicit direct: like sing-box, endpoints never become
        // the default outbound.
        outbounds.extend(endpoints);

        let tun = inbounds.iter().any(|i| matches!(i.kind, InboundKind::Tun(_)));
        if tun && dns.is_none() {
            diag.warnings.push(
                "dns: missing with a tun inbound: server names and hijacked DNS queries go to the system resolver, \
                 which on Apple platforms is the physical network's, outside the tunnel"
                    .into(),
            );
        }
        let direct_tags: std::collections::HashSet<&str> = outbounds
            .iter()
            .filter(|o| matches!(o.kind, OutboundKind::Direct(_)))
            .map(|o| o.tag.as_str())
            .collect();
        for (i, s) in dns.iter().filter(|_| tun).flat_map(|d| d.servers.iter().enumerate()) {
            let direct = match s.dial.detour.as_deref() {
                Some(t) => direct_tags.contains(t),
                None => !s.legacy.as_ref().is_some_and(|l| l.default_outbound),
            };
            let leak = match &s.kind {
                dns::DnsServerKind::Local => Some("asks the system resolver, which is the physical network's"),
                dns::DnsServerKind::Udp(_) | dns::DnsServerKind::Tcp(_) if direct => {
                    Some("sends queries in cleartext outside the tunnel (no detour, or a direct one)")
                }
                _ => None,
            };
            if let Some(leak) = leak {
                diag.warnings.push(format!("dns.servers[{i}] ({}): {leak}", s.tag));
            }
        }
        let options = Options {
            log,
            inbounds,
            outbounds,
            route,
            dns,
            experimental,
            warnings: diag.warnings,
        };
        options.check_references()?;
        Ok(options)
    }

    /// The tag of the outbound used when no rule matches.
    pub fn final_outbound(&self) -> &str {
        self.route.final_outbound.as_deref().unwrap_or(&self.outbounds[0].tag)
    }
}

fn array(v: Option<Value>, path: &str) -> Result<Vec<Value>> {
    match v {
        None => Ok(Vec::new()),
        Some(Value::Array(a)) => Ok(a),
        Some(other) => Err(Error::at(path, format!("expected array, got {}", obj::kind(&other)))),
    }
}

fn parse_log(mut o: Obj) -> Result<LogOptions> {
    let log = LogOptions {
        disabled: o.bool("disabled")?,
        level: o.string("level")?,
        output: o.string("output")?,
        timestamp: o.bool("timestamp")?,
    };
    if let Some(l) = &log.level
        && !["trace", "debug", "info", "warn", "warning", "error", "fatal", "panic"].contains(&l.as_str())
    {
        return Err(Error::at("log.level", format!("unknown level {l:?}")));
    }
    o.finish()?;
    Ok(log)
}

pub(crate) fn tag_or_index(o: &mut Obj, i: usize) -> Result<String> {
    Ok(o.string("tag")?.unwrap_or_else(|| i.to_string()))
}

pub(crate) fn prefixes(o: &mut Obj, key: &str) -> Result<Vec<ipnet::IpNet>> {
    let path = o.sub(key);
    o.list::<String>(key)?
        .into_iter()
        .map(|s| {
            s.parse::<ipnet::IpNet>()
                .or_else(|_| s.parse::<IpAddr>().map(ipnet::IpNet::from))
                .map_err(|_| Error::at(&path, format!("invalid prefix {s:?}")))
        })
        .collect()
}
