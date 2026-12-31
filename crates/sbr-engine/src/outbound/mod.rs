//! Outbound registry. Each protocol lives in its own module and registers in
//! `build_one`; protocol modules only depend on `BuildContext` and `Upstream`.

mod anytls;
pub(crate) mod direct;
pub mod group;
mod http;
mod hysteria2;
mod idle;
mod mux;
pub(crate) mod proto;
pub(crate) mod quic;
pub(crate) mod shadowsocks;
mod shadowtls;
mod socks;
mod ssh;
mod tlsmini;
mod trojan;
mod tuic;
mod uot;
mod vision;
mod vless;
mod vmess;
mod wireguard;

use std::collections::HashMap;
use std::io;
use std::num::NonZeroUsize;
use std::sync::Arc;

use sbr_config::{Dial, DomainResolver, Outbound as OutboundConfig, OutboundKind};
use sbr_core::dial::{self, DialOptions};
use sbr_core::dns::{Dns, ResolverSpec};
use sbr_core::{BoxPacketConn, Destination, Stream};

use group::{Detoured, Udp};
pub use group::{GroupEnv, Selector, UrlTest};
#[doc(hidden)]
pub use mux::fuzz_session as fuzz_mux_session;
pub use sbr_core::{Group, Outbound, PacketConn};

/// Shared services outbounds may need while being built.
#[derive(Clone)]
pub struct BuildContext {
    pub dns: Arc<dyn Dns>,
    /// Resolves relative file paths in outbound options (certificates).
    pub base_dir: Option<std::path::PathBuf>,
    /// Services `selector`/`urltest` use (connection registry, cache file, probes).
    pub groups: Arc<GroupEnv>,
    /// `route.default_domain_resolver`.
    pub default_resolver: Option<DomainResolver>,
    /// `Settings::ssh_channels`.
    pub ssh_channels: Option<NonZeroUsize>,
}

impl BuildContext {
    /// The resolver an outbound's dialer uses: its `domain_resolver`, else
    /// `route.default_domain_resolver`, else the DNS rules (which may match
    /// the outbound's tag with the deprecated `outbound` item).
    pub fn dns_for(&self, tag: Option<&str>, d: &Dial) -> Arc<dyn Dns> {
        let spec = ResolverSpec {
            resolver: d.domain_resolver.as_ref().or(self.default_resolver.as_ref()),
            outbound: tag,
        };
        self.dns.bind(&spec).unwrap_or_else(|| self.dns.clone())
    }
}

/// How an outbound reaches its server: the system network, or another
/// outbound (`detour`).
#[derive(Clone)]
pub enum Upstream {
    System(DialOptions, Arc<dyn Dns>),
    Detour(Arc<dyn Outbound>),
}

impl Upstream {
    pub fn new(d: &Dial, ctx: &BuildContext, detour: Option<Arc<dyn Outbound>>) -> Self {
        match detour {
            // With its own domain_resolver the server's domain is resolved here, not by the detour.
            Some(o) if d.domain_resolver.is_some() => Upstream::Detour(Arc::new(crate::dns::ResolveFirst::new(
                o,
                ctx.dns.clone(),
                d.domain_strategy,
            ))),
            Some(o) => Upstream::Detour(o),
            None => Upstream::System(DialOptions::from(d), ctx.dns.clone()),
        }
    }

    pub async fn connect(&self, dest: &Destination) -> io::Result<Stream> {
        match self {
            Upstream::System(opts, dns) => Ok(Box::new(dial::connect(dest, opts, dns.as_ref()).await?)),
            Upstream::Detour(o) => o.connect(dest).await,
        }
    }

    /// Like [`Upstream::connect`], plus the raw socket when dialed directly
    /// (TLS fragmentation watches its ACKs).
    pub async fn connect_raw(&self, dest: &Destination) -> io::Result<(Stream, Option<i32>)> {
        match self {
            Upstream::System(opts, dns) => {
                let s = dial::connect(dest, opts, dns.as_ref()).await?;
                #[cfg(unix)]
                let fd = Some(std::os::fd::AsRawFd::as_raw_fd(&s));
                #[cfg(not(unix))]
                let fd = None;
                Ok((Box::new(s), fd))
            }
            Upstream::Detour(o) => Ok((o.connect(dest).await?, None)),
        }
    }

    /// A UDP association towards `dest` (the protocol's server).
    pub async fn connect_udp(&self, dest: &Destination) -> io::Result<BoxPacketConn> {
        match self {
            Upstream::System(opts, dns) => Ok(Box::new(
                direct::DirectPacket::new(dest, opts.clone(), dns.clone()).await?,
            )),
            Upstream::Detour(o) => o.connect_udp(dest).await,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("outbounds[{0}]: detour/group cycle through {1:?}")]
    Cycle(usize, String),
    #[error("outbounds[{0}] ({1}): {2}")]
    Invalid(usize, String, String),
}

/// Instantiate every outbound, resolving detours and group members first.
/// Returns them in config order so indices match the router's.
pub fn build_all(configs: &[OutboundConfig], ctx: &BuildContext) -> Result<Vec<Arc<dyn Outbound>>, BuildError> {
    let index: HashMap<&str, usize> = configs.iter().enumerate().map(|(i, c)| (c.tag.as_str(), i)).collect();
    let mut b = Builder {
        configs,
        index,
        ctx,
        built: vec![None; configs.len()],
        visiting: vec![false; configs.len()],
        servers: HashMap::new(),
        urltests: HashMap::new(),
        detours: HashMap::new(),
        current: None,
    };
    for i in 0..configs.len() {
        b.build(i)?;
    }
    let _ = ctx.groups.servers.set(b.servers);
    let _ = ctx.groups.urltests.set(b.urltests);
    let _ = ctx.groups.detours.set(b.detours);
    let _ = ctx.groups.outbounds.set(
        configs
            .iter()
            .zip(&b.built)
            .filter_map(|(c, o)| Some((c.tag.clone(), Arc::downgrade(o.as_ref()?))))
            .collect(),
    );
    let _ = ctx.groups.targets.set(
        configs
            .iter()
            .filter_map(|c| Some((c.tag.clone(), probe_target_of(&c.kind)?)))
            .collect(),
    );
    Ok(b.built.into_iter().map(|o| o.expect("built")).collect())
}

struct Builder<'a> {
    configs: &'a [OutboundConfig],
    index: HashMap<&'a str, usize>,
    ctx: &'a BuildContext,
    built: Vec<Option<Arc<dyn Outbound>>>,
    visiting: Vec<bool>,
    /// Leaf tag → how to reach its own server (URL-less urltest probes).
    servers: HashMap<String, (Upstream, Destination)>,
    urltests: HashMap<String, Arc<UrlTest>>,
    /// Outbound tag → its `detour`.
    detours: HashMap<String, String>,
    /// The outbound being built, whose tag DNS rules may match.
    current: Option<usize>,
}

/// The server and dialer of TCP-reachable outbounds, for URL-less `urltest`
/// (a TCP handshake to the server). Protocols added later should be listed
/// here, unless they implement `Outbound::probe_rtt` (QUIC ones do: their
/// servers don't listen on TCP).
fn server_of(kind: &OutboundKind) -> Option<(&sbr_config::ServerAddr, &Dial)> {
    match kind {
        OutboundKind::Socks(s) => Some((&s.server, &s.dial)),
        OutboundKind::Http(s) => Some((&s.server, &s.dial)),
        OutboundKind::Shadowsocks(s) => Some((&s.server, &s.dial)),
        OutboundKind::ShadowTls(s) => Some((&s.server, &s.dial)),
        OutboundKind::AnyTls(a) => Some((&a.server, &a.dial)),
        OutboundKind::Ssh(s) => Some((&s.server, &s.dial)),
        OutboundKind::Trojan(c) => Some((&c.common.server, &c.common.dial)),
        OutboundKind::Vless(c) => Some((&c.common.server, &c.common.dial)),
        OutboundKind::Vmess(c) => Some((&c.common.server, &c.common.dial)),
        _ => None,
    }
}

/// Where a URL-less data probe through a leaf fetches from: the leaf's own
/// server, through the leaf, so the server proxies the request to itself.
/// Only for tunnels whose servers commonly front an HTTPS site on that
/// address (REALITY and trojan forward unauthenticated clients to one; a
/// QUIC server's host is tried on TCP 443). Others are left out: plain
/// proxies have nothing to serve, VMess and Shadowsocks servers stall on
/// unexpected input by design, and ShadowTLS would relay to its handshake
/// server, someone else's site.
fn probe_target_of(kind: &OutboundKind) -> Option<Destination> {
    let (server, port) = match kind {
        OutboundKind::Trojan(c) => (&c.common.server.server, c.common.server.server_port),
        OutboundKind::Vless(c) => (&c.common.server.server, c.common.server.server_port),
        OutboundKind::Hysteria2(h) => (&h.server.server, 443),
        OutboundKind::Tuic(t) => (&t.server.server, 443),
        _ => return None,
    };
    Some(Destination::from_host_port(server, port))
}

/// The protocol outbound's config: under `multiplex` it carries the
/// session over TCP whatever `network` says, which the mux applies instead.
fn session_carrier<C: Clone>(c: &C, muxed: bool, network: impl FnOnce(&mut C) -> &mut Vec<sbr_config::Network>) -> C {
    let mut c = c.clone();
    if muxed {
        network(&mut c).clear();
    }
    c
}

/// `o` behind sing-mux when `multiplex` is enabled. The protocol carries
/// the session (to `sp.mux.sing-box.arpa`), so `network` is applied by the
/// mux to the streams inside it.
fn multiplexed(o: Arc<dyn Outbound>, m: Option<&sbr_config::Multiplex>, tcp: bool, udp: bool) -> Arc<dyn Outbound> {
    match m {
        Some(m) => Arc::new(mux::Mux::new(o, m, tcp, udp)),
        None => o,
    }
}

impl Builder<'_> {
    fn dep(&mut self, tag: &str) -> Result<Arc<dyn Outbound>, BuildError> {
        self.build(self.index[tag])
    }

    /// `o` carrying resumable sessions when `resume` is enabled.
    fn resumable(&mut self, o: Arc<dyn Outbound>, resume: bool, d: &Dial) -> Result<Arc<dyn Outbound>, BuildError> {
        if !resume {
            return Ok(o);
        }
        let detour = d.detour.as_deref().map(|t| self.dep(t)).transpose()?;
        Ok(Arc::new(crate::resume::Resume::new(o, detour, self.ctx.groups.clone())))
    }

    /// The resolver for domains the outbound resolves itself (not its server's).
    fn dns(&self, d: &Dial) -> Arc<dyn Dns> {
        self.ctx.dns_for(self.current.map(|i| self.configs[i].tag.as_str()), d)
    }

    fn upstream(&mut self, d: &Dial) -> Result<Upstream, BuildError> {
        let current = self.current.map(|i| &self.configs[i]);
        let tag = current.map(|c| c.tag.as_str());
        let mut detour = d.detour.as_deref().map(|t| self.dep(t)).transpose()?;
        if let (Some(o), Some(c), Some(t)) = (&mut detour, current, &d.detour) {
            self.detours.insert(c.tag.clone(), t.clone());
            let udp = match c.kind {
                OutboundKind::WireGuard(_) => Udp::Device,
                OutboundKind::Shadowsocks(_) | OutboundKind::Socks(_) => Udp::Flow,
                _ => Udp::Quic,
            };
            *o = Arc::new(Detoured::new(o.clone(), &c.tag, &self.ctx.groups, udp));
        }
        let ctx = BuildContext {
            dns: self.ctx.dns_for(tag, d),
            default_resolver: None,
            groups: self.ctx.groups.clone(),
            base_dir: self.ctx.base_dir.clone(),
            ssh_channels: self.ctx.ssh_channels,
        };
        Ok(Upstream::new(d, &ctx, detour))
    }

    fn build(&mut self, i: usize) -> Result<Arc<dyn Outbound>, BuildError> {
        if let Some(o) = &self.built[i] {
            return Ok(o.clone());
        }
        let cfg = &self.configs[i];
        if self.visiting[i] {
            return Err(BuildError::Cycle(i, cfg.tag.clone()));
        }
        self.visiting[i] = true;
        let outer = self.current.replace(i);
        let tag = cfg.tag.clone();
        let invalid = |e: String| BuildError::Invalid(i, cfg.tag.clone(), e);
        if let Some((server, dial)) = server_of(&cfg.kind) {
            let up = self.upstream(dial)?;
            let dest = Destination::from_host_port(&server.server, server.server_port);
            self.servers.insert(tag.clone(), (up, dest));
        }
        let out: Arc<dyn Outbound> = match &cfg.kind {
            OutboundKind::Direct(d) => {
                if d.detour.is_some() {
                    return Err(invalid("direct outbound cannot have a detour".into()));
                }
                Arc::new(direct::Direct::new(tag, d, self.ctx))
            }
            OutboundKind::Block => Arc::new(direct::Block { tag }),
            OutboundKind::Socks(s) => {
                let o = Arc::new(socks::Socks::new(tag, s, self.upstream(&s.dial)?, self.dns(&s.dial)));
                self.resumable(o, s.resume, &s.dial)?
            }
            OutboundKind::Http(h) => {
                let up = self.upstream(&h.dial)?;
                let o = Arc::new(http::HttpConnect::new(tag, h, up, self.ctx).map_err(invalid)?);
                self.resumable(o, h.resume, &h.dial)?
            }
            OutboundKind::Trojan(c) => {
                let up = self.upstream(&c.common.dial)?;
                let o = Arc::new(
                    trojan::Trojan::new(
                        tag,
                        &session_carrier(c, c.common.multiplex.is_some(), |c| &mut c.common.network),
                        up,
                        self.ctx,
                    )
                    .map_err(invalid)?,
                );
                multiplexed(o, c.common.multiplex.as_ref(), c.common.tcp(), c.common.udp())
            }
            OutboundKind::Vless(c) => {
                let up = self.upstream(&c.common.dial)?;
                let o = Arc::new(
                    vless::Vless::new(
                        tag,
                        &session_carrier(c, c.common.multiplex.is_some(), |c| &mut c.common.network),
                        up,
                        self.ctx,
                    )
                    .map_err(invalid)?,
                );
                multiplexed(o, c.common.multiplex.as_ref(), c.common.tcp(), c.common.udp())
            }
            OutboundKind::Vmess(c) => {
                let up = self.upstream(&c.common.dial)?;
                let o = Arc::new(
                    vmess::Vmess::new(
                        tag,
                        &session_carrier(c, c.common.multiplex.is_some(), |c| &mut c.common.network),
                        up,
                        self.ctx,
                    )
                    .map_err(invalid)?,
                );
                multiplexed(o, c.common.multiplex.as_ref(), c.common.tcp(), c.common.udp())
            }
            OutboundKind::Shadowsocks(s) => {
                let inner = sbr_config::ShadowsocksOutbound {
                    network: if s.multiplex.is_some() { None } else { s.network },
                    ..s.clone()
                };
                let o = Arc::new(shadowsocks::Shadowsocks::new(tag, &inner, self.upstream(&s.dial)?).map_err(invalid)?);
                let (tcp, udp) = match s.network {
                    None => (true, true),
                    Some(n) => (n == sbr_config::Network::Tcp, n == sbr_config::Network::Udp),
                };
                let o = self.resumable(o, s.resume, &s.dial)?;
                multiplexed(o, s.multiplex.as_ref(), tcp, udp)
            }
            OutboundKind::Hysteria2(h) => Arc::new(
                hysteria2::Hysteria2::new(tag, h, self.upstream(&h.dial)?, self.dns(&h.dial)).map_err(invalid)?,
            ),
            OutboundKind::Tuic(t) => {
                Arc::new(tuic::Tuic::new(tag, t, self.upstream(&t.dial)?, self.dns(&t.dial)).map_err(invalid)?)
            }
            OutboundKind::Selector(g) => {
                let members = g.outbounds.iter().map(|t| self.dep(t)).collect::<Result<Vec<_>, _>>()?;
                Arc::new(Selector::new(
                    tag,
                    members,
                    g.default.as_deref(),
                    g.interrupt_exist_connections,
                    self.ctx.groups.clone(),
                ))
            }
            OutboundKind::WireGuard(w) => Arc::new(
                wireguard::WireGuard::new(tag, w, self.upstream(&w.dial)?, self.dns(&w.dial)).map_err(invalid)?,
            ),
            OutboundKind::ShadowTls(s) => {
                Arc::new(shadowtls::ShadowTls::new(tag, s, self.upstream(&s.dial)?).map_err(invalid)?)
            }
            OutboundKind::AnyTls(a) => Arc::new(anytls::AnyTls::new(tag, a, self.upstream(&a.dial)?).map_err(invalid)?),
            OutboundKind::Ssh(s) => {
                Arc::new(ssh::Ssh::new(tag, s, self.upstream(&s.dial)?, self.ctx).map_err(invalid)?)
            }
            OutboundKind::UrlTest(g) => {
                let members = g.outbounds.iter().map(|t| self.dep(t)).collect::<Result<Vec<_>, _>>()?;
                let u = UrlTest::new(tag.clone(), members, g, self.ctx.groups.clone()).map_err(invalid)?;
                self.urltests.insert(tag, u.clone());
                u
            }
        };
        self.current = outer;
        self.visiting[i] = false;
        self.built[i] = Some(out.clone());
        Ok(out)
    }
}
