//! Building a [`DnsRouter`] from the `dns` section.

use super::*;

/// A transport spec built in the fallible first phase of construction.
enum Spec {
    Local(Arc<dyn Outbound>),
    Hosts(transport::Hosts),
    Udp(Remote, Option<(usize, QueryOpts)>),
    Stream(Remote, Option<(usize, QueryOpts)>, Option<transport::tls::Tls>),
    Https(Box<transport::Https>, Option<(usize, QueryOpts)>),
    FakeIp(Arc<FakeIp>),
    Rcode(u16),
}

impl DnsRouter {
    /// Build from config. `sets` are the compiled `route.rule_set`s.
    pub fn new(cfg: &DnsOptions, sets: &RuleSets, dialer: DialerFactory, read: FileReader) -> Result<Self, BuildError> {
        let mut by_tag = HashMap::new();
        for (i, s) in cfg.servers.iter().enumerate() {
            by_tag.insert(s.tag.clone(), i);
        }
        let resolver_of = |i: usize| -> Result<Option<(usize, QueryOpts)>, BuildError> {
            match &cfg.servers[i].dial.domain_resolver {
                None => Ok(None),
                Some(r) => by_tag
                    .get(&r.server)
                    .map(|&idx| Some((idx, QueryOpts::from(&r.options))))
                    .ok_or_else(|| at(format!("dns.servers[{i}].domain_resolver"), "server not found")),
            }
        };

        let mut specs = Vec::with_capacity(cfg.servers.len().max(1));
        for (i, s) in cfg.servers.iter().enumerate() {
            let path = format!("dns.servers[{i}]");
            let sd = ServerDial {
                tag: &s.tag,
                dial: &s.dial,
                default_outbound: s.legacy.as_ref().is_some_and(|l| l.default_outbound),
            };
            let remote = |addr: &sbr_config::ServerAddr| -> Result<(Remote, Option<(usize, QueryOpts)>), BuildError> {
                let host = Destination::from_host_port(&addr.server, addr.server_port).host;
                let resolver = resolver_of(i)?;
                if matches!(host, Host::Domain(_)) && resolver.is_none() && s.dial.detour.is_none() {
                    let field = if s.legacy.is_some() {
                        "address_resolver"
                    } else {
                        "domain_resolver"
                    };
                    return Err(at(
                        format!("{path}.{field}"),
                        format!("required: server address {:?} is a domain", addr.server),
                    ));
                }
                let resolver = if matches!(host, Host::Domain(_)) {
                    resolver
                } else {
                    None
                };
                Ok((
                    Remote {
                        host,
                        port: addr.server_port,
                        dialer: dialer(&sd),
                        resolver: None,
                    },
                    resolver,
                ))
            };
            let tls = |t: &sbr_config::TlsOutbound, host: &str, alpn: &[&str], browser: bool| {
                transport::tls::Tls::new(t, host, alpn, browser, read).map_err(|e| at(format!("{path}.tls"), e))
            };
            specs.push(match &s.kind {
                DnsServerKind::Local => Spec::Local(dialer(&sd)),
                DnsServerKind::Hosts {
                    path: files,
                    predefined,
                } => {
                    let default = files.is_empty();
                    let files: Vec<&str> = if default {
                        vec!["/etc/hosts"]
                    } else {
                        files.iter().map(String::as_str).collect()
                    };
                    let mut texts = Vec::new();
                    for f in files {
                        match read(f) {
                            Ok(b) => texts.push(String::from_utf8_lossy(&b).into_owned()),
                            Err(_) if default => {}
                            Err(e) => return Err(at(format!("{path}.path"), format!("{f}: {e}"))),
                        }
                    }
                    Spec::Hosts(transport::Hosts::new(predefined, &texts))
                }
                DnsServerKind::Udp(a) => {
                    let (r, res) = remote(a)?;
                    Spec::Udp(r, res)
                }
                DnsServerKind::Tcp(a) => {
                    let (r, res) = remote(a)?;
                    Spec::Stream(r, res, None)
                }
                DnsServerKind::Tls { server, tls: t } => {
                    let (r, res) = remote(server)?;
                    let tls = tls(t, &server.server, &[], false)?;
                    Spec::Stream(r, res, Some(tls))
                }
                DnsServerKind::Https {
                    server,
                    tls: t,
                    path: p,
                    get,
                    headers,
                } => {
                    let (r, res) = remote(server)?;
                    let tls = tls(t, &server.server, &["h2"], true)?;
                    let host = t.server_name.clone().unwrap_or_else(|| server.server.clone());
                    let host = if host.contains(':') { format!("[{host}]") } else { host };
                    let authority = if server.server_port == 443 {
                        host
                    } else {
                        format!("{host}:{}", server.server_port)
                    };
                    let h = transport::Https::new(r, tls, authority, p, *get, headers).map_err(|e| at(&path, e))?;
                    Spec::Https(Box::new(h), res)
                }
                DnsServerKind::FakeIp {
                    inet4_range,
                    inet6_range,
                } => Spec::FakeIp(Arc::new(FakeIp::new(*inet4_range, *inet6_range))),
                DnsServerKind::Rcode(c) => Spec::Rcode(*c),
            });
        }
        // Resolver chains must end: A resolving its address through B which
        // resolves through A would recurse forever at runtime.
        for (i, spec) in specs.iter().enumerate() {
            let mut seen = vec![i];
            let mut cur = spec;
            while let Some(next) = match cur {
                Spec::Udp(_, r) | Spec::Stream(_, r, _) | Spec::Https(_, r) => r.as_ref().map(|r| r.0),
                _ => None,
            } {
                if seen.contains(&next) {
                    return Err(at(format!("dns.servers[{i}].domain_resolver"), "resolver loop"));
                }
                seen.push(next);
                cur = &specs[next];
            }
        }

        let mut tags: Vec<Arc<str>> = cfg.servers.iter().map(|s| Arc::from(s.tag.as_str())).collect();
        let mut legacy: Vec<(Option<DomainStrategy>, Option<IpNet>)> = cfg
            .servers
            .iter()
            .map(|s| {
                s.legacy
                    .as_ref()
                    .map_or((None, None), |l| (strategy(l.strategy), l.client_subnet))
            })
            .collect();
        if specs.is_empty() {
            // sing-box with no servers resolves through the system.
            let d = Dial::default();
            specs.push(Spec::Local(dialer(&ServerDial {
                tag: "local",
                dial: &d,
                default_outbound: false,
            })));
            tags.push("local".into());
            legacy.push((None, None));
        }

        let final_server = match cfg.final_server() {
            Some(t) => *by_tag
                .get(t)
                .ok_or_else(|| at("dns.final", format!("server not found: {t}")))?,
            None => 0,
        };
        let mut rules = Vec::with_capacity(cfg.rules.len());
        for (i, r) in cfg.rules.iter().enumerate() {
            let path = format!("dns.rules[{i}]");
            let server = |t: &str| {
                by_tag
                    .get(t)
                    .copied()
                    .ok_or_else(|| at(format!("{path}.server"), format!("server not found: {t}")))
            };
            let action = match &r.action {
                DnsRuleAction::Route { server: s, options } => Action::Route {
                    server: server(s)?,
                    options: options.clone(),
                },
                DnsRuleAction::RouteOptions(o) => Action::RouteOptions(o.clone()),
                DnsRuleAction::Reject { method, .. } => Action::Reject {
                    drop: *method == RejectMethod::Drop,
                },
                DnsRuleAction::Predefined(p) => {
                    // Validate records now, not on the first query.
                    let q = msg::query("example.com", TYPE_A).expect("valid name");
                    for rec in p.answer.iter().chain(&p.ns).chain(&p.extra) {
                        msg::predefined_record(rec, &q.queries[0]).map_err(|e| at(&path, e.to_string()))?;
                    }
                    Action::Predefined(p.clone())
                }
            };
            rules.push(Rule {
                matcher: Matcher::compile(&r.rule, &path, sets)?,
                action,
            });
        }

        let inner = Arc::new_cyclic(|weak: &Weak<Inner>| {
            let resolver = |(idx, opts): (usize, QueryOpts)| -> transport::Resolver {
                let weak = weak.clone();
                Arc::new(move |domain: Arc<str>| {
                    let (weak, opts) = (weak.clone(), opts.clone());
                    Box::pin(async move {
                        let inner = weak.upgrade().ok_or_else(|| io::Error::other("DNS router shut down"))?;
                        inner
                            .lookup_server(idx, &domain, &opts, None)
                            .await
                            .map_err(io::Error::from)
                    })
                })
            };
            let mut fakeips = Vec::new();
            let servers = specs
                .into_iter()
                .zip(tags)
                .zip(legacy)
                .map(|((spec, tag), (strategy, client_subnet))| {
                    let mut fakeip = None;
                    let upstream = matches!(spec, Spec::Udp(..) | Spec::Stream(..) | Spec::Https(..));
                    let with = |mut r: Remote, res: Option<(usize, QueryOpts)>| {
                        r.resolver = res.map(resolver);
                        r
                    };
                    let transport: Box<dyn Transport> = match spec {
                        Spec::Local(d) => Box::new(transport::Local::new(d)),
                        Spec::Hosts(h) => Box::new(h),
                        Spec::Udp(r, res) => Box::new(transport::Udp::new(with(r, res))),
                        Spec::Stream(r, res, tls) => Box::new(transport::StreamTransport::new(with(r, res), tls)),
                        Spec::Https(mut h, res) => {
                            h.set_resolver(res.map(resolver));
                            h
                        }
                        Spec::FakeIp(f) => {
                            fakeips.push(f.clone());
                            fakeip = Some(f.clone());
                            Box::new(FakeIpTransport(f))
                        }
                        Spec::Rcode(c) => Box::new(transport::Rcode(c)),
                    };
                    Server {
                        tag,
                        transport,
                        upstream,
                        fakeip,
                        strategy,
                        client_subnet,
                    }
                })
                .collect();
            let capacity = NonZeroUsize::new((cfg.cache_capacity as usize).max(1024)).expect("non-zero");
            Inner {
                servers,
                by_tag: by_tag.clone(),
                final_server,
                rules,
                cache: (!cfg.disable_cache).then(|| Cache::new(cfg.cache_capacity, cfg.disable_expire, cfg.optimistic)),
                inflight: cache::Inflight::default(),
                refreshing: Mutex::new(HashSet::new()),
                strategy: strategy(cfg.strategy),
                timeout: cfg.timeout.unwrap_or(DEFAULT_TIMEOUT),
                client_subnet: cfg.client_subnet,
                fakeips,
                reverse: cfg.reverse_mapping.then(|| Mutex::new(LruCache::new(capacity))),
                failed: Mutex::new(HashMap::new()),
                weak: weak.clone(),
            }
        });
        Ok(Self { inner })
    }
}

/// `fakeip` server: A/AAAA get an address from the store.
struct FakeIpTransport(Arc<FakeIp>);

impl Transport for FakeIpTransport {
    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, io::Result<Message>> {
        Box::pin(async move {
            let q = query.queries.first().ok_or_else(|| msg::invalid("no question"))?;
            let qtype = u16::from(q.query_type());
            if qtype != TYPE_A && qtype != TYPE_AAAA {
                return Err(io::Error::other("only IP queries are supported by fakeip"));
            }
            let domain = msg::domain_of(q);
            match self.0.allocate(&domain, qtype == TYPE_AAAA) {
                Some(ip) => Ok(msg::addresses(query, &[ip], sbr_config::DEFAULT_TTL)),
                None => Ok(msg::status(query, 0)),
            }
        })
    }
}
