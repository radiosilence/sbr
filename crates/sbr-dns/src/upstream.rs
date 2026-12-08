//! One query to one upstream server: the cache, in-flight coalescing,
//! failover to the rule's other servers, background probing of a failed
//! server and optimistic refresh.

use super::*;

/// Per-attempt timeout when another upstream server can be tried.
const FAILOVER_ATTEMPT: Duration = Duration::from_secs(4);
/// How often a failed upstream server is probed in the background; it is
/// skipped until a probe succeeds.
const FAILOVER_COOLDOWN: Duration = Duration::from_secs(60);

impl Inner {
    /// One query to one server, through the cache and in-flight coalescing.
    /// Returns the response (TTLs as stored) and the TTL to present.
    pub(super) async fn query_server(
        &self,
        idx: usize,
        query: &Message,
        opts: &QueryOpts,
        check: Option<Check<'_>>,
    ) -> Result<(Arc<Message>, u32), XErr> {
        let server = &self.servers[idx];
        let q = query.queries.first().ok_or_else(|| msg::invalid("no question"))?;
        let qtype = u16::from(q.query_type());
        match (qtype, self.effective_strategy(idx, opts)) {
            (TYPE_A, Some(DomainStrategy::Ipv6Only)) | (TYPE_AAAA, Some(DomainStrategy::Ipv4Only)) => {
                return Ok((Arc::new(msg::status(query, 0)), 0));
            }
            _ => {}
        }

        // ECS: the rule's, the server's (legacy), the global one, or the client's own.
        let mut owned = None;
        let subnet = if opts.remove_client_subnet {
            if msg::client_subnet(query).is_some() {
                let mut m = query.clone();
                msg::remove_client_subnet(&mut m);
                owned = Some(m);
            }
            None
        } else {
            match opts.client_subnet.or(server.client_subnet).or(self.client_subnet) {
                Some(s) => {
                    let mut m = query.clone();
                    msg::set_client_subnet(&mut m, s);
                    owned = Some(m);
                    Some(s)
                }
                None => msg::client_subnet(query),
            }
        };
        let send = owned.as_ref().unwrap_or(query);

        let cache = self
            .cache
            .as_ref()
            .filter(|_| !opts.disable_cache && server.fakeip.is_none() && msg::is_simple(query));
        let key = cache.and_then(|_| Key::from_name(idx, q.name(), qtype, u16::from(q.query_class()), subnet));
        let mut leader = None;
        if let (Some(cache), Some(key)) = (cache, &key) {
            loop {
                if let Some(hit) = cache.get(key, Instant::now())
                    && !(hit.stale && opts.disable_optimistic)
                {
                    if hit.stale {
                        self.refresh(idx, key.clone(), send.clone(), opts.clone());
                    }
                    return checked(hit.msg, hit.ttl, check);
                }
                match self.inflight.join(key) {
                    Join::Lead(l) => {
                        leader = Some(l);
                        break;
                    }
                    Join::Wait(rx) => match cache::wait(rx).await {
                        Some(Ok(m)) => {
                            let ttl = msg::response_ttl(&m);
                            return checked(m, ttl, check);
                        }
                        Some(Err((kind, text))) => return Err(XErr::Io(io::Error::new(kind, text.to_string()))),
                        None => continue, // the leader was cancelled: try again
                    },
                }
            }
        }

        let timeout = opts.timeout.unwrap_or(self.timeout);
        let result = self.exchange_with_failover(idx, send, timeout).await;
        let mut resp = match result {
            Ok(r) => r,
            Err(e) => {
                if let Some(l) = leader {
                    l.finish(Err((e.kind(), e.to_string().into())));
                }
                return Err(XErr::Io(e));
            }
        };
        if matches!(qtype, TYPE_HTTPS | TYPE_SVCB) {
            match self.effective_strategy(idx, opts) {
                Some(DomainStrategy::Ipv4Only) => msg::filter_hints(&mut resp, true, false),
                Some(DomainStrategy::Ipv6Only) => msg::filter_hints(&mut resp, false, true),
                _ => {}
            }
        }
        let mut ttl = msg::response_ttl(&resp);
        if let Some(t) = opts.rewrite_ttl {
            ttl = t;
        }
        msg::set_ttl(&mut resp, ttl);
        let resp = Arc::new(resp);
        let rcode = msg::rcode(&resp);
        if let (Some(cache), Some(key)) = (cache, key)
            && (rcode == 0 || rcode == 3)
        {
            cache.put(key, resp.clone(), ttl, Instant::now());
        }
        if let Some(l) = leader {
            l.finish(Ok(resp.clone()));
        }
        checked(resp, ttl, check)
    }

    /// Exchange with `idx`, failing over to the config's other upstream
    /// servers when it errors, times out, or answers SERVFAIL/REFUSED.
    /// sing-box never fails over; a profile whose primary resolver is
    /// unreachable through the current path (e.g. a REALITY server refusing
    /// loopback destinations) then resolves nothing. A failed server is
    /// skipped for a minute so later queries don't each wait for it.
    pub(super) async fn exchange_with_failover(
        &self,
        idx: usize,
        query: &Message,
        timeout: Duration,
    ) -> io::Result<Message> {
        let failed = |i: usize| self.failed.lock().unwrap().contains_key(&i);
        let mut order = vec![idx];
        if self.servers[idx].upstream {
            let others = (0..self.servers.len())
                .filter(|&i| i != idx && self.servers[i].upstream && !failed(i))
                .collect::<Vec<_>>();
            order.extend(others);
            // A failed server goes last, so queries never wait on it while it
            // is down; a background probe brings it back to the front.
            if failed(idx) && order.len() > 1 {
                order.rotate_left(1);
                self.probe(idx, query);
            }
        }
        // With somewhere to fail over to, don't wait the full timeout first.
        let attempt = if order.len() > 1 {
            timeout.min(FAILOVER_ATTEMPT)
        } else {
            timeout
        };
        let mut last = None;
        for (n, &i) in order.iter().enumerate() {
            let server = &self.servers[i];
            let t = if n + 1 == order.len() { timeout } else { attempt };
            let r = match tokio::time::timeout(t, server.transport.exchange(query)).await {
                Ok(r) => r,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("dns server {}: timed out", server.tag),
                )),
            };
            match r {
                Ok(resp) if !matches!(msg::rcode(&resp), 2 | 5) || n + 1 == order.len() => {
                    self.failed.lock().unwrap().remove(&i);
                    if i != idx {
                        tracing::debug!(from = %self.servers[idx].tag, to = %server.tag, "dns failover");
                    }
                    return Ok(resp);
                }
                Ok(resp) => {
                    tracing::warn!(server = %server.tag, rcode = msg::rcode(&resp), "dns server failed; trying next");
                    last = Some(Ok(resp));
                }
                Err(e) => {
                    tracing::warn!(server = %server.tag, error = %e, "dns server failed; trying next");
                    last = Some(Err(e));
                }
            }
            if server.upstream && order.len() > 1 {
                self.failed
                    .lock()
                    .unwrap()
                    .entry(i)
                    .or_insert_with(|| Instant::now() + FAILOVER_COOLDOWN);
            }
        }
        last.unwrap_or_else(|| Err(io::Error::other("no dns server")))
    }

    /// Re-try a failed server off the query path, at most once per cooldown.
    pub(super) fn probe(&self, idx: usize, query: &Message) {
        let now = Instant::now();
        {
            let mut failed = self.failed.lock().unwrap();
            match failed.get_mut(&idx) {
                Some(next) if *next <= now => *next = now + FAILOVER_COOLDOWN,
                _ => return,
            }
        }
        let Some(this) = self.arc() else { return };
        let query = query.clone();
        tokio::spawn(async move {
            let server = &this.servers[idx];
            if let Ok(Ok(resp)) = tokio::time::timeout(this.timeout, server.transport.exchange(&query)).await
                && !matches!(msg::rcode(&resp), 2 | 5)
            {
                tracing::debug!(server = %server.tag, "dns server recovered");
                this.failed.lock().unwrap().remove(&idx);
            }
        });
    }

    /// `optimistic`: refresh a stale entry in the background, once per key.
    pub(super) fn refresh(&self, idx: usize, key: Key, query: Message, opts: QueryOpts) {
        let Some(this) = self.arc() else { return };
        if !self.refreshing.lock().unwrap().insert(key.clone()) {
            return;
        }
        tokio::spawn(async move {
            let server = &this.servers[idx];
            let timeout = opts.timeout.unwrap_or(this.timeout);
            if let Ok(Ok(mut resp)) = tokio::time::timeout(timeout, server.transport.exchange(&query)).await
                && matches!(msg::rcode(&resp), 0 | 3)
                && let Some(cache) = &this.cache
            {
                let ttl = opts.rewrite_ttl.unwrap_or_else(|| msg::response_ttl(&resp));
                msg::set_ttl(&mut resp, ttl);
                cache.put(key.clone(), Arc::new(resp), ttl, Instant::now());
            }
            this.refreshing.lock().unwrap().remove(&key);
        });
    }
}
