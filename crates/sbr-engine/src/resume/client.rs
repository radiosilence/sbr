//! The client: an outbound whose TCP streams are resumable sessions.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use sbr_core::{BoxFuture, BoxPacketConn, Destination, Outbound, Stream};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::session::{Core, End, Link, Lost, Shared, State};
use crate::health::Signal;
use crate::outbound::GroupEnv;
use crate::outbound::group::real_tag;

/// How long one reconnection attempt may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const BACKOFF_MIN: Duration = Duration::from_millis(250);
const BACKOFF_MAX: Duration = Duration::from_secs(4);

/// Wraps a Shadowsocks, SOCKS or HTTP outbound whose server is sbr.
pub(crate) struct Resume {
    ctx: Arc<Ctx>,
}

struct Ctx {
    inner: Arc<dyn Outbound>,
    /// The outbound's `detour`: a session moves when it selects another leaf.
    detour: Option<Arc<dyn Outbound>>,
    groups: Arc<GroupEnv>,
    sessions: Mutex<HashMap<u64, Weak<Shared>>>,
    next_key: AtomicU64,
    /// The server closed a first connection without accepting: said once.
    warned: AtomicBool,
}

impl Ctx {
    /// The leaf the detour selects now.
    fn leaf(&self) -> Option<Arc<str>> {
        self.detour.as_ref().map(|d| real_tag(&**d).into())
    }

    /// Where a failing connection is reported: the detour's leaf, or the
    /// outbound itself when it dials directly.
    fn blame(&self, leaf: Option<&Arc<str>>) -> Arc<str> {
        leaf.cloned().unwrap_or_else(|| self.inner.tag().into())
    }

    fn each(&self, f: impl Fn(&mut State)) {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        for s in sessions.values().filter_map(Weak::upgrade) {
            let mut st = s.lock();
            f(&mut st);
            st.wake_task();
        }
    }
}

impl Resume {
    pub(crate) fn new(inner: Arc<dyn Outbound>, detour: Option<Arc<dyn Outbound>>, groups: Arc<GroupEnv>) -> Self {
        let watch = detour.is_some();
        let ctx = Arc::new(Ctx {
            inner,
            detour,
            groups: groups.clone(),
            sessions: Mutex::default(),
            next_key: AtomicU64::new(0),
            warned: AtomicBool::new(false),
        });
        if watch {
            let weak = Arc::downgrade(&ctx);
            groups.on_switch(Box::new(move || {
                if let Some(c) = weak.upgrade() {
                    c.each(|st| st.recheck = true);
                }
            }));
        }
        Self { ctx }
    }
}

impl Outbound for Resume {
    fn tag(&self) -> &str {
        self.ctx.inner.tag()
    }
    fn kind(&self) -> &'static str {
        self.ctx.inner.kind()
    }
    fn connect<'a>(&'a self, dest: &'a Destination) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            let leaf = self.ctx.leaf();
            let io = self.ctx.inner.connect(&super::dest()).await?;
            let (mut core, handle) = Core::new(true, super::session_id(), dest.clone(), super::CLIENT, super::pool());
            let link = core.client_link(io, 0, leaf);
            let key = self.ctx.next_key.fetch_add(1, Ordering::Relaxed);
            self.ctx
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key, Arc::downgrade(&core.shared));
            tokio::spawn(run(self.ctx.clone(), core, link, key));
            Ok(Box::new(handle) as Stream)
        })
    }
    fn connect_udp<'a>(&'a self, dest: &'a Destination) -> BoxFuture<'a, io::Result<BoxPacketConn>> {
        self.ctx.inner.connect_udp(dest)
    }
    fn refuses_quic(&self) -> bool {
        self.ctx.inner.refuses_quic()
    }
    fn probe_rtt(&self) -> Option<BoxFuture<'_, io::Result<Duration>>> {
        self.ctx.inner.probe_rtt()
    }
    /// Every session moves to a new connection now: the old path may be
    /// gone, or no longer the one the system prefers.
    fn network_changed(&self) {
        self.ctx.inner.network_changed();
        self.ctx.each(|st| st.kick = true);
    }
}

async fn run(ctx: Arc<Ctx>, mut core: Core, mut link: Link, key: u64) {
    let mut seq = 0u32;
    loop {
        let end = std::future::poll_fn(|cx| core.poll_link(&mut link, cx)).await;
        let why = match end {
            End::Done | End::Replaced => break,
            End::Recheck => {
                if link.leaf.is_none() || ctx.leaf() == link.leaf {
                    continue;
                }
                Lost::Moved
            }
            End::Lost(why) => why,
        };
        if !core.confirmed {
            // Nothing was ever accepted, so there is nothing to resume.
            if matches!(why, Lost::Eof) && !ctx.warned.swap(true, Ordering::Relaxed) {
                warn!(
                    outbound = ctx.inner.tag(),
                    "resume: the server closed the connection without accepting the session; it needs to be sbr"
                );
            }
            debug!(outbound = ctx.inner.tag(), dest = %core.dest, reason = ?why, "resume: session not accepted");
            core.fail(match &why {
                Lost::Io(e) => e.kind(),
                Lost::Stalled => io::ErrorKind::TimedOut,
                _ => io::ErrorKind::ConnectionReset,
            });
            break;
        }
        debug!(outbound = ctx.inner.tag(), dest = %core.dest, reason = ?why, "resume: reconnecting");
        if matches!(why, Lost::Stalled) {
            ctx.groups
                .report(&ctx.blame(link.leaf.as_ref()), Signal::NoResponse, &core.dest, None);
        }
        drop(link);
        match reconnect(&ctx, &mut core, &mut seq).await {
            Some(l) => link = l,
            None => break,
        }
    }
    core.close();
    ctx.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
}

/// A new connection for the session, until it ends or [`super::GIVE_UP`].
/// A kick or a new selection while waiting retries at once.
async fn reconnect(ctx: &Ctx, core: &mut Core, seq: &mut u32) -> Option<Link> {
    let deadline = Instant::now() + super::GIVE_UP;
    let mut backoff = BACKOFF_MIN;
    loop {
        if core.finished() {
            return None;
        }
        *seq += 1;
        let leaf = ctx.leaf();
        let dest = super::dest();
        let attempt = tokio::time::timeout(CONNECT_TIMEOUT, ctx.inner.connect(&dest));
        tokio::select! {
            r = attempt => match r {
                Ok(Ok(io)) => return Some(core.client_link(io, *seq, leaf)),
                Ok(Err(e)) => {
                    debug!(outbound = ctx.inner.tag(), error = %e, "resume: reconnect failed");
                    ctx.groups.report(&ctx.blame(leaf.as_ref()), Signal::Connect, &core.dest, None);
                }
                Err(_) => {
                    debug!(outbound = ctx.inner.tag(), "resume: reconnect timed out");
                    ctx.groups.report(&ctx.blame(leaf.as_ref()), Signal::Connect, &core.dest, None);
                }
            },
            () = std::future::poll_fn(|cx| core.poll_event(cx)) => continue,
        }
        if Instant::now() + backoff >= deadline {
            info!(outbound = ctx.inner.tag(), dest = %core.dest, "resume: gave up reconnecting");
            core.fail(io::ErrorKind::TimedOut);
            return None;
        }
        tokio::select! {
            () = tokio::time::sleep(backoff) => {}
            () = std::future::poll_fn(|cx| core.poll_event(cx)) => {}
        }
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}
