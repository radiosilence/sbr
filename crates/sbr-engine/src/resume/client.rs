//! The client: an outbound whose TCP streams are resumable sessions.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use sbr_core::{BoxFuture, BoxPacketConn, Destination, Outbound, Stream};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::session::{Core, End, Event, Link, Lost, Shared, State};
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
            // A switch while connecting found no session to tell.
            if self.ctx.leaf() != link.leaf {
                core.shared.lock().recheck = true;
            }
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
    // Since when the session has had no connection the server answered,
    // and the wait before the next attempt.
    let mut since = Instant::now();
    let mut backoff = Duration::ZERO;
    let mut connected = since.into_std();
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
        if !core.confirmed && matches!(why, Lost::Io(_) | Lost::Eof) {
            // The server closed the connection without ever answering the
            // session: not a server to resume through.
            if matches!(why, Lost::Eof) && !ctx.warned.swap(true, Ordering::Relaxed) {
                warn!(
                    outbound = ctx.inner.tag(),
                    "resume: the server closed the connection without accepting the session; it needs to be sbr"
                );
            }
            debug!(outbound = ctx.inner.tag(), dest = %core.dest, reason = ?why, "resume: session not accepted");
            core.fail(match &why {
                Lost::Io(e) => e.kind(),
                _ => io::ErrorKind::ConnectionReset,
            });
            break;
        }
        debug!(outbound = ctx.inner.tag(), dest = %core.dest, reason = ?why, "resume: reconnecting");
        let answered = link.answered();
        // A connection that died before the server answered says as much
        // about the path as a failed connect.
        let signal = match &why {
            Lost::Stalled => Some(Signal::NoResponse),
            Lost::Io(_) if !answered => Some(Signal::Reset),
            Lost::Eof if !answered => Some(Signal::Closed),
            _ => None,
        };
        if let Some(s) = signal {
            ctx.groups
                .report(&ctx.blame(link.leaf.as_ref()), s, &core.dest, None, connected);
        }
        if answered {
            since = Instant::now();
        }
        // A new network or selection is worth trying at once.
        if answered || matches!(why, Lost::Kicked | Lost::Moved) {
            backoff = Duration::ZERO;
        }
        let tried = link.leaf.take();
        drop(link);
        match reconnect(&ctx, &mut core, &mut seq, since, &mut backoff, tried).await {
            Some(l) => {
                link = l;
                connected = std::time::Instant::now();
            }
            None => break,
        }
    }
    core.close();
    ctx.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
}

/// A new connection for the session, until it needs none or
/// [`super::GIVE_UP`] after `since`. Attempts back off, also across
/// connections that die before the server answers. A kick, or a selection
/// that changes the session's path from `tried`, retries at once. A stream
/// the local side abandons meanwhile still gets a connection, to tell the
/// server.
async fn reconnect(
    ctx: &Ctx,
    core: &mut Core,
    seq: &mut u32,
    since: Instant,
    backoff: &mut Duration,
    mut tried: Option<Arc<str>>,
) -> Option<Link> {
    let deadline = since + super::GIVE_UP;
    loop {
        if !core.needs_link() {
            return None;
        }
        if Instant::now() + *backoff >= deadline {
            info!(outbound = ctx.inner.tag(), dest = %core.dest, "resume: gave up reconnecting");
            core.fail(io::ErrorKind::TimedOut);
            return None;
        }
        if !backoff.is_zero() {
            let sleep = tokio::time::sleep(*backoff);
            tokio::pin!(sleep);
            let now = loop {
                tokio::select! {
                    () = &mut sleep => break false,
                    ev = std::future::poll_fn(|cx| core.poll_event(cx)) => match ev {
                        Event::Recheck if ctx.leaf() == tried => {}
                        Event::Recheck | Event::Kick => break true,
                        Event::Ended => return None,
                    },
                }
            };
            if now {
                *backoff = Duration::ZERO;
            }
        }
        *backoff = (*backoff * 2).clamp(BACKOFF_MIN, BACKOFF_MAX);
        *seq += 1;
        let leaf = ctx.leaf();
        tried = leaf.clone();
        let dest = super::dest();
        let began = std::time::Instant::now();
        let attempt = tokio::time::timeout(CONNECT_TIMEOUT, ctx.inner.connect(&dest));
        tokio::pin!(attempt);
        let result = loop {
            tokio::select! {
                r = &mut attempt => break Some(r),
                ev = std::future::poll_fn(|cx| core.poll_event(cx)) => match ev {
                    Event::Recheck if ctx.leaf() == leaf => {}
                    Event::Recheck | Event::Kick => break None,
                    Event::Ended => return None,
                },
            }
        };
        match result {
            Some(Ok(Ok(io))) => return Some(core.client_link(io, *seq, leaf)),
            Some(Ok(Err(e))) => {
                debug!(outbound = ctx.inner.tag(), error = %e, "resume: reconnect failed");
                ctx.groups
                    .report(&ctx.blame(leaf.as_ref()), Signal::Connect, &core.dest, None, began);
            }
            Some(Err(_)) => {
                debug!(outbound = ctx.inner.tag(), "resume: reconnect timed out");
                ctx.groups
                    .report(&ctx.blame(leaf.as_ref()), Signal::Connect, &core.dest, None, began);
            }
            None => *backoff = Duration::ZERO,
        }
    }
}
