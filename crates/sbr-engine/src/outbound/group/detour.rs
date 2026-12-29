//! Sessions outbounds hold open to their servers through a `detour`.
//!
//! An outbound that pools its connections, or a WireGuard device, keeps
//! using the member its session was dialled through whatever the detour's
//! group selects afterwards. [`Detoured`] notes that member for every stream
//! and UDP association, so that a member's demotion can end the sessions
//! stuck on it, and so that what they receive proves the member.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use futures_util::task::AtomicWaker;
use sbr_core::{BoxFuture, BoxPacketConn, Destination, Outbound, PacketConn, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tracing::info;

use super::{GroupEnv, real_tag};
use crate::health::{PROOF_BYTES, now_ms};

tokio::task_local! {
    /// The leaf that carries the dial in progress.
    static CARRIER: RefCell<String>;
}

/// A group is about to dial `member` in place of one that failed.
pub(super) fn falls_back_to(member: &dyn Outbound) {
    let _ = CARRIER.try_with(|c| c.replace(real_tag(member)));
}

/// Every open session, by the leaf it was dialled through.
#[derive(Default)]
pub(super) struct Sessions {
    members: Mutex<HashMap<String, Arc<Member>>>,
    next: AtomicU64,
    /// [`GroupEnv::watch_held`] was started.
    watched: AtomicBool,
    /// It has no deadline and waits for `changed`.
    parked: AtomicBool,
    /// A group switched, a leaf was demoted, or a session over a demoted one
    /// is newly owed a reply.
    changed: Notify,
}

/// A leaf that detours were dialled through.
#[derive(Default)]
struct Member {
    open: Mutex<HashMap<u64, Arc<Session>>>,
    /// When the leaf was demoted ([`now_ms`]); 0 while it is not.
    demoted: AtomicU64,
}

struct Session {
    /// The outbound the session belongs to.
    exit: Arc<str>,
    /// Ended with its member. QUIC has an idle timeout of its own.
    closable: bool,
    /// Something was received.
    heard: AtomicBool,
    /// When the last write went out, if nothing was received since
    /// ([`now_ms`]); 0 otherwise.
    owed: AtomicU64,
    closed: AtomicBool,
    reader: AtomicWaker,
    writer: AtomicWaker,
    /// Like the wakers, for UDP, where any number of tasks may wait.
    ended: Notify,
}

impl Sessions {
    fn member(&self, tag: &str) -> Arc<Member> {
        let mut members = self.members.lock().unwrap();
        match members.get(tag) {
            Some(m) => m.clone(),
            None => members.entry(tag.to_owned()).or_default().clone(),
        }
    }

    fn all(&self) -> Vec<(String, Arc<Member>)> {
        let members = self.members.lock().unwrap();
        members.iter().map(|(t, m)| (t.clone(), m.clone())).collect()
    }

    /// A group switched: an outbound may have left a demoted member.
    pub(super) fn switched(&self) {
        self.changed.notify_one();
    }
}

impl Member {
    /// The sessions a demotion may end.
    fn closable(&self) -> Vec<Arc<Session>> {
        let open = self.open.lock().unwrap();
        open.values()
            .filter(|s| s.closable && !s.is_closed())
            .cloned()
            .collect()
    }

    /// The outbounds with a session over the member.
    fn exits(&self) -> Vec<Arc<str>> {
        let open = self.open.lock().unwrap();
        open.values().map(|s| s.exit.clone()).collect()
    }
}

impl Session {
    fn new(exit: Arc<str>, closable: bool) -> Self {
        Self {
            exit,
            closable,
            heard: AtomicBool::new(false),
            owed: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            reader: AtomicWaker::new(),
            writer: AtomicWaker::new(),
            ended: Notify::new(),
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Whether this closed it.
    fn close(&self) -> bool {
        let first = !self.closed.swap(true, Ordering::SeqCst);
        self.reader.wake();
        self.writer.wake();
        self.ended.notify_waiters();
        first
    }

    /// Whether no reply was owed before.
    fn sent(&self, now: u64) -> bool {
        let first = self.owed.load(Ordering::Relaxed) == 0;
        self.owed.store(now, Ordering::SeqCst);
        first
    }

    fn received(&self) {
        self.heard.store(true, Ordering::Relaxed);
        self.owed.store(0, Ordering::SeqCst);
    }

    /// When the session will have been silent both ways for `grace`, counted
    /// from its member's demotion at the earliest, if it waits for a reply.
    fn due(&self, demoted: u64, grace: Duration) -> Option<u64> {
        match self.owed.load(Ordering::SeqCst) {
            0 => None,
            owed => Some(owed.max(demoted) + grace.as_millis() as u64),
        }
    }

    /// `op`, unless the session is closed before or while it waits.
    fn poll<T>(
        &self,
        waker: &AtomicWaker,
        cx: &mut Context<'_>,
        op: impl FnOnce(&mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if self.is_closed() {
            return Poll::Ready(Err(gone()));
        }
        let r = op(cx);
        if r.is_pending() {
            waker.register(cx.waker());
            if self.is_closed() {
                return Poll::Ready(Err(gone()));
            }
        }
        r
    }

    /// [`Self::poll`] for UDP.
    async fn unless_closed<T>(&self, op: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        let ended = self.ended.notified();
        if self.is_closed() {
            return Err(gone());
        }
        tokio::select! {
            biased;
            r = op => r,
            _ = ended => Err(gone()),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("the detour's member was demoted")]
struct Gone;

/// Not a reset, which would count against the outbound.
pub(in crate::outbound) fn gone() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, Gone)
}

/// sbr closed the session because its member was demoted.
pub(in crate::outbound) fn is_gone(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|e| e.is::<Gone>())
}

impl GroupEnv {
    /// `tag` was demoted. The sessions over it that never received anything
    /// end now, and the others once they have waited `freeze_grace` for a
    /// reply, at any time until `tag` is readmitted: a pool goes on handing
    /// out a session that was idle at the demotion, and a WireGuard device
    /// keeps its own for good.
    pub(super) fn leave(self: &Arc<Self>, tag: &str) {
        if self.health.degraded(tag).is_none() {
            return;
        }
        self.sessions.member(tag).demoted.store(now_ms(), Ordering::SeqCst);
        self.close_left(tag, |s| !s.heard.load(Ordering::Relaxed));
        if self.sessions.watched.swap(true, Ordering::SeqCst) {
            self.sessions.changed.notify_one();
        } else {
            self.spawn(self.clone().watch_held());
        }
    }

    async fn watch_held(self: Arc<Self>) {
        let mut stop = self.shutdown.subscribe();
        let sessions = &self.sessions;
        loop {
            sessions.parked.store(true, Ordering::SeqCst);
            let next = self.close_frozen();
            // A session newly owed a reply is due after this deadline.
            sessions.parked.store(next.is_none(), Ordering::SeqCst);
            let due = async {
                match next {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = sessions.changed.notified() => {}
                _ = due => {}
                _ = stop.wait_for(|s| *s) => return,
            }
        }
    }

    /// Closes the frozen sessions held through demoted members, and returns
    /// how long until the next may be.
    fn close_frozen(&self) -> Option<Duration> {
        let now = now_ms();
        let mut next: Option<u64> = None;
        for (tag, member) in self.sessions.all() {
            let demoted = member.demoted.load(Ordering::SeqCst);
            if demoted == 0 {
                continue;
            }
            if self.health.degraded(&tag).is_none() {
                // Unless it was demoted again just now.
                let _ = member
                    .demoted
                    .compare_exchange(demoted, 0, Ordering::SeqCst, Ordering::SeqCst);
                continue;
            }
            let due = |s: &Session| s.due(demoted, self.freeze_grace);
            self.close_left(&tag, |s| due(s).is_some_and(|d| d <= now));
            let later = member
                .closable()
                .iter()
                .filter_map(|s| due(s))
                .filter(|d| *d > now)
                .min();
            next = next.into_iter().chain(later).min();
        }
        next.map(|n| Duration::from_millis(n - now))
    }

    /// Closes the sessions over `tag` that `end` picks. One whose outbound
    /// would dial through `tag` again stays: its replacement would be no
    /// better off.
    fn close_left(&self, tag: &str, end: impl Fn(&Session) -> bool) {
        let mut closed = 0;
        for s in self.sessions.member(tag).closable() {
            if end(&s) && self.entry(&s.exit).is_some_and(|e| e != tag) {
                self.excuse(&s.exit);
                closed += usize::from(s.close());
            }
        }
        if closed > 0 {
            info!(
                outbound = %tag,
                closed, "closed sessions held through a demoted outbound"
            );
        }
    }

    /// The leaf `exit` dials through now.
    fn entry(&self, exit: &str) -> Option<String> {
        let detour = self.leaf(self.detours.get()?.get(exit)?)?;
        Some(real_tag(detour.as_ref()))
    }

    /// A session of `exit` is about to be closed. Its connections and probes
    /// see that as a failure, as do those of the outbounds with sessions
    /// inside it: pools report a dead session to its streams as a reset.
    fn excuse(&self, exit: &Arc<str>) {
        let now = Instant::now();
        let mut exits = vec![exit.clone()];
        let mut i = 0;
        while let Some(exit) = exits.get(i).cloned() {
            self.health.with(&exit, |r| r.excuse(now));
            for inner in self.sessions.member(&exit).exits() {
                if !exits.contains(&inner) {
                    exits.push(inner);
                }
            }
            i += 1;
        }
    }
}

/// What an outbound's UDP associations through its `detour` carry.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::outbound) enum Udp {
    /// QUIC, which closes its connection by itself when the path goes silent.
    Quic,
    /// One flow each.
    Flow,
    /// Together, one WireGuard device: one association per peer. The device
    /// is dialled again as a whole, so they end together, and not while any
    /// of them receives.
    Device,
}

/// A `detour`, as the outbound `exit` dials it.
pub(crate) struct Detoured {
    detour: Arc<dyn Outbound>,
    exit: Arc<str>,
    /// Weak, because `env` holds the outbounds that hold this.
    env: Weak<GroupEnv>,
    udp: Udp,
    /// The session of the device now running ([`Udp::Device`]).
    device: Mutex<Weak<Session>>,
}

impl Detoured {
    pub(in crate::outbound) fn new(detour: Arc<dyn Outbound>, exit: &str, env: &Arc<GroupEnv>, udp: Udp) -> Self {
        Self {
            detour,
            exit: exit.into(),
            env: Arc::downgrade(env),
            udp,
            device: Mutex::default(),
        }
    }

    fn device(&self) -> Arc<Session> {
        let mut device = self.device.lock().unwrap();
        if let Some(s) = device.upgrade().filter(|s| !s.is_closed()) {
            return s;
        }
        let s = Arc::new(Session::new(self.exit.clone(), true));
        *device = Arc::downgrade(&s);
        s
    }

    /// Register a session that was dialled through `leaf`.
    fn open(&self, env: &GroupEnv, leaf: &str, session: Arc<Session>) -> Open {
        let sessions = env.sessions.clone();
        let member = sessions.member(leaf);
        let id = sessions.next.fetch_add(1, Ordering::Relaxed);
        member.open.lock().unwrap().insert(id, session.clone());
        Open {
            session,
            id,
            member,
            sessions,
        }
    }
}

impl Outbound for Detoured {
    fn tag(&self) -> &str {
        self.detour.tag()
    }
    fn kind(&self) -> &'static str {
        self.detour.kind()
    }
    fn connect<'a>(&'a self, dest: &'a Destination) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            let opened = Instant::now();
            let selected = RefCell::new(real_tag(self.detour.as_ref()));
            let dial = async { (self.detour.connect(dest).await, CARRIER.with(RefCell::take)) };
            let (inner, leaf) = CARRIER.scope(selected, dial).await;
            let inner = inner?;
            let Some(env) = self.env.upgrade() else {
                return Ok(inner);
            };
            let session = Arc::new(Session::new(self.exit.clone(), true));
            let open = self.open(&env, &leaf, session);
            let proof = Some(Proof {
                env: self.env.clone(),
                leaf,
                opened,
                left: PROOF_BYTES,
            });
            Ok(Box::new(DetouredStream { inner, open, proof }) as Stream)
        })
    }
    fn connect_udp<'a>(&'a self, dest: &'a Destination) -> BoxFuture<'a, io::Result<BoxPacketConn>> {
        Box::pin(async move {
            let leaf = real_tag(self.detour.as_ref());
            let inner = self.detour.connect_udp(dest).await?;
            let Some(env) = self.env.upgrade() else {
                return Ok(inner);
            };
            let session = match self.udp {
                Udp::Device => self.device(),
                udp => Arc::new(Session::new(self.exit.clone(), udp == Udp::Flow)),
            };
            let open = self.open(&env, &leaf, session);
            Ok(Box::new(DetouredPackets { inner, open }) as BoxPacketConn)
        })
    }
}

/// Keeps a session registered.
struct Open {
    session: Arc<Session>,
    id: u64,
    /// The leaf it was dialled through.
    member: Arc<Member>,
    sessions: Arc<Sessions>,
}

impl Open {
    fn sent(&self) {
        let s = &self.session;
        if s.sent(now_ms())
            && s.closable
            && self.member.demoted.load(Ordering::SeqCst) != 0
            && self.sessions.parked.load(Ordering::SeqCst)
        {
            self.sessions.changed.notify_one();
        }
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.member.open.lock().unwrap().remove(&self.id);
    }
}

/// What a stream still has to receive to prove `leaf`.
struct Proof {
    env: Weak<GroupEnv>,
    leaf: String,
    opened: Instant,
    left: u64,
}

struct DetouredStream {
    inner: Stream,
    open: Open,
    proof: Option<Proof>,
}

impl DetouredStream {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        write: impl FnOnce(Pin<&mut Stream>, &mut Context<'_>) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        let s = &self.open.session;
        let n = ready!(s.poll(&s.writer, cx, |cx| write(Pin::new(&mut self.inner), cx)))?;
        if n > 0 {
            self.open.sent();
        }
        Poll::Ready(Ok(n))
    }
}

impl AsyncRead for DetouredStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let s = &this.open.session;
        let before = buf.filled().len();
        ready!(s.poll(&s.reader, cx, |cx| Pin::new(&mut this.inner).poll_read(cx, buf)))?;
        let n = (buf.filled().len() - before) as u64;
        if n > 0 {
            s.received();
            if let Some(p) = &mut this.proof {
                p.left = p.left.saturating_sub(n);
                if p.left == 0 {
                    if let Some(env) = p.env.upgrade() {
                        env.health.with(&p.leaf, |r| r.success(Instant::now(), Some(p.opened)));
                    }
                    this.proof = None;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for DetouredStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.poll_send(cx, |s, cx| s.poll_write(cx, buf))
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.poll_send(cx, |s, cx| s.poll_write_vectored(cx, bufs))
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let s = &this.open.session;
        s.poll(&s.writer, cx, |cx| Pin::new(&mut this.inner).poll_flush(cx))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let s = &this.open.session;
        s.poll(&s.writer, cx, |cx| Pin::new(&mut this.inner).poll_shutdown(cx))
    }
}

struct DetouredPackets {
    inner: BoxPacketConn,
    open: Open,
}

impl PacketConn for DetouredPackets {
    fn send_to<'a>(&'a self, buf: &'a [u8], dest: &'a Destination) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            self.open.session.unless_closed(self.inner.send_to(buf, dest)).await?;
            self.open.sent();
            Ok(())
        })
    }
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<(usize, Destination)>> {
        Box::pin(async move {
            let s = &self.open.session;
            let r = s.unless_closed(self.inner.recv_from(buf)).await?;
            s.received();
            Ok(r)
        })
    }
}

#[cfg(test)]
mod tests {
    use sbr_core::Group;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::sync::{Semaphore, mpsc};

    use super::super::Selector;
    use super::*;
    use crate::health::{Signal, Verdict};

    const GRACE: Duration = Duration::from_millis(300);
    const HOUR: Duration = Duration::from_secs(3600);

    /// A member whose server ends are handed to the test.
    struct Fake {
        tag: &'static str,
        far: mpsc::UnboundedSender<DuplexStream>,
        /// One permit per dial.
        dials: Arc<Semaphore>,
    }

    impl Outbound for Fake {
        fn tag(&self) -> &str {
            self.tag
        }
        fn kind(&self) -> &'static str {
            "fake"
        }
        fn connect<'a>(&'a self, _: &'a Destination) -> BoxFuture<'a, io::Result<Stream>> {
            Box::pin(async move {
                self.dials.acquire().await.unwrap().forget();
                let (near, far) = tokio::io::duplex(1 << 20);
                self.far.send(far).unwrap();
                Ok(Box::new(near) as Stream)
            })
        }
        fn connect_udp<'a>(&'a self, _: &'a Destination) -> BoxFuture<'a, io::Result<BoxPacketConn>> {
            Box::pin(async { Ok(Box::new(Silent) as BoxPacketConn) })
        }
    }

    /// A UDP association nothing ever answers on, with no room for `stuck`.
    struct Silent;

    impl PacketConn for Silent {
        fn send_to<'a>(&'a self, buf: &'a [u8], _: &'a Destination) -> BoxFuture<'a, io::Result<()>> {
            Box::pin(async move {
                if buf == b"stuck" {
                    std::future::pending::<()>().await;
                }
                Ok(())
            })
        }
        fn recv_from<'a>(&'a self, _: &'a mut [u8]) -> BoxFuture<'a, io::Result<(usize, Destination)>> {
            Box::pin(std::future::pending())
        }
    }

    struct Rig {
        env: Arc<GroupEnv>,
        group: Arc<Selector>,
        /// An outbound that dials through the group, for others to dial
        /// through.
        x: Arc<dyn Outbound>,
        dials: Arc<Semaphore>,
        far: mpsc::UnboundedReceiver<DuplexStream>,
    }

    fn dest() -> Destination {
        Destination::from_host_port("192.0.2.1", 443)
    }

    impl Rig {
        /// A selector over `a` (selected) and `b`, which `x` dials through,
        /// and `y` through `x`.
        fn new() -> Self {
            let env = Arc::new(GroupEnv {
                freeze_grace: GRACE,
                ..GroupEnv::default()
            });
            let (tx, far) = mpsc::unbounded_channel();
            let dials = Arc::new(Semaphore::new(100));
            let member = |tag| -> Arc<dyn Outbound> {
                Arc::new(Fake {
                    tag,
                    far: tx.clone(),
                    dials: dials.clone(),
                })
            };
            let members = vec![member("a"), member("b")];
            let x = member("x");
            let group = Arc::new(Selector::new("group".into(), members, None, false, env.clone()));
            let dynamic: Arc<dyn Outbound> = group.clone();
            let outbounds = [("group", &dynamic), ("x", &x)].map(|(t, o)| (t.into(), Arc::downgrade(o)));
            assert!(env.outbounds.set(outbounds.into()).is_ok());
            let detours = [("x", "group"), ("y", "x")].map(|(e, d)| (e.into(), d.into()));
            env.detours.set(detours.into()).unwrap();
            Self {
                env,
                group,
                x,
                dials,
                far,
            }
        }

        fn exit(&self, udp: Udp) -> Detoured {
            Detoured::new(self.group.clone(), "x", &self.env, udp)
        }

        async fn dial_as(&mut self, exit: &Detoured) -> (Stream, DuplexStream) {
            let near = exit.connect(&dest()).await.unwrap();
            (near, self.far.recv().await.unwrap())
        }

        /// A session of `x`, and its server's end.
        async fn dial(&mut self) -> (Stream, DuplexStream) {
            self.dial_as(&self.exit(Udp::Flow)).await
        }

        /// A session of `x` that has received something.
        async fn used(&mut self) -> (Stream, DuplexStream) {
            let (mut near, mut far) = self.dial().await;
            exchange(&mut near, &mut far).await;
            (near, far)
        }

        /// `tag` is demoted, and its group has already moved to `to`.
        fn demote(&self, tag: &str, to: &str) {
            self.env
                .health
                .with(tag, |r| r.probe_done(Instant::now(), Verdict::Frozen));
            self.group.select(to);
            self.env.leave(tag);
        }

        fn proven(&self, tag: &str) -> bool {
            self.env.health.with(tag, |r| r.proven_within(Instant::now(), HOUR))
        }

        fn open(&self, tag: &str) -> usize {
            self.env.sessions.member(tag).open.lock().unwrap().len()
        }

        fn excused(&self, tag: &str, began: Instant) -> bool {
            self.env.health.with(tag, |r| r.excused(Instant::now(), began))
        }
    }

    async fn exchange(near: &mut Stream, far: &mut DuplexStream) {
        let mut b = [0u8; 4];
        near.write_all(b"ping").await.unwrap();
        far.read_exact(&mut b).await.unwrap();
        far.write_all(b"pong").await.unwrap();
        near.read_exact(&mut b).await.unwrap();
    }

    /// The kind of error `s` is closed with, or `None` if it stays open.
    async fn closed(s: &mut Stream, within: Duration) -> Option<io::ErrorKind> {
        let r = tokio::time::timeout(within, s.read_u8()).await.ok()?;
        Some(r.expect_err("nothing was sent").kind())
    }

    #[tokio::test]
    async fn a_demotion_ends_only_the_sessions_that_never_received() {
        let mut rig = Rig::new();
        let (mut used, mut used_far) = rig.used().await;
        let (mut unheard, _far) = rig.dial().await;
        unheard.write_all(b"hello").await.unwrap();
        rig.group.select("b");
        let (mut other, _far) = rig.dial().await;

        let waiting = tokio::spawn(async move { (closed(&mut unheard, HOUR).await, unheard) });
        tokio::task::yield_now().await;
        rig.demote("a", "b");
        let (kind, mut unheard) = tokio::time::timeout(GRACE / 2, waiting).await.unwrap().unwrap();
        assert_eq!(kind, Some(io::ErrorKind::BrokenPipe), "not a reset");
        assert!(unheard.write_all(b"more").await.is_err());
        exchange(&mut used, &mut used_far).await;
        assert_eq!(closed(&mut other, GRACE / 2).await, None, "over another member");
    }

    #[tokio::test]
    async fn a_session_idle_at_the_demotion_ends_once_it_is_owed_a_reply_too_long() {
        let mut rig = Rig::new();
        let (mut s, mut far) = rig.used().await;
        rig.demote("a", "b");
        assert_eq!(closed(&mut s, GRACE * 2).await, None, "idle");
        exchange(&mut s, &mut far).await;
        assert_eq!(closed(&mut s, GRACE * 2).await, None, "answered");

        s.write_all(b"anyone?").await.unwrap();
        let start = Instant::now();
        assert_eq!(closed(&mut s, GRACE * 4).await, Some(io::ErrorKind::BrokenPipe));
        let waited = start.elapsed();
        assert!(waited >= GRACE - Duration::from_millis(5), "{waited:?}");
    }

    #[tokio::test]
    async fn the_wait_for_a_reply_counts_from_the_demotion() {
        let mut rig = Rig::new();
        let (mut s, _far) = rig.used().await;
        s.write_all(b"goodbye").await.unwrap();
        tokio::time::sleep(GRACE * 2).await;
        let start = Instant::now();
        rig.demote("a", "b");
        assert_eq!(closed(&mut s, GRACE * 4).await, Some(io::ErrorKind::BrokenPipe));
        let waited = start.elapsed();
        assert!(waited >= GRACE - Duration::from_millis(5), "{waited:?}");
    }

    #[tokio::test]
    async fn an_upload_is_not_silent() {
        let mut rig = Rig::new();
        let (mut s, mut far) = rig.used().await;
        rig.demote("a", "b");
        let start = Instant::now();
        let mut b = [0u8; 4];
        while start.elapsed() < GRACE * 3 {
            s.write_all(b"data").await.unwrap();
            far.read_exact(&mut b).await.unwrap();
            tokio::time::sleep(GRACE / 10).await;
        }
        assert_eq!(closed(&mut s, GRACE / 2).await, None);
        assert_eq!(closed(&mut s, GRACE * 2).await, Some(io::ErrorKind::BrokenPipe));
    }

    #[test]
    fn every_write_restarts_the_wait() {
        let s = Session::new("x".into(), true);
        assert_eq!(s.due(500, GRACE), None);
        assert!(s.sent(1000));
        assert_eq!(s.due(500, GRACE), Some(1300));
        assert_eq!(s.due(2000, GRACE), Some(2300), "from the demotion at the earliest");
        // An upload that pauses, however long, and resumes.
        for at in [1001, 9000, 60_000] {
            assert!(!s.sent(at));
            assert_eq!(s.due(500, GRACE), Some(at + 300));
        }
        s.received();
        assert_eq!(s.due(500, GRACE), None);
        assert!(s.sent(61_000), "a new wait");
    }

    #[tokio::test]
    async fn a_session_dialled_over_a_demoted_member_ends_like_the_others() {
        let mut rig = Rig::new();
        rig.demote("a", "a");
        let (mut s, _far) = rig.used().await;
        rig.group.select("b");
        assert_eq!(closed(&mut s, GRACE * 2).await, None, "idle");
        s.write_all(b"anyone?").await.unwrap();
        assert_eq!(closed(&mut s, GRACE * 3).await, Some(io::ErrorKind::BrokenPipe));
    }

    #[tokio::test]
    async fn a_dial_the_demotion_overtakes_ends_like_the_others() {
        let mut rig = Rig::new();
        rig.dials.forget_permits(100);
        let exit = rig.exit(Udp::Flow);
        let dial = tokio::spawn(async move { exit.connect(&dest()).await.unwrap() });
        tokio::task::yield_now().await;
        rig.demote("a", "b");
        rig.dials.add_permits(1);
        let mut s = dial.await.unwrap();
        let _far = rig.far.recv().await.unwrap();
        s.write_all(b"hello").await.unwrap();
        assert_eq!(closed(&mut s, GRACE / 2).await, None, "not at once");
        assert_eq!(closed(&mut s, GRACE * 2).await, Some(io::ErrorKind::BrokenPipe));
    }

    #[tokio::test]
    async fn a_session_stays_while_its_outbound_would_dial_the_same_member() {
        let mut rig = Rig::new();
        let (mut used, _far) = rig.used().await;
        used.write_all(b"slow").await.unwrap();
        let (mut unheard, _far) = rig.dial().await;
        unheard.write_all(b"hello").await.unwrap();
        rig.demote("a", "a");
        assert_eq!(closed(&mut unheard, GRACE * 2).await, None);
        assert_eq!(closed(&mut used, GRACE).await, None);

        rig.group.select("b");
        assert!(closed(&mut unheard, GRACE).await.is_some());
        assert!(closed(&mut used, GRACE).await.is_some());
    }

    #[tokio::test]
    async fn a_member_no_longer_demoted_keeps_its_sessions() {
        let mut rig = Rig::new();
        let (mut s, _far) = rig.used().await;
        rig.demote("a", "b");
        s.write_all(b"slow").await.unwrap();
        rig.env.network_changed();
        assert_eq!(closed(&mut s, GRACE * 2).await, None);
        // The network changed between the demotion and this.
        rig.env.leave("a");
        assert_eq!(closed(&mut s, GRACE * 2).await, None);

        // The next demotion watches again.
        rig.demote("a", "b");
        assert_eq!(closed(&mut s, GRACE * 2).await, Some(io::ErrorKind::BrokenPipe));
    }

    #[tokio::test]
    async fn outbounds_are_not_blamed_for_the_sessions_sbr_closes() {
        let mut rig = Rig::new();
        let (_x, _far) = rig.dial().await;
        let y = Detoured::new(rig.x.clone(), "y", &rig.env, Udp::Flow);
        let (_y, _far) = rig.dial_as(&y).await;
        let began = Instant::now();
        rig.demote("a", "b");
        for exit in ["x", "y"] {
            for n in 1..=3 {
                let dest = Destination::from_host_port("192.0.2.2", n);
                rig.env.report(exit, Signal::Reset, &dest, None, began);
            }
            assert!(rig.env.health.degraded(exit).is_none(), "{exit}");
            assert!(rig.env.cut_short(exit, began), "a probe is made again");
            assert!(!rig.excused(exit, Instant::now()), "what began since counts");
        }
        assert!(!rig.excused("b", began));
    }

    /// An outbound that reports its session's end to its streams as a reset,
    /// as pools do.
    struct Pool(Detoured);

    struct PoolStream(Stream);

    impl Outbound for Pool {
        fn tag(&self) -> &str {
            "x"
        }
        fn kind(&self) -> &'static str {
            "pool"
        }
        fn connect<'a>(&'a self, dest: &'a Destination) -> BoxFuture<'a, io::Result<Stream>> {
            Box::pin(async move { Ok(Box::new(PoolStream(self.0.connect(dest).await?)) as Stream) })
        }
        fn connect_udp<'a>(&'a self, dest: &'a Destination) -> BoxFuture<'a, io::Result<BoxPacketConn>> {
            self.0.connect_udp(dest)
        }
    }

    impl AsyncRead for PoolStream {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            let r = ready!(Pin::new(&mut self.0).poll_read(cx, buf));
            Poll::Ready(r.map_err(|_| io::ErrorKind::ConnectionReset.into()))
        }
    }

    impl AsyncWrite for PoolStream {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn a_probe_whose_session_sbr_closes_is_made_again() {
        let mut rig = Rig::new();
        let pool = Arc::new(Pool(rig.exit(Udp::Flow)));
        let url = crate::fetch::Url::parse("http://192.0.2.9/").unwrap();
        let env = rig.env.clone();
        let probe = tokio::spawn(async move { env.check(pool, Some(url), false).await });
        let mut request = [0u8; 1024];
        let mut far = rig.far.recv().await.unwrap();
        assert!(far.read(&mut request).await.unwrap() > 0);
        rig.demote("a", "b");

        let mut far = tokio::time::timeout(GRACE, rig.far.recv()).await.unwrap().unwrap();
        assert!(far.read(&mut request).await.unwrap() > 0);
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {PROOF_BYTES}\r\n\r\n");
        far.write_all(head.as_bytes()).await.unwrap();
        far.write_all(&vec![0; PROOF_BYTES as usize]).await.unwrap();
        probe.await.unwrap();
        assert!(rig.env.health.degraded("x").is_none());
        assert!(rig.proven("x"));
    }

    #[tokio::test]
    async fn a_stream_proves_the_member_that_carried_it() {
        let mut rig = Rig::new();
        rig.env.health.with("a", |r| {
            r.report(Instant::now(), Signal::Reset, "1", None);
        });
        let (mut s, mut far) = rig.dial().await;
        let mut buf = vec![0u8; PROOF_BYTES as usize];
        far.write_all(&buf).await.unwrap();
        s.read_exact(&mut buf[1..]).await.unwrap();
        assert!(!rig.proven("a"));
        s.read_u8().await.unwrap();
        assert!(rig.proven("a"));
        assert!(!rig.proven("x") && !rig.proven("b"));
        assert!(
            rig.env.health.with("a", |r| r.suspects().is_empty()),
            "failures cleared"
        );
    }

    #[tokio::test]
    async fn a_dial_the_group_switched_during_belongs_to_the_member_it_began_with() {
        let mut rig = Rig::new();
        rig.dials.forget_permits(100);
        let exit = rig.exit(Udp::Flow);
        let dial = tokio::spawn(async move { exit.connect(&dest()).await.unwrap() });
        tokio::task::yield_now().await;
        rig.group.select("b");
        rig.dials.add_permits(1);
        let mut s = dial.await.unwrap();
        let mut far = rig.far.recv().await.unwrap();
        assert_eq!((rig.open("a"), rig.open("b")), (1, 0));

        let mut buf = vec![0u8; PROOF_BYTES as usize];
        far.write_all(&buf).await.unwrap();
        s.read_exact(&mut buf).await.unwrap();
        assert!(rig.proven("a") && !rig.proven("b"));
        drop(s);
        assert_eq!(rig.open("a"), 0);
    }

    /// A member that cannot be reached.
    struct Refuses(&'static str);

    impl Outbound for Refuses {
        fn tag(&self) -> &str {
            self.0
        }
        fn kind(&self) -> &'static str {
            "refuses"
        }
        fn connect<'a>(&'a self, _: &'a Destination) -> BoxFuture<'a, io::Result<Stream>> {
            Box::pin(async { Err(io::ErrorKind::ConnectionRefused.into()) })
        }
        fn connect_udp<'a>(&'a self, _: &'a Destination) -> BoxFuture<'a, io::Result<BoxPacketConn>> {
            Box::pin(async { Err(io::ErrorKind::ConnectionRefused.into()) })
        }
    }

    #[tokio::test]
    async fn a_dial_that_falls_back_belongs_to_the_member_that_took_it() {
        for up in ["b", "c"] {
            let env = Arc::new(GroupEnv::default());
            let (far, mut dialled) = mpsc::unbounded_channel();
            let member = |tag: &'static str, delay| -> Arc<dyn Outbound> {
                env.store(tag, delay);
                if tag != up {
                    return Arc::new(Refuses(tag));
                }
                Arc::new(Fake {
                    tag,
                    far: far.clone(),
                    dials: Arc::new(Semaphore::new(1)),
                })
            };
            let group = |tag: &str, members| -> Arc<dyn Outbound> {
                let cfg = sbr_config::UrlTest {
                    outbounds: Vec::new(),
                    url: None,
                    interval: None,
                    tolerance: 0,
                    idle_timeout: None,
                    interrupt_exist_connections: false,
                };
                let g = super::super::UrlTest::new(tag.into(), members, &cfg, env.clone()).unwrap();
                g.perform_update_check();
                g
            };
            // `a` fails, then `b` within the inner group or `c` in the outer.
            let inner = group("inner", vec![member("a", 10), member("b", 300)]);
            let outer = group("outer", vec![inner, member("c", 600)]);
            let outbounds = HashMap::from([("outer".into(), Arc::downgrade(&outer))]);
            assert!(env.outbounds.set(outbounds).is_ok());
            env.detours.set([("x".into(), "outer".into())].into()).unwrap();
            let mut s = Detoured::new(outer.clone(), "x", &env, Udp::Flow)
                .connect(&dest())
                .await
                .unwrap();
            let _far = dialled.recv().await.unwrap();
            let open = |tag| env.sessions.member(tag).open.lock().unwrap().len();
            for tag in ["a", "b", "c"] {
                assert_eq!(open(tag), usize::from(tag == up), "{tag} with {up} up");
            }

            s.write_all(b"hello").await.unwrap();
            env.health.with("a", |r| r.probe_done(Instant::now(), Verdict::Frozen));
            env.leave("a");
            assert_eq!(closed(&mut s, Duration::from_millis(20)).await, None);
        }
    }

    /// The kind of error a receive on `c` ends with, or `None` if it waits on.
    async fn ended(c: &BoxPacketConn, within: Duration) -> Option<io::ErrorKind> {
        let mut buf = [0u8; 16];
        let r = tokio::time::timeout(within, c.recv_from(&mut buf)).await.ok()?;
        let e = r.expect_err("nothing was sent");
        assert!(is_gone(&e));
        Some(e.kind())
    }

    #[tokio::test]
    async fn a_demotion_ends_udp_associations_except_under_quic() {
        for (udp, ends) in [(Udp::Flow, true), (Udp::Device, true), (Udp::Quic, false)] {
            let rig = Rig::new();
            let c = rig.exit(udp).connect_udp(&dest()).await.unwrap();
            c.send_to(b"hello", &dest()).await.unwrap();
            rig.demote("a", "b");
            assert_eq!(ended(&c, GRACE * 2).await.is_some(), ends);
            assert_eq!(c.send_to(b"more", &dest()).await.is_err(), ends);
        }
    }

    #[tokio::test]
    async fn a_device_keeps_all_its_associations_or_none() {
        let rig = Rig::new();
        let exit = rig.exit(Udp::Device);
        let busy = exit.connect_udp(&dest()).await.unwrap();
        let unused = exit.connect_udp(&dest()).await.unwrap();
        let session = exit.device();
        session.received();
        rig.demote("a", "b");
        assert_eq!(ended(&unused, GRACE * 2).await, None, "its device has received");

        busy.send_to(b"anyone?", &dest()).await.unwrap();
        assert!(ended(&unused, GRACE * 2).await.is_some());
        assert!(ended(&busy, GRACE).await.is_some());

        let next = exit.connect_udp(&dest()).await.unwrap();
        assert_eq!(ended(&next, GRACE / 2).await, None, "a new device");
    }

    #[tokio::test]
    async fn closing_an_association_ends_a_send_that_waits_for_room() {
        let rig = Rig::new();
        let c = rig.exit(Udp::Device).connect_udp(&dest()).await.unwrap();
        let sending = tokio::spawn(async move { c.send_to(b"stuck", &dest()).await });
        tokio::task::yield_now().await;
        rig.demote("a", "b");
        let r = tokio::time::timeout(GRACE, sending).await.expect("ended").unwrap();
        assert!(is_gone(&r.unwrap_err()));
    }

    #[tokio::test]
    async fn only_what_a_demotion_may_end_wakes_the_watch() {
        for (udp, readmitted, wakes) in [
            (Udp::Flow, false, true),
            (Udp::Flow, true, false),
            (Udp::Quic, false, false),
        ] {
            let rig = Rig::new();
            let c = rig.exit(udp).connect_udp(&dest()).await.unwrap();
            // As a demotion leaves them, with no watch running to see it.
            let sessions = &rig.env.sessions;
            sessions.member("a").demoted.store(now_ms(), Ordering::SeqCst);
            if readmitted {
                rig.env.close_frozen();
            }
            sessions.parked.store(true, Ordering::SeqCst);
            c.send_to(b"hello", &dest()).await.unwrap();
            let woken = tokio::time::timeout(GRACE / 10, sessions.changed.notified()).await;
            assert_eq!(woken.is_ok(), wakes);
        }
    }

    #[tokio::test]
    async fn a_detour_does_not_keep_its_environment_alive() {
        let mut rig = Rig::new();
        let y = Detoured::new(rig.x.clone(), "y", &rig.env, Udp::Flow);
        let (_s, _far) = rig.dial_as(&y).await;
        let env = Arc::downgrade(&rig.env);
        drop(rig);
        assert!(env.upgrade().is_none());
    }

    #[tokio::test]
    async fn vectored_writes_stay_whole() {
        let mut rig = Rig::new();
        let (mut s, _far) = rig.dial().await;
        assert!(s.is_write_vectored());
        let parts = [io::IoSlice::new(b"head"), io::IoSlice::new(b"body")];
        assert_eq!(s.write_vectored(&parts).await.unwrap(), 8);
    }
}
