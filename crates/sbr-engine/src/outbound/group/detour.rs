//! Sessions outbounds hold open to their servers through a `detour`.
//!
//! An outbound that pools its connections, or a WireGuard device, keeps
//! using the member its session was dialled through whatever the detour's
//! group selects afterwards. [`Detoured`] notes that member for every stream
//! and UDP association, so that a member's demotion can end the sessions
//! stuck on it, and so that what they receive proves the member.
//!
//! It also says whom to suspect. An outbound that fails looks the same
//! whether its own server is at fault or the entry it was reached through, so
//! before it is demoted, the entries its sessions run through are probed
//! ([`GroupEnv::entry_at_fault`]).

use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use futures_util::task::AtomicWaker;
use sbr_core::{BoxFuture, BoxPacketConn, Destination, Outbound, PacketConn, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, oneshot};
use tracing::{debug, info};

use super::{GroupEnv, real_tag};
use crate::health::{PROBE_COOLDOWN, PROOF_BYTES, QUIET_AFTER_FALSE_ALARM, Record, WINDOW, now_ms};

/// A session closed this recently may be the one an outbound failed on: a
/// protocol with one connection per stream has dropped it by the time the
/// failure is reported.
const JUST_CLOSED: Duration = Duration::from_secs(10);

/// Every open session, by the leaf it was dialled through.
#[derive(Default)]
pub(super) struct Sessions {
    members: Mutex<HashMap<String, Arc<Member>>>,
    next: AtomicU64,
}

/// A leaf that detours were dialled through.
#[derive(Default)]
struct Member {
    open: Mutex<HashMap<u64, Arc<Session>>>,
    demoted: AtomicBool,
    /// [`GroupEnv::close_silent`] has no deadline and waits for `changed`.
    parked: AtomicBool,
    /// The member was readmitted, or a session over it is newly owed a reply.
    changed: Notify,
    /// When an outbound last closed a session over the member ([`now_ms`]).
    closed: Mutex<HashMap<Arc<str>, u64>>,
    /// Outbounds the member passed a check for.
    cleared: Mutex<HashMap<String, Cleared>>,
}

/// The member is not checked again for the same outbound before `until`.
struct Cleared {
    until: Instant,
    wait: Duration,
}

struct Session {
    /// The outbound the session belongs to.
    exit: Arc<str>,
    /// The leaf it was dialled through; two if the group switched meanwhile.
    members: Vec<Arc<Member>>,
    /// Ended with its member. QUIC has an idle timeout of its own.
    closable: bool,
    /// Something was received.
    heard: AtomicBool,
    /// When the first write since the last read went out ([`now_ms`]); 0 if
    /// nothing is owed.
    owed: AtomicU64,
    /// When bytes last moved ([`now_ms`]).
    last: AtomicU64,
    closed: AtomicBool,
    reader: AtomicWaker,
    writer: AtomicWaker,
}

impl Sessions {
    fn member(&self, tag: &str) -> Arc<Member> {
        let mut members = self.members.lock().unwrap();
        match members.get(tag) {
            Some(m) => m.clone(),
            None => members.entry(tag.to_owned()).or_default().clone(),
        }
    }

    /// The leaves `exit` may have failed on.
    pub(super) fn suspects(&self, exit: &str) -> Vec<String> {
        let now = now_ms();
        let members = self.members.lock().unwrap();
        members
            .iter()
            .filter(|(_, m)| m.carries(exit, now))
            .map(|(tag, _)| tag.clone())
            .collect()
    }

    /// `exit` now dials through another member, so what it was told about
    /// the ones before no longer holds off a check.
    pub(super) fn forget_checks(&self, exit: &str) {
        for m in self.members.lock().unwrap().values() {
            m.cleared.lock().unwrap().remove(exit);
        }
    }

    /// `tag` may be selected again: its sessions are left alone.
    pub(super) fn readmitted(&self, tag: &str) {
        if let Some(m) = self.members.lock().unwrap().get(tag) {
            m.readmit();
        }
    }

    /// Every member may be selected again.
    pub(super) fn clear(&self) {
        for m in self.members.lock().unwrap().values() {
            m.readmit();
            m.cleared.lock().unwrap().clear();
        }
    }
}

impl Member {
    fn readmit(&self) {
        self.demoted.store(false, Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    /// `exit` has a session over the member that waits for a reply or was
    /// used lately. One idle for longer is not what failed it.
    fn carries(&self, exit: &str, now: u64) -> bool {
        let within = |at: u64, d: Duration| now.saturating_sub(at) < d.as_millis() as u64;
        let used = |s: &Session| s.owed.load(Ordering::SeqCst) != 0 || within(s.last.load(Ordering::Relaxed), WINDOW);
        self.open.lock().unwrap().values().any(|s| *s.exit == *exit && used(s))
            || self
                .closed
                .lock()
                .unwrap()
                .get(exit)
                .is_some_and(|at| within(*at, JUST_CLOSED))
    }

    /// Whether to check the member again for `exit`.
    fn due(&self, exit: &str, now: Instant) -> bool {
        self.cleared.lock().unwrap().get(exit).is_none_or(|c| now >= c.until)
    }

    /// The member passed a check for `exit`: the next one waits, longer
    /// after each, so that an outbound that is down does not have its
    /// healthy entry probed for as long as it is.
    fn passed(&self, exit: &str, now: Instant) {
        let mut cleared = self.cleared.lock().unwrap();
        let wait = cleared
            .get(exit)
            .map_or(PROBE_COOLDOWN, |c| (c.wait * 2).min(QUIET_AFTER_FALSE_ALARM));
        cleared.insert(
            exit.to_owned(),
            Cleared {
                until: now + wait,
                wait,
            },
        );
    }

    fn closable(&self, f: impl Fn(&Session) -> bool) -> Vec<Arc<Session>> {
        let open = self.open.lock().unwrap();
        open.values()
            .filter(|s| s.closable && !s.is_closed() && f(s))
            .cloned()
            .collect()
    }

    /// The sessions owed a reply for `grace`, and how long until the next one is.
    fn silent(&self, grace: Duration) -> (Vec<Arc<Session>>, Option<Duration>) {
        let now = now_ms();
        let grace = grace.as_millis() as u64;
        let mut next: Option<u64> = None;
        let mut silent = self.closable(|s| s.owed.load(Ordering::SeqCst) != 0);
        silent.retain(|s| {
            let since = s.owed.load(Ordering::SeqCst);
            if since == 0 {
                return false;
            }
            let left = grace.saturating_sub(now.saturating_sub(since));
            if left > 0 {
                next = Some(next.map_or(left, |n| n.min(left)));
            }
            left == 0
        });
        (silent, next.map(Duration::from_millis))
    }
}

impl Session {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.reader.wake();
        self.writer.wake();
    }

    fn sent(&self) {
        self.last.store(now_ms(), Ordering::Relaxed);
        if self.owed.load(Ordering::Relaxed) != 0 {
            return;
        }
        self.owed.store(now_ms(), Ordering::SeqCst);
        for m in &self.members {
            if m.demoted.load(Ordering::SeqCst) && m.parked.load(Ordering::SeqCst) {
                m.changed.notify_waiters();
            }
        }
    }

    fn received(&self) {
        self.last.store(now_ms(), Ordering::Relaxed);
        self.heard.store(true, Ordering::Relaxed);
        self.owed.store(0, Ordering::SeqCst);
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
}

/// Not a reset, which would count against the outbound.
fn gone() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the detour's member was demoted")
}

impl GroupEnv {
    /// `tag` was demoted. Ends the sessions over it that never received
    /// anything, and from now until it is readmitted those that wait
    /// `freeze_grace` for a reply: a pool goes on handing out a session that
    /// was idle at the demotion.
    pub(super) fn leave(self: &Arc<Self>, tag: &str) {
        let member = self.sessions.member(tag);
        let watched = member.demoted.swap(true, Ordering::SeqCst);
        member.cleared.lock().unwrap().clear();
        let unheard = member.closable(|s| !s.heard.load(Ordering::Relaxed));
        self.close_sessions(tag, &unheard);
        if !watched {
            self.spawn(self.clone().close_silent(tag.to_owned(), member));
        }
    }

    async fn close_silent(self: Arc<Self>, tag: String, member: Arc<Member>) {
        let mut stop = self.shutdown.subscribe();
        loop {
            let changed = member.changed.notified();
            member.parked.store(true, Ordering::SeqCst);
            if !member.demoted.load(Ordering::SeqCst) {
                return;
            }
            let (silent, next) = member.silent(self.freeze_grace);
            self.close_sessions(&tag, &silent);
            // A session owed a reply from here on is due after this deadline.
            member.parked.store(next.is_none(), Ordering::SeqCst);
            let due = async {
                match next {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = changed => {}
                _ = due => {}
                _ = stop.wait_for(|s| *s) => return,
            }
        }
    }

    /// Whether `exit` failed for the fault of an entry it dials through, going
    /// by a check of each one its sessions run over. `since` is when the
    /// evidence against it begins.
    pub(super) fn entry_at_fault<'a>(self: &'a Arc<Self>, exit: &'a str, since: Instant) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let checks = self.sessions.suspects(exit).into_iter().map(|entry| async move {
                if self.containing(&entry).is_empty() {
                    // No group can leave it, but one it dials through might be.
                    return self.entry_at_fault(&entry, since).await;
                }
                // A task of its own: the probe that asks may be cut short,
                // and must not take the entry's probe slot with it.
                let (done, result) = oneshot::channel();
                let (env, exit) = (self.clone(), exit.to_owned());
                self.spawn(async move {
                    let _ = done.send(env.check_entry(&exit, &entry, since).await);
                });
                result.await.unwrap_or(false)
            });
            futures_util::future::join_all(checks).await.contains(&true)
        })
    }

    async fn check_entry(self: &Arc<Self>, exit: &str, entry: &str, since: Instant) -> bool {
        let degraded = || self.health.degraded(entry).is_some();
        if degraded() {
            return true;
        }
        let member = self.sessions.member(entry);
        let Some(leaf) = self.leaf(entry).filter(|_| member.due(exit, Instant::now())) else {
            return false;
        };
        self.claim(entry).await;
        // Another probe, or traffic, may have settled it in the meantime.
        if degraded() || self.health.with(entry, |r| r.proven_since(since)) {
            self.release(entry);
        } else {
            debug!(
                outbound = exit,
                entry, "outbound failing; checking the entry it dials through"
            );
            self.health.with(entry, Record::ask);
            self.confirm(leaf).await;
        }
        let failed = degraded();
        if failed {
            info!(outbound = exit, entry, "the entry is at fault, not the outbound");
        } else {
            member.passed(exit, Instant::now());
        }
        failed
    }

    /// A burst of `exit`'s connections failed: demote it, unless an entry is
    /// at fault.
    pub(super) async fn judge(self: Arc<Self>, exit: String) {
        let since = Instant::now();
        self.claim(&exit).await;
        let accused = self.health.with(&exit, |r| r.accused());
        let absolved = accused && self.entry_at_fault(&exit, since).await;
        let demoted = self.health.with(&exit, |r| {
            if absolved {
                r.absolve();
            }
            r.convict(Instant::now())
        });
        self.probe_ended.notify_waiters();
        if demoted {
            self.on_degraded(&exit);
        }
    }

    fn close_sessions(&self, tag: &str, sessions: &[Arc<Session>]) {
        if sessions.is_empty() {
            return;
        }
        for s in sessions {
            // Pools report a dead session to its streams as a reset.
            self.health.with(&s.exit, |r| r.excuse(Instant::now()));
            s.close();
        }
        info!(
            outbound = tag,
            closed = sessions.len(),
            "closed sessions held through a demoted outbound"
        );
    }
}

/// A `detour`, as the outbound `exit` dials it.
pub(crate) struct Detoured {
    detour: Arc<dyn Outbound>,
    exit: Arc<str>,
    env: Arc<GroupEnv>,
    /// Whether demotions end UDP associations; not where they carry QUIC.
    ends_udp: bool,
}

impl Detoured {
    pub(crate) fn new(detour: Arc<dyn Outbound>, exit: &str, env: Arc<GroupEnv>, ends_udp: bool) -> Self {
        Self {
            detour,
            exit: exit.into(),
            env,
            ends_udp,
        }
    }

    /// Register a session dialled while the detour's leaf was `before`.
    /// Also returns the leaf that carries it, if that is certain.
    fn open(&self, before: String, closable: bool) -> (Open, Option<String>) {
        let after = real_tag(self.detour.as_ref());
        let sessions = &self.env.sessions;
        let mut members = vec![sessions.member(&after)];
        let certain = before == after;
        if !certain {
            members.push(sessions.member(&before));
        }
        let id = sessions.next.fetch_add(1, Ordering::Relaxed);
        let session = Arc::new(Session {
            exit: self.exit.clone(),
            members,
            closable,
            heard: AtomicBool::new(false),
            owed: AtomicU64::new(0),
            last: AtomicU64::new(now_ms()),
            closed: AtomicBool::new(false),
            reader: AtomicWaker::new(),
            writer: AtomicWaker::new(),
        });
        for m in &session.members {
            m.open.lock().unwrap().insert(id, session.clone());
        }
        (Open { session, id }, certain.then_some(after))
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
            let before = real_tag(self.detour.as_ref());
            let opened = Instant::now();
            let inner = self.detour.connect(dest).await?;
            let (open, leaf) = self.open(before, true);
            let proof = leaf.map(|leaf| Proof {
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
            let before = real_tag(self.detour.as_ref());
            let inner = self.detour.connect_udp(dest).await?;
            let (open, _) = self.open(before, self.ends_udp);
            Ok(Box::new(DetouredPackets { inner, open }) as BoxPacketConn)
        })
    }
}

/// Keeps a session registered.
struct Open {
    session: Arc<Session>,
    id: u64,
}

impl Drop for Open {
    fn drop(&mut self) {
        let s = &self.session;
        for m in &s.members {
            m.closed.lock().unwrap().insert(s.exit.clone(), now_ms());
            m.open.lock().unwrap().remove(&self.id);
        }
    }
}

/// What a stream still has to receive to prove `leaf`.
struct Proof {
    env: Arc<GroupEnv>,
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
            s.sent();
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
                    p.env
                        .health
                        .with(&p.leaf, |r| r.success(Instant::now(), Some(p.opened)));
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
            let s = &self.open.session;
            if s.is_closed() {
                return Err(gone());
            }
            self.inner.send_to(buf, dest).await?;
            s.sent();
            Ok(())
        })
    }
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<(usize, Destination)>> {
        Box::pin(async move {
            let s = &self.open.session;
            let mut recv = pin!(self.inner.recv_from(buf));
            let r = poll_fn(|cx| s.poll(&s.reader, cx, |cx| recv.as_mut().poll(cx))).await?;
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
    use crate::health::Signal;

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

    /// A UDP association nothing ever answers on.
    struct Silent;

    impl PacketConn for Silent {
        fn send_to<'a>(&'a self, _: &'a [u8], _: &'a Destination) -> BoxFuture<'a, io::Result<()>> {
            Box::pin(async { Ok(()) })
        }
        fn recv_from<'a>(&'a self, _: &'a mut [u8]) -> BoxFuture<'a, io::Result<(usize, Destination)>> {
            Box::pin(std::future::pending())
        }
    }

    struct Rig {
        env: Arc<GroupEnv>,
        group: Arc<Selector>,
        dials: Arc<Semaphore>,
        far: mpsc::UnboundedReceiver<DuplexStream>,
    }

    fn dest() -> Destination {
        Destination::from_host_port("192.0.2.1", 443)
    }

    impl Rig {
        /// A selector over `a` (selected) and `b`.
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
            let group = Arc::new(Selector::new("group".into(), members, None, false, env.clone()));
            Self { env, group, dials, far }
        }

        fn exit(&self, ends_udp: bool) -> Detoured {
            Detoured::new(self.group.clone(), "x", self.env.clone(), ends_udp)
        }

        /// A session of `x`, and its server's end.
        async fn dial(&mut self) -> (Stream, DuplexStream) {
            let near = self.exit(true).connect(&dest()).await.unwrap();
            (near, self.far.recv().await.unwrap())
        }

        fn proven(&self, tag: &str) -> bool {
            self.env.health.with(tag, |r| r.proven_within(Instant::now(), HOUR))
        }

        fn open(&self, tag: &str) -> usize {
            self.env.sessions.member(tag).open.lock().unwrap().len()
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
        let (mut used, mut used_far) = rig.dial().await;
        exchange(&mut used, &mut used_far).await;
        let (mut unheard, _far) = rig.dial().await;
        unheard.write_all(b"hello").await.unwrap();
        rig.group.select("b");
        let (mut other, _far) = rig.dial().await;

        let waiting = tokio::spawn(async move { (closed(&mut unheard, HOUR).await, unheard) });
        tokio::task::yield_now().await;
        rig.env.leave("a");
        let (kind, mut unheard) = tokio::time::timeout(GRACE / 2, waiting).await.unwrap().unwrap();
        assert_eq!(kind, Some(io::ErrorKind::BrokenPipe), "not a reset");
        assert!(unheard.write_all(b"more").await.is_err());
        exchange(&mut used, &mut used_far).await;
        assert_eq!(closed(&mut other, GRACE / 2).await, None, "over another member");
    }

    #[tokio::test]
    async fn a_session_idle_at_the_demotion_ends_once_it_is_owed_a_reply_too_long() {
        let mut rig = Rig::new();
        let (mut s, mut far) = rig.dial().await;
        exchange(&mut s, &mut far).await;
        rig.env.leave("a");
        assert_eq!(closed(&mut s, GRACE * 2).await, None, "idle");
        exchange(&mut s, &mut far).await;
        assert_eq!(closed(&mut s, GRACE * 2).await, None, "answered");

        s.write_all(b"anyone?").await.unwrap();
        let start = Instant::now();
        assert_eq!(closed(&mut s, GRACE * 4).await, Some(io::ErrorKind::BrokenPipe));
        assert!(
            start.elapsed() >= GRACE - Duration::from_millis(5),
            "{:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn a_readmitted_member_keeps_its_sessions() {
        let mut rig = Rig::new();
        let (mut s, mut far) = rig.dial().await;
        exchange(&mut s, &mut far).await;
        rig.env.leave("a");
        s.write_all(b"slow").await.unwrap();
        rig.env.sessions.readmitted("a");
        assert_eq!(closed(&mut s, GRACE * 2).await, None);

        // The next demotion watches again.
        rig.env.leave("a");
        assert_eq!(closed(&mut s, GRACE * 2).await, Some(io::ErrorKind::BrokenPipe));
    }

    #[tokio::test]
    async fn the_outbound_is_not_blamed_for_the_sessions_sbr_closes() {
        let mut rig = Rig::new();
        let (_s, _far) = rig.dial().await;
        rig.env.leave("a");
        for dest in ["1", "2", "3"] {
            let o = rig
                .env
                .health
                .with("x", |r| r.report(Instant::now(), Signal::Reset, dest, None));
            assert!(o.ignored, "{o:?}");
        }
        assert!(rig.env.health.degraded("x").is_none());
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
    async fn a_dial_the_group_switched_during_belongs_to_both_members() {
        let mut rig = Rig::new();
        rig.dials.forget_permits(100);
        let exit = rig.exit(true);
        let dial = tokio::spawn(async move { exit.connect(&dest()).await.unwrap() });
        tokio::task::yield_now().await;
        rig.group.select("b");
        rig.dials.add_permits(1);
        let mut s = dial.await.unwrap();
        let mut far = rig.far.recv().await.unwrap();
        assert_eq!((rig.open("a"), rig.open("b")), (1, 1));

        let mut buf = vec![0u8; PROOF_BYTES as usize];
        far.write_all(&buf).await.unwrap();
        s.read_exact(&mut buf).await.unwrap();
        assert!(!rig.proven("a") && !rig.proven("b"), "either may have carried it");

        rig.env.leave("a");
        s.write_all(b"anyone?").await.unwrap();
        assert_eq!(closed(&mut s, GRACE * 3).await, Some(io::ErrorKind::BrokenPipe));
        drop(s);
        assert_eq!((rig.open("a"), rig.open("b")), (0, 0));
    }

    #[tokio::test]
    async fn a_demotion_ends_udp_associations_except_under_quic() {
        let rig = Rig::new();
        for (ends_udp, ended) in [(true, true), (false, false)] {
            let c = rig.exit(ends_udp).connect_udp(&dest()).await.unwrap();
            c.send_to(b"hello", &dest()).await.unwrap();
            rig.env.leave("a");
            let mut buf = [0u8; 16];
            let r = tokio::time::timeout(GRACE * 2, c.recv_from(&mut buf)).await;
            assert_eq!(r.is_ok_and(|r| r.is_err()), ended);
            assert_eq!(c.send_to(b"more", &dest()).await.is_err(), ended);
        }
    }

    #[tokio::test]
    async fn vectored_writes_stay_whole() {
        let mut rig = Rig::new();
        let (mut s, _far) = rig.dial().await;
        assert!(s.is_write_vectored());
        let parts = [io::IoSlice::new(b"head"), io::IoSlice::new(b"body")];
        assert_eq!(s.write_vectored(&parts).await.unwrap(), 8);
    }

    #[tokio::test]
    async fn an_outbound_suspects_the_members_it_used_lately() {
        let mut rig = Rig::new();
        let suspects = |rig: &Rig| {
            let mut s = rig.env.sessions.suspects("x");
            s.sort();
            s
        };
        assert!(suspects(&rig).is_empty());
        let (mut a, mut far) = rig.dial().await;
        exchange(&mut a, &mut far).await;
        rig.group.select("b");
        let (b, _far) = rig.dial().await;
        assert_eq!(suspects(&rig), ["a", "b"]);
        drop(b);
        assert_eq!(suspects(&rig), ["a", "b"], "just closed");
        assert!(rig.env.sessions.suspects("y").is_empty());

        // One idle since well before the failure is not to blame, unless it
        // waits for a reply.
        let carries = |rig: &Rig, last: u64| {
            let m = rig.env.sessions.member("a");
            m.open
                .lock()
                .unwrap()
                .values()
                .for_each(|s| s.last.store(last, Ordering::Relaxed));
            m.carries("x", last + WINDOW.as_millis() as u64)
        };
        let last = now_ms();
        assert!(!carries(&rig, last));
        a.write_all(b"anyone?").await.unwrap();
        assert!(carries(&rig, last));
    }

    #[test]
    fn a_member_that_keeps_passing_is_checked_less_often() {
        let m = Member::default();
        let mut now = Instant::now();
        assert!(m.due("x", now));
        for wait in [30, 60, 120, 240, 300, 300] {
            let wait = Duration::from_secs(wait);
            m.passed("x", now);
            assert!(!m.due("x", now + wait - Duration::from_millis(1)));
            assert!(m.due("y", now), "another outbound's first check is not held off");
            now += wait;
            assert!(m.due("x", now));
        }
    }
}
