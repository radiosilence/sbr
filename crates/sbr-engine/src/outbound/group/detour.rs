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
//! before it is demoted, the entry it dials through now is probed, and any
//! its open sessions still use ([`GroupEnv::entry_at_fault`]).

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
use tokio::sync::{Notify, oneshot};
use tracing::{debug, info};

use super::{GroupEnv, real_tag};
use crate::fetch::PROBE_GAP;
use crate::health::{PROOF_BYTES, Record, STALL, WINDOW, now_ms};

/// Every open session, by the leaf it was dialled through.
#[derive(Default)]
pub(super) struct Sessions {
    members: Mutex<HashMap<String, Arc<Member>>>,
    next: AtomicU64,
    /// [`GroupEnv::watch_held`] was started.
    watched: AtomicBool,
    /// It has no deadline and waits for `changed`.
    parked: AtomicBool,
    /// A group switched, a member was demoted, or a held session is newly
    /// owed a reply.
    changed: Notify,
}

/// A leaf that detours were dialled through.
#[derive(Default)]
struct Member {
    open: Mutex<HashMap<u64, Entry>>,
}

struct Entry {
    session: Arc<Session>,
    /// When the member was demoted with the session open ([`now_ms`]). One
    /// dialled later is left alone.
    demoted: Option<u64>,
}

struct Session {
    /// The outbound the session belongs to.
    exit: Arc<str>,
    /// Ended with its member. QUIC has an idle timeout of its own.
    closable: bool,
    /// A member was demoted with the session open.
    held: AtomicBool,
    /// When something was last received ([`now_ms`]); 0 if nothing was.
    heard: AtomicU64,
    /// When the write that waits for a reply went out ([`now_ms`]); 0 if none
    /// does. Each write moves it, until [`STALL`] has passed without one: an
    /// upload is not silent, and a request on a dead session does not hide
    /// that the one before it was never answered.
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
    fn hold(&self, now: u64) {
        for e in self.open.lock().unwrap().values_mut().filter(|e| e.session.closable) {
            e.demoted = Some(now);
            e.session.held.store(true, Ordering::Relaxed);
        }
    }

    fn release(&self) {
        self.open.lock().unwrap().values_mut().for_each(|e| e.demoted = None);
    }

    fn held(&self) -> Vec<(Arc<Session>, u64)> {
        let open = self.open.lock().unwrap();
        open.values()
            .filter(|e| !e.session.is_closed())
            .filter_map(|e| Some((e.session.clone(), e.demoted?)))
            .collect()
    }

    /// Whether `exit` has an open session over the member that `f` holds for.
    fn any(&self, exit: &str, f: impl Fn(&Entry) -> bool) -> bool {
        let open = self.open.lock().unwrap();
        open.values()
            .any(|e| *e.session.exit == *exit && !e.session.is_closed() && f(e))
    }

    /// The outbounds with a session over the member.
    fn exits(&self) -> Vec<Arc<str>> {
        let open = self.open.lock().unwrap();
        open.values().map(|e| e.session.exit.clone()).collect()
    }
}

impl Session {
    fn new(exit: Arc<str>, closable: bool) -> Self {
        Self {
            exit,
            closable,
            held: AtomicBool::new(false),
            heard: AtomicU64::new(0),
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
        let owed = self.owed.load(Ordering::Relaxed);
        if owed == 0 || now.saturating_sub(owed) < STALL.as_millis() as u64 {
            self.owed.store(now, Ordering::SeqCst);
        }
        owed == 0
    }

    fn received(&self) {
        self.heard.store(now_ms(), Ordering::Relaxed);
        self.owed.store(0, Ordering::SeqCst);
    }

    /// When the session, open as its member was demoted, counts as frozen:
    /// what `Tracker::close_broken` and `Tracker::close_frozen` go by for
    /// connections, with the wait counted from the write that began it.
    fn due(&self, demoted: u64, grace: Duration) -> Option<u64> {
        if self.heard.load(Ordering::Relaxed) == 0 {
            return Some(demoted);
        }
        match self.owed.load(Ordering::SeqCst) {
            0 => None,
            owed => Some(owed.max(demoted) + grace.as_millis() as u64),
        }
    }

    /// Owed a reply, or used in the last [`WINDOW`].
    fn used(&self, now: u64) -> bool {
        let heard = self.heard.load(Ordering::Relaxed);
        self.owed.load(Ordering::SeqCst) != 0 || heard != 0 && now.saturating_sub(heard) < WINDOW.as_millis() as u64
    }

    /// Nothing has come for as long as a data probe waits, either while a
    /// reply is owed or after something did since `since`.
    fn silent(&self, now: u64, since: u64) -> bool {
        let heard = self.heard.load(Ordering::Relaxed);
        now.saturating_sub(heard) >= PROBE_GAP.as_millis() as u64
            && (self.owed.load(Ordering::SeqCst) != 0 || heard >= since)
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
        self.sessions.member(tag).hold(now_ms());
        self.close_frozen();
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
    /// how long until the next may be. One whose outbound would dial through
    /// the same member again stays: its replacement would be no better off.
    fn close_frozen(&self) -> Option<Duration> {
        let now = now_ms();
        let mut next: Option<u64> = None;
        for (tag, member) in self.sessions.all() {
            if self.health.degraded(&tag).is_none() {
                member.release();
                continue;
            }
            let mut closed = 0;
            for (s, demoted) in member.held() {
                match s.due(demoted, self.freeze_grace) {
                    Some(due) if due > now => next = Some(next.map_or(due, |n| n.min(due))),
                    Some(_) if self.entry(&s.exit).is_some_and(|e| e != tag) => {
                        self.excuse(&s.exit);
                        closed += usize::from(s.close());
                    }
                    _ => {}
                }
            }
            if closed > 0 {
                info!(
                    outbound = %tag,
                    closed, "closed sessions held through a demoted outbound"
                );
            }
        }
        next.map(|n| Duration::from_millis(n - now))
    }

    /// The leaf `exit` dials through now.
    fn entry(&self, exit: &str) -> Option<String> {
        let detour = self.leaf(self.detours.get()?.get(exit)?)?;
        Some(real_tag(detour.as_ref()))
    }

    /// The leaves `exit` may have failed on: the one it dials through now, and
    /// those of open sessions used lately, which may be others. What failed
    /// before the last switch no longer counts ([`Record::moved`]).
    fn suspects(&self, exit: &str) -> Vec<String> {
        let now = now_ms();
        let mut tags: Vec<String> = Vec::from_iter(self.entry(exit));
        for (tag, m) in self.sessions.all() {
            if !tags.contains(&tag) && m.any(exit, |e| e.session.used(now)) {
                tags.push(tag);
            }
        }
        tags
    }

    /// Whether `exit` failed for the fault of an entry it dials through, going
    /// by a check of each suspect. `since` is when the evidence against it
    /// begins.
    pub(super) fn entry_at_fault<'a>(self: &'a Arc<Self>, exit: &'a str, since: Instant) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let checks = self.suspects(exit).into_iter().map(|entry| async move {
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
        let demoted = degraded();
        if demoted && self.entry(exit).is_some_and(|e| e != entry) {
            // `exit` has left it. A session gone silent there is about to be
            // closed; until then it may be what fails.
            let now = now_ms();
            let since = now.saturating_sub(since.elapsed().as_millis() as u64);
            let member = self.sessions.member(entry);
            return member.any(exit, |e| e.demoted.is_some() && e.session.silent(now, since));
        }
        let started = Instant::now();
        let due = self.health.with(exit, |r| r.may_check(entry, started));
        let Some(leaf) = self.leaf(entry).filter(|_| due) else {
            return false;
        };
        self.claim(entry).await;
        // Another probe, or traffic, may have settled it in the meantime.
        let failed = if degraded() && !demoted {
            self.release(entry);
            true
        } else if self.health.with(entry, |r| r.proven_since(since)) {
            self.release(entry);
            false
        } else {
            debug!(
                outbound = exit,
                entry, "outbound failing; checking the entry it dials through"
            );
            self.health.with(entry, Record::ask);
            self.confirm(leaf).await
        };
        if failed {
            info!(outbound = exit, entry, "the entry is at fault, not the outbound");
        } else {
            self.health.with(exit, |r| {
                if !r.moved_since(started) {
                    r.clear_entry(entry, Instant::now());
                }
            });
        }
        failed
    }

    /// `exit`'s connections fail: demote it for a burst of them, unless an
    /// entry is at fault.
    pub(super) async fn judge(self: Arc<Self>, exit: String) {
        let since = Instant::now();
        self.claim(&exit).await;
        let accused = self.health.with(&exit, |r| r.accused());
        let blamed = accused && self.entry_at_fault(&exit, since).await;
        let demoted = self.health.with(&exit, |r| {
            if blamed {
                r.absolve();
            }
            r.convict(Instant::now())
        });
        self.probe_ended.notify_waiters();
        if demoted {
            self.on_degraded(&exit);
        }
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

    /// Register a session dialled while the detour's leaf was `before`: under
    /// two leaves if the group switched meanwhile. Also returns the leaf that
    /// carries it, if that is certain.
    fn open(&self, env: &GroupEnv, before: String, session: Arc<Session>) -> (Open, Option<String>) {
        let after = real_tag(self.detour.as_ref());
        let sessions = env.sessions.clone();
        let mut members = vec![sessions.member(&after)];
        let certain = before == after;
        if !certain {
            members.push(sessions.member(&before));
        }
        let id = sessions.next.fetch_add(1, Ordering::Relaxed);
        for m in &members {
            let entry = Entry {
                session: session.clone(),
                demoted: None,
            };
            m.open.lock().unwrap().insert(id, entry);
        }
        let open = Open {
            session,
            id,
            members,
            sessions,
        };
        (open, certain.then_some(after))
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
            let Some(env) = self.env.upgrade() else {
                return Ok(inner);
            };
            let session = Arc::new(Session::new(self.exit.clone(), true));
            let (open, leaf) = self.open(&env, before, session);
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
            let Some(env) = self.env.upgrade() else {
                return Ok(inner);
            };
            let session = match self.udp {
                Udp::Device => self.device(),
                udp => Arc::new(Session::new(self.exit.clone(), udp == Udp::Flow)),
            };
            let (open, _) = self.open(&env, before, session);
            Ok(Box::new(DetouredPackets { inner, open }) as BoxPacketConn)
        })
    }
}

/// Keeps a session registered.
struct Open {
    session: Arc<Session>,
    id: u64,
    /// The leaf it was dialled through; two if the group switched meanwhile.
    members: Vec<Arc<Member>>,
    sessions: Arc<Sessions>,
}

impl Open {
    fn sent(&self) {
        let s = &self.session;
        if s.sent(now_ms()) && s.held.load(Ordering::Relaxed) && self.sessions.parked.load(Ordering::SeqCst) {
            self.sessions.changed.notify_one();
        }
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        for m in &self.members {
            m.open.lock().unwrap().remove(&self.id);
        }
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
    fn a_later_write_does_not_hide_an_unanswered_one() {
        let s = Session::new("x".into(), true);
        s.received();
        let stall = STALL.as_millis() as u64;
        assert!(s.sent(1000));
        assert!(!s.sent(1000 + stall - 1), "still moving");
        let from = 1000 + stall - 1;
        assert_eq!(s.due(0, GRACE), Some(from + 300));
        for later in [stall, stall + 1, stall * 3] {
            assert!(!s.sent(from + later));
            assert_eq!(s.due(0, GRACE), Some(from + 300));
        }
        s.received();
        assert_eq!(s.due(0, GRACE), None);
        assert!(s.sent(from + stall * 4), "a new wait");
    }

    #[tokio::test]
    async fn sessions_dialled_after_the_demotion_are_left_alone() {
        let mut rig = Rig::new();
        rig.demote("a", "a");
        let (mut s, _far) = rig.used().await;
        s.write_all(b"slow").await.unwrap();
        rig.group.select("b");
        assert_eq!(closed(&mut s, GRACE * 3).await, None);
    }

    #[tokio::test]
    async fn a_session_stays_while_its_outbound_would_dial_the_same_member() {
        let mut rig = Rig::new();
        let (mut used, _far) = rig.used().await;
        used.write_all(b"slow").await.unwrap();
        let (mut unheard, _far) = rig.dial().await;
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
    async fn a_dial_the_group_switched_during_belongs_to_both_members() {
        let mut rig = Rig::new();
        rig.dials.forget_permits(100);
        let exit = rig.exit(Udp::Flow);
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

        rig.demote("a", "b");
        s.write_all(b"anyone?").await.unwrap();
        assert_eq!(closed(&mut s, GRACE * 3).await, Some(io::ErrorKind::BrokenPipe));
        drop(s);
        assert_eq!((rig.open("a"), rig.open("b")), (0, 0));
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
    async fn quic_does_not_wake_the_watch() {
        for (udp, wakes) in [(Udp::Flow, true), (Udp::Quic, false)] {
            let rig = Rig::new();
            let c = rig.exit(udp).connect_udp(&dest()).await.unwrap();
            // As a demotion leaves them, with no watch running to see it.
            let sessions = &rig.env.sessions;
            sessions.member("a").hold(now_ms());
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

    /// A member that answers HTTP with enough for a data probe to pass.
    struct Web {
        tag: &'static str,
        net: Arc<Net>,
    }

    /// An outbound that dials through a group.
    struct Via {
        tag: &'static str,
        detour: Detoured,
    }

    #[derive(Default)]
    struct Net {
        /// Members that accept connections and cut them.
        down: Mutex<Vec<&'static str>>,
        /// Dials wait while a test holds this.
        gate: tokio::sync::RwLock<()>,
        waiting: AtomicU64,
    }

    impl Outbound for Web {
        fn tag(&self) -> &str {
            self.tag
        }
        fn kind(&self) -> &'static str {
            "web"
        }
        fn connect<'a>(&'a self, _: &'a Destination) -> BoxFuture<'a, io::Result<Stream>> {
            Box::pin(async move {
                self.net.waiting.fetch_add(1, Ordering::SeqCst);
                let _open = self.net.gate.read().await;
                if self.net.down.lock().unwrap().contains(&self.tag) {
                    return Ok(Box::new(Cut) as Stream);
                }
                let (near, mut far) = tokio::io::duplex(1 << 20);
                tokio::spawn(async move {
                    let mut request = [0u8; 1024];
                    let _ = far.read(&mut request).await;
                    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {PROOF_BYTES}\r\n\r\n");
                    let _ = far.write_all(head.as_bytes()).await;
                    let _ = far.write_all(&vec![0; PROOF_BYTES as usize]).await;
                });
                Ok(Box::new(near) as Stream)
            })
        }
        fn connect_udp<'a>(&'a self, _: &'a Destination) -> BoxFuture<'a, io::Result<BoxPacketConn>> {
            Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
        }
    }

    /// A connection that takes a request and is then reset.
    struct Cut;

    impl AsyncRead for Cut {
        fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
        }
    }

    impl AsyncWrite for Cut {
        fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Outbound for Via {
        fn tag(&self) -> &str {
            self.tag
        }
        fn kind(&self) -> &'static str {
            "via"
        }
        fn connect<'a>(&'a self, dest: &'a Destination) -> BoxFuture<'a, io::Result<Stream>> {
            self.detour.connect(dest)
        }
        fn connect_udp<'a>(&'a self, dest: &'a Destination) -> BoxFuture<'a, io::Result<BoxPacketConn>> {
            self.detour.connect_udp(dest)
        }
    }

    /// `urltest` groups, and outbounds that dial through them.
    struct Entries {
        env: Arc<GroupEnv>,
        net: Arc<Net>,
        outbounds: HashMap<&'static str, Arc<dyn Outbound>>,
    }

    impl Entries {
        /// `layers`: a group, its members in order of preference, and the
        /// outbound that dials through it. Inner layers come first.
        fn new(layers: &[(&'static str, &[&'static str], &'static str)]) -> Self {
            let env = Arc::new(GroupEnv::default());
            let net = Arc::<Net>::default();
            let mut outbounds: HashMap<&'static str, Arc<dyn Outbound>> = HashMap::new();
            let mut urltests = HashMap::new();
            let mut detours = HashMap::new();
            for (group, tags, exit) in layers {
                let mut members = Vec::new();
                for (i, tag) in tags.iter().enumerate() {
                    let web = || -> Arc<dyn Outbound> { Arc::new(Web { tag, net: net.clone() }) };
                    members.push(outbounds.entry(tag).or_insert_with(web).clone());
                    env.store(tag, 10 + 200 * i as u16);
                }
                let cfg = sbr_config::UrlTest {
                    outbounds: Vec::new(),
                    url: Some("http://192.0.2.9/".into()),
                    interval: None,
                    tolerance: 0,
                    idle_timeout: None,
                    interrupt_exist_connections: false,
                };
                let g = super::super::UrlTest::new((*group).into(), members, &cfg, env.clone()).unwrap();
                g.perform_update_check();
                urltests.insert(group.to_string(), g.clone());
                outbounds.insert(group, g.clone());
                let detour = Detoured::new(g, exit, &env, Udp::Flow);
                outbounds.insert(exit, Arc::new(Via { tag: exit, detour }));
                detours.insert(exit.to_string(), group.to_string());
            }
            let weak = outbounds.iter().map(|(t, o)| (t.to_string(), Arc::downgrade(o)));
            assert!(env.outbounds.set(weak.collect()).is_ok());
            assert!(env.urltests.set(urltests).is_ok());
            env.detours.set(detours).unwrap();
            Self { env, net, outbounds }
        }

        /// `x` through `auto`, which prefers `a` to `b`.
        fn simple() -> Self {
            Self::new(&[("auto", &["a", "b"], "x")])
        }

        fn take_down(&self, tag: &'static str) {
            self.net.down.lock().unwrap().push(tag);
        }

        fn demote(&self, tag: &str) {
            self.env
                .health
                .with(tag, |r| r.probe_done(Instant::now(), Verdict::Frozen));
            self.env.on_degraded(tag);
        }

        fn demoted(&self, tag: &str) -> bool {
            self.env.health.degraded(tag).is_some()
        }

        fn signal(&self, exit: &str, signal: Signal, n: u16) {
            let dest = Destination::from_host_port("192.0.2.2", n);
            self.env.report(exit, signal, &dest, None, Instant::now());
        }

        /// Enough failures to demote `exit`, and the end of the check.
        async fn burst(&self, exit: &str) {
            for n in 1..=3 {
                self.signal(exit, Signal::NoResponse, n);
            }
            self.settled(exit).await;
        }

        async fn settled(&self, exit: &str) {
            until(|| self.env.health.with(exit, |r| !r.accused())).await;
        }

        /// Something waits to dial.
        async fn dialling(&self) {
            until(|| self.net.waiting.load(Ordering::SeqCst) > 0).await;
        }
    }

    async fn until(done: impl Fn() -> bool) {
        let wait = async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .expect("in time");
    }

    #[tokio::test]
    async fn the_entry_in_use_is_blamed_without_an_open_session() {
        let n = Entries::simple();
        n.take_down("a");
        n.burst("x").await;
        assert!(n.demoted("a") && !n.demoted("x"));
        assert_eq!(n.env.entry("x").unwrap(), "b");

        n.burst("x").await;
        assert!(n.demoted("x") && !n.demoted("b"), "b works");
    }

    #[tokio::test]
    async fn a_demoted_exit_still_has_its_entry_checked() {
        for signal in [Signal::Waiting, Signal::Connect] {
            let n = Entries::simple();
            n.demote("x");
            n.take_down("a");
            n.signal("x", signal, 1);
            until(|| n.demoted("a")).await;
        }
    }

    #[tokio::test]
    async fn an_entry_the_exit_has_left_excuses_it_only_by_a_silent_session() {
        for silent in [false, true] {
            let n = Entries::simple();
            let _open = n.outbounds["x"].connect(&dest()).await.unwrap();
            let session = n
                .env
                .sessions
                .member("a")
                .open
                .lock()
                .unwrap()
                .values()
                .next()
                .unwrap()
                .session
                .clone();
            session.received();
            n.demote("a");
            assert_eq!(n.env.entry("x").unwrap(), "b");
            if silent {
                session.sent(now_ms());
                tokio::time::sleep(PROBE_GAP).await;
            }
            n.burst("x").await;
            assert_eq!(n.demoted("x"), !silent);
            assert!(!n.demoted("b"));
        }
    }

    #[test]
    fn a_silent_session_waits_or_stopped_since() {
        let s = Session::new("x".into(), true);
        let gap = PROBE_GAP.as_millis() as u64;
        s.heard.store(1000, Ordering::Relaxed);
        assert!(!s.silent(1000 + gap, 1001), "idle since before");
        assert!(s.silent(1000 + gap, 1000), "stopped");
        assert!(!s.silent(999 + gap, 1000), "not for long");
        s.sent(1500);
        assert!(s.silent(1000 + gap, 1001), "owed a reply");
    }

    #[tokio::test]
    async fn a_demoted_entry_still_in_use_is_checked_like_any_other() {
        for down in [false, true] {
            let n = Entries::new(&[("auto", &["a"], "x")]);
            n.demote("a");
            assert_eq!(n.env.entry("x").unwrap(), "a", "nothing else to select");
            if down {
                n.take_down("a");
            }
            n.burst("x").await;
            assert_eq!(n.demoted("x"), !down);
        }
    }

    #[tokio::test]
    async fn the_entry_at_fault_may_be_two_groups_down() {
        let n = Entries::new(&[("inner", &["e", "f"], "m"), ("outer", &["m"], "x")]);
        n.take_down("e");
        n.burst("x").await;
        assert!(n.demoted("e"));
        assert!(!n.demoted("m") && !n.demoted("x"));
    }

    #[tokio::test]
    async fn what_the_exit_carries_during_the_check_clears_it() {
        // `Some`: a probe's verdict waits; `None`: a burst does.
        for verdict in [None, Some(Verdict::Frozen)] {
            let n = Entries::simple();
            let closed = n.net.gate.write().await;
            let env = n.env.clone();
            let judged = match verdict {
                Some(v) => tokio::spawn(async move {
                    env.conclude("x", v, Instant::now()).await;
                }),
                None => {
                    (1..=3).for_each(|i| n.signal("x", Signal::NoResponse, i));
                    tokio::spawn(async {})
                }
            };
            n.dialling().await;
            let now = Instant::now();
            n.env.health.with("x", |r| r.success(now, Some(now)));
            drop(closed);
            judged.await.unwrap();
            // The check of `a` has passed, and with it the wait has ended.
            until(|| !n.env.health.with("x", |r| r.may_check("a", Instant::now()))).await;
            n.settled("x").await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!n.demoted("x") && !n.demoted("a"), "{verdict:?}");
        }
    }

    #[tokio::test]
    async fn a_verdict_does_not_outlive_the_network_it_was_found_on() {
        let n = Entries::simple();
        let closed = n.net.gate.write().await;
        let env = n.env.clone();
        let judged = tokio::spawn(async move { env.conclude("x", Verdict::Frozen, Instant::now()).await });
        n.dialling().await;
        n.env.network_changed();
        drop(closed);
        judged.await.unwrap();
        assert!(!n.demoted("x") && !n.demoted("a"));
        let due = n.env.health.with("x", |r| r.may_check("a", Instant::now()));
        assert!(due, "a passed on the old network");
    }

    #[tokio::test]
    async fn what_an_exit_failed_at_before_a_switch_does_not_count() {
        let n = Entries::simple();
        let began = Instant::now();
        n.signal("x", Signal::NoResponse, 1);
        n.signal("x", Signal::NoResponse, 2);
        n.demote("a");
        n.signal("x", Signal::NoResponse, 3);
        assert!(!n.env.health.with("x", |r| r.accused()));
        for i in 4..=6 {
            let dest = Destination::from_host_port("192.0.2.2", i);
            n.env.report("x", Signal::NoResponse, &dest, None, began);
        }
        assert!(!n.env.health.with("x", |r| r.accused()));
    }
}
