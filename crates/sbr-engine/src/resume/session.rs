//! One resumable stream.
//!
//! The local side (the app's relay on the client, the destination's relay
//! on the server) reads and writes a [`Handle`]. A task per session moves
//! bytes between the handle's buffers and the connection carrying the
//! session now (a [`Link`]): it frames what the local side wrote, keeps it
//! until the other end acknowledges it, and acknowledges what arrives. A
//! new link starts where the other end's count says the last one stopped,
//! so a failed connection loses nothing the local side wrote.
//!
//! Each end grants the other a window: the sequence number it may send up
//! to, which moves as the local side reads and is held back by the memory
//! cap. A receiver can therefore always read its connection, so
//! acknowledgements and pings never wait behind data the app has not read,
//! and a slow app never looks like a dead path.
//!
//! Every grant is reserved against the cap until its data arrives, so a
//! window starts at [`frame::INITIAL`] and doubles whenever the sender
//! reports itself blocked by it while the local side keeps up; and once
//! the other end has sent nothing for [`RECLAIM`], the credit past
//! `INITIAL` is taken back. An idle session therefore reserves what a new
//! one does, holds no buffer memory and arms no timer.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use sbr_core::{BoxFuture, Destination, Stream};
use sbr_tun::tcp::buf::{CHUNK, ChunkBuf, Pool};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

use super::frame::{self, Decoder, Hello, Item, code};
use crate::dispatch::{InboundStream, OpenError};
use crate::health::Framing;

/// Most bytes queued for the connection at once: a full DATA frame and the
/// control frames ahead of it.
const OUT_MAX: usize = frame::MAX_DATA + 64;
/// Smallest window update worth a frame of its own, and the credit a
/// session holding nothing unread is granted whatever the memory cap: one
/// chunk, as the TUN stack allows each connection, so a session at the cap
/// still moves a chunk per round trip.
const MIN_UPDATE: u64 = CHUNK as u64;
/// How long a receiver holds an acknowledgement for less than a quarter of
/// the sender's buffer, so a burst costs one ACK rather than one per read.
pub(crate) const ACK_DELAY: Duration = Duration::from_millis(100);
/// Data or a FIN unacknowledged this long, or no ACCEPT this long after
/// HELLO, means the connection is dead.
pub(crate) const STALL: Duration = Duration::from_secs(8);
/// Client: silence this long while a reply looks owed (the other end
/// stopped inside a TLS record, or the app wrote last) sends a PING.
pub(crate) const QUIET: Duration = Duration::from_secs(4);
/// Client: a PING unanswered this long means the connection is dead.
pub(crate) const PING_TIMEOUT: Duration = Duration::from_secs(5);
/// Frames, writes and loop turns per poll before yielding to other tasks.
const BUDGET: usize = 32;
/// Credit the other end has left unused this long, past
/// [`frame::INITIAL`], is taken back.
pub(crate) const RECLAIM: Duration = Duration::from_secs(1);

/// What one end of a session holds.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Sizes {
    /// Bytes written by the local side and not yet acknowledged.
    pub buffer: usize,
    /// How far past what the local side has read the other end may send,
    /// at most.
    pub window: usize,
}

pub(crate) struct Shared {
    st: Mutex<State>,
    pool: Arc<Pool>,
    /// The largest window a session grows to.
    max_window: u64,
}

impl Shared {
    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        let st = self.st.get_mut().unwrap_or_else(|e| e.into_inner());
        self.pool.promise(st.promised, 0);
    }
}

/// A connection taking over a server session.
pub(crate) struct Incoming {
    pub io: Stream,
    pub hello: Hello,
}

pub(crate) struct State {
    /// Written by the local side, not yet acknowledged. The task owns the
    /// sequence number of its first byte.
    send: ChunkBuf,
    buffer: usize,
    /// The local side shut down its write half: a FIN follows `send`.
    fin: bool,
    /// Arrived and not yet read by the local side.
    recv: ChunkBuf,
    /// Data bytes received.
    received: u64,
    /// Data bytes the local side has read.
    consumed: u64,
    /// Credit to keep open past what the local side has read: the window
    /// the session has grown to, or [`frame::INITIAL`] while the other end
    /// sends nothing.
    window: u64,
    /// The limit last granted to the other end.
    adv_limit: u64,
    /// Granted and not yet received: counted against the pool's cap.
    promised: usize,
    /// The other end's FIN arrived: reads end once `recv` is drained.
    recv_fin: bool,
    /// The stream failed: the local side's reads and writes return it.
    error: Option<io::ErrorKind>,
    /// Send RST with this code and end the session.
    abort: Option<u8>,
    /// The handle was dropped.
    dropped: bool,
    /// Client: give up the current connection (the network changed).
    pub(crate) kick: bool,
    /// Client: the detour's selection changed; check the connection's path.
    pub(crate) recheck: bool,
    /// Server: newest connection number handed over.
    pub(crate) seq: u32,
    /// Server: a connection waiting to take over.
    pub(crate) incoming: Option<Incoming>,
    reader: Option<Waker>,
    writer: Option<Waker>,
    task: Option<Waker>,
}

impl State {
    pub(crate) fn wake_task(&mut self) {
        if let Some(w) = self.task.take() {
            w.wake();
        }
    }

    fn wake_local(&mut self) {
        for w in [self.reader.take(), self.writer.take()].into_iter().flatten() {
            w.wake();
        }
    }

    /// The local side has read enough that the other end should hear of
    /// it: a quarter of the window, or enough to unblock a sender that is
    /// nearly out of credit.
    fn update_due(&self) -> bool {
        let fresh = self.consumed + self.window;
        !self.recv_fin
            && (fresh >= self.adv_limit + self.window / 4
                || (self.adv_limit.saturating_sub(self.received) < MIN_UPDATE && fresh >= self.adv_limit + MIN_UPDATE))
    }

    /// Abandoned by the local side with the stream unfinished.
    fn abandoned(&self) -> bool {
        self.dropped && !(self.fin && self.recv_fin)
    }
}

fn store(slot: &mut Option<Waker>, w: &Waker) {
    if !slot.as_ref().is_some_and(|s| s.will_wake(w)) {
        *slot = Some(w.clone());
    }
}

/// Bytes `buf` may still take under the pool's cap. A buffer may always
/// hold one chunk, so every session makes progress at the cap.
fn memory(pool: &Pool, buf: &ChunkBuf) -> usize {
    let room = pool.headroom().saturating_add(buf.slack());
    if buf.is_empty() { room.max(CHUNK) } else { room }
}

/// The local side's end of a session.
pub(crate) struct Handle {
    shared: Arc<Shared>,
}

impl AsyncRead for Handle {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let shared = &*self.shared;
        let mut st = shared.lock();
        if !st.recv.is_empty() {
            let want = buf.remaining().min(st.recv.len());
            let n = st.recv.read(buf.initialize_unfilled_to(want));
            buf.advance(n);
            st.consumed += n as u64;
            if st.update_due() {
                st.wake_task();
            }
            return Poll::Ready(Ok(()));
        }
        if st.recv_fin {
            return Poll::Ready(Ok(()));
        }
        if let Some(k) = st.error {
            return Poll::Ready(Err(k.into()));
        }
        store(&mut st.reader, cx.waker());
        Poll::Pending
    }
}

impl AsyncWrite for Handle {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let shared = &*self.shared;
        let mut st = shared.lock();
        if let Some(k) = st.error {
            return Poll::Ready(Err(k.into()));
        }
        if st.fin {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let cap = st.buffer.saturating_sub(st.send.len());
            let room = cap.min(memory(&shared.pool, &st.send));
            if room > 0 {
                let n = buf.len().min(room);
                st.send.push(&buf[..n]);
                st.wake_task();
                return Poll::Ready(Ok(n));
            }
            store(&mut st.writer, cx.waker());
            if cap == 0 {
                // Full of data the other end has not acknowledged.
                return Poll::Pending;
            }
            // Held back by the memory cap.
            shared.pool.wait(cx.waker());
            if memory(&shared.pool, &st.send) == 0 {
                return Poll::Pending;
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.shared.lock();
        if !st.fin {
            st.fin = true;
            st.wake_task();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        let mut st = self.shared.lock();
        st.dropped = true;
        st.wake_task();
    }
}

/// The server's handle stands in for a client connection, so the stream
/// is routed by the engine like any other.
impl InboundStream for Handle {
    fn fail<'a>(&'a mut self, err: &'a OpenError) -> BoxFuture<'a, io::Result<()>> {
        let (c, kind) = match err {
            OpenError::Rejected { .. } => (code::REJECTED, io::ErrorKind::PermissionDenied),
            OpenError::Io(e) => (frame::code_for(e.kind()), e.kind()),
        };
        let mut st = self.shared.lock();
        st.abort.get_or_insert(c);
        st.error.get_or_insert(kind);
        st.wake_task();
        Box::pin(async { Ok(()) })
    }
}

/// Why a session's task stopped using its connection.
#[derive(Debug)]
pub(crate) enum End {
    /// The stream finished, or was reset by either end.
    Done,
    /// The connection failed or was given up.
    Lost(Lost),
    /// Server: another connection is taking over.
    Replaced,
    /// Client: the detour's selection changed; the caller decides whether
    /// the connection still runs over the selected path.
    Recheck,
}

#[derive(Debug)]
pub(crate) enum Lost {
    Io(io::Error),
    /// Closed by the other end without a FIN or RST.
    Eof,
    /// Unacknowledged data, HELLO or PING for too long.
    Stalled,
    /// The network changed.
    Kicked,
    /// The detour now selects another path.
    Moved,
}

/// What a session without a connection wakes its task for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Event {
    /// The network changed.
    Kick,
    /// Some group's selection changed.
    Recheck,
    /// The session needs no connection any more.
    Ended,
}

/// One connection carrying a session.
pub(crate) struct Link {
    io: Stream,
    dec: Decoder,
    out: Vec<u8>,
    out_pos: usize,
    unflushed: bool,
    /// May send data. A reconnecting client waits for ACCEPT to learn where
    /// the server's count stands; a new session's first connection does not.
    accepted: bool,
    /// Client: ACCEPT (or RST) must be the server's first frame.
    want_accept: bool,
    fin_sent: bool,
    rst_sent: bool,
    /// `(peer_limit, next)` when BLOCKED was last sent: one per stall.
    blocked: Option<(u64, u64)>,
    /// Client: the detour's leaf when the connection was made.
    pub(crate) leaf: Option<Arc<str>>,
    opened: Instant,
    last_in: Instant,
}

impl Link {
    /// Client: the server has answered on this connection.
    pub(crate) fn answered(&self) -> bool {
        !self.want_accept
    }
}

/// The task's side of a session: sequence numbers and timers, which the
/// handle never touches.
pub(crate) struct Core {
    pub(crate) shared: Arc<Shared>,
    pub(crate) id: [u8; 16],
    pub(crate) dest: Destination,
    client: bool,
    buffer: u32,
    /// Sequence number of `send`'s first byte.
    base: u64,
    /// Next data sequence number to send on the current link.
    next: u64,
    /// Highest sequence number sent on any link, a FIN included.
    sent_max: u64,
    fin_acked: bool,
    peer_limit: u64,
    peer_buffer: u64,
    /// The window this session has grown to.
    tuned: u64,
    /// The other end reported itself blocked: acknowledge at once.
    ack_now: bool,
    /// Take back idle credit on the next write.
    reclaim_due: bool,
    /// A lower limit offered, and the PONG count that shows the other end
    /// has seen it: until then it may still send up to the old one.
    reclaim: Option<(u64, u64)>,
    /// PINGs sent and PONGs received on the current link.
    pings: u64,
    pongs: u64,
    /// Received from the other end, a FIN included.
    rx: u64,
    /// `rx` as last acknowledged.
    adv_rx: u64,
    /// When an ACK falls due for data received.
    ack_at: Option<Instant>,
    /// Since when sent data has waited for an acknowledgement.
    ack_wait: Option<Instant>,
    pong_due: bool,
    ping_due: bool,
    ping_at: Option<Instant>,
    /// `(rx, sent_max)` when a PONG last answered: no other PING until data
    /// moves, so a long poll costs one round trip, not one per interval.
    proven: Option<(u64, u64)>,
    last_data_in: Option<Instant>,
    last_data_out: Option<Instant>,
    framing: Framing,
    /// Client: the server has accepted the session on some connection.
    pub(crate) confirmed: bool,
    sleep: Pin<Box<Sleep>>,
    armed: Option<Instant>,
}

impl Core {
    pub(crate) fn new(client: bool, id: [u8; 16], dest: Destination, sizes: Sizes, pool: Arc<Pool>) -> (Self, Handle) {
        let shared = Arc::new(Shared {
            st: Mutex::new(State {
                send: ChunkBuf::new(pool.clone()),
                buffer: sizes.buffer,
                fin: false,
                recv: ChunkBuf::new(pool.clone()),
                received: 0,
                consumed: 0,
                window: frame::INITIAL,
                adv_limit: 0,
                promised: 0,
                recv_fin: false,
                error: None,
                abort: None,
                dropped: false,
                kick: false,
                recheck: false,
                seq: 0,
                incoming: None,
                reader: None,
                writer: None,
                task: None,
            }),
            pool,
            max_window: (sizes.window as u64).max(frame::INITIAL),
        });
        let core = Self {
            shared: shared.clone(),
            id,
            dest,
            client,
            buffer: u32::try_from(sizes.buffer).unwrap_or(u32::MAX),
            base: 0,
            next: 0,
            sent_max: 0,
            fin_acked: false,
            // A client may send this much before the server's ACCEPT; the
            // server learns its limit from each HELLO.
            peer_limit: if client { frame::INITIAL } else { 0 },
            peer_buffer: frame::INITIAL,
            tuned: frame::INITIAL,
            ack_now: false,
            reclaim_due: false,
            reclaim: None,
            pings: 0,
            pongs: 0,
            rx: 0,
            adv_rx: 0,
            ack_at: None,
            ack_wait: None,
            pong_due: false,
            ping_due: false,
            ping_at: None,
            proven: None,
            last_data_in: None,
            last_data_out: None,
            framing: Framing::default(),
            confirmed: false,
            sleep: Box::pin(tokio::time::sleep_until(Instant::now())),
            armed: None,
        };
        (core, Handle { shared })
    }

    fn link(&mut self, io: Stream, leaf: Option<Arc<str>>) -> Link {
        let now = Instant::now();
        self.next = self.base;
        self.ack_at = None;
        self.ack_wait = None;
        self.ping_due = false;
        self.ping_at = None;
        self.pong_due = false;
        self.ack_now = false;
        self.reclaim_due = false;
        self.reclaim = None;
        self.pings = 0;
        self.pongs = 0;
        Link {
            io,
            dec: Decoder::default(),
            out: Vec::new(),
            out_pos: 0,
            unflushed: false,
            accepted: !self.client,
            want_accept: self.client,
            fin_sent: false,
            rst_sent: false,
            blocked: None,
            leaf,
            opened: now,
            last_in: now,
        }
    }

    /// Client: a connection that opens with HELLO, which asks the server
    /// to create the session until it has accepted it on some connection.
    /// The first sends at once; later ones wait for ACCEPT. Each states its
    /// window afresh, since nothing is in flight on a new connection.
    pub(crate) fn client_link(&mut self, io: Stream, seq: u32, leaf: Option<Arc<str>>) -> Link {
        let mut l = self.link(io, leaf);
        l.accepted = seq == 0;
        let limit = {
            let mut st = self.shared.lock();
            let g = st.received + self.credit(&st);
            self.set_limit(&mut st, g);
            g
        };
        let create = !self.confirmed;
        let hello = Hello {
            id: self.id,
            create,
            seq,
            rx: self.rx,
            limit,
            buffer: self.buffer,
            dest: create.then(|| self.dest.clone()),
        };
        frame::put_hello(&mut l.out, &hello);
        self.adv_rx = self.rx;
        l
    }

    /// Server: a connection that opens with ACCEPT, sending from what the
    /// client says it has. Err (the connection back): the client's count
    /// is impossible.
    pub(crate) fn server_link(&mut self, io: Stream, hello: &Hello) -> Result<Link, Stream> {
        let limit = {
            let shared = self.shared.clone();
            let mut st = shared.lock();
            if self.on_ack(&mut st, hello.rx).is_err() {
                return Err(io);
            }
            let mut g = st.received + self.credit(&st);
            if hello.seq == 0 {
                // What the client sends before hearing from the server.
                g = g.max(frame::INITIAL);
            }
            self.set_limit(&mut st, g);
            g
        };
        self.peer_limit = hello.limit;
        self.peer_buffer = u64::from(hello.buffer).max(1);
        let mut l = self.link(io, None);
        frame::put_accept(&mut l.out, self.rx, limit, self.buffer);
        self.adv_rx = self.rx;
        Ok(l)
    }

    /// Credit to offer past what has arrived: the window past what the
    /// local side has read, as far as the pool's cap allows.
    fn credit(&self, st: &State) -> u64 {
        if st.recv_fin {
            return 0;
        }
        let want = (st.consumed + st.window).saturating_sub(st.received);
        let afford = (self.shared.pool.headroom() as u64).saturating_add(st.promised as u64);
        let floor = if st.recv.is_empty() { MIN_UPDATE } else { 0 };
        want.min(afford.max(floor))
    }

    /// The limit to grant now. On a connection a limit only rises, except
    /// through [`Self::start_reclaim`].
    fn grant(&self, st: &State) -> u64 {
        (st.received + self.credit(st)).max(st.adv_limit)
    }

    fn set_limit(&self, st: &mut State, limit: u64) {
        st.adv_limit = limit;
        self.sync_promise(st);
    }

    /// Keep the pool's reservation at the credit outstanding.
    fn sync_promise(&self, st: &mut State) {
        let open = if st.recv_fin {
            0
        } else {
            st.adv_limit.saturating_sub(st.received)
        };
        let p = usize::try_from(open).unwrap_or(usize::MAX);
        self.shared.pool.promise(st.promised, p);
        st.promised = p;
    }

    /// A window update the local side's reads have earned, if the cap
    /// allows one.
    fn window_update(&self, st: &State) -> Option<u64> {
        if st.recv_fin {
            return None;
        }
        let g = self.grant(st);
        let due = g >= st.adv_limit + st.window / 4
            || (st.adv_limit.saturating_sub(st.received) < MIN_UPDATE && g >= st.adv_limit + MIN_UPDATE);
        due.then_some(g)
    }

    /// Offer a lower limit, keeping [`frame::INITIAL`] of credit, and PING
    /// behind it. The old limit stays reserved until the PONG: data the
    /// other end sent before it saw the new one is still on its way.
    fn start_reclaim(&mut self, l: &mut Link, st: &mut State) {
        let lower = st.received + (st.consumed + frame::INITIAL).saturating_sub(st.received);
        if lower >= st.adv_limit {
            return;
        }
        st.window = frame::INITIAL;
        frame::put_ack(&mut l.out, self.rx, lower);
        self.adv_rx = self.rx;
        self.ack_at = None;
        self.ping_due = true;
        self.reclaim = Some((lower, self.pings + 1));
    }

    /// Credit worth taking back once the other end goes quiet.
    fn reclaimable(&self) -> bool {
        let st = self.shared.lock();
        !st.recv_fin && st.adv_limit.saturating_sub(st.received) > frame::INITIAL
    }

    /// Apply an acknowledgement. Err: it acknowledges something never
    /// sent, or less than one already applied.
    fn on_ack(&mut self, st: &mut State, rx: u64) -> Result<(), ()> {
        if rx < self.base || rx > self.sent_max {
            return Err(());
        }
        let end = self.base + st.send.len() as u64;
        let k = rx.min(end) - self.base;
        let fin = st.fin && rx == end + 1 && !self.fin_acked;
        if k > 0 {
            st.send.consume(k as usize);
            self.base += k;
            self.next = self.next.max(self.base);
            if let Some(w) = st.writer.take() {
                w.wake();
            }
        }
        if fin {
            self.fin_acked = true;
        }
        if k > 0 || fin {
            self.ack_wait = Some(Instant::now());
        }
        Ok(())
    }

    /// Both ends are finished with the stream, and both know it.
    fn complete(&self, st: &State) -> bool {
        self.fin_acked && st.recv_fin && self.adv_rx == self.rx
    }

    /// End the stream for the local side with `kind`.
    pub(crate) fn fail(&self, kind: io::ErrorKind) {
        let mut st = self.shared.lock();
        st.error.get_or_insert(kind);
        st.wake_local();
    }

    /// The task is done with the session: the local side's pending reads
    /// and writes end.
    pub(crate) fn close(&self) {
        let mut st = self.shared.lock();
        st.error.get_or_insert(io::ErrorKind::ConnectionReset);
        st.incoming = None;
        st.wake_local();
    }

    /// Client: the session still needs a connection. The stream goes on,
    /// or it ended in a way the server, which has it, should hear of: the
    /// local side abandoned it or it was aborted.
    pub(crate) fn needs_link(&self) -> bool {
        self.needs_link_locked(&self.shared.lock())
    }

    fn needs_link_locked(&self, st: &State) -> bool {
        let unfinished = st.error.is_none() && st.abort.is_none() && !st.abandoned() && !self.complete(st);
        let reset = self.confirmed && st.error.is_none() && (st.abort.is_some() || st.abandoned());
        unfinished || reset
    }

    /// Resolves when the session needs its task while it has no connection.
    pub(crate) fn poll_event(&self, cx: &mut Context<'_>) -> Poll<Event> {
        let mut st = self.shared.lock();
        if std::mem::take(&mut st.kick) {
            return Poll::Ready(Event::Kick);
        }
        if std::mem::take(&mut st.recheck) {
            return Poll::Ready(Event::Recheck);
        }
        if !self.needs_link_locked(&st) {
            return Poll::Ready(Event::Ended);
        }
        store(&mut st.task, cx.waker());
        Poll::Pending
    }

    /// Server: a connection handed over while the session had none.
    /// `None`: the stream ended meanwhile.
    pub(crate) fn poll_incoming(&self, cx: &mut Context<'_>) -> Poll<Option<Incoming>> {
        let mut st = self.shared.lock();
        if let Some(i) = st.incoming.take() {
            return Poll::Ready(Some(i));
        }
        if st.abandoned() || st.abort.is_some() || st.error.is_some() {
            return Poll::Ready(None);
        }
        store(&mut st.task, cx.waker());
        Poll::Pending
    }

    /// Run the session over `l` until it ends or the connection is lost.
    pub(crate) fn poll_link(&mut self, l: &mut Link, cx: &mut Context<'_>) -> Poll<End> {
        match self.drive(l, cx) {
            // The other end closes the connection once it has the last
            // acknowledgement, which may arrive in the same read as the EOF.
            Poll::Ready(End::Lost(_)) if l.out_pos == l.out.len() && self.complete(&self.shared.lock()) => {
                Poll::Ready(End::Done)
            }
            r => r,
        }
    }

    fn drive(&mut self, l: &mut Link, cx: &mut Context<'_>) -> Poll<End> {
        for _ in 0..BUDGET {
            {
                let mut st = self.shared.lock();
                store(&mut st.task, cx.waker());
                if st.incoming.is_some() {
                    return Poll::Ready(End::Replaced);
                }
                if std::mem::take(&mut st.kick) {
                    return Poll::Ready(End::Lost(Lost::Kicked));
                }
                if std::mem::take(&mut st.recheck) {
                    return Poll::Ready(End::Recheck);
                }
                if st.abandoned() {
                    st.abort.get_or_insert(code::ABORT);
                }
            }
            let mut progress = false;
            for _ in 0..BUDGET {
                // An aborted session reads only the ACCEPT that shows the
                // server has its reset.
                if self.shared.lock().abort.is_some() && !l.want_accept {
                    break;
                }
                match self.read_one(l, cx) {
                    Poll::Pending => break,
                    Poll::Ready(Ok(())) => progress = true,
                    Poll::Ready(Err(end)) => return Poll::Ready(end),
                }
            }
            let now = Instant::now();
            if let Some(end) = self.timers(l, now) {
                return Poll::Ready(end);
            }
            match self.flush_out(l, cx, now) {
                Ok(wrote) => progress |= wrote,
                Err(end) => return Poll::Ready(end),
            }
            let reset = l.rst_sent && !l.want_accept;
            if l.out.is_empty() && !l.unflushed && (reset || self.complete(&self.shared.lock())) {
                return Poll::Ready(End::Done);
            }
            if !progress {
                if self.armed.is_some() && self.sleep.as_mut().poll(cx).is_ready() {
                    self.armed = None;
                    continue;
                }
                return Poll::Pending;
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Read and apply one frame, or part of a DATA payload.
    fn read_one(&mut self, l: &mut Link, cx: &mut Context<'_>) -> Poll<Result<(), End>> {
        let lost = |e: io::Error| End::Lost(Lost::Io(e));
        if l.dec.in_data() {
            let shared = self.shared.clone();
            let mut guard = shared.lock();
            let st = &mut *guard;
            let room = st.recv.spare();
            let n = match l.dec.poll_data(&mut l.io, cx, room) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(lost(e))),
                Poll::Ready(Ok(n)) => n,
            };
            if self.client {
                self.framing.feed(&room[..n]);
            }
            st.recv.commit(n);
            st.received += n as u64;
            self.rx += n as u64;
            st.window = self.tuned;
            self.sync_promise(st);
            if let Some(w) = st.reader.take() {
                w.wake();
            }
            let now = Instant::now();
            l.last_in = now;
            self.last_data_in = Some(now);
            self.ack_at.get_or_insert(now + ACK_DELAY);
            return Poll::Ready(Ok(()));
        }
        let item = match l.dec.poll_header(&mut l.io, cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(lost(e))),
            Poll::Ready(Ok(i)) => i,
        };
        let now = Instant::now();
        l.last_in = now;
        if l.want_accept && !matches!(item, Item::Accept { .. } | Item::Rst(_) | Item::Eof) {
            self.violation("expected ACCEPT");
            return Poll::Ready(Ok(()));
        }
        let shared = self.shared.clone();
        let mut st = shared.lock();
        match item {
            Item::Eof => return Poll::Ready(Err(End::Lost(Lost::Eof))),
            Item::Data(len) => {
                if st.recv_fin || self.rx + len as u64 > st.adv_limit {
                    drop(st);
                    self.violation("DATA past the window or the FIN");
                }
            }
            Item::Ack { rx, limit } => {
                if self.on_ack(&mut st, rx).is_err() {
                    drop(st);
                    self.violation("ACK of data never sent");
                } else {
                    // The latest limit stands, lower or not.
                    self.peer_limit = limit;
                }
            }
            Item::Blocked(limit) => {
                if limit > st.adv_limit {
                    drop(st);
                    self.violation("BLOCKED past the window");
                } else {
                    // The sender waits on credit, or on buffer space only an
                    // acknowledgement frees.
                    self.ack_now = true;
                    st.window = self.tuned;
                    if st.received >= limit
                        && st.recv.len() as u64 <= self.tuned / 2
                        && self.tuned < self.shared.max_window
                    {
                        // The window held it back while the local side kept up.
                        self.tuned = (self.tuned * 2).min(self.shared.max_window);
                        st.window = self.tuned;
                    }
                }
            }
            Item::Fin => {
                if st.recv_fin {
                    drop(st);
                    self.violation("second FIN");
                } else {
                    st.recv_fin = true;
                    self.rx += 1;
                    self.sync_promise(&mut st);
                    if let Some(w) = st.reader.take() {
                        w.wake();
                    }
                    // At once: the other end may be waiting on it to finish.
                    self.ack_at = Some(now);
                }
            }
            Item::Rst(c) => {
                st.error.get_or_insert(frame::error_kind(c));
                st.wake_local();
                return Poll::Ready(Err(End::Done));
            }
            Item::Ping => self.pong_due = true,
            Item::Pong => {
                self.ping_at = None;
                self.proven = Some((self.rx, self.sent_max));
                self.pongs += 1;
                if let Some((lower, n)) = self.reclaim
                    && self.pongs >= n
                {
                    // Whatever the other end sent before it saw the lower
                    // limit has arrived.
                    self.reclaim = None;
                    let lower = lower.max(st.received);
                    if lower < st.adv_limit {
                        self.set_limit(&mut st, lower);
                    }
                }
            }
            Item::Accept { rx, limit, buffer } => {
                if !l.want_accept || self.on_ack(&mut st, rx).is_err() {
                    drop(st);
                    self.violation("unexpected ACCEPT");
                } else {
                    l.want_accept = false;
                    l.accepted = true;
                    self.confirmed = true;
                    self.next = self.next.max(self.base);
                    self.peer_limit = limit;
                    self.peer_buffer = u64::from(buffer).max(1);
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    /// The other end broke the protocol: reset the stream.
    fn violation(&mut self, what: &str) {
        tracing::debug!(dest = %self.dest, "resume: {what}");
        let mut st = self.shared.lock();
        st.error.get_or_insert(io::ErrorKind::InvalidData);
        st.abort.get_or_insert(code::PROTOCOL);
        st.wake_local();
    }

    /// Evaluate deadlines and arm the timer for the earliest one ahead.
    fn timers(&mut self, l: &Link, now: Instant) -> Option<End> {
        let mut soonest: Option<Instant> = None;
        let mut due = |t: Instant| soonest = Some(soonest.map_or(t, |s| s.min(t)));
        if let Some(t) = self.ack_at
            && t > now
        {
            due(t);
        }
        let outstanding = self.next > self.base || (l.fin_sent && !self.fin_acked);
        if outstanding {
            // Frames still arriving keep the connection alive: the other
            // end's acknowledgement may be queued behind its own data.
            let since = (*self.ack_wait.get_or_insert(now)).max(l.last_in);
            if now >= since + STALL {
                return Some(End::Lost(Lost::Stalled));
            }
            due(since + STALL);
        } else {
            self.ack_wait = None;
        }
        if self.reclaim.is_none() && l.accepted && self.reclaimable() {
            let quiet_since = self.last_data_in.map_or(l.opened, |t| t.max(l.opened));
            if now >= quiet_since + RECLAIM {
                self.reclaim_due = true;
            } else {
                due(quiet_since + RECLAIM);
            }
        }
        if self.client {
            if l.want_accept {
                if now >= l.opened + STALL {
                    return Some(End::Lost(Lost::Stalled));
                }
                due(l.opened + STALL);
            } else if let Some(t) = self.ping_at {
                if l.last_in > t {
                    self.ping_at = None;
                } else if now >= t + PING_TIMEOUT {
                    return Some(End::Lost(Lost::Stalled));
                } else {
                    due(t + PING_TIMEOUT);
                }
            } else if !outstanding && self.owed() && self.proven != Some((self.rx, self.sent_max)) {
                let quiet_since = l.last_in.max(self.last_data_out.unwrap_or(l.opened));
                if now >= quiet_since + QUIET {
                    self.ping_due = true;
                } else {
                    due(quiet_since + QUIET);
                }
            }
        }
        match soonest {
            Some(t) if self.armed != Some(t) => {
                self.sleep.as_mut().reset(t);
                self.armed = Some(t);
            }
            None => self.armed = None,
            _ => {}
        }
        None
    }

    /// Client: the other end owes a reply. It stopped inside a TLS record,
    /// or the app sent something after the last data that came back.
    fn owed(&self) -> bool {
        self.framing.partial() || self.last_data_out > self.last_data_in
    }

    /// Write what is due. Ok(true): something was written.
    fn flush_out(&mut self, l: &mut Link, cx: &mut Context<'_>, now: Instant) -> Result<bool, End> {
        let lost = |e: io::Error| End::Lost(Lost::Io(e));
        let mut wrote = false;
        for _ in 0..BUDGET {
            if l.out_pos == l.out.len() {
                l.out.clear();
                l.out_pos = 0;
                self.fill(l, cx, now);
                if l.out.is_empty() {
                    break;
                }
            }
            match Pin::new(&mut l.io).poll_write(cx, &l.out[l.out_pos..]) {
                Poll::Pending => return Ok(wrote),
                Poll::Ready(Ok(0)) => return Err(lost(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => {
                    l.out_pos += n;
                    l.unflushed = true;
                    wrote = true;
                }
                Poll::Ready(Err(e)) => return Err(lost(e)),
            }
        }
        if l.unflushed && l.out_pos == l.out.len() {
            match Pin::new(&mut l.io).poll_flush(cx) {
                Poll::Pending => {}
                Poll::Ready(Ok(())) => l.unflushed = false,
                Poll::Ready(Err(e)) => return Err(lost(e)),
            }
        }
        if l.out.is_empty() && !wrote {
            // Nothing in flight: the buffer goes until the next burst.
            l.out = Vec::new();
        }
        Ok(wrote)
    }

    /// Queue the frames due into `l.out`, which is empty.
    fn fill(&mut self, l: &mut Link, cx: &mut Context<'_>, now: Instant) {
        let shared = self.shared.clone();
        let mut guard = shared.lock();
        let st = &mut *guard;
        if l.rst_sent {
            return;
        }
        if let Some(c) = st.abort {
            frame::put_rst(&mut l.out, c);
            l.rst_sent = true;
            return;
        }
        if !l.accepted {
            return;
        }
        if std::mem::take(&mut self.pong_due) {
            l.out.push(frame::PONG);
        }
        let end = self.base + st.send.len() as u64;
        let data = self.next < end && self.next < self.peer_limit;
        let fin = st.fin && !l.fin_sent && !self.fin_acked && self.next == end;
        let update = self.window_update(st);
        if update.is_none() && st.update_due() {
            // The cap holds back credit the reader has earned.
            shared.pool.wait(cx.waker());
        }
        let unacked = self.rx - self.adv_rx;
        let ack_now = std::mem::take(&mut self.ack_now);
        let reclaim = std::mem::take(&mut self.reclaim_due);
        if update.is_some()
            || ack_now && (unacked > 0 || self.grant(st) > st.adv_limit)
            || unacked > 0
                && (data || fin || self.ack_at.is_some_and(|t| t <= now) || unacked >= (self.peer_buffer / 4).max(1))
        {
            let limit = self.grant(st);
            frame::put_ack(&mut l.out, self.rx, limit);
            self.set_limit(st, limit);
            self.adv_rx = self.rx;
            self.ack_at = None;
            // At least the old limit again: a reclaim in progress is void.
            self.reclaim = None;
        } else if reclaim && self.reclaim.is_none() {
            self.start_reclaim(l, st);
        }
        if std::mem::take(&mut self.ping_due) {
            l.out.push(frame::PING);
            self.pings += 1;
            self.ping_at = Some(now);
        }
        while self.next < end && self.next < self.peer_limit && l.out.len() + 3 < OUT_MAX {
            let n = (end - self.next)
                .min(self.peer_limit - self.next)
                .min((OUT_MAX - l.out.len() - 3) as u64)
                .min(frame::MAX_DATA as u64) as usize;
            frame::put_data_header(&mut l.out, n);
            let at = l.out.len();
            l.out.resize(at + n, 0);
            st.send.copy_out((self.next - self.base) as usize, &mut l.out[at..]);
            self.next += n as u64;
            self.sent_max = self.sent_max.max(self.next);
            self.last_data_out = Some(now);
            self.ack_wait.get_or_insert(now);
        }
        // Out of credit with data waiting, or everything sent and the local
        // side waiting for the buffer an acknowledgement would free.
        let out_of_credit = self.next < end && self.next >= self.peer_limit;
        let starved = self.next == end && self.next > self.base && st.writer.is_some();
        if (out_of_credit || starved) && l.blocked != Some((self.peer_limit, self.next)) {
            frame::put_blocked(&mut l.out, self.peer_limit);
            l.blocked = Some((self.peer_limit, self.next));
        }
        if st.fin && !l.fin_sent && !self.fin_acked && self.next == end {
            l.out.push(frame::FIN);
            l.fin_sent = true;
            self.sent_max = self.sent_max.max(end + 1);
            self.ack_wait.get_or_insert(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sbr_core::Host;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;

    const SIZES: Sizes = Sizes {
        buffer: 128 * 1024,
        window: 128 * 1024,
    };

    fn dest() -> Destination {
        Destination::new(Host::Domain("example.com".into()), 443)
    }

    /// Connections for the two ends: each cut hands both a fresh pipe.
    struct Wire {
        client: mpsc::UnboundedSender<Stream>,
        server: mpsc::UnboundedSender<Stream>,
    }

    impl Wire {
        fn connect(&self) {
            let (a, b) = tokio::io::duplex(32 * 1024);
            let _ = self.client.send(Box::new(a));
            let _ = self.server.send(Box::new(b));
        }
    }

    async fn run_client(mut core: Core, mut next: mpsc::UnboundedReceiver<Stream>) {
        let mut link = core.client_link(next.recv().await.unwrap(), 0, None);
        let mut seq = 0;
        loop {
            match std::future::poll_fn(|cx| core.poll_link(&mut link, cx)).await {
                End::Done | End::Replaced => break,
                End::Lost(_) | End::Recheck => {
                    seq += 1;
                    let Some(io) = next.recv().await else { break };
                    link = core.client_link(io, seq, None);
                }
            }
        }
        core.close();
    }

    async fn run_server(
        pool: Arc<Pool>,
        mut next: mpsc::UnboundedReceiver<Stream>,
        handle: mpsc::UnboundedSender<Handle>,
    ) {
        let mut io = next.recv().await.unwrap();
        let hello = frame::read_hello(&mut io).await.unwrap();
        assert!(hello.create);
        let (mut core, h) = Core::new(false, hello.id, hello.dest.clone().unwrap(), SIZES, pool);
        handle.send(h).unwrap();
        let mut link = core.server_link(io, &hello).ok().unwrap();
        loop {
            match std::future::poll_fn(|cx| core.poll_link(&mut link, cx)).await {
                End::Done => break,
                End::Lost(_) | End::Replaced | End::Recheck => match next_link(&mut core, &mut next).await {
                    Some(l) => link = l,
                    None => break,
                },
            }
        }
        core.close();
    }

    /// The next connection that opens with a HELLO: a client kicked again
    /// before writing one drops the connection unsent.
    async fn next_link(core: &mut Core, next: &mut mpsc::UnboundedReceiver<Stream>) -> Option<Link> {
        loop {
            let mut io = next.recv().await?;
            let Ok(hello) = frame::read_hello(&mut io).await else {
                continue;
            };
            if let Ok(l) = core.server_link(io, &hello) {
                return Some(l);
            }
        }
    }

    fn pattern(len: usize, salt: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 31 + salt) % 251) as u8).collect()
    }

    /// Write `data`, shut down, and read everything the other end sends,
    /// reporting the count read so far after each read.
    async fn exchange(mut h: Handle, data: Vec<u8>, mut progress: impl FnMut(usize)) -> Vec<u8> {
        let (mut r, mut w) = tokio::io::split(&mut h);
        let send = async {
            for c in data.chunks(7000) {
                w.write_all(c).await.unwrap();
            }
            w.shutdown().await.unwrap();
        };
        let recv = async {
            let mut got = Vec::new();
            let mut buf = vec![0u8; 8192];
            loop {
                let n = r.read(&mut buf).await.unwrap();
                if n == 0 {
                    break got;
                }
                got.extend_from_slice(&buf[..n]);
                progress(got.len());
            }
        };
        tokio::join!(send, recv).1
    }

    #[tokio::test]
    async fn both_ways_through_cuts() {
        let pool = Pool::new(0, 0);
        let (ctx, crx) = mpsc::unbounded_channel();
        let (stx, srx) = mpsc::unbounded_channel();
        let wire = Wire {
            client: ctx,
            server: stx,
        };
        let (core, ch) = Core::new(true, [7; 16], dest(), SIZES, pool.clone());
        let shared = core.shared.clone();
        let (htx, mut hrx) = mpsc::unbounded_channel();
        wire.connect();
        let client = tokio::spawn(run_client(core, crx));
        let server = tokio::spawn(run_server(pool.clone(), srx, htx));
        let sh = hrx.recv().await.unwrap();

        let up = pattern(1_500_000, 1);
        let down = pattern(1_200_000, 2);
        let b = tokio::spawn(exchange(sh, down.clone(), |_| {}));
        // A cut every 200 KB the client reads, so each lands mid-transfer.
        let (mut next_cut, mut cuts) = (200_000, 0);
        let got_down = exchange(ch, up.clone(), |n| {
            if n >= next_cut {
                next_cut += 200_000;
                cuts += 1;
                wire.connect();
                let mut st = shared.lock();
                st.kick = true;
                st.wake_task();
            }
        })
        .await;
        let got_up = b.await.unwrap();
        assert_eq!(cuts, 6);
        assert!(got_up == up, "client to server");
        assert!(got_down == down, "server to client");
        drop(wire);
        tokio::time::timeout(Duration::from_secs(5), async {
            client.await.unwrap();
            server.await.unwrap();
        })
        .await
        .expect("both ends finish");
        drop(shared);
        assert_eq!(pool.used(), 0, "buffers returned");
    }

    #[tokio::test]
    async fn dropping_a_handle_resets_the_other_end() {
        let pool = Pool::new(0, 0);
        let (ctx, crx) = mpsc::unbounded_channel();
        let (stx, srx) = mpsc::unbounded_channel();
        let wire = Wire {
            client: ctx,
            server: stx,
        };
        let (core, mut ch) = Core::new(true, [8; 16], dest(), SIZES, pool.clone());
        let (htx, mut hrx) = mpsc::unbounded_channel();
        wire.connect();
        tokio::spawn(run_client(core, crx));
        tokio::spawn(run_server(pool, srx, htx));
        ch.write_all(b"hi").await.unwrap();
        let mut sh = hrx.recv().await.unwrap();
        let mut b = [0u8; 2];
        sh.read_exact(&mut b).await.unwrap();
        drop(ch);
        let r = tokio::time::timeout(Duration::from_secs(5), sh.read(&mut b))
            .await
            .expect("the reset arrives");
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
    }

    /// A reader that stops reading does not stall the connection: the
    /// window holds the sender back, and the session stays healthy.
    #[tokio::test(start_paused = true)]
    async fn a_slow_reader_is_not_a_dead_path() {
        let pool = Pool::new(0, 0);
        let (ctx, crx) = mpsc::unbounded_channel();
        let (stx, srx) = mpsc::unbounded_channel();
        let wire = Wire {
            client: ctx,
            server: stx,
        };
        let (core, mut ch) = Core::new(true, [9; 16], dest(), SIZES, pool.clone());
        let (htx, mut hrx) = mpsc::unbounded_channel();
        wire.connect();
        let client = tokio::spawn(run_client(core, crx));
        tokio::spawn(run_server(pool, srx, htx));
        ch.write_all(b"x").await.unwrap();
        let mut sh = hrx.recv().await.unwrap();
        let data = pattern(1_000_000, 3);
        let writer = {
            let data = data.clone();
            tokio::spawn(async move {
                sh.write_all(&data).await.unwrap();
                sh
            })
        };
        // Nobody reads for well past the stall timeout.
        tokio::time::sleep(STALL * 3).await;
        assert!(!client.is_finished(), "the session survives");
        let mut got = vec![0u8; data.len()];
        ch.read_exact(&mut got).await.unwrap();
        assert!(got == data);
        drop(writer.await.unwrap());
    }

    /// A client short of memory grants less than INITIAL in its HELLO, and
    /// the server keeps to it.
    #[tokio::test]
    async fn the_server_keeps_to_a_small_first_window() {
        let (ctx, crx) = mpsc::unbounded_channel();
        let (stx, srx) = mpsc::unbounded_channel();
        let wire = Wire {
            client: ctx,
            server: stx,
        };
        let (core, mut ch) = Core::new(true, [10; 16], dest(), SIZES, Pool::new(0, CHUNK));
        let (htx, mut hrx) = mpsc::unbounded_channel();
        wire.connect();
        tokio::spawn(run_client(core, crx));
        tokio::spawn(run_server(Pool::new(0, 0), srx, htx));
        ch.write_all(b"x").await.unwrap();
        let mut sh = hrx.recv().await.unwrap();
        let data = pattern(300_000, 4);
        let writer = {
            let data = data.clone();
            tokio::spawn(async move {
                sh.write_all(&data).await.unwrap();
                sh
            })
        };
        let mut got = vec![0u8; data.len()];
        tokio::time::timeout(Duration::from_secs(10), ch.read_exact(&mut got))
            .await
            .expect("the data arrives")
            .unwrap();
        assert!(got == data);
        drop(writer.await.unwrap());
    }

    /// A client session whose server the test plays by hand.
    struct Manual {
        handle: Handle,
        shared: Arc<Shared>,
        srv: tokio::io::DuplexStream,
        dec: Decoder,
        hello: Hello,
        task: tokio::task::JoinHandle<End>,
    }

    async fn manual() -> Manual {
        let (a, mut srv) = tokio::io::duplex(1 << 20);
        let (mut core, handle) = Core::new(true, [12; 16], dest(), SIZES, Pool::new(0, 0));
        let shared = core.shared.clone();
        let mut link = core.client_link(Box::new(a), 0, None);
        let task = tokio::spawn(async move {
            let end = std::future::poll_fn(|cx| core.poll_link(&mut link, cx)).await;
            core.close();
            end
        });
        let hello = frame::read_hello(&mut srv).await.unwrap();
        Manual {
            handle,
            shared,
            srv,
            dec: Decoder::default(),
            hello,
            task,
        }
    }

    impl Manual {
        async fn send(&mut self, f: impl FnOnce(&mut Vec<u8>)) {
            let mut out = Vec::new();
            f(&mut out);
            self.srv.write_all(&out).await.unwrap();
        }

        /// DATA frames carrying `len` bytes.
        async fn data(&mut self, len: u64) {
            self.send(|out| {
                let mut left = len as usize;
                while left > 0 {
                    let n = left.min(frame::MAX_DATA);
                    frame::put_data_header(out, n);
                    out.resize(out.len() + n, 7);
                    left -= n;
                }
            })
            .await;
        }

        /// The client's next frame, its payload skipped.
        async fn next(&mut self) -> Item {
            let (srv, dec) = (&mut self.srv, &mut self.dec);
            let item = std::future::poll_fn(|cx| dec.poll_header(srv, cx)).await.unwrap();
            let mut room = [0u8; 4096];
            while dec.in_data() {
                std::future::poll_fn(|cx| dec.poll_data(srv, cx, &mut room))
                    .await
                    .unwrap();
            }
            item
        }

        /// The client's next ACK with a limit `want` accepts: `(rx, limit)`.
        async fn ack_where(&mut self, want: impl Fn(u64) -> bool) -> (u64, u64) {
            loop {
                if let Item::Ack { rx, limit } = self.next().await
                    && want(limit)
                {
                    return (rx, limit);
                }
            }
        }

        /// Accept the session, send a full first window, have the local
        /// side read it and report the server blocked: the window doubles.
        /// Returns the limit granted then.
        async fn grow(&mut self) -> u64 {
            const I: u64 = frame::INITIAL;
            assert_eq!(self.hello.limit, I);
            self.send(|o| frame::put_accept(o, 0, 1 << 20, 1 << 20)).await;
            self.data(I).await;
            let mut buf = vec![0u8; I as usize];
            self.handle.read_exact(&mut buf).await.unwrap();
            self.send(|o| frame::put_blocked(o, I)).await;
            self.ack_where(|l| l >= 3 * I).await.1
        }
    }

    #[tokio::test]
    async fn the_window_grows_while_it_holds_the_sender_back() {
        let mut m = manual().await;
        // What has arrived, and a window doubled to SIZES' 128 KiB.
        assert_eq!(m.grow().await, 3 * frame::INITIAL);
        assert_eq!(m.shared.lock().window, 2 * frame::INITIAL);
    }

    /// Credit past INITIAL comes back once the server stops sending. The
    /// old limit stands until the PONG shows the server saw the new one.
    #[tokio::test(start_paused = true)]
    async fn idle_credit_is_taken_back() {
        const I: u64 = frame::INITIAL;
        let mut m = manual().await;
        let high = m.grow().await;
        assert_eq!(m.ack_where(|l| l < high).await, (I, 2 * I));
        assert_eq!(m.next().await, Item::Ping);
        assert_eq!(m.shared.lock().adv_limit, high, "held until the PONG");
        m.send(|o| o.push(frame::PONG)).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        let st = m.shared.lock();
        assert_eq!((st.adv_limit, st.promised as u64, st.window), (2 * I, I, I));
    }

    /// An acknowledgement may wait well past STALL behind the other end's
    /// own data; frames arriving meanwhile show the connection is alive.
    #[tokio::test(start_paused = true)]
    async fn arriving_frames_hold_off_a_stall() {
        let mut m = manual().await;
        m.send(|o| frame::put_accept(o, 0, 1 << 20, 1 << 20)).await;
        m.handle.write_all(b"request").await.unwrap();
        assert_eq!(m.next().await, Item::Data(7));
        let mut buf = [0u8; 1000];
        for _ in 0..3 * STALL.as_secs() {
            tokio::time::sleep(Duration::from_secs(1)).await;
            m.data(1000).await;
            m.handle.read_exact(&mut buf).await.unwrap();
        }
        assert!(!m.task.is_finished(), "the connection is kept");
    }
}
