//! The WireGuard device task: UDP I/O, Noise (boringtun), and driving the
//! tunnel's TCP stack (sbr-tun's) and UDP stack (smoltcp).
//!
//! One task per endpoint. Each wakeup it drains every datagram the socket
//! has queued, decrypts them, hands TCP to our addresses to the TCP stack
//! and the rest to smoltcp, runs one `Interface::poll` and one round of TCP
//! output, then encrypts and sends everything the stacks emitted. Socket I/O goes through
//! `quinn-udp`: on Linux that is `recvmmsg` + GRO in and GSO out (WireGuard
//! data packets of a flow are all the same size, so a burst leaves in one
//! syscall); elsewhere it degrades to one datagram per call.
//!
//! On Darwin those per-datagram sends are most of the upload cost; the
//! crypto is around a tenth. Two things address that. A client of a single
//! server connects its socket, which more than halves the cost of each send.
//! On a multi-thread runtime a dedicated egress thread does the sends, so
//! they overlap with the stack and encryption of the next round. One thread
//! is enough: the kernel serialises sends on a socket, and more sockets would
//! make the peer see us roam. Encryption stays on the device task because
//! boringtun assigns nonces and encrypts in one `&mut` call; wireguard-go's
//! scheme (nonces in order, AEAD on a pool, sends in order) would buy little
//! when the AEAD is that small a share.
//!
//! Power: the task only wakes for packets, a kick from a socket handle, a
//! TCP or smoltcp deadline (retransmit, persist, linger), or WireGuard
//! timers. Timers
//! tick once a second while traffic flowed in the last 30 s, at the
//! persistent-keepalive interval when one is configured, and never otherwise.
//! The egress thread sleeps in a channel receive between rounds, and small
//! rounds (ACKs, interactive traffic) skip it while it is idle, so it adds no
//! wakeups unless there is bulk to send.

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use ipnet::IpNet;
use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use sbr_core::{Destination, PacketConn};
use sbr_tun::device::HEADROOM;
use sbr_tun::frag::{Limits, Reassembler};
use sbr_tun::packet::{self, Ip, PROTO_TCP};
use sbr_tun::tcp::{Blocked, Tcp};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, trace};

use super::stack::{Shared, TX_BATCH};

/// Datagrams handled per wakeup before the stack gets polled.
const RX_BATCH: usize = 256;
/// Receive slots where one system call reads several datagrams (Darwin,
/// `recvmsg_x`), and each one's size: a WireGuard datagram over any
/// Ethernet path, with room to spare. One that fills its slot is taken as
/// cut short and lost, and the socket reads one at a time from then on
/// (`UdpIo::batching`). Each read asks for between `RX_SLOTS_MIN` and
/// `RX_SLOTS`, following how many arrive (`Io::rx_size`).
#[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
const RX_SLOTS: usize = 32;
#[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
const RX_SLOTS_MIN: usize = 4;
#[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
const RX_SLOT: usize = 2048;
const ACTIVE_WINDOW: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_secs(1);
/// Sessions older than this are not used to send after an idle period:
/// the peer drops data under keys past REJECT_AFTER_TIME (180 s).
const STALE_SESSION: Duration = Duration::from_secs(170);
/// Largest WireGuard datagram we handle (inner MTU is at most 65535).
const MAX_DATAGRAM: usize = 65535 + 64;
/// GSO/GRO super-datagrams stay below 64 KiB.
const GSO_MAX_BYTES: usize = 65000;

pub struct PeerSetup {
    pub tunn: Tunn,
    pub public: [u8; 32],
    pub allowed: Vec<IpNet>,
    pub reserved: [u8; 3],
    /// Where to send; learned from the peer when `None` (socket transport).
    pub endpoint: Option<SocketAddr>,
    pub keepalive: u16,
}

/// The endpoint's own UDP socket.
pub struct UdpIo {
    sock: UdpSocket,
    state: UdpSocketState,
    /// Dual-stack IPv6 socket: IPv4 peers are addressed as mapped addresses.
    v6: bool,
    /// Connected to the only peer. Darwin routes every unconnected `sendto`
    /// afresh, which costs more than the rest of the send; a connected
    /// socket sends a datagram in less than half the time.
    connected: bool,
    /// The peer it is connected to, as `PeerSetup::endpoint` names it.
    #[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
    peer: Option<SocketAddr>,
    /// Darwin outside tvOS: a connected socket sends a round in
    /// `sendmsg_x` batches, and reads with `recvmsg_x` until a datagram
    /// outgrows its slot (`RX_SLOT`).
    #[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
    batch_recv: std::sync::atomic::AtomicBool,
}

impl UdpIo {
    /// `peer`: connect to it (a single peer at a fixed address).
    pub fn new(sock: UdpSocket, v6: bool, peer: Option<SocketAddr>) -> io::Result<Self> {
        let state = UdpSocketState::new((&sock).into())?;
        let mut io = Self {
            sock,
            state,
            v6,
            connected: false,
            #[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
            peer,
            #[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
            batch_recv: std::sync::atomic::AtomicBool::new(true),
        };
        if let Some(peer) = peer {
            socket2::SockRef::from(&io.sock).connect(&io.wire_addr(peer).into())?;
            io.connected = true;
        }
        Ok(io)
    }

    /// Whether `recv_batch` reads for this socket.
    #[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
    fn batching(&self) -> bool {
        self.connected && self.batch_recv.load(Ordering::Relaxed)
    }

    /// Up to `bufs.len()` datagrams in one `recvmsg_x`, each one's length in
    /// `lens` (0 for one cut short by its buffer).
    #[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
    fn recv_batch(&self, bufs: &mut [Vec<u8>], lens: &mut [usize]) -> io::Result<usize> {
        use std::os::fd::AsRawFd;
        let fd = self.sock.as_raw_fd();
        self.sock.try_io(Interest::READABLE, || {
            match sbr_tun::mmsg::recv(fd, bufs.iter_mut().map(Vec::as_mut_slice), lens)? {
                // Never expected; read as "nothing yet" rather than spin.
                0 => Err(io::ErrorKind::WouldBlock.into()),
                got => Ok(got),
            }
        })
    }

    /// One `sendmsg_x` of the datagrams in `rest`. Returns how many it dealt
    /// with: those sent, or, when none went, the first, which is lost as a
    /// lone `send`'s would be; `WouldBlock` while the socket is full.
    #[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
    fn send_batch<'a>(&self, rest: impl Iterator<Item = &'a [u8]>) -> io::Result<usize> {
        use std::os::fd::AsRawFd;
        match sbr_tun::mmsg::send(self.sock.as_raw_fd(), rest) {
            Ok(n) => Ok(n.max(1)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
            Err(e) => {
                debug!(error = %e, "wireguard: send failed");
                Ok(1)
            }
        }
    }

    /// Send a round's datagrams, waiting while the socket is full.
    async fn send_round(&self, out: &Outbox) {
        #[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
        if self.connected {
            let mut done = 0;
            while done < out.datagrams {
                match self
                    .sock
                    .try_io(Interest::WRITABLE, || self.send_batch(out.each().skip(done)))
                {
                    Ok(n) => done += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if let Err(e) = self.sock.writable().await {
                            debug!(error = %e, "wireguard: send failed");
                            return;
                        }
                    }
                    Err(e) => {
                        debug!(error = %e, "wireguard: send failed");
                        return;
                    }
                }
            }
            return;
        }
        for (dest, data, seg) in out.sends() {
            if let Err(e) = self.send(dest, data, seg).await {
                debug!(error = %e, %dest, "wireguard: send failed");
            }
        }
    }

    /// `send_round` for the egress thread.
    fn send_round_blocking(&self, out: &Outbox) {
        #[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
        if self.connected {
            let mut done = 0;
            while done < out.datagrams {
                match self.send_batch(out.each().skip(done)) {
                    Ok(n) => done += n,
                    // Only ever `WouldBlock`.
                    Err(_) => {
                        if let Err(e) = self.wait_writable() {
                            debug!(error = %e, "wireguard: send failed");
                            return;
                        }
                    }
                }
            }
            return;
        }
        for (dest, data, seg) in out.sends() {
            if let Err(e) = self.send_blocking(dest, data, seg) {
                debug!(error = %e, %dest, "wireguard: send failed");
            }
        }
    }

    fn wire_addr(&self, to: SocketAddr) -> SocketAddr {
        match (self.v6, to.ip()) {
            (true, IpAddr::V4(v4)) => SocketAddr::new(v4.to_ipv6_mapped().into(), to.port()),
            _ => to,
        }
    }

    fn try_recv(&self, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> io::Result<usize> {
        self.sock
            .try_io(Interest::READABLE, || self.state.recv((&self.sock).into(), bufs, meta))
    }

    /// One non-blocking send, bypassing Tokio's readiness tracking (the
    /// egress thread calls it too).
    fn try_send(&self, to: SocketAddr, contents: &[u8], segment: Option<usize>) -> io::Result<()> {
        // Darwin refuses a destination on a connected socket (EISCONN); GSO
        // batches (Linux, which accepts one) still need `sendmsg`.
        if self.connected && segment.is_none() {
            return socket2::SockRef::from(&self.sock).send(contents).map(|_| ());
        }
        let t = Transmit {
            destination: self.wire_addr(to),
            ecn: None,
            contents,
            segment_size: segment,
            src_ip: None,
        };
        self.state.try_send((&self.sock).into(), &t)
    }

    async fn send(&self, to: SocketAddr, contents: &[u8], segment: Option<usize>) -> io::Result<()> {
        loop {
            match self
                .sock
                .try_io(Interest::WRITABLE, || self.try_send(to, contents, segment))
            {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.sock.writable().await?,
                Err(e) => return Err(e),
            }
        }
    }

    /// `send` for the egress thread, which has no runtime: waits in poll(2).
    fn send_blocking(&self, to: SocketAddr, contents: &[u8], segment: Option<usize>) -> io::Result<()> {
        loop {
            match self.try_send(to, contents, segment) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.wait_writable()?,
                r => return r,
            }
        }
    }

    /// Wait in poll(2) until the socket has room. Stuck for a second, it
    /// gives up (`TimedOut`), and the caller drops what it was sending, as a
    /// full queue would.
    fn wait_writable(&self) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        loop {
            let mut pfd = libc::pollfd {
                fd: self.sock.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: one valid pollfd for the duration of the call.
            match unsafe { libc::poll(&mut pfd, 1, 1000) } {
                0 => return Err(io::ErrorKind::TimedOut.into()),
                n if n < 0 => {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::Interrupted {
                        return Err(e);
                    }
                }
                _ => return Ok(()),
            }
        }
    }
}

pub enum Transport {
    Socket(Arc<UdpIo>),
    /// Through a detour outbound: one association per peer.
    Detour {
        conns: Vec<(Arc<dyn PacketConn>, Destination)>,
        rx: mpsc::Receiver<(usize, Vec<u8>)>,
        /// Received while waiting for readiness.
        pending: Option<(usize, Vec<u8>)>,
    },
}

impl Transport {
    /// Wait until a datagram may be available.
    async fn ready(&mut self) -> io::Result<()> {
        match self {
            Transport::Socket(s) => s.sock.readable().await,
            Transport::Detour { rx, pending, .. } => {
                if pending.is_none() {
                    *pending = Some(rx.recv().await.ok_or(io::ErrorKind::BrokenPipe)?);
                }
                Ok(())
            }
        }
    }
}

pub struct Device {
    pub shared: Arc<Shared>,
    /// The tunnel's TCP; dropping it fails every connection on it.
    pub tcp: Tcp,
    pub peers: Vec<PeerSetup>,
    pub transport: Transport,
    pub private: StaticSecret,
    pub public: PublicKey,
    /// A fresh socket for the new network path (`Shared::rebind`).
    pub rebind: Option<Box<dyn Fn() -> io::Result<UdpIo> + Send>>,
}

/// Consecutive datagrams to one destination and of one size (the last may
/// be shorter): a single `sendmsg` with GSO.
#[derive(Clone, Copy)]
struct Run {
    start: usize,
    dest: SocketAddr,
    seg: usize,
    count: usize,
}

/// One round's encrypted datagrams, back to back in one buffer. Recycled
/// between the device task and the egress thread, so steady-state traffic
/// allocates nothing.
#[derive(Default)]
struct Outbox {
    buf: Vec<u8>,
    /// Each run and where it ends in `buf`.
    runs: Vec<(Run, usize)>,
    datagrams: usize,
    /// The socket to send on, set when handed to the egress thread.
    io: Option<Arc<UdpIo>>,
}

impl Outbox {
    fn clear(&mut self) {
        self.buf.clear();
        self.runs.clear();
        self.datagrams = 0;
        self.io = None;
    }

    fn sends(&self) -> impl Iterator<Item = (SocketAddr, &[u8], Option<usize>)> {
        self.runs
            .iter()
            .map(|(r, end)| (r.dest, &self.buf[r.start..*end], (r.count > 1).then_some(r.seg)))
    }

    /// Every datagram, in order: what a connected socket sends in batches.
    #[cfg_attr(not(all(target_vendor = "apple", not(target_os = "tvos"))), allow(dead_code))]
    fn each(&self) -> impl Iterator<Item = &[u8]> {
        self.runs
            .iter()
            .flat_map(|(r, end)| self.buf[r.start..*end].chunks(r.seg.max(1)))
    }
}

/// Rounds with at most this many datagrams skip the egress thread when it
/// is idle: interactive traffic and ACKs don't pay for a thread handoff.
const INLINE_MAX: usize = 2;
/// Outboxes queued for or being sent by the egress thread. Two keep it busy
/// while the device task fills the next; more would only add latency.
const MAX_IN_FLIGHT: usize = 2;

/// The egress thread: sends what the device task encrypted, so syscalls
/// (most of the upload cost on Darwin, which has no GSO) overlap with the
/// stack and the crypto.
struct Egress {
    tx: mpsc::Sender<Outbox>,
    free: mpsc::Receiver<Outbox>,
    spare: Vec<Outbox>,
    in_flight: usize,
}

impl Egress {
    /// Only where it can run in parallel: on a single-thread runtime (the
    /// iOS default, chosen for power) a second thread would add wakeups
    /// for throughput the radio cannot use.
    fn start() -> Option<Self> {
        let rt = tokio::runtime::Handle::current();
        if rt.runtime_flavor() != tokio::runtime::RuntimeFlavor::MultiThread || rt.metrics().num_workers() < 2 {
            return None;
        }
        let (tx, mut rx) = mpsc::channel::<Outbox>(MAX_IN_FLIGHT);
        let (free_tx, free) = mpsc::channel(MAX_IN_FLIGHT + 1);
        std::thread::Builder::new()
            .name("sbr-wg-egress".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                #[cfg(unix)]
                crate::signal_stack::install();
                // Ends when the device task drops its sender.
                while let Some(mut out) = rx.blocking_recv() {
                    if let Some(io) = out.io.take() {
                        io.send_round_blocking(&out);
                    }
                    out.clear();
                    if free_tx.blocking_send(out).is_err() {
                        return;
                    }
                }
            })
            .inspect_err(|e| debug!(error = %e, "wireguard: no egress thread"))
            .ok()?;
        Some(Self {
            tx,
            free,
            spare: Vec::with_capacity(MAX_IN_FLIGHT + 1),
            in_flight: 0,
        })
    }

    /// Hand `out` over and replace it with an empty outbox, waiting while
    /// the thread is behind. Gives `out` back if the thread is gone.
    async fn ship(&mut self, out: &mut Outbox, io: &Arc<UdpIo>) -> bool {
        while let Ok(o) = self.free.try_recv() {
            self.spare.push(o);
            self.in_flight -= 1;
        }
        let mut next = match self.spare.pop() {
            Some(o) => o,
            None if self.in_flight < MAX_IN_FLIGHT => Outbox::default(),
            None => match self.free.recv().await {
                Some(o) => {
                    self.in_flight -= 1;
                    o
                }
                None => return false,
            },
        };
        std::mem::swap(out, &mut next);
        next.io = Some(io.clone());
        match self.tx.send(next).await {
            Ok(()) => {
                self.in_flight += 1;
                true
            }
            Err(mpsc::error::SendError(back)) => {
                *out = back;
                false
            }
        }
    }

    fn idle(&mut self) -> bool {
        while let Ok(o) = self.free.try_recv() {
            self.spare.push(o);
            self.in_flight -= 1;
        }
        self.in_flight == 0
    }
}

struct Io {
    shared: Arc<Shared>,
    /// Output buffer for handshakes and the detour path.
    scratch: Vec<u8>,
    /// Reusable packet buffers.
    pool: Vec<Vec<u8>>,
    out: Outbox,
    /// The run being filled.
    open: Option<Run>,
    max_segments: usize,
    egress: Option<Egress>,
    /// How many datagrams the next `recvmsg_x` asks for.
    #[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
    rx_size: sbr_tun::device::BatchSize,
}

impl Device {
    pub async fn run(self) {
        let Device {
            shared,
            mut tcp,
            mut peers,
            mut transport,
            private,
            public,
            rebind,
        } = self;
        let (rx_slots, rx_size, max_segments) = match &transport {
            #[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
            Transport::Socket(u) if u.batching() => (RX_SLOTS, RX_SLOT, 1),
            Transport::Socket(u) => (
                quinn_udp::BATCH_SIZE,
                if u.state.gro_segments() > 1 {
                    64 * 1024
                } else {
                    MAX_DATAGRAM
                },
                u.state.max_gso_segments().max(1),
            ),
            Transport::Detour { .. } => (1, MAX_DATAGRAM, 1),
        };
        let mut rx_bufs: Vec<Vec<u8>> = (0..rx_slots).map(|_| vec![0u8; rx_size]).collect();
        let mut io = Io {
            shared: shared.clone(),
            scratch: vec![0u8; MAX_DATAGRAM],
            pool: Vec::new(),
            out: Outbox::default(),
            open: None,
            max_segments,
            egress: match transport {
                Transport::Socket(_) => Egress::start(),
                Transport::Detour { .. } => None,
            },
            #[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
            rx_size: sbr_tun::device::BatchSize::new(RX_SLOTS_MIN, RX_SLOTS),
        };
        let keepalive = peers.iter().map(|p| p.keepalive).filter(|k| *k > 0).min();
        let mut rx_batch: Vec<Vec<u8>> = Vec::with_capacity(RX_BATCH);
        let mut smol_rx: Vec<Vec<u8>> = Vec::with_capacity(RX_BATCH);
        let mut tx_out: Vec<Vec<u8>> = Vec::with_capacity(TX_BATCH);
        // Peers rarely fragment inside the tunnel (our MSS fits the MTU), so
        // a small budget suffices.
        let mut reasm = Reassembler::with_limits(
            0,
            Limits {
                max_datagrams: 16,
                max_bytes: 256 << 10,
                ..Limits::default()
            },
        );
        let tcp_env = tcp.env().clone();
        let mut last_traffic = Instant::now() - ACTIVE_WINDOW;
        let mut last_tick = Instant::now();

        loop {
            // 1. Ingress: everything queued on the socket, without blocking.
            let received = io
                .drain(
                    &mut transport,
                    &mut peers,
                    &private,
                    &public,
                    &mut rx_bufs,
                    &mut rx_batch,
                )
                .await;

            // 2. The stacks: TCP to our addresses goes to the TCP stack
            // (reassembled first if fragmented), everything else to smoltcp.
            let now = Instant::now();
            let mut budget = TX_BATCH;
            for pkt in rx_batch.drain(..) {
                let (pkt, h) = match packet::classify(&pkt) {
                    Some(Ip::Whole(h)) => (pkt, Some(h)),
                    Some(Ip::Fragment(f)) => {
                        let whole = reasm.push(&pkt, &f, now);
                        io.pool.push(pkt);
                        let Some(whole) = whole else { continue };
                        let h = packet::parse(&whole);
                        (whole, h)
                    }
                    None => (pkt, None),
                };
                match h {
                    Some(h) if h.proto == PROTO_TCP && shared.is_local(h.dst.ip()) => {
                        tcp.input(
                            &pkt[..h.len],
                            &h,
                            now,
                            &mut link(&mut tx_out, &mut io.pool, &mut budget),
                        );
                        io.pool.push(pkt);
                    }
                    _ => smol_rx.push(pkt),
                }
            }
            let delay;
            {
                let mut st = shared.stack.lock().unwrap();
                let st = &mut *st;
                st.dev.rx.extend(smol_rx.drain(..));
                io.pool.append(&mut st.dev.rx_free);
                st.iface.poll(shared.now(), &mut st.dev, &mut st.sockets);
                tx_out.append(&mut st.dev.tx);
                // Hand back buffers sent last round for smoltcp to reuse.
                if st.dev.tx_free.len() < TX_BATCH {
                    let take = io.pool.len().min(TX_BATCH - st.dev.tx_free.len());
                    let at = io.pool.len() - take;
                    st.dev.tx_free.extend(io.pool.drain(at..));
                }
                delay = st.iface.poll_delay(shared.now(), &st.sockets);
            }
            {
                let mut link = link(&mut tx_out, &mut io.pool, &mut budget);
                tcp.drain_app(now);
                tcp.run_timers(now, &mut link);
                tcp.flush(now, &mut link);
            }

            // 3. Egress.
            let sent = tx_out.len();
            if sent > 0 || received > 0 {
                let now = Instant::now();
                if now.duration_since(last_traffic) >= ACTIVE_WINDOW {
                    // Waking from idle: refresh timers, retire stale sessions.
                    for p in peers.iter_mut() {
                        if p.tunn.time_since_last_handshake().is_some_and(|t| t >= STALE_SESSION) {
                            p.tunn.set_static_private(private.clone(), public, None);
                        }
                    }
                    io.tick(&mut transport, &mut peers).await;
                    last_tick = now;
                }
                last_traffic = now;
            }
            for pkt in tx_out.drain(..) {
                io.send_ip(&mut transport, &mut peers, &pkt).await;
                io.pool.push(pkt);
            }
            io.flush(&transport).await;
            // `link` refuses only when `tx_out` is full; it is empty now.
            tcp.unblock();

            if shared.rebind.swap(false, Ordering::Relaxed)
                && let Some(rebind) = &rebind
            {
                match rebind() {
                    Ok(u) => {
                        debug!("wireguard: network changed, new socket");
                        transport = Transport::Socket(Arc::new(u));
                    }
                    Err(e) => debug!(error = %e, "wireguard: rebind failed, keeping the old socket"),
                }
            }

            // An RTT probe asked for a fresh handshake.
            if shared.want_handshake.swap(false, Ordering::Relaxed) {
                io.initiate(&transport, &mut peers).await;
            }

            // 4. WireGuard timers.
            let active = last_traffic.elapsed() < ACTIVE_WINDOW;
            let tick_every = if active {
                Some(TICK)
            } else {
                keepalive.map(|k| Duration::from_secs(k as u64))
            };
            if let Some(every) = tick_every
                && last_tick.elapsed() >= every
            {
                io.tick(&mut transport, &mut peers).await;
                last_tick = Instant::now();
            }

            // More queued than one batch: go again before sleeping.
            if received >= RX_BATCH || sent >= TX_BATCH {
                tokio::task::yield_now().await;
                continue;
            }

            // 5. Sleep until something happens.
            let mut deadline: Option<Duration> = delay.map(|d| Duration::from_micros(d.total_micros()));
            if let Some(at) = tcp.next_deadline() {
                let d = at.saturating_duration_since(Instant::now());
                deadline = Some(deadline.map_or(d, |x| x.min(d)));
            }
            if let Some(every) = tick_every {
                let until_tick = every.saturating_sub(last_tick.elapsed());
                deadline = Some(deadline.map_or(until_tick, |d| d.min(until_tick)));
            }
            let sleep = async {
                match deadline {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                _ = shared.kick.notified() => {}
                _ = tcp_env.notify.notified() => {}
                r = transport.ready() => if r.is_err() { return },
                _ = sleep => {}
            }
        }
    }
}

/// Where the TCP stack sends: a pooled buffer in `tx_out`, at most
/// `TX_BATCH` per round (`budget`, its own, so UDP output cannot crowd it
/// out) so the device gets to encrypt and send them. Refusing only once
/// TCP alone has filled a batch is what keeps `Blocked` from stalling a
/// connection: a full batch makes the loop go round again without sleeping,
/// and `Tcp::unblock` after egress lets that round flush.
fn link<'a>(
    tx_out: &'a mut Vec<Vec<u8>>,
    pool: &'a mut Vec<Vec<u8>>,
    budget: &'a mut usize,
) -> impl FnMut(&mut [u8]) -> Result<(), Blocked> + 'a {
    move |b: &mut [u8]| {
        if *budget == 0 {
            return Err(Blocked);
        }
        *budget -= 1;
        let mut v = pool.pop().unwrap_or_default();
        v.clear();
        v.extend_from_slice(&b[HEADROOM..]);
        tx_out.push(v);
        Ok(())
    }
}

fn route(peers: &[PeerSetup], dst: IpAddr) -> Option<usize> {
    let mut best: Option<(usize, u8)> = None;
    for (i, p) in peers.iter().enumerate() {
        for net in &p.allowed {
            if net.contains(&dst) && best.is_none_or(|(_, len)| net.prefix_len() > len) {
                best = Some((i, net.prefix_len()));
            }
        }
    }
    best.map(|(i, _)| i)
}

fn set_reserved(peer: &PeerSetup, data: &mut [u8]) {
    if data.len() >= 4 && peer.reserved != [0; 3] {
        data[1..4].copy_from_slice(&peer.reserved);
    }
}

/// Send one datagram right away (handshakes, keepalives, the detour path).
async fn send_wire(transport: &Transport, peer: &PeerSetup, idx: usize, data: &mut [u8]) {
    set_reserved(peer, data);
    let r = match transport {
        Transport::Socket(u) => match peer.endpoint {
            Some(to) => u.send(to, data, None).await,
            None => {
                trace!("wireguard: peer endpoint unknown yet, dropping");
                Ok(())
            }
        },
        Transport::Detour { conns, .. } => {
            let (conn, dest) = &conns[idx];
            conn.send_to(data, dest).await
        }
    };
    if let Err(e) = r {
        debug!(error = %e, "wireguard: send failed");
    }
}

impl Io {
    /// Receive and decrypt every datagram available right now (up to a
    /// batch). Returns how many datagrams were handled.
    #[allow(clippy::too_many_arguments)]
    async fn drain(
        &mut self,
        transport: &mut Transport,
        peers: &mut [PeerSetup],
        private: &StaticSecret,
        public: &PublicKey,
        rx_bufs: &mut [Vec<u8>],
        rx_batch: &mut Vec<Vec<u8>>,
    ) -> usize {
        let mut handled = 0;
        let mut metas = [RecvMeta::default(); quinn_udp::BATCH_SIZE];
        while handled < RX_BATCH {
            #[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
            if let Transport::Socket(u) = &*transport
                && u.batching()
            {
                let mut lens = [0usize; RX_SLOTS];
                let slots = rx_bufs.len().min(self.rx_size.get());
                let n = match u.recv_batch(&mut rx_bufs[..slots], &mut lens[..slots]) {
                    Ok(n) => {
                        self.rx_size.adapt(n);
                        n
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        trace!(error = %e, "wireguard: recv error");
                        break;
                    }
                };
                let (from, mut cut) = (u.peer, false);
                for (buf, &len) in rx_bufs.iter_mut().zip(&lens[..n]) {
                    if len == 0 {
                        cut = true;
                        continue;
                    }
                    handled += 1;
                    self.handle_datagram(transport, peers, private, public, &mut buf[..len], from, None, rx_batch)
                        .await;
                }
                if cut && let Transport::Socket(u) = &*transport {
                    debug!("wireguard: a datagram outgrew its slot, reading one at a time");
                    u.batch_recv.store(false, Ordering::Relaxed);
                    // The one-at-a-time read uses the first buffer.
                    rx_bufs[0].resize(MAX_DATAGRAM, 0);
                }
                continue;
            }
            match transport {
                Transport::Socket(u) => {
                    let n = {
                        let slots = rx_bufs.len().min(quinn_udp::BATCH_SIZE);
                        let mut iovs: Vec<IoSliceMut<'_>> = rx_bufs.iter_mut().map(|b| IoSliceMut::new(b)).collect();
                        match u.try_recv(&mut iovs, &mut metas[..slots]) {
                            Ok(n) => n,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) => {
                                // ICMP errors surface here on some platforms; try again later.
                                trace!(error = %e, "wireguard: recv error");
                                break;
                            }
                        }
                    };
                    for (buf, meta) in rx_bufs.iter_mut().zip(&metas[..n]) {
                        let from = SocketAddr::new(meta.addr.ip().to_canonical(), meta.addr.port());
                        let stride = meta.stride.max(1);
                        for dgram in buf[..meta.len].chunks_mut(stride) {
                            handled += 1;
                            self.handle_datagram(transport, peers, private, public, dgram, Some(from), None, rx_batch)
                                .await;
                        }
                    }
                }
                Transport::Detour { rx, pending, .. } => {
                    let Ok((idx, mut data)) = pending.take().ok_or(()).or_else(|_| rx.try_recv()) else {
                        break;
                    };
                    handled += 1;
                    self.handle_datagram(transport, peers, private, public, &mut data, None, Some(idx), rx_batch)
                        .await;
                }
            }
        }
        handled
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_datagram(
        &mut self,
        transport: &Transport,
        peers: &mut [PeerSetup],
        private: &StaticSecret,
        public: &PublicKey,
        data: &mut [u8],
        from: Option<SocketAddr>,
        hint: Option<usize>,
        rx_batch: &mut Vec<Vec<u8>>,
    ) {
        if data.len() >= 4 {
            // Reserved bytes (WARP) are ignored on receive, like sing-box.
            data[1..4].fill(0);
        }
        let mut handshake_response = false;
        // Cookie replies carry no proof of the peer's identity (anyone who
        // knows its public key can forge one), so they never move the endpoint.
        let mut roam = true;
        let idx = match Tunn::parse_incoming_packet(data) {
            Ok(Packet::HandshakeInit(p)) => hint
                .or_else(|| {
                    peers
                        .iter()
                        .position(|peer| peer.endpoint.is_some() && peer.endpoint == from)
                })
                .or_else(|| {
                    let half = parse_handshake_anon(private, public, &p).ok()?;
                    peers.iter().position(|peer| peer.public == half.peer_static_public)
                }),
            Ok(Packet::HandshakeResponse(p)) => {
                handshake_response = true;
                Some((p.receiver_idx >> 8) as usize)
            }
            Ok(Packet::PacketCookieReply(p)) => {
                roam = false;
                Some((p.receiver_idx >> 8) as usize)
            }
            Ok(Packet::PacketData(p)) => Some((p.receiver_idx >> 8) as usize),
            Err(_) => None,
        };
        let Some(idx) = idx.filter(|i| *i < peers.len()) else {
            trace!("wireguard: datagram for no known peer");
            return;
        };
        let mut out = self.pool.pop().unwrap_or_default();
        out.resize(data.len().max(148), 0);
        let peer = &mut peers[idx];
        let delivered = match peer.tunn.decapsulate(from.map(|a| a.ip()), data, &mut out) {
            TunnResult::WriteToNetwork(pkt) => {
                let n = pkt.len();
                // Our own cookie reply (rate limiting) answered an unverified initiation.
                roam &= pkt.first() != Some(&3);
                send_wire(transport, peer, idx, &mut out[..n]).await;
                // A completed handshake releases packets queued behind it.
                while let TunnResult::WriteToNetwork(pkt) = peer.tunn.decapsulate(None, &[], &mut self.scratch) {
                    let n = pkt.len();
                    send_wire(transport, peer, idx, &mut self.scratch[..n]).await;
                }
                None
            }
            TunnResult::WriteToTunnelV4(pkt, src) => Some((pkt.len(), IpAddr::V4(src))),
            TunnResult::WriteToTunnelV6(pkt, src) => Some((pkt.len(), IpAddr::V6(src))),
            TunnResult::Done => None,
            TunnResult::Err(e) => {
                trace!(error = ?e, "wireguard: decapsulate");
                self.pool.push(out);
                return;
            }
        };
        if handshake_response && let (_, _, _, _, Some(rtt)) = peer.tunn.stats() {
            let rtt = Duration::from_millis(rtt as u64);
            self.shared.handshake.send_replace(Some((Instant::now(), rtt)));
        }
        // Authenticated: follow the peer if it roamed.
        if roam && from.is_some() && peer.endpoint != from {
            peer.endpoint = from;
        }
        match delivered {
            // Cryptokey routing: the inner source must be one of the peer's allowed IPs.
            Some((n, src)) if peer.allowed.iter().any(|net| net.contains(&src)) => {
                out.truncate(n);
                rx_batch.push(out);
            }
            _ => self.pool.push(out),
        }
    }

    async fn send_ip(&mut self, transport: &mut Transport, peers: &mut [PeerSetup], pkt: &[u8]) {
        let Some(dst) = Tunn::dst_address(pkt) else { return };
        let Some(idx) = route(peers, dst) else {
            trace!(%dst, "wireguard: no peer for destination");
            return;
        };
        let peer = &mut peers[idx];
        let dest = match (&*transport, peer.endpoint) {
            (Transport::Socket(_), Some(d)) => d,
            (Transport::Socket(_), None) => {
                trace!("wireguard: peer endpoint unknown yet, dropping");
                return;
            }
            (Transport::Detour { .. }, _) => {
                if let TunnResult::WriteToNetwork(out) = peer.tunn.encapsulate(pkt, &mut self.scratch) {
                    let n = out.len();
                    send_wire(transport, peer, idx, &mut self.scratch[..n]).await;
                }
                return;
            }
        };
        let start = self.out.buf.len();
        if let Some(r) = self.open
            && (r.dest != dest || r.count >= self.max_segments || start - r.start + pkt.len() + 32 > GSO_MAX_BYTES)
        {
            self.close_run(start);
        }
        // Encrypt straight into the outbox: no copy between crypto and syscall.
        let buf = &mut self.out.buf;
        buf.resize(start + pkt.len().max(116) + 32, 0);
        let n = match peer.tunn.encapsulate(pkt, &mut buf[start..]) {
            TunnResult::WriteToNetwork(out) => out.len(),
            TunnResult::Err(e) => {
                trace!(error = ?e, "wireguard: encapsulate");
                0
            }
            _ => 0,
        };
        buf.truncate(start + n);
        if n == 0 {
            return;
        }
        set_reserved(peer, &mut buf[start..]);
        self.out.datagrams += 1;
        match self.open.as_mut().map(|r| (n.cmp(&r.seg), r)) {
            Some((std::cmp::Ordering::Equal, r)) => r.count += 1,
            Some((std::cmp::Ordering::Less, r)) => {
                // A shorter datagram may only end a GSO run.
                r.count += 1;
                self.close_run(start + n);
            }
            _ => {
                self.close_run(start);
                self.open = Some(Run {
                    start,
                    dest,
                    seg: n,
                    count: 1,
                });
            }
        }
    }

    fn close_run(&mut self, end: usize) {
        if let Some(r) = self.open.take() {
            self.out.runs.push((r, end));
        }
    }

    /// Send what this round encrypted: on the egress thread when there is
    /// one and the round is big enough to be worth the handoff, else here.
    async fn flush(&mut self, transport: &Transport) {
        self.close_run(self.out.buf.len());
        let Transport::Socket(u) = transport else { return };
        if self.out.runs.is_empty() {
            return;
        }
        if let Some(eg) = &mut self.egress
            && !(self.out.datagrams <= INLINE_MAX && eg.idle())
            && eg.ship(&mut self.out, u).await
        {
            return;
        }
        u.send_round(&self.out).await;
        self.out.clear();
    }

    async fn initiate(&mut self, transport: &Transport, peers: &mut [PeerSetup]) {
        for (idx, peer) in peers.iter_mut().enumerate() {
            if let TunnResult::WriteToNetwork(out) = peer.tunn.format_handshake_initiation(&mut self.scratch, false) {
                let n = out.len();
                send_wire(transport, peer, idx, &mut self.scratch[..n]).await;
            }
        }
    }

    async fn tick(&mut self, transport: &mut Transport, peers: &mut [PeerSetup]) {
        for (idx, peer) in peers.iter_mut().enumerate() {
            if let TunnResult::WriteToNetwork(out) = peer.tunn.update_timers(&mut self.scratch) {
                let n = out.len();
                send_wire(transport, peer, idx, &mut self.scratch[..n]).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two runs as `send_ip` builds them: three datagrams of one size, the
    /// last shorter, then one alone.
    fn outbox() -> Outbox {
        let dest: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        Outbox {
            buf: (0..13u8).collect(),
            runs: vec![
                (
                    Run {
                        start: 0,
                        dest,
                        seg: 3,
                        count: 3,
                    },
                    8,
                ),
                (
                    Run {
                        start: 8,
                        dest,
                        seg: 5,
                        count: 1,
                    },
                    13,
                ),
            ],
            datagrams: 4,
            io: None,
        }
    }

    #[test]
    fn an_outbox_yields_each_datagram_in_order() {
        let out = outbox();
        let each: Vec<&[u8]> = out.each().collect();
        assert_eq!(each, [&[0, 1, 2][..], &[3, 4, 5], &[6, 7], &[8, 9, 10, 11, 12]]);
        assert_eq!(each.len(), out.datagrams);
    }

    /// Both ways of sending a round reach the peer whole and in order, and
    /// one `recvmsg_x` reads several datagrams.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_connected_socket_sends_and_reads_rounds_in_batches() {
        let far = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        far.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let near = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        far.connect(near.local_addr().unwrap()).unwrap();
        let io = UdpIo::new(near, false, Some(far.local_addr().unwrap())).unwrap();
        assert!(io.batching());

        let out = outbox();
        io.send_round(&out).await;
        io.send_round_blocking(&out);
        let mut buf = [0u8; 64];
        for want in out.each().chain(out.each()) {
            let n = far.recv(&mut buf).unwrap();
            assert_eq!(&buf[..n], want);
        }

        for d in out.each() {
            far.send(d).unwrap();
        }
        let mut bufs = vec![vec![0u8; RX_SLOT]; RX_SLOTS];
        let mut lens = [0usize; RX_SLOTS];
        io.sock.readable().await.unwrap();
        let n = io.recv_batch(&mut bufs, &mut lens).unwrap();
        assert_eq!(n, out.datagrams);
        for (i, want) in out.each().enumerate() {
            assert_eq!(&bufs[i][..lens[i]], want);
        }
    }
}
