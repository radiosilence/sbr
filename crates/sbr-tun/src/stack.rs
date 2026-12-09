//! The TUN packet loop. TCP goes either to the kernel via NAT onto a
//! listener (the system stack; see the crate docs for the trick) or to
//! sbr's userspace TCP (`crate::tcp`). UDP is handed up as datagrams either
//! way, after fragment reassembly.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tracing::{debug, error, trace, warn};

use crate::device::{Device, HEADROOM, RecvBatch};
use crate::frag::Reassembler;
use crate::nat::Nat;
use crate::packet::{self, ACK, Ip, PROTO_TCP, PROTO_UDP, Parsed, RST, SYN};
use crate::tcp::tcb::Blocked;
use crate::tcp::{self, Tcp, TcpConfig};

/// Who terminates the TUN's TCP connections.
#[derive(Clone, Debug, Default)]
pub enum TcpStack {
    /// The kernel, via NAT onto a listener on the interface address.
    #[default]
    System,
    /// sbr's userspace TCP.
    User(TcpConfig),
}

#[derive(Clone, Debug)]
pub struct StackConfig {
    /// The interface address and the next one (used as the NAT source).
    pub inet4: Option<(Ipv4Addr, Ipv4Addr)>,
    pub inet6: Option<(Ipv6Addr, Ipv6Addr)>,
    pub mtu: usize,
    /// Apps' UDP packets larger than this are dropped unless the sender let
    /// them be fragmented (IPv4 without DF), as a link of this MTU would
    /// refuse them. `None` relays any size the MTU lets through.
    pub udp_mtu: Option<usize>,
    pub tcp: TcpStack,
}

impl StackConfig {
    /// Derive from interface prefixes the way sing-box does: the NAT
    /// source is the address after the interface address.
    pub fn from_prefixes(prefixes: &[ipnet::IpNet], mtu: usize) -> Self {
        let mut c = Self {
            inet4: None,
            inet6: None,
            mtu,
            udp_mtu: None,
            tcp: TcpStack::System,
        };
        for p in prefixes {
            match p {
                ipnet::IpNet::V4(v4) if c.inet4.is_none() => {
                    c.inet4 = Some((v4.addr(), Ipv4Addr::from(u32::from(v4.addr()).wrapping_add(1))));
                }
                ipnet::IpNet::V6(v6) if c.inet6.is_none() => {
                    c.inet6 = Some((v6.addr(), Ipv6Addr::from(u128::from(v6.addr()).wrapping_add(1))));
                }
                _ => {}
            }
        }
        c
    }
}

/// A TCP connection from an app. With the system stack, dropping it
/// releases the NAT entry (after a grace period for trailing segments, or
/// at once after a refusal).
pub struct Accepted {
    pub stream: TcpConn,
    /// The app's address.
    pub source: SocketAddr,
    /// Where the app was connecting to.
    pub destination: SocketAddr,
    _guard: Option<NatGuard>,
}

/// The app's end of an accepted connection.
pub enum TcpConn {
    Kernel(TcpStream),
    User(tcp::Stream),
}

impl TcpConn {
    /// The engine is ready for the connection: with the userspace stack's
    /// deferred handshake this sends the SYN-ACK. The kernel stack has
    /// already completed it.
    pub fn accept(&self) {
        if let Self::User(s) = self {
            s.accept();
        }
    }

    /// The outbound refused the connection: reset it, or with `silent`
    /// forget it without a word to the app. The kernel stack resets in
    /// either case when the stream is dropped; the reset frees the NAT port
    /// at once, where a close would hold it for the grace period.
    pub fn refuse(&self, silent: bool) {
        match self {
            Self::Kernel(s) => {
                let _ = s.set_zero_linger();
            }
            Self::User(s) => {
                if silent {
                    s.discard()
                } else {
                    s.abort()
                }
            }
        }
    }
}

impl AsyncRead for TcpConn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Kernel(s) => Pin::new(s).poll_read(cx, buf),
            Self::User(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TcpConn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Kernel(s) => Pin::new(s).poll_write(cx, buf),
            Self::User(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Kernel(s) => Pin::new(s).poll_flush(cx),
            Self::User(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Kernel(s) => Pin::new(s).poll_shutdown(cx),
            Self::User(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

struct NatGuard {
    nat: Arc<Mutex<Nat>>,
    port: u16,
    generation: u32,
}

impl Drop for NatGuard {
    fn drop(&mut self) {
        lock(&self.nat).close(self.port, self.generation);
    }
}

/// The NAT, poisoned or not: a panicked packet loop replaces a poisoned
/// table when it restarts, and the accept loop and guards must not die
/// with it.
fn lock(nat: &Mutex<Nat>) -> MutexGuard<'_, Nat> {
    nat.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A datagram from an app.
pub struct UdpIn {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub payload: Bytes,
}

struct Family {
    addr: IpAddr,
    next: IpAddr,
    port: u16,
    nat: Arc<Mutex<Nat>>,
}

pub struct Stack {
    device: Arc<Device>,
    mtu: usize,
    /// IP identification for fragments sbr originates (IPv4 uses the low 16 bits).
    ids: Arc<AtomicU32>,
    counters: Arc<Counters>,
    tasks: JoinSet<()>,
}

/// Totals since the stack started, for a periodic status line: whether
/// packets still arrive from the apps is the first question when traffic
/// stops while the tunnel is up.
#[derive(Debug, Default)]
pub struct Counters {
    pub packets_in: AtomicU64,
    /// Reads that failed and were retried.
    pub read_errors: AtomicU64,
    /// UDP packets over `udp_mtu`, dropped. Apps probing for a larger path
    /// MTU account for a few; a steady count is an app that never adapts.
    pub udp_too_big: AtomicU64,
}

/// A read error the packet loop cannot wait out: the descriptor or the
/// interface is gone. Anything else (ENOBUFS or ENOMEM under memory
/// pressure, say) is retried; a loop that stopped on it would leave the
/// tunnel up with nothing flowing until it was reconnected.
fn read_error_is_fatal(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EBADF | libc::ENXIO | libc::ENODEV))
}

/// Back-off after a failed read, doubling from 10 ms to 1 s while reads keep
/// failing. `failures` counts consecutive ones; the first and each power of
/// two are logged, so a persistent error does not flood the log.
async fn read_failed(e: &io::Error, failures: &mut u32, counters: &Counters) {
    *failures += 1;
    counters.read_errors.fetch_add(1, Ordering::Relaxed);
    if failures.is_power_of_two() {
        warn!(error = %e, consecutive = *failures, "tun read failed; retrying");
    }
    let wait = Duration::from_millis(10u64 << (*failures - 1).min(7)).min(Duration::from_secs(1));
    tokio::time::sleep(wait).await;
}

impl Stack {
    /// Start the packet loop and listeners. The device's addresses must
    /// already be configured (true for adopted NE fds and `Device::create`).
    pub async fn start(
        device: Device,
        cfg: StackConfig,
        on_tcp: impl Fn(Accepted) + Send + Sync + 'static,
        on_udp: impl Fn(UdpIn) + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let device = Arc::new(device);
        let on_tcp = Arc::new(on_tcp);
        let mut tasks = JoinSet::new();
        let mut fams: [Option<Arc<Family>>; 2] = [None, None];
        let pairs = [
            cfg.inet4.map(|(a, n)| (IpAddr::V4(a), IpAddr::V4(n))),
            cfg.inet6.map(|(a, n)| (IpAddr::V6(a), IpAddr::V6(n))),
        ];
        let user = matches!(cfg.tcp, TcpStack::User(_));
        for (slot, pair) in fams.iter_mut().zip(pairs) {
            let Some((addr, next)) = pair else { continue };
            if user {
                *slot = Some(Arc::new(Family {
                    addr,
                    next,
                    port: 0,
                    nat: Arc::new(Mutex::new(Nat::default())),
                }));
                continue;
            }
            let listener = listen(SocketAddr::new(addr, 0), device.name())?;
            let port = listener.local_addr()?.port();
            let fam = Arc::new(Family {
                addr,
                next,
                port,
                nat: Arc::new(Mutex::new(Nat::default())),
            });
            debug!(%addr, port, "system stack listening");
            tasks.spawn(accept_loop(listener, fam.clone(), on_tcp.clone()));
            *slot = Some(fam);
        }
        if fams.iter().all(Option::is_none) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "tun: no interface address"));
        }
        // Seeded so a restart does not reuse IDs the kernel may still be
        // reassembling.
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let ids = Arc::new(AtomicU32::new(seed));
        let counters = Arc::new(Counters::default());
        let mtu = Mtu {
            link: cfg.mtu,
            udp: cfg.udp_mtu.unwrap_or(usize::MAX),
        };
        match cfg.tcp {
            TcpStack::System => {
                let (device, ids, on_udp, counters) = (device.clone(), ids.clone(), Arc::new(on_udp), counters.clone());
                tasks.spawn(supervise(move || {
                    packet_loop(
                        device.clone(),
                        fams.clone(),
                        mtu,
                        ids.clone(),
                        on_udp.clone(),
                        counters.clone(),
                    )
                }));
            }
            TcpStack::User(tcfg) => {
                debug!(rx = tcfg.rx_buffer, tx = tcfg.tx_buffer, "userspace TCP stack");
                let (device, on_udp, counters) = (device.clone(), Arc::new(on_udp), counters.clone());
                tasks.spawn(supervise(move || {
                    user_loop(
                        device.clone(),
                        fams.clone(),
                        mtu,
                        on_udp.clone(),
                        on_tcp.clone(),
                        tcfg.clone(),
                        counters.clone(),
                    )
                }));
            }
        }
        Ok(Self {
            device,
            mtu: cfg.mtu,
            ids,
            counters,
            tasks,
        })
    }

    pub fn counters(&self) -> &Counters {
        &self.counters
    }

    /// Deliver a datagram to an app: `from` is what the app will see as the
    /// sender. Drops (rather than blocks) when the interface is congested.
    /// Datagrams larger than the MTU are fragmented, as the sending host
    /// would; this applies to IPv6 too, since sbr is that source.
    /// Tell `client` its UDP flow to `remote` can't be carried (ICMP port
    /// unreachable), so it fails fast instead of timing out.
    pub fn write_udp_unreachable(&self, remote: SocketAddr, client: SocketAddr) -> io::Result<()> {
        if remote.is_ipv4() != client.is_ipv4() {
            return Ok(());
        }
        UDP_BUF.with(|b| {
            let mut b = b.borrow_mut();
            let pkt = &mut b.0;
            packet::build_udp_unreachable(pkt, remote, client);
            pkt.splice(0..0, [0u8; HEADROOM]);
            try_send(&self.device, pkt)
        })
    }

    pub fn write_udp(&self, from: SocketAddr, to: SocketAddr, payload: &[u8]) -> io::Result<()> {
        // The IP and UDP length fields are 16 bits; a larger payload (a big
        // DNS answer, a UDP-over-stream frame) would wrap them.
        let max = if to.is_ipv4() { 65535 - 28 } else { 65535 - 8 };
        if payload.len() > max {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        UDP_BUF.with(|b| {
            let mut b = b.borrow_mut();
            let (pkt, frag) = &mut *b;
            // Built after the headroom; the buffer is reused per thread.
            packet::build_udp_at(pkt, HEADROOM, from, to, payload);
            if pkt.len() - HEADROOM > self.mtu {
                let mut r = Ok(());
                let id = self.ids.fetch_add(1, Ordering::Relaxed);
                if packet::fragment(&pkt[HEADROOM..], self.mtu, id, HEADROOM, frag, |f| {
                    if r.is_ok() {
                        r = try_send(&self.device, f);
                    }
                }) {
                    return r;
                }
            }
            try_send(&self.device, pkt)
        })
    }

    pub fn device(&self) -> &Device {
        &self.device
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.tasks.abort_all();
    }
}

/// The NAT listener on the interface address. Its replies go to the NAT
/// source, which only exists inside the TUN. On Apple platforms a Network
/// Extension's own sockets are scoped to the physical interface and never
/// enter its tunnel, so without `IP_BOUND_IF` the kernel's SYN-ACKs left by
/// the cellular or Wi-Fi interface and no TCP connection completed.
fn listen(addr: SocketAddr, interface: &str) -> io::Result<TcpListener> {
    #[cfg(target_vendor = "apple")]
    {
        use std::os::fd::FromRawFd;
        let index = std::ffi::CString::new(interface)
            // SAFETY: a valid NUL-terminated string.
            .map(|n| unsafe { libc::if_nametoindex(n.as_ptr()) })
            .unwrap_or(0);
        if index == 0 {
            return Err(io::Error::other(format!("tun: no interface index for {interface:?}")));
        }
        let domain = if addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
        // SAFETY: plain socket creation; the fd is owned by `std` below.
        let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh socket that nothing else owns.
        let std_listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
        let (level, name) = if addr.is_ipv4() {
            (libc::IPPROTO_IP, libc::IP_BOUND_IF)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
        };
        let index = index as libc::c_int;
        let int_len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: setsockopt with a c_int option value.
        if unsafe { libc::setsockopt(fd, level, name, (&raw const index).cast(), int_len) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // std and mio set this on the sockets they create, but this one is
        // created here, and accepted connections inherit it from the
        // listener. Without it, writing to a connection the app has reset
        // raises SIGPIPE, which kills a process that has not ignored it.
        let one: libc::c_int = 1;
        // SAFETY: setsockopt with a c_int option value.
        if unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&raw const one).cast(),
                int_len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let (storage, len) = sockaddr(addr);
        // SAFETY: `storage` holds a sockaddr of `len` bytes for this family.
        if unsafe { libc::bind(fd, (&raw const storage).cast(), len) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a bound stream socket.
        if unsafe { libc::listen(fd, 1024) } != 0 {
            return Err(io::Error::last_os_error());
        }
        std_listener.set_nonblocking(true)?;
        TcpListener::from_std(std_listener)
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        let _ = interface;
        let l = std::net::TcpListener::bind(addr)?;
        l.set_nonblocking(true)?;
        TcpListener::from_std(l)
    }
}

#[cfg(target_vendor = "apple")]
fn sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: all-zero is a valid sockaddr_storage.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match addr {
        SocketAddr::V4(a) => {
            let sin = libc::sockaddr_in {
                sin_len: size_of::<libc::sockaddr_in>() as u8,
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: a.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(a.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: sockaddr_in fits in sockaddr_storage.
            unsafe { std::ptr::write((&raw mut storage).cast(), sin) };
            size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(a) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_len: size_of::<libc::sockaddr_in6>() as u8,
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: a.port().to_be(),
                sin6_flowinfo: a.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: a.ip().octets(),
                },
                sin6_scope_id: a.scope_id(),
            };
            // SAFETY: sockaddr_in6 fits in sockaddr_storage.
            unsafe { std::ptr::write((&raw mut storage).cast(), sin6) };
            size_of::<libc::sockaddr_in6>()
        }
    };
    (storage, len as libc::socklen_t)
}

/// Write one packet without ever waiting on the descriptor's writability:
/// a Darwin utun's write readiness is unreliable, and a packet loop parked
/// on it stops all traffic (iOS then kills the extension). A full queue is
/// retried briefly, then the packet is dropped, as a router would; TCP
/// retransmits it.
async fn send_or_drop(device: &Device, buf: &mut [u8], len: usize) -> io::Result<()> {
    for _ in 0..3 {
        match device.try_send(buf, len) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::ENOBUFS) => {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            r => return r,
        }
    }
    Ok(())
}

/// Send `buf[HEADROOM..]`, treating a full interface queue as a drop.
fn try_send(device: &Device, buf: &mut [u8]) -> io::Result<()> {
    match device.try_send(buf, buf.len() - HEADROOM) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
        r => r,
    }
}

thread_local! {
    /// A whole packet, and scratch space for its fragments.
    static UDP_BUF: std::cell::RefCell<(Vec<u8>, Vec<u8>)> = const { std::cell::RefCell::new((Vec::new(), Vec::new())) };
}

async fn accept_loop(listener: TcpListener, fam: Arc<Family>, on_tcp: Arc<dyn Fn(Accepted) + Send + Sync>) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                warn!(error = %e, "tun accept failed");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };
        if peer.ip() != fam.next {
            warn!(%peer, expected = %fam.next, "tun: dropped a connection from an unexpected peer");
            continue;
        }
        let Some((source, destination, generation)) = lock(&fam.nat).accept(peer.port()) else {
            warn!(%peer, "tun: dropped a connection with no NAT entry");
            continue;
        };
        debug!(%peer, "tun: accepted");
        let _ = stream.set_nodelay(true);
        on_tcp(Accepted {
            stream: TcpConn::Kernel(stream),
            source,
            destination,
            _guard: Some(NatGuard {
                nat: fam.nat.clone(),
                port: peer.port(),
                generation,
            }),
        });
    }
}

/// Go's `netip.Addr.IsGlobalUnicast`: what sing-tun forwards.
fn global_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_unspecified() || v4.is_loopback() || v4.is_multicast() || v4.is_broadcast() || v4.is_link_local())
        }
        IpAddr::V6(v6) => {
            !(v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() || (v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

#[cfg(any(target_os = "ios", target_os = "tvos", target_os = "watchos", target_os = "visionos"))]
const BATCH: (usize, usize) = (4, 32);
#[cfg(not(any(target_os = "ios", target_os = "tvos", target_os = "watchos", target_os = "visionos")))]
const BATCH: (usize, usize) = (8, 64);

/// Run a packet loop, restarting it after a panic: a bug hit by one packet
/// must not leave the tunnel blackholed with nothing reported. Restarts are
/// spaced so a loop that panics at once cannot spin.
async fn supervise<F: Future<Output = ()> + Send + 'static>(mut run: impl FnMut() -> F) {
    loop {
        let mut task = JoinSet::new();
        task.spawn(run());
        match task.join_next().await {
            Some(Err(e)) if e.is_panic() => {
                let p = e.into_panic();
                let msg = p
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| p.downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("non-string payload");
                error!(panic = msg, "tun packet loop panicked; restarting it");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            _ => return,
        }
    }
}

/// A NAT table whose lock a panic poisoned may be half-updated: start it
/// afresh. Connections it carried stall, as they would have with the loop.
fn reset_poisoned(fams: &[Option<Arc<Family>>; 2]) {
    for fam in fams.iter().flatten() {
        if fam.nat.is_poisoned() {
            *lock(&fam.nat) = Nat::default();
            fam.nat.clear_poison();
        }
    }
}

/// The TUN MTU, and the cap on apps' UDP under it (`usize::MAX` for none).
#[derive(Clone, Copy)]
struct Mtu {
    link: usize,
    udp: usize,
}

async fn packet_loop(
    device: Arc<Device>,
    fams: [Option<Arc<Family>>; 2],
    mtu: Mtu,
    ids: Arc<AtomicU32>,
    on_udp: Arc<impl Fn(UdpIn) + Send + Sync + 'static>,
    counters: Arc<Counters>,
) {
    let Mtu {
        link: mtu,
        udp: udp_mtu,
    } = mtu;
    reset_poisoned(&fams);
    let mut batch = RecvBatch::new(BATCH.0, BATCH.1, mtu.max(1500) + 64);
    let mut reasm = Reassembler::new(HEADROOM);
    let mut frag = Vec::new();
    let mut failures = 0;
    loop {
        let n = match device.recv_batch(&mut batch).await {
            Ok(n) => n,
            Err(e) if read_error_is_fatal(&e) => {
                error!(error = %e, "tun read failed; stopping");
                return;
            }
            Err(e) => {
                read_failed(&e, &mut failures, &counters).await;
                continue;
            }
        };
        failures = 0;
        counters.packets_in.fetch_add(n as u64, Ordering::Relaxed);
        for i in 0..n {
            let len = batch.len(i);
            if len == 0 {
                continue;
            }
            let r = match process(&fams, &mut reasm, batch.buf(i), len, udp_mtu, &*on_udp, false) {
                Out::None | Out::Tcp(_) | Out::TcpOwned(..) => continue,
                Out::TooBig => {
                    counters.udp_too_big.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                Out::InPlace(len) => send_or_drop(&device, batch.buf(i), len).await,
                Out::Owned(mut pkt) if pkt.len() - HEADROOM > mtu => {
                    // A reassembled TCP segment. Fragment it again with our
                    // own ID: the rewritten flows all share one address pair,
                    // so the app's IDs could collide in the kernel.
                    let mut r = Ok(());
                    let id = ids.fetch_add(1, Ordering::Relaxed);
                    if !packet::fragment(&pkt[HEADROOM..], mtu, id, HEADROOM, &mut frag, |f| {
                        if r.is_ok() {
                            r = try_send(&device, f);
                        }
                    }) {
                        r = try_send(&device, &mut pkt);
                    }
                    r
                }
                Out::Owned(mut pkt) => {
                    let len = pkt.len() - HEADROOM;
                    send_or_drop(&device, &mut pkt, len).await
                }
            };
            if let Err(e) = r {
                debug!(error = %e, "tun write failed");
            }
        }
    }
}

#[derive(Debug)]
enum Out {
    None,
    /// Write back `len` bytes of the input buffer.
    InPlace(usize),
    /// Write back a reassembled packet at `[HEADROOM..]`.
    Owned(Vec<u8>),
    /// A TCP packet, in the input buffer, for the userspace stack.
    Tcp(Parsed),
    /// A reassembled TCP packet at `[HEADROOM..]` for the userspace stack.
    TcpOwned(Vec<u8>, Parsed),
    /// A UDP packet over `udp_mtu` that may not be fragmented, dropped.
    TooBig,
}

/// Handle one packet in `buf[HEADROOM..HEADROOM + len]`: TCP is rewritten
/// for writing back into the TUN (or, with `user`, handed back for the
/// userspace stack), UDP is consumed, anything else dropped.
///
/// A UDP packet over `udp_mtu` is dropped unless it is IPv4 without DF, as
/// a link of that MTU would refuse it, without the ICMP such a link sends:
/// that would lower the host's path MTU to the destination for TCP too.
/// Path MTU discovery reads the loss as too big (RFC 8899). Reassembled
/// datagrams pass whatever their size, since the sender chose to fragment.
fn process(
    fams: &[Option<Arc<Family>>; 2],
    reasm: &mut Reassembler,
    buf: &mut [u8],
    len: usize,
    udp_mtu: usize,
    on_udp: &impl Fn(UdpIn),
    user: bool,
) -> Out {
    let pkt = &mut buf[HEADROOM..HEADROOM + len];
    match packet::classify(pkt) {
        Some(Ip::Whole(h)) => {
            let Some(fam) = fams[h.v6 as usize].as_ref() else {
                return refuse(pkt, &h);
            };
            match h.proto {
                PROTO_TCP if user => {
                    if global_unicast(h.dst.ip()) {
                        Out::Tcp(h)
                    } else {
                        Out::None
                    }
                }
                PROTO_TCP if nat_tcp(fam, pkt, &h) => Out::InPlace(len),
                PROTO_UDP if global_unicast(h.dst.ip()) => {
                    if h.len > udp_mtu && packet::dont_fragment(pkt, &h) {
                        trace!(src = %h.src, dst = %h.dst, len = h.len, "udp: over udp_mtu, dropped");
                        return Out::TooBig;
                    }
                    on_udp(UdpIn {
                        source: h.src,
                        destination: h.dst,
                        payload: Bytes::copy_from_slice(&pkt[h.l4 + 8..h.len]),
                    });
                    Out::None
                }
                _ => Out::None,
            }
        }
        Some(Ip::Fragment(f)) => {
            if fams[f.v6 as usize].is_none() || (!f.v6 && f.proto != PROTO_TCP && f.proto != PROTO_UDP) {
                return Out::None;
            }
            let Some(mut whole) = reasm.push(pkt, &f, Instant::now()) else {
                return Out::None;
            };
            let Some(h) = packet::parse(&whole[HEADROOM..]) else {
                return Out::None;
            };
            let Some(fam) = fams[h.v6 as usize].as_ref() else {
                return Out::None;
            };
            trace!(src = %h.src, dst = %h.dst, len = h.len, "reassembled");
            match h.proto {
                PROTO_TCP if user => {
                    if global_unicast(h.dst.ip()) {
                        Out::TcpOwned(whole, h)
                    } else {
                        Out::None
                    }
                }
                PROTO_TCP if nat_tcp(fam, &mut whole[HEADROOM..], &h) => Out::Owned(whole),
                PROTO_UDP if global_unicast(h.dst.ip()) => {
                    on_udp(UdpIn {
                        source: h.src,
                        destination: h.dst,
                        payload: Bytes::from(whole).slice(HEADROOM + h.l4 + 8..HEADROOM + h.len),
                    });
                    Out::None
                }
                _ => Out::None,
            }
        }
        None => Out::None,
    }
}

/// Answer a packet for an address family the tunnel has no address in, so
/// the app fails over at once (Happy Eyeballs moves on to the other
/// family) instead of waiting out its timer: a reset for TCP, ICMP port
/// unreachable for UDP.
fn refuse(pkt: &[u8], h: &Parsed) -> Out {
    if !global_unicast(h.dst.ip()) {
        return Out::None;
    }
    let mut out = Vec::with_capacity(HEADROOM + 96);
    match h.proto {
        PROTO_TCP if packet::tcp_flags(pkt, h) & RST == 0 => packet::build_tcp_rst(&mut out, pkt, h),
        PROTO_UDP => packet::build_udp_unreachable(&mut out, h.dst, h.src),
        _ => return Out::None,
    }
    out.splice(0..0, [0u8; HEADROOM]);
    trace!(src = %h.src, dst = %h.dst, "no address in this family; refused");
    Out::Owned(out)
}

/// The packet loop with userspace TCP: also wakes for streams that have
/// something to send and for TCP timers.
async fn user_loop(
    device: Arc<Device>,
    fams: [Option<Arc<Family>>; 2],
    mtu: Mtu,
    on_udp: Arc<impl Fn(UdpIn) + Send + Sync + 'static>,
    on_tcp: Arc<dyn Fn(Accepted) + Send + Sync>,
    cfg: TcpConfig,
    counters: Arc<Counters>,
) {
    let Mtu {
        link: mtu,
        udp: udp_mtu,
    } = mtu;
    let mut failures = 0;
    let mut batch = RecvBatch::new(BATCH.0, BATCH.1, mtu.max(1500) + 64);
    let mut reasm = Reassembler::new(HEADROOM);
    let mut tcp = Tcp::new(
        cfg,
        mtu,
        move |source, destination, s| {
            on_tcp(Accepted {
                stream: TcpConn::User(s),
                source,
                destination,
                _guard: None,
            })
        },
        Instant::now(),
    );
    let env = tcp.env().clone();
    let mut link = |b: &mut [u8]| link_send(&device, b);
    loop {
        let deadline = tcp.next_deadline();
        let got = tokio::select! {
            r = device.recv_batch(&mut batch) => Some(r),
            _ = env.notify.notified() => None,
            _ = async {
                match deadline {
                    Some(d) => tokio::time::sleep_until(d.into()).await,
                    None => std::future::pending().await,
                }
            } => None,
        };
        let now = Instant::now();
        if let Some(r) = got {
            let n = match r {
                Ok(n) => n,
                Err(e) if read_error_is_fatal(&e) => {
                    error!(error = %e, "tun read failed; stopping");
                    return;
                }
                Err(e) => {
                    read_failed(&e, &mut failures, &counters).await;
                    0
                }
            };
            if n > 0 {
                failures = 0;
                counters.packets_in.fetch_add(n as u64, Ordering::Relaxed);
            }
            for i in 0..n {
                let len = batch.len(i);
                if len == 0 {
                    continue;
                }
                match process(&fams, &mut reasm, batch.buf(i), len, udp_mtu, &*on_udp, true) {
                    Out::Tcp(h) => tcp.input(&batch.buf(i)[HEADROOM..HEADROOM + len], &h, now, &mut link),
                    Out::TcpOwned(pkt, h) => tcp.input(&pkt[HEADROOM..], &h, now, &mut link),
                    Out::Owned(mut pkt) => {
                        let _ = link(&mut pkt);
                    }
                    Out::TooBig => {
                        counters.udp_too_big.fetch_add(1, Ordering::Relaxed);
                    }
                    Out::None | Out::InPlace(_) => {}
                }
            }
        }
        tcp.drain_app(now);
        tcp.run_timers(now, &mut link);
        tcp.flush(now, &mut link);
    }
}

/// Send `buf[HEADROOM..]` for the userspace stack. A full interface queue
/// is reported so the stack can retry without losing state; other errors
/// count as a lost packet.
fn link_send(device: &Device, buf: &mut [u8]) -> Result<(), Blocked> {
    match device.try_send(buf, buf.len() - HEADROOM) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::ENOBUFS) => Err(Blocked),
        Err(e) => {
            debug!(error = %e, "tun write failed");
            Ok(())
        }
    }
}

/// Apply the NAT to a TCP packet in place. False if it has no entry.
fn nat_tcp(fam: &Family, pkt: &mut [u8], h: &Parsed) -> bool {
    let flags = packet::tcp_flags(pkt, h);
    let rewrite = if h.src.ip() == fam.addr && h.src.port() == fam.port {
        // Our listener replying: restore the original flow.
        lock(&fam.nat)
            .inbound(h.dst.port(), flags & RST != 0)
            .map(|(src, dst)| (dst, src))
    } else if global_unicast(h.dst.ip()) {
        let syn_only = flags & SYN != 0 && flags & ACK == 0;
        let port = lock(&fam.nat).outbound(h.src, h.dst, syn_only);
        port.map(|p| (SocketAddr::new(fam.next, p), SocketAddr::new(fam.addr, fam.port)))
    } else {
        None
    };
    let Some((src, dst)) = rewrite else {
        trace!(src = %h.src, dst = %h.dst, flags, "tcp: no NAT entry, dropped");
        return false;
    };
    packet::rewrite(pkt, h, src, dst);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{build_udp, fold, fragment, parse, sum16, verify, wr16};

    fn fams() -> [Option<Arc<Family>>; 2] {
        [
            Some(Arc::new(Family {
                addr: "172.19.0.1".parse().unwrap(),
                next: "172.19.0.2".parse().unwrap(),
                port: 8000,
                nat: Arc::new(Mutex::new(Nat::default())),
            })),
            None,
        ]
    }

    /// Run fragments of `p` (at `mtu`) through `process`; returns the last result.
    fn feed(
        fams: &[Option<Arc<Family>>; 2],
        reasm: &mut Reassembler,
        p: &[u8],
        mtu: usize,
        on_udp: &impl Fn(UdpIn),
    ) -> Out {
        let mut frags = Vec::new();
        assert!(fragment(p, mtu, 42, HEADROOM, &mut Vec::new(), |f| frags.push(f.to_vec())));
        assert!(frags.len() > 1);
        let mut out = Out::None;
        for mut f in frags {
            let len = f.len() - HEADROOM;
            assert!(matches!(out, Out::None), "completed early");
            out = process(fams, reasm, &mut f, len, usize::MAX, on_udp, false);
        }
        out
    }

    #[test]
    fn fragmented_udp_goes_up_whole() {
        let fams = fams();
        let mut reasm = Reassembler::new(HEADROOM);
        let (s, d) = ("172.19.0.1:4500".parse().unwrap(), "52.1.2.3:443".parse().unwrap());
        let payload: Vec<u8> = (0..1400u32).map(|i| (i % 253) as u8).collect();
        let mut p = Vec::new();
        build_udp(&mut p, s, d, &payload);
        let got = std::cell::RefCell::new(Vec::new());
        let on_udp = |u: UdpIn| got.borrow_mut().push((u.source, u.destination, u.payload));
        assert!(matches!(feed(&fams, &mut reasm, &p, 1280, &on_udp), Out::None));
        assert_eq!(got.borrow()[..], [(s, d, Bytes::from(payload))]);
        assert_eq!(reasm.pending(), 0);
    }

    #[test]
    fn fragmented_tcp_is_reassembled_and_translated() {
        let fams = fams();
        let mut reasm = Reassembler::new(HEADROOM);
        let (s, d): (SocketAddr, SocketAddr) = ("172.19.0.1:51000".parse().unwrap(), "52.1.2.3:443".parse().unwrap());
        // A SYN carrying 1400 bytes (TCP Fast Open style), built from a UDP packet.
        let mut p = Vec::new();
        build_udp(&mut p, s, d, &[7u8; 1412]);
        p[9] = PROTO_TCP;
        wr16(&mut p, 10, 0);
        let ck = !fold(sum16(&p[..20], 0));
        wr16(&mut p, 10, ck);
        p[20 + 4..20 + 20].copy_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 5 << 4, SYN, 0xff, 0xff, 0, 0, 0, 0]);
        let mut pseudo = sum16(&p[12..20], 0) + PROTO_TCP as u32 + (p.len() - 20) as u32;
        pseudo = sum16(&p[20..], pseudo);
        wr16(&mut p, 36, !fold(pseudo));
        assert!(verify(&p));

        let Out::Owned(pkt) = feed(&fams, &mut reasm, &p, 576, &|_| panic!("not UDP")) else {
            panic!("expected the reassembled segment back")
        };
        let q = &pkt[HEADROOM..];
        assert!(verify(q), "checksums valid after reassembly and NAT");
        let h = parse(q).unwrap();
        assert_eq!(h.dst, "172.19.0.1:8000".parse().unwrap());
        assert_eq!(h.src.ip(), "172.19.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(&q[h.l4 + 20..], &p[40..]);
        let fam = fams[0].as_ref().unwrap();
        let (src, dst, _) = fam.nat.lock().unwrap().accept(h.src.port()).unwrap();
        assert_eq!((src, dst), (s, d));
    }

    /// An IPv6 segment from `s` to `d` with `flags` and sequence number 1000.
    fn tcp6(s: SocketAddr, d: SocketAddr, flags: u8) -> Vec<u8> {
        let mut p = Vec::new();
        build_udp(&mut p, s, d, &[0u8; 12]);
        p[6] = PROTO_TCP;
        p[40 + 4..40 + 20].copy_from_slice(&[0, 0, 0x03, 0xe8, 0, 0, 0, 0, 5 << 4, flags, 0xff, 0xff, 0, 0, 0, 0]);
        p
    }

    fn run(fams: &[Option<Arc<Family>>; 2], p: &[u8], on_udp: &impl Fn(UdpIn), user: bool) -> Out {
        let mut buf = vec![0u8; HEADROOM];
        buf.extend_from_slice(p);
        process(
            fams,
            &mut Reassembler::new(HEADROOM),
            &mut buf,
            p.len(),
            usize::MAX,
            on_udp,
            user,
        )
    }

    /// A UDP packet from `s` to `d` with `size` bytes of payload, DF set
    /// (as `build_udp` makes it) or cleared.
    fn udp(s: SocketAddr, d: SocketAddr, size: usize, df: bool) -> Vec<u8> {
        let mut p = Vec::new();
        build_udp(&mut p, s, d, &vec![9u8; size]);
        if s.is_ipv4() && !df {
            p[6] &= !0x40;
            wr16(&mut p, 10, 0);
            let ck = !fold(sum16(&p[..20], 0));
            wr16(&mut p, 10, ck);
        }
        assert!(verify(&p));
        p
    }

    fn capped(fams: &[Option<Arc<Family>>; 2], p: &[u8], udp_mtu: usize) -> (Out, usize) {
        let got = std::cell::Cell::new(0);
        let mut buf = vec![0u8; HEADROOM];
        buf.extend_from_slice(p);
        let out = process(
            fams,
            &mut Reassembler::new(HEADROOM),
            &mut buf,
            p.len(),
            udp_mtu,
            &|u: UdpIn| got.set(u.payload.len()),
            false,
        );
        (out, got.get())
    }

    #[test]
    fn udp_over_the_cap_is_dropped_only_when_it_may_not_fragment() {
        let mut fams = fams();
        fams[1] = Some(Arc::new(Family {
            addr: "fdfe:dcba:9876::1".parse().unwrap(),
            next: "fdfe:dcba:9876::2".parse().unwrap(),
            port: 8000,
            nat: Arc::new(Mutex::new(Nat::default())),
        }));
        let (s4, d4) = ("172.19.0.1:4500".parse().unwrap(), "52.1.2.3:443".parse().unwrap());
        let (s6, d6) = (
            "[fdfe:dcba:9876::1]:4500".parse().unwrap(),
            "[2606:4700::1111]:443".parse().unwrap(),
        );
        // A path MTU probe: DF set, over the cap.
        assert!(matches!(
            capped(&fams, &udp(s4, d4, 1400, true), 1280),
            (Out::TooBig, 0)
        ));
        // At the cap: 1252 bytes of payload is a 1280-byte packet.
        assert!(matches!(
            capped(&fams, &udp(s4, d4, 1252, true), 1280),
            (Out::None, 1252)
        ));
        // DF clear (a nested OpenVPN): relayed whole.
        assert!(matches!(
            capped(&fams, &udp(s4, d4, 1400, false), 1280),
            (Out::None, 1400)
        ));
        // IPv6 is never fragmented on the way, so it counts as DF.
        assert!(matches!(
            capped(&fams, &udp(s6, d6, 1400, true), 1280),
            (Out::TooBig, 0)
        ));
        assert!(matches!(
            capped(&fams, &udp(s6, d6, 1232, true), 1280),
            (Out::None, 1232)
        ));
        // No cap.
        assert!(matches!(
            capped(&fams, &udp(s6, d6, 8000, true), usize::MAX),
            (Out::None, 8000)
        ));
    }

    #[test]
    fn fragmented_udp_passes_the_cap() {
        // The sender fragmented it on purpose, so it has no DF to honour.
        let fams = fams();
        let mut reasm = Reassembler::new(HEADROOM);
        let mut p = Vec::new();
        build_udp(
            &mut p,
            "172.19.0.1:4500".parse().unwrap(),
            "52.1.2.3:443".parse().unwrap(),
            &[3u8; 3000],
        );
        let mut frags = Vec::new();
        assert!(fragment(&p, 1280, 7, HEADROOM, &mut Vec::new(), |f| frags.push(f.to_vec())));
        let got = std::cell::Cell::new(0);
        for mut f in frags {
            let len = f.len() - HEADROOM;
            let on_udp = |u: UdpIn| got.set(u.payload.len());
            assert!(matches!(
                process(&fams, &mut reasm, &mut f, len, 1280, &on_udp, false),
                Out::None
            ));
        }
        assert_eq!(got.get(), 3000);
    }

    #[test]
    fn ipv6_without_a_v6_address_is_refused() {
        let fams = fams();
        let (s, d): (SocketAddr, SocketAddr) = (
            "[fd00::1]:51000".parse().unwrap(),
            "[2606:4700::1111]:443".parse().unwrap(),
        );
        for user in [false, true] {
            let Out::Owned(pkt) = run(&fams, &tcp6(s, d, SYN), &|_| panic!("not UDP"), user) else {
                panic!("expected a reset")
            };
            let q = &pkt[HEADROOM..];
            assert!(verify(q), "valid checksums");
            let h = parse(q).unwrap();
            assert_eq!((h.src, h.dst), (d, s));
            assert_eq!(packet::tcp_flags(q, &h), RST | ACK);
            assert_eq!(
                &q[h.l4 + 4..h.l4 + 12],
                &[0, 0, 0, 0, 0, 0, 0x03, 0xe9],
                "seq 0, acks the SYN"
            );
        }
        let Out::Owned(pkt) = run(&fams, &tcp6(s, d, ACK), &|_| panic!("not UDP"), false) else {
            panic!("expected a reset")
        };
        let q = &pkt[HEADROOM..];
        let h = parse(q).unwrap();
        assert_eq!(packet::tcp_flags(q, &h), RST);
        assert!(
            matches!(run(&fams, &tcp6(s, d, RST), &|_| panic!("not UDP"), false), Out::None),
            "never answer a reset"
        );

        let mut u = Vec::new();
        build_udp(&mut u, s, d, b"quic");
        let Out::Owned(pkt) = run(&fams, &u, &|_| panic!("not delivered"), false) else {
            panic!("expected ICMPv6 unreachable")
        };
        let q = &pkt[HEADROOM..];
        assert_eq!((q[6], q[40], q[41]), (packet::PROTO_ICMPV6, 1, 4));
        assert_eq!(&q[8..24], &"2606:4700::1111".parse::<Ipv6Addr>().unwrap().octets());

        let link_local = tcp6(s, "[fe80::1]:443".parse().unwrap(), SYN);
        assert!(matches!(run(&fams, &link_local, &|_| {}, false), Out::None));
    }
}
