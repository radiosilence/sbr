//! SSH client (sing-box `ssh` outbound): one SSH connection per outbound,
//! one `direct-tcpip` channel per stream.
//!
//! russh returns a channel's receive window (`WINDOW`) as its stream is read,
//! so a stream that stops reading stops only itself. What such streams hold
//! together is bounded by `unread`, over all connections of the outbound. At
//! that limit the connection stops, and every channel on it.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::io;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::FutureExt;
use futures_util::future::Shared;
use russh::client::{self, Handle};
use russh::keys::{Algorithm, EcdsaCurve, PrivateKey, PrivateKeyWithHashAlg, PublicKey};
use russh::{
    ChannelId, ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Disconnect, Limits, Preferred, SshId, cipher,
    compression, kex, mac,
};
use sbr_config::SshOutbound;
use sbr_core::{BoxFuture, Destination, Host, Outbound, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use self::unread::{Claim, Unread};
use super::idle::Idle;
use super::{BuildContext, Upstream};

#[cfg(test)]
mod tests;
mod unread;

/// What sbr announces unless `client_version` says otherwise.
const DEFAULT_CLIENT_VERSION: &str = "SSH-2.0-OpenSSH_9.9";
/// TCP connect, key exchange and authentication together.
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
/// After this long without an answer to a channel open, a keepalive asks
/// whether the connection is dead (often a NAT mapping that expired while
/// idle), with as long again to answer.
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
/// A connection with no channels for this long is closed, so a stale one is
/// never reused after a long idle period and idle costs no wakeups.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a refusal by the server (authentication, host key) is returned
/// without dialing again.
const FAILURE_BACKOFF: Duration = Duration::from_secs(30);
/// What the server may send on a channel ahead of its reader, OpenSSH's own
/// default: 160 Mbit/s for one stream at 100 ms. A stream that stops reading
/// is sent no more than this.
const WINDOW: u32 = 2 * 1024 * 1024;
const MAX_PACKET: u32 = 32768;
/// Messages queued per channel before russh stops reading the connection.
/// Consecutive data is one message, and the end of a stream takes two more.
/// russh gives the connection's queue of outgoing messages, of up to
/// `MAX_PACKET` each, the same length.
const CHANNEL_QUEUE: usize = 8;

/// Concurrent channels per outbound. Each costs a task and the buffers of
/// the connection it relays; `unread` bounds what they hold unread.
fn max_channels() -> usize {
    if crate::MOBILE { 128 } else { 1024 }
}

/// OpenSSH 9.9's client proposal, limited to what russh implements, so the
/// key exchange matches the banner as closely as russh allows.
const KEX: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::DH_GEX_SHA256,
    kex::DH_G16_SHA512,
    kex::DH_G18_SHA512,
    kex::DH_G14_SHA256,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];
const CIPHERS: &[cipher::Name] = &[
    cipher::CHACHA20_POLY1305,
    cipher::AES_128_CTR,
    cipher::AES_192_CTR,
    cipher::AES_256_CTR,
    cipher::AES_128_GCM,
    cipher::AES_256_GCM,
];
const MACS: &[mac::Name] = &[
    mac::HMAC_SHA256_ETM,
    mac::HMAC_SHA512_ETM,
    mac::HMAC_SHA1_ETM,
    mac::HMAC_SHA256,
    mac::HMAC_SHA512,
    mac::HMAC_SHA1,
];
const COMPRESSION: &[compression::Name] = &[compression::NONE, compression::ZLIB_LEGACY];
const HOST_KEYS: &[Algorithm] = &[
    Algorithm::Ed25519,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    },
];

/// RSA would bring in the `rsa` crate, whose private-key operations are not
/// constant-time (RUSTSEC-2023-0071).
const RSA_UNSUPPORTED: &str = "RSA keys are not supported; use an ed25519 or ECDSA key";

type DialResult = Result<Arc<Conn>, Arc<io::Error>>;

enum State {
    Down,
    Dialing(u64, Shared<BoxFuture<'static, DialResult>>),
    Up(Arc<Conn>),
    /// The server refused us (authentication, host key): not retried until
    /// `until`, so a wrong credential doesn't trip fail2ban.
    Failed(Instant, Arc<io::Error>),
}

struct Conn {
    /// Tells its channels from other connections' in `unread`.
    id: u64,
    unread: Arc<Unread>,
    handle: Handle<Client>,
    /// Open channels.
    idle: Arc<Idle>,
}

/// Ask the server to close; the session task then ends and drops the socket.
fn close(conn: &Arc<Conn>) {
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let conn = conn.clone();
    rt.spawn(async move {
        let _ = conn.handle.disconnect(Disconnect::ByApplication, "", "").await;
    });
}

/// What a dial needs, apart from the outbound's state, so a dial in flight
/// keeps no reference to the outbound.
struct Dialer {
    upstream: Upstream,
    server: Destination,
    config: Arc<client::Config>,
    user: String,
    key: Option<Arc<PrivateKey>>,
    password: Option<String>,
    pins: Arc<[PublicKey]>,
    unread: Arc<Unread>,
    /// The next connection's `Conn::id`.
    next: AtomicU64,
}

struct Inner {
    dialer: Arc<Dialer>,
    state: Mutex<State>,
    generation: AtomicU64,
    slots: Arc<Semaphore>,
}

pub struct Ssh {
    tag: String,
    inner: Arc<Inner>,
}

impl Ssh {
    pub fn new(tag: String, c: &SshOutbound, upstream: Upstream, ctx: &BuildContext) -> Result<Self, String> {
        Self::with_limit(tag, c, upstream, ctx, unread::LIMIT)
    }

    /// `limit` is the bytes that streams may leave unread.
    fn with_limit(
        tag: String,
        c: &SshOutbound,
        upstream: Upstream,
        ctx: &BuildContext,
        limit: usize,
    ) -> Result<Self, String> {
        let pem = match (&c.private_key, &c.private_key_path) {
            (Some(k), _) => Some(k.clone()),
            (None, Some(p)) => {
                let path = match &ctx.base_dir {
                    Some(base) => base.join(p),
                    None => p.into(),
                };
                Some(std::fs::read_to_string(&path).map_err(|e| format!("private_key_path {}: {e}", path.display()))?)
            }
            (None, None) => None,
        };
        let key = pem
            .map(|pem| russh::keys::decode_secret_key(&pem, c.private_key_passphrase.as_deref()))
            .transpose()
            .map_err(|e| format!("private_key: {e}"))?
            .map(Arc::new);
        if key.as_ref().is_some_and(|k| k.algorithm().is_rsa()) {
            return Err(RSA_UNSUPPORTED.into());
        }
        if key.is_none() && c.password.is_none() {
            return Err("one of password, private_key or private_key_path is required".into());
        }
        let pins = c
            .host_key
            .iter()
            .map(|line| parse_host_key(line))
            .collect::<Result<Vec<_>, _>>()?;
        let host_keys = host_key_algorithms(&c.host_key_algorithms, &pins)?;
        let mut config = client::Config::default();
        config.client_id = SshId::Standard(Cow::Owned(
            c.client_version
                .clone()
                .unwrap_or_else(|| DEFAULT_CLIENT_VERSION.into()),
        ));
        // OpenSSH rekeys on volume only; a time limit would also wake every idle connection.
        config.limits = Limits::new(1 << 30, 1 << 30, Duration::MAX);
        config.window_size = WINDOW;
        config.maximum_packet_size = MAX_PACKET;
        config.channel_buffer_size = CHANNEL_QUEUE;
        config.preferred = Preferred {
            kex: Cow::Borrowed(KEX),
            key: Cow::Owned(host_keys),
            cipher: Cow::Borrowed(CIPHERS),
            mac: Cow::Borrowed(MACS),
            compression: Cow::Borrowed(COMPRESSION),
            ..Preferred::DEFAULT
        };
        config.inactivity_timeout = None;
        config.keepalive_interval = None;
        Ok(Self {
            tag,
            inner: Arc::new(Inner {
                dialer: Arc::new(Dialer {
                    upstream,
                    server: Destination::from_host_port(&c.server.server, c.server.server_port),
                    config: Arc::new(config),
                    user: c.user.clone(),
                    key,
                    password: c.password.clone(),
                    pins: pins.into(),
                    unread: Arc::new(Unread::new(limit)),
                    next: AtomicU64::new(0),
                }),
                state: Mutex::new(State::Down),
                generation: AtomicU64::new(0),
                slots: Arc::new(Semaphore::new(max_channels())),
            }),
        })
    }
}

/// An `authorized_keys` line, options prefix allowed: the key is the token
/// after the first token naming its own algorithm.
fn parse_host_key(line: &str) -> Result<PublicKey, String> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let key = tokens
        .windows(2)
        .find_map(|w| {
            russh::keys::parse_public_key_base64(w[1])
                .ok()
                .filter(|k| k.algorithm().as_str() == w[0])
        })
        .ok_or_else(|| format!("host_key {line:?}: not a public key"))?;
    if key.algorithm().is_rsa() {
        return Err(format!("host_key {line:?}: {RSA_UNSUPPORTED}"));
    }
    Ok(key)
}

/// `host_key_algorithms` when given; otherwise the pinned keys' algorithms
/// (so a server with several host keys presents the pinned one), or the
/// OpenSSH order when nothing is pinned.
fn host_key_algorithms(names: &[String], pins: &[PublicKey]) -> Result<Vec<Algorithm>, String> {
    let pinned = |a: &Algorithm| pins.iter().any(|p| &p.algorithm() == a);
    let algs: Vec<Algorithm> = if !names.is_empty() {
        names
            .iter()
            .map(|n| match n.parse::<Algorithm>() {
                Ok(Algorithm::Rsa { .. }) => Err(format!("host_key_algorithms {n:?}: {RSA_UNSUPPORTED}")),
                r => r.map_err(|e| format!("host_key_algorithms {n:?}: {e}")),
            })
            .collect::<Result<_, _>>()?
    } else if pins.is_empty() {
        HOST_KEYS.to_vec()
    } else {
        HOST_KEYS.iter().filter(|a| pinned(a)).cloned().collect()
    };
    if algs.is_empty() || (!pins.is_empty() && !algs.iter().any(pinned)) {
        return Err("no supported host key algorithm matches the pinned host_key".into());
    }
    Ok(algs)
}

impl Dialer {
    /// `Err(.., true)` when the server refused us (authentication or host
    /// key), as opposed to a network or local failure.
    async fn dial(&self) -> Result<Conn, (io::Error, bool)> {
        let net = |e: io::Error| (e, false);
        let stream = self.upstream.connect(&self.server).await.map_err(net)?;
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let handler = Client {
            pins: self.pins.clone(),
            unread: self.unread.clone(),
            conn: id,
        };
        let mut handle = client::connect_stream(self.config.clone(), stream, handler)
            .await
            .map_err(|e| {
                let refused = matches!(e, russh::Error::UnknownKey);
                (ssh_err(e), refused)
            })?;
        // Key first: a signature gives an impostor nothing, a password gives it the password.
        let mut ok = false;
        if let Some(key) = &self.key {
            let key = PrivateKeyWithHashAlg::new(key.clone(), None);
            ok = handle
                .authenticate_publickey(&self.user, key)
                .await
                .map_err(|e| net(ssh_err(e)))?
                .success();
        }
        if !ok && let Some(pw) = &self.password {
            ok = handle
                .authenticate_password(&self.user, pw)
                .await
                .map_err(|e| net(ssh_err(e)))?
                .success();
        }
        if !ok {
            let _ = handle.disconnect(Disconnect::ByApplication, "", "").await;
            return Err((
                io::Error::new(io::ErrorKind::PermissionDenied, "ssh: authentication failed"),
                true,
            ));
        }
        Ok(Conn {
            id,
            unread: self.unread.clone(),
            handle,
            idle: Arc::default(),
        })
    }
}

fn copy_err(e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), e.to_string())
}

impl Inner {
    /// The live connection, dialing one if there is none. Concurrent callers
    /// share one dial and its outcome.
    async fn conn(self: &Arc<Self>) -> io::Result<Arc<Conn>> {
        // A dial overtaken by a network change hands its waiters on to the
        // next one.
        for _ in 0..2 {
            match self.conn_once().await {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                r => return r,
            }
        }
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "ssh: network changed while dialing",
        ))
    }

    /// The dial runs as its own task, so it finishes, and its timeout
    /// holds, even when every caller waiting on it is cancelled.
    async fn conn_once(self: &Arc<Self>) -> io::Result<Arc<Conn>> {
        let dial = {
            let mut st = self.state.lock().unwrap();
            match &*st {
                State::Up(c) if !c.handle.is_closed() => return Ok(c.clone()),
                State::Dialing(_, f) => f.clone(),
                State::Failed(until, e) if Instant::now() < *until => return Err(copy_err(e)),
                _ => {
                    let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
                    let dialer = self.dialer.clone();
                    let me = Arc::downgrade(self);
                    let task = tokio::spawn(async move {
                        let r = tokio::time::timeout(DIAL_TIMEOUT, dialer.dial())
                            .await
                            .unwrap_or_else(|_| {
                                Err((
                                    io::Error::new(io::ErrorKind::TimedOut, "ssh: handshake timed out"),
                                    false,
                                ))
                            });
                        let refused = matches!(r, Err((_, true)));
                        let r = r.map(Arc::new).map_err(|(e, _)| Arc::new(e));
                        let current = me.upgrade().is_some_and(|me| {
                            let mut st = me.state.lock().unwrap();
                            let current = matches!(&*st, State::Dialing(g, _) if *g == generation);
                            if current {
                                *st = match &r {
                                    Ok(c) => State::Up(c.clone()),
                                    Err(e) if refused => State::Failed(Instant::now() + FAILURE_BACKOFF, e.clone()),
                                    Err(_) => State::Down,
                                };
                            }
                            current
                        });
                        match r {
                            // Superseded (network change) or the outbound is gone.
                            Ok(c) if !current => {
                                close(&c);
                                Err(Arc::new(io::Error::new(
                                    io::ErrorKind::Interrupted,
                                    "ssh: superseded dial",
                                )))
                            }
                            r => r,
                        }
                    });
                    let f = async move { task.await.unwrap_or_else(|e| Err(Arc::new(io::Error::other(e)))) }
                        .boxed()
                        .shared();
                    *st = State::Dialing(generation, f.clone());
                    f
                }
            }
        };
        dial.await.map_err(|e| copy_err(&e))
    }

    /// Stop handing out `conn`, leaving it to its channels: it closes when
    /// the last one ends.
    fn retire(&self, conn: &Arc<Conn>) {
        let mut st = self.state.lock().unwrap();
        if matches!(&*st, State::Up(c) if Arc::ptr_eq(c, conn)) {
            *st = State::Down;
        }
    }

    fn is_current(&self, conn: &Arc<Conn>) -> bool {
        matches!(&*self.state.lock().unwrap(), State::Up(c) if Arc::ptr_eq(c, conn))
    }

    /// The idle close: drop `conn` unless a channel started on it, checked
    /// under the lock `open` checks currency under.
    fn discard_if_idle(&self, conn: &Arc<Conn>) {
        let mut st = self.state.lock().unwrap();
        if conn.idle.users() > 0 {
            return;
        }
        if matches!(&*st, State::Up(c) if Arc::ptr_eq(c, conn)) {
            *st = State::Down;
        }
        drop(st);
        close(conn);
    }

    /// Drop `conn` if it is still the current one.
    fn discard(&self, conn: &Arc<Conn>) {
        let mut st = self.state.lock().unwrap();
        if matches!(&*st, State::Up(c) if Arc::ptr_eq(c, conn)) {
            *st = State::Down;
        }
        drop(st);
        close(conn);
    }

    async fn open(self: &Arc<Self>, dest: &Destination) -> io::Result<Stream> {
        let permit = tokio::time::timeout(OPEN_TIMEOUT, self.slots.clone().acquire_owned())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ssh: too many open channels"))?
            .expect("semaphore never closed");
        let host = match &dest.host {
            Host::Ip(ip) => ip.to_string(),
            Host::Domain(d) => d.to_string(),
        };
        // A connection that stopped answering is replaced once.
        for attempt in 0..2 {
            let conn = self.conn().await?;
            conn.idle.acquire();
            let mut guard = ChannelGuard {
                conn: conn.clone(),
                inner: Arc::downgrade(self),
                _permit: None,
            };
            // The idle close may have taken it between conn() and acquire().
            if !self.is_current(&conn) {
                continue;
            }
            let opened = open_channel(&conn, host.clone(), dest.port).await;
            match opened {
                Ok(Ok(mut stream)) => {
                    guard._permit = Some(permit);
                    stream.guard = Some(guard);
                    return Ok(Box::new(stream));
                }
                // The server refused this destination; the connection is fine.
                Ok(Err(russh::Error::ChannelOpenFailure(reason))) => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("ssh: channel open refused: {reason:?}"),
                    ));
                }
                Ok(Err(e)) if attempt == 1 => return Err(ssh_err(e)),
                // Unanswered keepalive: dead, or stopped by streams that do
                // not read (`unread`). Its channels keep it; new ones go to
                // a fresh one.
                Err(_) if attempt == 1 => {
                    self.retire(&conn);
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "ssh: channel open timed out"));
                }
                Err(_) => self.retire(&conn),
                Ok(Err(_)) => self.discard(&conn),
            }
        }
        unreachable!("the second attempt returns")
    }

    /// Also forgets a refusal: the new network may reach a different server.
    fn network_changed(&self) {
        let old = std::mem::replace(&mut *self.state.lock().unwrap(), State::Down);
        if let State::Up(c) = old {
            close(&c);
        }
    }
}

/// Open a channel. The server answers only once its own connect to the
/// destination finishes, so a slow open is told from a stuck connection by
/// a keepalive: `Err(Elapsed)` only when that goes unanswered too. (A
/// keepalive also "returns" when the session has ended; the open then fails
/// at once.) The open runs as its own task: a channel the server confirms
/// after the caller gave up, or was cancelled, is closed rather than left
/// holding the server's socket to the destination.
async fn open_channel(
    conn: &Arc<Conn>,
    host: String,
    port: u16,
) -> Result<Result<SshStream, russh::Error>, tokio::time::error::Elapsed> {
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let c = conn.clone();
    tokio::spawn(async move {
        let r = c
            .handle
            .channel_open_direct_tcpip(host, port as u32, "127.0.0.1", 0)
            .await
            .map(|ch| {
                let claim = c.unread.claim((c.id, ch.id()));
                SshStream::new(ch, claim)
            });
        let _ = tx.send(r);
    });
    let gone = |_| Err(russh::Error::Disconnect);
    if let Ok(r) = tokio::time::timeout(OPEN_TIMEOUT, &mut rx).await {
        return Ok(r.unwrap_or_else(gone));
    }
    let alive = tokio::time::timeout(OPEN_TIMEOUT, conn.handle.send_ping());
    tokio::select! {
        r = &mut rx => return Ok(r.unwrap_or_else(gone)),
        alive = alive => {
            let _ = alive?;
        }
    }
    Ok(rx.await.unwrap_or_else(gone))
}

/// On reload: an idle connection closes now, a busy one when its last
/// channel ends (`ChannelGuard`), so streams in flight finish.
impl Drop for Inner {
    fn drop(&mut self) {
        if let State::Up(c) = std::mem::replace(self.state.get_mut().unwrap(), State::Down)
            && c.idle.users() == 0
        {
            close(&c);
        }
    }
}

/// Counts a channel against its connection; the last one out starts the
/// idle close.
struct ChannelGuard {
    conn: Arc<Conn>,
    inner: Weak<Inner>,
    _permit: Option<OwnedSemaphorePermit>,
}

impl Drop for ChannelGuard {
    fn drop(&mut self) {
        if !self.conn.idle.release() {
            return;
        }
        // Gone, or retired: nothing will hand this connection out again.
        if !self.inner.upgrade().is_some_and(|i| i.is_current(&self.conn)) {
            close(&self.conn);
            return;
        }
        let conn = Arc::downgrade(&self.conn);
        let inner = self.inner.clone();
        self.conn.idle.arm(IDLE_TIMEOUT, move || {
            let Some(c) = conn.upgrade() else { return };
            match inner.upgrade() {
                Some(inner) => inner.discard_if_idle(&c),
                None => close(&c),
            }
        });
    }
}

/// russh hands over all that a channel has queued, up to a window, in one
/// buffer. Its own `ChannelStream` keeps that until the last byte is read;
/// this one cuts it up, so a slow reader frees memory, and gives it back to
/// `claim`, as it goes.
struct SshStream {
    read: ChannelReadHalf,
    write: Pin<Box<dyn AsyncWrite + Send>>,
    /// Closes the channel when the stream is dropped.
    channel: Option<ChannelWriteHalf<client::Msg>>,
    /// The data taken from the channel, and how much of the first piece has
    /// been read.
    data: VecDeque<Bytes>,
    at: usize,
    eof: bool,
    claim: Claim,
    /// Set once the stream has a caller.
    guard: Option<ChannelGuard>,
}

impl SshStream {
    fn new(channel: russh::Channel<client::Msg>, claim: Claim) -> Self {
        let (read, channel) = channel.split();
        Self {
            read,
            write: Box::pin(channel.make_writer()),
            channel: Some(channel),
            data: VecDeque::new(),
            at: 0,
            eof: false,
            claim,
            guard: None,
        }
    }
}

impl Drop for SshStream {
    fn drop(&mut self) {
        if let Some(channel) = self.channel.take()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(async move {
                let _ = channel.close().await;
            });
        }
    }
}

impl AsyncRead for SshStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        let piece = loop {
            if let Some(piece) = me.data.front() {
                break piece;
            }
            if me.eof {
                return Poll::Ready(Ok(()));
            }
            let msg = ready!(pin!(me.read.wait()).poll(cx));
            match msg {
                Some(ChannelMsg::Data { data }) if data.len() <= MAX_PACKET as usize => me.data.push_back(data),
                Some(ChannelMsg::Data { data }) => {
                    me.data
                        .extend(data.chunks(MAX_PACKET as usize).map(Bytes::copy_from_slice));
                }
                // Not part of a forwarded connection.
                Some(ChannelMsg::ExtendedData { data, .. }) => me.claim.read(data.len()),
                Some(ChannelMsg::Eof) | None => me.eof = true,
                Some(_) => {}
            }
        };
        let len = piece.len();
        let n = (len - me.at).min(buf.remaining());
        buf.put_slice(&piece[me.at..me.at + n]);
        me.at += n;
        if me.at == len {
            me.at = 0;
            me.data.pop_front();
            me.claim.read(len);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SshStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.write.as_mut().poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write.as_mut().poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write.as_mut().poll_shutdown(cx)
    }
}

struct Client {
    pins: Arc<[PublicKey]>,
    unread: Arc<Unread>,
    /// `Conn::id`.
    conn: u64,
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &russh::keys::PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Ok(false);
        };
        Ok(self.pins.is_empty() || self.pins.iter().any(|p| p.key_data() == key.key_data()))
    }

    async fn channel_open_confirmation(
        &mut self,
        id: ChannelId,
        _max_packet_size: u32,
        _window_size: u32,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.unread.confirmed((self.conn, id));
        Ok(())
    }

    /// russh reads nothing more from the connection until this returns.
    async fn data(&mut self, id: ChannelId, data: &[u8], _session: &mut client::Session) -> Result<(), Self::Error> {
        self.unread.received((self.conn, id), data.len()).await;
        Ok(())
    }

    async fn extended_data(
        &mut self,
        id: ChannelId,
        _ext: u32,
        data: &[u8],
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.unread.received((self.conn, id), data.len()).await;
        Ok(())
    }
}

fn ssh_err(e: russh::Error) -> io::Error {
    match e {
        russh::Error::IO(e) => e,
        russh::Error::UnknownKey => io::Error::new(io::ErrorKind::PermissionDenied, "ssh: server host key not pinned"),
        e => io::Error::other(format!("ssh: {e}")),
    }
}

impl Outbound for Ssh {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "ssh"
    }

    fn connect<'a>(&'a self, dest: &'a Destination) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(self.inner.open(dest))
    }

    fn network_changed(&self) {
        self.inner.network_changed();
    }
}
