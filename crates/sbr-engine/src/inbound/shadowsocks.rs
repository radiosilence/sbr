//! Shadowsocks server with one key, over TCP and UDP. A stream to the
//! resume destination is served as a resumable session (`resume`), which
//! is what makes an sbr server an exit for clients that use it.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use sbr_config::ShadowsocksInbound;
use sbr_core::{Destination, Metadata, Network};
use shadowsocks::config::{ServerAddr, ServerConfig, ServerType};
use shadowsocks::context::{Context, SharedContext};
use shadowsocks::crypto::{CipherCategory, CipherKind};
use shadowsocks::relay::tcprelay::ProxyServerStream;
use shadowsocks::relay::udprelay::crypto_io::{decrypt_client_payload, encrypt_server_payload};
use shadowsocks::relay::udprelay::options::UdpSocketControlData;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::Instant;
use tracing::{debug, warn};

use super::HANDSHAKE_TIMEOUT;
use crate::Engine;
use crate::dispatch::InboundStream;
use crate::outbound::shadowsocks::{PacketWindow, WriteFix, from_address, getrandom, parse_method, to_address};
use crate::udp::{UdpPacket, UdpWriteBack};

/// How long a connection that fails the handshake is held, read and
/// ignored: closing at once would tell a prober it hit a Shadowsocks server.
const PROBE_HOLD: Duration = Duration::from_secs(60);
/// UDP clients remembered at once, and how long an idle one is kept.
const MAX_UDP_CLIENTS: usize = 16 * 1024;
const UDP_CLIENT_IDLE: Duration = Duration::from_secs(600);

pub struct Server {
    engine: Arc<Engine>,
    tag: Arc<str>,
    context: SharedContext,
    method: CipherKind,
    key: Box<[u8]>,
}

type ServerStream = WriteFix<ProxyServerStream<TcpStream>>;

impl InboundStream for ServerStream {}

impl Server {
    pub fn new(engine: Arc<Engine>, tag: &str, c: &ShadowsocksInbound) -> Result<Self, String> {
        let method = parse_method(&c.method)?;
        let addr = ServerAddr::SocketAddr(SocketAddr::new(c.listen.listen, c.listen.listen_port));
        let config = ServerConfig::new(addr, c.password.clone(), method).map_err(|e| e.to_string())?;
        Ok(Self {
            engine,
            tag: tag.into(),
            context: Context::new_shared(ServerType::Server),
            method,
            key: config.key().into(),
        })
    }

    pub async fn accept_loop(self: Arc<Self>, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let s = self.clone();
                    tokio::spawn(async move {
                        if let Err(e) = s.handle(stream, peer).await {
                            debug!(inbound = %s.tag, %peer, error = %e, "connection error");
                        }
                    });
                }
                Err(e) => {
                    warn!(inbound = %self.tag, error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    async fn handle(&self, stream: TcpStream, peer: SocketAddr) -> io::Result<()> {
        let Some(_slot) = self.engine.admit() else {
            debug!(inbound = %self.tag, limit = self.engine.max_connections, "connection limit reached");
            return Ok(());
        };
        stream.set_nodelay(true)?;
        let accepted = Instant::now();
        let mut s = ProxyServerStream::from_stream(self.context.clone(), stream, self.method, &self.key);
        let addr = match tokio::time::timeout(HANDSHAKE_TIMEOUT, s.handshake()).await {
            Ok(Ok(a)) => a,
            failed => {
                match failed {
                    Ok(Err(e)) => debug!(inbound = %self.tag, %peer, error = %e, "handshake failed"),
                    _ => debug!(inbound = %self.tag, %peer, "handshake timed out"),
                }
                // Too little data and bad data are held alike, until the
                // same time after accept.
                let mut raw = s.into_inner();
                let mut sink = [0u8; 2048];
                let _ = tokio::time::timeout_at(accepted + PROBE_HOLD, async {
                    while matches!(raw.read(&mut sink).await, Ok(n) if n > 0) {}
                })
                .await;
                return Ok(());
            }
        };
        let meta = Metadata::new(self.tag.clone(), "shadowsocks", Network::Tcp, peer, from_address(addr));
        self.engine.route_proxied(meta, WriteFix::new(s)).await
    }

    pub async fn serve_udp(self: Arc<Self>, sock: UdpSocket) {
        let sock = Arc::new(sock);
        let back = Arc::new(UdpBack {
            sock: sock.clone(),
            context: self.context.clone(),
            method: self.method,
            key: self.key.clone(),
            clients: Mutex::default(),
        });
        let dyn_back: Arc<dyn UdpWriteBack> = back.clone();
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, from) = match sock.recv_from(&mut buf).await {
                Ok(r) => r,
                Err(e) => {
                    // An ICMP error for an earlier reply, or a moment short of
                    // buffers: the socket still works.
                    debug!(inbound = %self.tag, error = %e, "UDP receive failed");
                    if !matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused | io::ErrorKind::Interrupted
                    ) {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    continue;
                }
            };
            let (len, addr, control) =
                match decrypt_client_payload(&self.context, self.method, &self.key, &mut buf[..n], None) {
                    Ok(r) => r,
                    Err(e) => {
                        debug!(inbound = %self.tag, %from, error = %e, "dropping undecryptable datagram");
                        continue;
                    }
                };
            if self.method.category() == CipherCategory::Aead2022 {
                let Some(c) = control else { continue };
                if !back.accept(from, c.client_session_id, c.packet_id) {
                    continue;
                }
            }
            self.engine.handle_udp(
                &self.tag,
                "shadowsocks",
                UdpPacket {
                    source: from,
                    destination: from_address(addr),
                    payload: Bytes::copy_from_slice(&buf[..len]),
                },
                dyn_back.clone(),
            );
        }
    }
}

/// An SS-2022 UDP client session: where it last sent from, the server
/// session answering it, and the replay window over its packet ids.
struct UdpClient {
    addr: SocketAddr,
    server_session: u64,
    next_packet: u64,
    window: PacketWindow,
    seen: Instant,
}

/// Client sessions by ID, as SIP022 keys replay windows, so a datagram
/// from another session cannot reset one.
#[derive(Default)]
struct UdpClients {
    sessions: HashMap<u64, UdpClient>,
    /// The session each address last sent from, which replies to it use.
    by_addr: HashMap<SocketAddr, u64>,
}

struct UdpBack {
    sock: Arc<UdpSocket>,
    context: SharedContext,
    method: CipherKind,
    key: Box<[u8]>,
    clients: Mutex<UdpClients>,
}

impl UdpBack {
    /// Whether a datagram from `from` is fresh: not a replay, and from a
    /// session the table has room for.
    fn accept(&self, from: SocketAddr, session: u64, packet: u64) -> bool {
        let now = Instant::now();
        let mut guard = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        let c = &mut *guard;
        if !c.sessions.contains_key(&session) && c.sessions.len() >= MAX_UDP_CLIENTS {
            c.sessions.retain(|_, s| now.duration_since(s.seen) < UDP_CLIENT_IDLE);
            let live = &c.sessions;
            c.by_addr.retain(|_, id| live.contains_key(id));
            if c.sessions.len() >= MAX_UDP_CLIENTS {
                return false;
            }
        }
        let s = c.sessions.entry(session).or_insert_with(|| new_client(from, now));
        if !s.window.accept(packet) {
            return false;
        }
        s.seen = now;
        let old = std::mem::replace(&mut s.addr, from);
        if old != from && c.by_addr.get(&old) == Some(&session) {
            c.by_addr.remove(&old);
        }
        c.by_addr.insert(from, session);
        true
    }
}

fn new_client(addr: SocketAddr, now: Instant) -> UdpClient {
    let mut id = [0u8; 8];
    getrandom(&mut id);
    UdpClient {
        addr,
        server_session: u64::from_be_bytes(id),
        next_packet: 0,
        window: PacketWindow::default(),
        seen: now,
    }
}

impl UdpWriteBack for UdpBack {
    fn write_back(&self, payload: &[u8], from: &Destination, to: SocketAddr) -> io::Result<()> {
        let mut control = UdpSocketControlData::default();
        if self.method.category() == CipherCategory::Aead2022 {
            let mut guard = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            let clients = &mut *guard;
            let Some(c) = clients.by_addr.get(&to).and_then(|id| clients.sessions.get_mut(id)) else {
                return Err(io::ErrorKind::BrokenPipe.into());
            };
            let session = clients.by_addr[&to];
            control.client_session_id = session;
            control.server_session_id = c.server_session;
            control.packet_id = c.next_packet;
            c.next_packet += 1;
        }
        let mut out = BytesMut::with_capacity(payload.len() + 64);
        encrypt_server_payload(
            &self.context,
            self.method,
            &self.key,
            &to_address(from),
            &control,
            payload,
            &mut out,
        );
        // Non-blocking: if the socket buffer is full the datagram is dropped.
        match self.sock.try_send_to(&out, to) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SS-2022 replay windows are kept per client session, so datagrams
    /// from another session cannot reset one and replay into it.
    #[tokio::test]
    async fn replay_windows_are_per_session() {
        let back = UdpBack {
            sock: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            context: Context::new_shared(ServerType::Server),
            method: parse_method("2022-blake3-aes-128-gcm").unwrap(),
            key: vec![0u8; 16].into(),
            clients: Mutex::default(),
        };
        let from: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        assert!(back.accept(from, 1, 0));
        assert!(back.accept(from, 2, 0));
        assert!(!back.accept(from, 1, 0), "a replay from the earlier session");
        assert!(back.accept(from, 1, 1));
        let c = back.clients.lock().unwrap();
        assert_eq!(c.by_addr[&from], 1, "replies follow the latest session");
        assert_eq!(c.sessions.len(), 2);
    }
}
