//! Resumable streams end to end: a client instance whose outbound has
//! `resume`, an sbr server instance with a shadowsocks inbound, and a relay
//! between them standing in for the network path, which the tests cut,
//! freeze and redirect while data moves.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::time::Duration;

use common::{echo, port, socks_connect, start, udp_echo};
use sbr_engine::Instance;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const KEY: &str = "Ixi/xBrzF3Nnrel2vh8Dsg==";
const METHOD: &str = "2022-blake3-aes-128-gcm";

async fn server() -> Instance {
    start(&format!(
        r#"{{"inbounds":[{{"type":"shadowsocks","tag":"ss","listen":"127.0.0.1","listen_port":0,
            "method":"{METHOD}","password":"{KEY}"}}]}}"#
    ))
    .await
}

/// A client with a mixed inbound and a shadowsocks outbound to `server_port`.
async fn client(server_port: u16, resume: bool) -> Instance {
    start(&format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[{{"type":"shadowsocks","tag":"exit","server":"127.0.0.1","server_port":{server_port},
                "method":"{METHOD}","password":"{KEY}","resume":{{"enabled":{resume}}}}}]}}"#
    ))
    .await
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Close every connection through the path.
    Cut,
    /// Stop forwarding on every connection through the path, holding it
    /// open: a path that died without telling anyone.
    Freeze,
}

/// A TCP relay to a server, standing in for the network path.
struct Path {
    port: u16,
    to: Arc<AtomicU16>,
    accepted: Arc<AtomicUsize>,
    ctl: watch::Sender<(u64, Mode)>,
}

impl Path {
    async fn new(to: u16) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let (ctl, rx) = watch::channel((0, Mode::Cut));
        let target = Arc::new(AtomicU16::new(to));
        let accepted = Arc::new(AtomicUsize::new(0));
        let (t, n) = (target.clone(), accepted.clone());
        tokio::spawn(async move {
            loop {
                let (a, _) = l.accept().await.unwrap();
                n.fetch_add(1, Ordering::Relaxed);
                let mut rx = rx.clone();
                let born = rx.borrow().0;
                let to = t.load(Ordering::Relaxed);
                tokio::spawn(async move {
                    let Ok(b) = TcpStream::connect(("127.0.0.1", to)).await else {
                        return;
                    };
                    let (mut ar, mut aw) = a.into_split();
                    let (mut br, mut bw) = b.into_split();
                    let ended = tokio::select! {
                        _ = async { tokio::join!(tokio::io::copy(&mut ar, &mut bw), tokio::io::copy(&mut br, &mut aw)) } => None,
                        m = async {
                            loop {
                                rx.changed().await.ok()?;
                                let (g, m) = *rx.borrow();
                                if g > born {
                                    return Some(m);
                                }
                            }
                        } => m,
                    };
                    if ended == Some(Mode::Freeze) {
                        // Hold the sockets, forward nothing.
                        std::future::pending::<()>().await;
                    }
                });
            }
        });
        Self {
            port,
            to: target,
            accepted,
            ctl,
        }
    }

    fn set(&self, m: Mode) {
        self.ctl.send_modify(|(g, mode)| {
            *g += 1;
            *mode = m;
        });
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::Relaxed)
    }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect()
}

/// Echo `len` bytes through `s`, calling `during` once a third has come back.
async fn echo_through(s: TcpStream, len: usize, during: impl AsyncFnOnce()) {
    let data = pattern(len);
    let (mut r, mut w) = s.into_split();
    let out = data.clone();
    let writer = tokio::spawn(async move {
        for c in out.chunks(32 * 1024) {
            w.write_all(c).await.unwrap();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        w
    });
    let mut got = vec![0u8; len];
    let third = len / 3;
    tokio::time::timeout(Duration::from_secs(60), async {
        r.read_exact(&mut got[..third]).await.unwrap();
        during().await;
        r.read_exact(&mut got[third..]).await.unwrap();
    })
    .await
    .expect("echo timed out");
    let _w = writer.await.unwrap();
    assert!(got == data, "{len} bytes through a resumed stream differ");
}

async fn settles(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..400 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{what} did not settle");
}

#[tokio::test]
async fn resumed_stream_carries_bulk_data() {
    let target = echo().await;
    let srv = server().await;
    let cli = client(port(&srv, "ss"), true).await;
    let s = socks_connect(port(&cli, "in"), target).await;
    echo_through(s, 2_000_000, async || {}).await;
}

#[tokio::test]
async fn stream_survives_cut_connections() {
    let target = echo().await;
    let srv = server().await;
    let path = Path::new(port(&srv, "ss")).await;
    let cli = client(path.port, true).await;
    let s = socks_connect(port(&cli, "in"), target).await;
    echo_through(s, 3_000_000, async || {
        for _ in 0..3 {
            path.set(Mode::Cut);
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    })
    .await;
    assert!(path.accepted() >= 2, "the session reconnected");
}

#[tokio::test]
async fn stream_survives_a_silently_dead_path() {
    let target = echo().await;
    let srv = server().await;
    let path = Path::new(port(&srv, "ss")).await;
    let cli = client(path.port, true).await;
    let s = socks_connect(port(&cli, "in"), target).await;
    echo_through(s, 1_000_000, async || path.set(Mode::Freeze)).await;
    assert!(path.accepted() >= 2, "the session reconnected");
}

#[tokio::test]
async fn network_change_moves_streams_to_a_new_connection() {
    let target = echo().await;
    let srv = server().await;
    let path = Path::new(port(&srv, "ss")).await;
    let cli = client(path.port, true).await;
    let s = socks_connect(port(&cli, "in"), target).await;
    let before = path.accepted();
    echo_through(s, 1_000_000, async || cli.engine.network_changed()).await;
    assert!(path.accepted() > before, "a network change opens a new connection");
}

/// A path that takes connections and drops them before the server can
/// answer gets a few attempts spaced out, not a storm of handshakes, and
/// the stream continues once the path works again.
#[tokio::test]
async fn a_path_dropping_connections_is_retried_with_backoff() {
    let target = echo().await;
    let srv = server().await;
    let path = Path::new(port(&srv, "ss")).await;
    let cli = client(path.port, true).await;
    let s = socks_connect(port(&cli, "in"), target).await;
    let nowhere = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    echo_through(s, 1_000_000, async || {
        path.to.store(nowhere, Ordering::Relaxed);
        let before = path.accepted();
        path.set(Mode::Cut);
        tokio::time::sleep(Duration::from_secs(3)).await;
        let attempts = path.accepted() - before;
        assert!((2..=8).contains(&attempts), "{attempts} attempts in 3 s");
        path.to.store(port(&srv, "ss"), Ordering::Relaxed);
    })
    .await;
}

#[tokio::test]
async fn a_session_the_server_lost_fails_the_stream() {
    let target = echo().await;
    let first = server().await;
    let second = server().await;
    let path = Path::new(port(&first, "ss")).await;
    let cli = client(path.port, true).await;
    let mut s = socks_connect(port(&cli, "in"), target).await;
    s.write_all(b"ping").await.unwrap();
    let mut b = [0u8; 4];
    s.read_exact(&mut b).await.unwrap();
    path.to.store(port(&second, "ss"), Ordering::Relaxed);
    path.set(Mode::Cut);
    let r = tokio::time::timeout(Duration::from_secs(10), async {
        let _ = s.write_all(b"again").await;
        s.read(&mut b).await
    })
    .await
    .expect("the stream ends");
    assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
}

/// An app that aborts its stream while the session has no connection: the
/// client reconnects anyway to reset the session, so the exit lets go of
/// the destination instead of holding it for the grace period.
#[tokio::test]
async fn a_stream_abandoned_while_away_is_reset_on_the_server() {
    let target = echo().await;
    let srv = server().await;
    let path = Path::new(port(&srv, "ss")).await;
    let cli = client(path.port, true).await;
    let mut s = socks_connect(port(&cli, "in"), target).await;
    s.write_all(b"ping").await.unwrap();
    let mut b = [0u8; 4];
    s.read_exact(&mut b).await.unwrap();
    let nowhere = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    path.to.store(nowhere, Ordering::Relaxed);
    path.set(Mode::Cut);
    tokio::time::sleep(Duration::from_millis(500)).await;
    #[allow(deprecated)] // Linger 0 is the point: drop sends RST.
    s.set_linger(Some(Duration::ZERO)).unwrap();
    drop(s);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(srv.engine.resumed_sessions(), 1, "held while the client is away");
    path.to.store(port(&srv, "ss"), Ordering::Relaxed);
    settles("server sessions", || srv.engine.resumed_sessions() == 0).await;
}

/// A server that speaks Shadowsocks but not resume closes the connection;
/// the stream fails at once instead of retrying.
#[tokio::test]
async fn a_server_without_resume_fails_fast() {
    let target = echo().await;
    let reference = reference_ss_server().await;
    let cli = client(reference, true).await;
    let mut s = socks_connect(port(&cli, "in"), target).await;
    let mut b = [0u8; 4];
    let r = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = s.write_all(b"ping").await;
        s.read(&mut b).await
    })
    .await
    .expect("fails within seconds");
    assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
}

/// The `shadowsocks` crate's own server, which resolves the destination
/// itself and so closes a resume connection.
async fn reference_ss_server() -> u16 {
    use shadowsocks::config::{ServerConfig, ServerType};
    use shadowsocks::context::Context;
    use shadowsocks::crypto::CipherKind;
    use shadowsocks::relay::tcprelay::proxy_listener::ProxyListener;

    let cfg = ServerConfig::new(
        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        KEY,
        METHOD.parse::<CipherKind>().unwrap(),
    )
    .unwrap();
    let listener = ProxyListener::bind(Context::new_shared(ServerType::Server), &cfg)
        .await
        .unwrap();
    let p = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let Ok(addr) = s.handshake().await else { return };
                if TcpStream::connect(addr.to_string()).await.is_err() {
                    drop(s);
                }
            });
        }
    });
    p
}

#[tokio::test]
async fn finished_streams_leave_no_sessions() {
    let target = echo().await;
    let srv = server().await;
    let cli = client(port(&srv, "ss"), true).await;
    for _ in 0..8 {
        let mut s = socks_connect(port(&cli, "in"), target).await;
        s.write_all(b"hello").await.unwrap();
        s.shutdown().await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut got))
            .await
            .expect("echo closes")
            .unwrap();
        assert_eq!(got, b"hello");
    }
    settles("server sessions", || srv.engine.resumed_sessions() == 0).await;
}

#[tokio::test]
async fn resume_over_socks() {
    let target = echo().await;
    let srv = start(r#"{"inbounds":[{"type":"socks","tag":"in","listen":"127.0.0.1","listen_port":0}]}"#).await;
    let path = Path::new(port(&srv, "in")).await;
    let cli = start(&format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[{{"type":"socks","tag":"exit","server":"127.0.0.1","server_port":{},
                "resume":{{"enabled":true}}}}]}}"#,
        path.port
    ))
    .await;
    let s = socks_connect(port(&cli, "in"), target).await;
    echo_through(s, 1_000_000, async || path.set(Mode::Cut)).await;
}

/// Without `resume`, the shadowsocks inbound is a plain server: TCP and UDP.
#[tokio::test]
async fn shadowsocks_inbound_serves_tcp_and_udp() {
    let target = echo().await;
    let srv = server().await;
    let cli = client(port(&srv, "ss"), false).await;
    let s = socks_connect(port(&cli, "in"), target).await;
    echo_through(s, 1_000_000, async || {}).await;
    let udp = common::SocksUdp::new(port(&cli, "in")).await;
    udp.echo_check(udp_echo().await, &[1, 512, 1400]).await;
}

/// See `common/soak.rs` for how to run it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "soak: moves 128 MiB"]
async fn soak_resume() {
    let target = echo().await;
    let srv = server().await;
    let cli = client(port(&srv, "ss"), true).await;
    let s = common::soak::socks5(port(&cli, "in"), target).await;
    common::soak::soak_echo("resume", s, common::soak::soak_bytes(), 1).await;
}
