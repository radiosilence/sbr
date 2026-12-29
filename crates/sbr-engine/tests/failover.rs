//! Failover under post-handshake blocking: a local "censor" in front of a
//! real outbound freezes, resets or black-holes flows after their handshake,
//! the way TSPU, Iran and the GFW do, and `urltest` must notice and move.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{bulk_echo, echo, port, socks_connect, start};
use sbr_engine::Instance;
use sbr_engine::fetch::{HttpClient, Target, Url};
use sbr_engine::health::{Degraded, PROOF_BYTES, STALL, Verdict};
use sbr_engine::outbound::GroupEnv;
use sbr_engine::outbound::group::test_outbounds;
use sbr_engine::sbr_core::Destination;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PASS: u8 = 0;
const FREEZE: u8 = 1;
const RESET: u8 = 2;
const BLACKHOLE: u8 = 3;
/// Reset every new flow before the proxy handshake: the member cannot connect.
const REFUSE: u8 = 4;
/// Downstream bytes per flow before the censor freezes it (TSPU: ~16–20 KB).
const FREEZE_AT: usize = 16 * 1024;

/// A TCP middlebox. Its mode applies to flows opened after it is set.
struct Censor {
    port: u16,
    mode: Arc<AtomicU8>,
    /// Flows opened through it so far.
    flows: Arc<AtomicUsize>,
}

impl Censor {
    fn set(&self, mode: u8) {
        self.mode.store(mode, Ordering::SeqCst);
    }
}

async fn censor(upstream: u16) -> Censor {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let mode = Arc::new(AtomicU8::new(PASS));
    let flows = Arc::new(AtomicUsize::new(0));
    let (m, f) = (mode.clone(), flows.clone());
    tokio::spawn(async move {
        loop {
            let (c, _) = l.accept().await.unwrap();
            f.fetch_add(1, Ordering::SeqCst);
            let mode = m.load(Ordering::SeqCst);
            if mode == REFUSE {
                #[allow(deprecated)] // Linger 0 is the point: drop sends RST.
                let _ = c.set_linger(Some(Duration::ZERO));
                continue;
            }
            tokio::spawn(async move {
                let Ok(s) = TcpStream::connect(("127.0.0.1", upstream)).await else {
                    return;
                };
                let _ = flow(c, s, mode).await;
            });
        }
    });
    Censor { port, mode, flows }
}

async fn flow(mut c: TcpStream, mut s: TcpStream, mode: u8) -> std::io::Result<()> {
    let mut buf = vec![0u8; 16 * 1024];
    match mode {
        PASS => {
            tokio::io::copy_bidirectional(&mut c, &mut s).await?;
        }
        FREEZE => {
            // Forward until FREEZE_AT bytes went downstream, then drop
            // everything both ways without closing anything.
            let (mut cr, mut cw) = c.into_split();
            let (mut sr, mut sw) = s.into_split();
            let frozen = Arc::new(AtomicU8::new(0));
            let f = frozen.clone();
            let up = tokio::spawn(async move {
                let mut b = vec![0u8; 16 * 1024];
                while let Ok(n) = cr.read(&mut b).await {
                    if n == 0 {
                        break;
                    }
                    if f.load(Ordering::SeqCst) == 0 && sw.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                }
                std::future::pending::<()>().await;
                drop(sw);
            });
            let mut down = 0;
            while let Ok(n) = sr.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if down < FREEZE_AT {
                    let k = n.min(FREEZE_AT - down);
                    cw.write_all(&buf[..k]).await?;
                    down += k;
                    if down == FREEZE_AT {
                        frozen.store(1, Ordering::SeqCst);
                    }
                }
            }
            std::future::pending::<()>().await;
            drop((cw, up));
        }
        _ => {
            // Let the proxy handshake through (the CONNECT and its reply).
            let n = c.read(&mut buf).await?;
            s.write_all(&buf[..n]).await?;
            let n = s.read(&mut buf).await?;
            c.write_all(&buf[..n]).await?;
            loop {
                let n = c.read(&mut buf).await?;
                if n == 0 {
                    return Ok(());
                }
                if mode == RESET {
                    #[allow(deprecated)] // Linger 0 is the point: drop sends RST.
                    c.set_linger(Some(Duration::ZERO))?;
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

/// An HTTP CONNECT proxy that waits `delay` before connecting.
async fn connect_proxy(delay: Duration) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if s.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(b[0]);
                }
                let line = String::from_utf8_lossy(&head);
                let target = line.split(' ').nth(1).unwrap().to_owned();
                tokio::time::sleep(delay).await;
                let Ok(mut up) = TcpStream::connect(target).await else {
                    return;
                };
                if s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
            });
        }
    });
    port
}

/// Keep-alive HTTP server: `/big` is 256 KiB (the data probe's target).
async fn web() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let body = vec![b'x'; 256 * 1024];
                let mut pending = Vec::new();
                let mut b = [0u8; 4096];
                loop {
                    let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") else {
                        match s.read(&mut b).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => pending.extend_from_slice(&b[..n]),
                        }
                        continue;
                    };
                    let head: Vec<u8> = pending.drain(..end + 4).collect();
                    let r = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                    let mut out = r.into_bytes();
                    if !head.starts_with(b"HEAD") {
                        out.extend_from_slice(&body);
                    }
                    if s.write_all(&out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// Sends sixteen 16 KiB TLS application-data records once poked.
async fn tls_records() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut b = [0u8; 1];
                if s.read(&mut b).await.unwrap_or(0) == 0 {
                    return;
                }
                for _ in 0..16 {
                    let mut rec = vec![0x17, 3, 3, 0x40, 0];
                    rec.resize(5 + 16384, 0xaa);
                    if s.write_all(&rec).await.is_err() {
                        return;
                    }
                }
                while s.read(&mut b).await.unwrap_or(0) > 0 {}
            });
        }
    });
    addr
}

/// `a`: 32 KiB now. `b`: 1 MiB now. `w`: 100 bytes after 10 s (a long poll).
async fn bursty() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut b = [0u8; 1];
                while s.read(&mut b).await.unwrap_or(0) > 0 {
                    let n = match b[0] {
                        b'a' => 32 * 1024,
                        b'b' => 1 << 20,
                        _ => {
                            tokio::time::sleep(Duration::from_secs(10)).await;
                            100
                        }
                    };
                    if s.write_all(&vec![7u8; n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// The member a group routes through now.
fn now(i: &Instance, group: &str) -> String {
    let g = i.engine.outbound(group).unwrap();
    g.as_group().unwrap().selected().tag().to_owned()
}

async fn until<F: AsyncFn() -> bool>(limit: Duration, f: F) -> Option<Duration> {
    let start = Instant::now();
    while start.elapsed() < limit {
        if f().await {
            return Some(start.elapsed());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    None
}

/// Group `auto` over `a` (behind a censor, fast) and `b` (slower), probing a
/// local URL; waits until `a` is selected.
async fn setup() -> (Instance, Censor) {
    let web = web().await;
    let a = censor(connect_proxy(Duration::ZERO).await).await;
    let b = connect_proxy(Duration::from_millis(150)).await;
    let cfg = format!(
        r#"{{"log":{{"level":"warn"}},
        "inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
        "outbounds":[
            {{"type":"urltest","tag":"auto","outbounds":["a","b"],"url":"http://127.0.0.1:{web}/big","interval":"10m"}},
            {{"type":"http","tag":"a","server":"127.0.0.1","server_port":{}}},
            {{"type":"http","tag":"b","server":"127.0.0.1","server_port":{b}}}]}}"#,
        a.port
    );
    let i = start(&cfg).await;
    let ready = until(Duration::from_secs(10), async || {
        now(&i, "auto") == "a" && i.engine.groups().history("b").is_some()
    })
    .await;
    assert!(ready.is_some(), "a selected at start");
    // Let the start-up data probes finish.
    tokio::time::sleep(Duration::from_millis(500)).await;
    (i, a)
}

/// Waits up to `limit` for `a` to be marked degraded.
async fn degraded(i: &Instance, limit: Duration) -> (Option<Duration>, Option<Degraded>) {
    let t = until(limit, async || i.engine.groups().degraded("a").is_some()).await;
    (t, i.engine.groups().degraded("a"))
}

/// Reads until EOF or error; returns the byte count.
async fn drain(mut s: TcpStream) -> usize {
    let mut b = vec![0u8; 64 * 1024];
    let mut n = 0;
    while let Ok(k) = s.read(&mut b).await {
        if k == 0 {
            break;
        }
        n += k;
    }
    n
}

async fn works_through_b(i: &Instance) {
    let target = echo().await;
    let c = socks_connect(port(i, "in"), target).await;
    bulk_echo(c, 1 << 20).await;
    let c = socks_connect(port(i, "in"), target).await;
    let chains: Vec<String> = i
        .engine
        .tracker
        .connections()
        .iter()
        .map(|c| c.chain.first().map(|t| t.to_string()).unwrap_or_default())
        .collect();
    assert!(chains.iter().all(|c| c == "b"), "new connections avoid a: {chains:?}");
    drop(c);
}

#[tokio::test]
async fn failed_connect_is_made_through_the_next_member() {
    let (i, a) = setup().await;
    a.set(REFUSE);
    // The connect through `a` fails; the same connection goes through `b`,
    // and the group moves there.
    let target = echo().await;
    bulk_echo(socks_connect(port(&i, "in"), target).await, 64 * 1024).await;
    assert_eq!(now(&i, "auto"), "b");
    works_through_b(&i).await;
}

#[tokio::test]
async fn freeze_mid_transfer_is_detected_and_switched() {
    let (i, a) = setup().await;
    a.set(FREEZE);
    let records = tls_records().await;
    let mut c = socks_connect(port(&i, "in"), records).await;
    c.write_all(b"g").await.unwrap();
    let reader = tokio::spawn(drain(c));

    // Silence mid-record for STALL asks for a data probe; the probe freezes
    // too and gives up after PROBE_GAP.
    let bound = STALL + sbr_engine::fetch::PROBE_GAP + Duration::from_secs(6);
    let (t, d) = degraded(&i, bound).await;
    assert!(t.is_some(), "freeze not detected within {bound:?}");
    assert!(t.unwrap() >= STALL, "not before the stall threshold");
    let d = d.unwrap();
    assert_eq!(d.reason.as_str(), "frozen", "{d:?}");
    assert!(
        d.until.saturating_duration_since(Instant::now()) > Duration::from_secs(100),
        "{d:?}"
    );
    assert_eq!(now(&i, "auto"), "b");

    // The frozen connection is closed once it has stayed stalled through
    // the grace a WAN stall would need, so the app retries on the new path.
    let got = tokio::time::timeout(sbr_engine::health::FREEZE_GRACE + Duration::from_secs(3), reader)
        .await
        .expect("frozen connection closed")
        .unwrap();
    assert!(got < FREEZE_AT, "{got}");
    works_through_b(&i).await;
    i.shutdown();
}

#[tokio::test]
async fn reset_after_handshake_is_detected_at_once() {
    let (i, a) = setup().await;
    a.set(RESET);
    let target = echo().await;
    let mut c = socks_connect(port(&i, "in"), target).await;
    c.write_all(b"hello").await.unwrap();
    let mut b = [0u8; 5];
    assert!(c.read_exact(&mut b).await.is_err(), "reset reaches the client");
    // One reset asks for a data probe, which is reset as well.
    let (t, d) = degraded(&i, Duration::from_secs(5)).await;
    assert!(t.is_some());
    assert_eq!(d.unwrap().reason.as_str(), "reset");
    assert_eq!(now(&i, "auto"), "b");
    works_through_b(&i).await;
    i.shutdown();
}

#[tokio::test]
async fn blackhole_after_handshake_degrades_on_a_burst() {
    let (i, a) = setup().await;
    a.set(BLACKHOLE);
    let mut readers = Vec::new();
    for _ in 0..3 {
        let mut c = socks_connect(port(&i, "in"), echo().await).await;
        c.write_all(b"anyone?").await.unwrap();
        readers.push(tokio::spawn(drain(c)));
    }
    // The data probe sees nothing at all, which proves nothing; the three
    // unanswered destinations do.
    let bound = STALL + Duration::from_secs(5);
    let (t, d) = degraded(&i, bound).await;
    assert!(t.is_some());
    assert_eq!(d.unwrap().reason.as_str(), "no_response");
    assert_eq!(now(&i, "auto"), "b");
    for r in readers {
        let n = tokio::time::timeout(Duration::from_secs(3), r)
            .await
            .expect("closed")
            .unwrap();
        assert_eq!(n, 0);
    }
    works_through_b(&i).await;
    i.shutdown();
}

#[tokio::test]
async fn healthy_idle_then_burst_and_long_poll_are_not_flagged() {
    let (i, _a) = setup().await;
    let server = bursty().await;
    let mut c = socks_connect(port(&i, "in"), server).await;
    let mut buf = vec![0u8; 1 << 20];
    c.write_all(b"a").await.unwrap();
    c.read_exact(&mut buf[..32 * 1024]).await.unwrap();
    // Idle past the stall threshold with nothing outstanding, then a burst.
    tokio::time::sleep(STALL + Duration::from_secs(2)).await;
    c.write_all(b"b").await.unwrap();
    c.read_exact(&mut buf).await.unwrap();
    // A long poll: the reply comes after more than STALL. It triggers a data
    // probe, which passes.
    c.write_all(b"w").await.unwrap();
    c.read_exact(&mut buf[..100]).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let d = i.engine.groups().degraded("a");
    assert!(d.is_none(), "{d:?}");
    assert_eq!(now(&i, "auto"), "a");
    i.shutdown();
}

/// A TLS server answering pipelined requests with small 404s, like a
/// REALITY fallback site; after `limit` responses it goes silent.
async fn fallback_site(limit: usize) -> u16 {
    let (cert, key) = common::self_signed();
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let certs = CertificateDer::pem_slice_iter(cert.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut t) = acceptor.accept(s).await else { return };
                let mut pending = Vec::new();
                let mut b = [0u8; 4096];
                let mut served = 0;
                loop {
                    let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") else {
                        match t.read(&mut b).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => pending.extend_from_slice(&b[..n]),
                        }
                        continue;
                    };
                    pending.drain(..end + 4);
                    if served == limit {
                        std::future::pending::<()>().await;
                    }
                    served += 1;
                    let r = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 19\r\n\r\n404 page not found\n";
                    // Flushed: tokio-rustls may hold sealed records until then.
                    if t.write_all(r).await.is_err() || t.flush().await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn data_probe_of_own_server_pipelines_past_the_threshold() {
    let i = start(r#"{"log":{"level":"warn"},"outbounds":[{"type":"direct","tag":"direct"}]}"#).await;
    let direct = i.engine.outbound("direct").unwrap().clone();
    let http = HttpClient::new(None);
    let target = |p: u16| Target::Server(Destination::from_host_port("127.0.0.1", p));

    let site = fallback_site(usize::MAX).await;
    assert_eq!(http.data_probe(direct.as_ref(), &target(site)).await, Verdict::Pass);

    // Answers stop after ~10 KB: frozen mid-transfer.
    let site = fallback_site(100).await;
    let t = Instant::now();
    assert_eq!(http.data_probe(direct.as_ref(), &target(site)).await, Verdict::Frozen);
    assert!(t.elapsed() < sbr_engine::fetch::PROBE_GAP + Duration::from_secs(2));

    // Not a TLS server: nothing to conclude.
    let plain = echo().await;
    assert_eq!(
        http.data_probe(direct.as_ref(), &target(plain.port())).await,
        Verdict::Inconclusive
    );
    let closed = common::free_port();
    assert_eq!(
        http.data_probe(direct.as_ref(), &target(closed)).await,
        Verdict::Inconclusive
    );
    const { assert!(PROOF_BYTES > 100 * 120, "the limit above is below the threshold") };
    i.shutdown();
}

/// On a phone, where `proof_ttl` is an hour, a round still measures a member
/// that proved itself lately but pulls no second 64 KiB through it.
#[tokio::test]
async fn a_round_spares_a_proven_member_the_data_probe() {
    let a = censor(connect_proxy(Duration::ZERO).await).await;
    let i = start(&format!(
        r#"{{"log":{{"level":"warn"}},"outbounds":[{{"type":"http","tag":"a","server":"127.0.0.1","server_port":{}}}]}}"#,
        a.port
    ))
    .await;
    let members = [i.engine.outbound("a").unwrap().clone()];
    let url = Url::parse(&format!("http://127.0.0.1:{}/big", web().await)).unwrap();
    let mut env = GroupEnv::default();
    env.proof_ttl = Duration::from_secs(3600);
    let env = Arc::new(env);
    let round = async || {
        let before = a.flows.load(Ordering::SeqCst);
        test_outbounds(&env, &members, Some(&url), Duration::ZERO, true, &|| {}).await;
        a.flows.load(Ordering::SeqCst) - before
    };
    assert_eq!(round().await, 2, "a delay probe and a data probe");
    assert_eq!(round().await, 1, "proven: the delay probe alone");
    a.set(REFUSE);
    assert_eq!(round().await, 1, "down");
    a.set(PASS);
    assert_eq!(round().await, 2, "back, which says nothing about how");
    env.network_changed();
    assert_eq!(round().await, 2, "a new network has proved nothing");
    i.shutdown();
}

/// The host of a `urltest` `url` sees its probes arrive from every member's
/// address, so neither kind may say that sbr sent it.
#[tokio::test]
async fn probes_do_not_name_the_client() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = Url::parse(&format!("http://{}/big", l.local_addr().unwrap())).unwrap();
    let i = start(r#"{"log":{"level":"warn"},"outbounds":[{"type":"direct","tag":"d"}]}"#).await;
    let d = i.engine.outbound("d").unwrap().clone();
    let http = HttpClient::new(None);
    let head = async || {
        let (mut s, _) = l.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(s.read_u8().await.unwrap());
        }
        String::from_utf8(head).unwrap().to_ascii_lowercase()
    };
    let (_, delay) = tokio::join!(http.probe(d.as_ref(), &url), head());
    let target = Target::Url(url.clone());
    let (_, data) = tokio::join!(http.data_probe(d.as_ref(), &target), head());
    assert!(
        delay.starts_with("head /big") && data.starts_with("get /big"),
        "{delay}{data}"
    );
    for head in [delay, data] {
        assert!(!head.contains("user-agent") && !head.contains("sbr"), "{head}");
    }
    i.shutdown();
}

/// Accepts connections and records when each arrived.
async fn accept_log() -> (u16, Arc<std::sync::Mutex<Vec<Instant>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let l2 = log.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            l2.lock().unwrap().push(Instant::now());
            drop(s);
        }
    });
    (port, log)
}

/// Members on one server are probed one after another with a gap, never
/// all at once, while a member on another server is probed alongside them.
#[tokio::test]
async fn probes_of_one_server_are_spaced_out() {
    let (one, one_log) = accept_log().await;
    let (two, two_log) = accept_log().await;
    let member = |tag: &str, host: &str, port: u16| {
        format!(r#"{{"type":"http","tag":"{tag}","server":"{host}","server_port":{port}}}"#)
    };
    let cfg = format!(
        r#"{{"log":{{"level":"warn"}},
        "inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
        "outbounds":[
            {{"type":"urltest","tag":"auto","outbounds":["a","b","c","d","x"],"interval":"10m"}},
            {},{},{},{},{}]}}"#,
        member("a", "127.0.0.1", one),
        member("b", "127.0.0.1", one),
        member("c", "127.0.0.1", one),
        member("d", "127.0.0.1", one),
        // Another host name, so another queue.
        member("x", "localhost", two),
    );
    let i = start(&cfg).await;
    let done = until(Duration::from_secs(10), async || one_log.lock().unwrap().len() >= 4).await;
    assert!(done.is_some(), "every member on the first server probed");
    let times = one_log.lock().unwrap().clone();
    for w in times.windows(2) {
        let gap = w[1] - w[0];
        assert!(gap >= Duration::from_millis(150), "probes {gap:?} apart");
    }
    let x = two_log.lock().unwrap().first().copied().expect("second server probed");
    assert!(x < times[1], "the second server did not wait behind the first's queue");
    i.shutdown();
}

/// A group the old network pushed onto its second member returns to the
/// first after a network change, though the second is within `tolerance`:
/// member order is the preference on each new network.
#[tokio::test]
async fn network_change_reselects_by_member_order() {
    let web = web().await;
    let a = censor(connect_proxy(Duration::ZERO).await).await;
    let b = connect_proxy(Duration::ZERO).await;
    let cfg = format!(
        r#"{{"log":{{"level":"warn"}},
        "inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
        "outbounds":[
            {{"type":"urltest","tag":"auto","outbounds":["a","b"],"url":"http://127.0.0.1:{web}/big","interval":"10m","tolerance":1000}},
            {{"type":"http","tag":"a","server":"127.0.0.1","server_port":{}}},
            {{"type":"http","tag":"b","server":"127.0.0.1","server_port":{b}}}]}}"#,
        a.port
    );
    a.set(REFUSE);
    let i = start(&cfg).await;
    let on_b = until(Duration::from_secs(10), async || now(&i, "auto") == "b").await;
    assert!(on_b.is_some(), "b selected while a refuses");

    a.set(PASS);
    i.engine.network_changed();
    // A use re-probes the group, should the change have found it idle.
    let _c = socks_connect(port(&i, "in"), echo().await).await;
    let on_a = until(Duration::from_secs(10), async || now(&i, "auto") == "a").await;
    assert!(on_a.is_some(), "a selected again after the network change");
    i.shutdown();
}

/// An exit that dials through a group: when a member is demoted, the exit's
/// session stuck on it ends at once instead of holding its connection until
/// the connect deadline. One that works stays.
#[tokio::test]
async fn an_exits_session_leaves_a_demoted_entry() {
    let web = web().await;
    let a = censor(connect_proxy(Duration::ZERO).await).await;
    let b = connect_proxy(Duration::from_millis(150)).await;
    let x = connect_proxy(Duration::ZERO).await;
    let cfg = format!(
        r#"{{"log":{{"level":"warn"}},
        "inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
        "outbounds":[
            {{"type":"http","tag":"x","server":"127.0.0.1","server_port":{x},"detour":"auto"}},
            {{"type":"urltest","tag":"auto","outbounds":["a","b"],"url":"http://127.0.0.1:{web}/big","interval":"10m"}},
            {{"type":"http","tag":"a","server":"127.0.0.1","server_port":{}}},
            {{"type":"http","tag":"b","server":"127.0.0.1","server_port":{b}}}]}}"#,
        a.port
    );
    let i = start(&cfg).await;
    let groups = i.engine.groups();
    let ready = until(Duration::from_secs(10), async || {
        now(&i, "auto") == "a" && groups.history("b").is_some()
    })
    .await;
    assert!(ready.is_some(), "a selected at start");
    tokio::time::sleep(Duration::from_millis(500)).await;

    let (target, inbound) = (echo().await, port(&i, "in"));
    let mut open = socks_connect(inbound, target).await;
    open.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    open.read_exact(&mut buf).await.unwrap();

    // `a` answers, and swallows what `x` sends its server through it.
    a.set(BLACKHOLE);
    let mut stuck = TcpStream::connect(("127.0.0.1", inbound)).await.unwrap();
    stuck
        .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let stuck = tokio::spawn(async move {
        let mut head = [0u8; 12];
        stuck.read_exact(&mut head).await.map(|_| head)
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!stuck.is_finished());

    a.set(FREEZE);
    groups.urltest("auto").unwrap().url_test(true).await;
    assert!(groups.degraded("a").is_some());
    assert_eq!(now(&i, "auto"), "b");
    let head = tokio::time::timeout(Duration::from_secs(2), stuck)
        .await
        .expect("the session stuck on a was closed")
        .unwrap();
    assert!(!matches!(head, Ok(h) if &h[9..] == b"200"), "{head:?}");
    assert!(groups.degraded("x").is_none(), "the exit is not blamed");

    open.write_all(b"ping").await.unwrap();
    open.read_exact(&mut buf).await.unwrap();
    bulk_echo(socks_connect(inbound, target).await, 1 << 20).await;
    i.shutdown();
}

/// What an outbound carried through a group's old member proves nothing
/// about the new one.
#[tokio::test]
async fn a_switch_ends_the_proofs_of_what_dials_through_the_group() {
    let socks = |tag: &str, detour: &str| {
        format!(r#"{{"type":"socks","tag":"{tag}","server":"127.0.0.1","server_port":1{detour}}}"#)
    };
    let via = |tag: &str, detour: &str| socks(tag, &format!(r#","detour":"{detour}""#));
    let select = |tag: &str, members: &str| format!(r#"{{"type":"selector","tag":"{tag}","outbounds":[{members}]}}"#);
    let i = start(&format!(
        r#"{{"log":{{"level":"warn"}},"outbounds":[{}]}}"#,
        [
            socks("a", ""),
            socks("b", ""),
            select("group", r#""a","b""#),
            select("outer", r#""group","b""#),
            select("elsewhere", r#""b","group""#),
            via("direct", "group"),
            via("chained", "direct"),
            via("nested", "outer"),
            via("other", "elsewhere"),
        ]
        .join(",")
    ))
    .await;
    let groups = i.engine.groups();
    let tags = ["a", "b", "direct", "chained", "nested", "other"];
    let proven = || {
        let hour = Duration::from_secs(3600);
        tags.map(|t| groups.health.with(t, |r| r.proven_within(Instant::now(), hour)))
    };
    for t in tags {
        groups.health.with(t, |r| r.prove(Instant::now()));
    }
    let group = i.engine.outbound("group").unwrap().as_group().unwrap();
    assert!(group.select("a"));
    assert_eq!(proven(), [true; 6], "no change");
    assert!(group.select("b"));
    assert_eq!(proven(), [true, true, false, false, false, true]);
    i.shutdown();
}

const SS_KEY: &str = "Ixi/xBrzF3Nnrel2vh8Dsg==";

/// An exit's server, itself sbr.
async fn exit_server() -> Instance {
    start(&format!(
        r#"{{"log":{{"level":"warn"}},
        "inbounds":[{{"type":"shadowsocks","tag":"in","listen":"127.0.0.1","listen_port":0,
            "method":"2022-blake3-aes-128-gcm","password":"{SS_KEY}"}}],
        "outbounds":[{{"type":"direct","tag":"d"}}]}}"#
    ))
    .await
}

/// Exit `x`, on `exit_port`, through the group `auto` over the entries
/// `members`, of which `a` (behind a censor) is selected. `exits`, if not
/// empty, is a group with a `url` over those outbounds; without one a data
/// probe of `x` has nothing to fetch. `y` is an exit that needs no entry.
async fn behind_entries(exit_port: u16, members: &[&str], exits: &[&str]) -> (Instance, Censor) {
    let web = web().await;
    let a = censor(connect_proxy(Duration::ZERO).await).await;
    let b = connect_proxy(Duration::from_millis(150)).await;
    let y = connect_proxy(Duration::from_millis(150)).await;
    let url = format!(r#""url":"http://127.0.0.1:{web}/big","interval":"10m""#);
    let list = |tags: &[&str]| format!(r#"["{}"]"#, tags.join(r#"",""#));
    let first = match exits {
        [] => String::new(),
        exits => format!(
            r#"{{"type":"urltest","tag":"exits","outbounds":{},{url}}},"#,
            list(exits)
        ),
    };
    let i = start(&format!(
        r#"{{"log":{{"level":"warn"}},
        "inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
        "outbounds":[{first}
            {{"type":"shadowsocks","tag":"x","server":"127.0.0.1","server_port":{exit_port},"detour":"auto",
              "method":"2022-blake3-aes-128-gcm","password":"{SS_KEY}"}},
            {{"type":"http","tag":"y","server":"127.0.0.1","server_port":{y}}},
            {{"type":"urltest","tag":"auto","outbounds":{},{url}}},
            {{"type":"http","tag":"a","server":"127.0.0.1","server_port":{}}},
            {{"type":"http","tag":"b","server":"127.0.0.1","server_port":{b}}}]}}"#,
        list(members),
        a.port
    ))
    .await;
    let groups = i.engine.groups();
    let ready = until(Duration::from_secs(10), async || {
        let measured = |tags: &[&str]| tags.iter().all(|t| groups.history(t).is_some());
        now(&i, "auto") == "a" && measured(members) && measured(exits) && (exits.is_empty() || now(&i, "exits") == "x")
    })
    .await;
    assert!(ready.is_some(), "a and x selected at start");
    // Let the start-up data probes finish.
    tokio::time::sleep(Duration::from_millis(700)).await;
    (i, a)
}

/// One connection through `x` that the frozen entry stalls.
async fn stalled(i: &Instance) -> tokio::task::JoinHandle<usize> {
    let mut c = socks_connect(port(i, "in"), tls_records().await).await;
    c.write_all(b"g").await.unwrap();
    tokio::spawn(drain(c))
}

/// An entry that freezes flows is found through one stalled connection of
/// the exit behind it, though the exit has nothing to fetch for a probe of
/// its own, and the exit is not demoted for it.
#[tokio::test]
async fn a_frozen_entry_is_found_through_an_exit_with_no_probe_target() {
    let exit = exit_server().await;
    let (i, a) = behind_entries(port(&exit, "in"), &["a", "b"], &[]).await;
    let groups = i.engine.groups();
    a.set(FREEZE);
    let reader = stalled(&i).await;
    let bound = STALL + sbr_engine::fetch::PROBE_GAP + Duration::from_secs(6);
    let (t, d) = degraded(&i, bound).await;
    assert!(t.is_some(), "not found within {bound:?}");
    assert_eq!(d.unwrap().reason.as_str(), "frozen");
    assert_eq!(now(&i, "auto"), "b");
    bulk_echo(socks_connect(port(&i, "in"), echo().await).await, 1 << 20).await;
    assert!(groups.degraded("x").is_none());
    reader.abort();
    i.shutdown();
    exit.shutdown();
}

/// An exit that can be probed fails its probe through the frozen entry and
/// is demoted for it, as it is without a `detour`. The entry is still found.
#[tokio::test]
async fn a_frozen_entry_is_found_behind_an_exit_demoted_for_it() {
    let exit = exit_server().await;
    let (i, a) = behind_entries(port(&exit, "in"), &["a", "b"], &["x"]).await;
    let groups = i.engine.groups();
    a.set(FREEZE);
    let reader = stalled(&i).await;
    let bound = STALL + sbr_engine::fetch::PROBE_GAP * 2 + Duration::from_secs(6);
    let (t, d) = degraded(&i, bound).await;
    assert!(t.is_some(), "not found within {bound:?}");
    assert_eq!(d.unwrap().reason.as_str(), "frozen");
    assert_eq!(groups.degraded("x").unwrap().reason.as_str(), "frozen");
    assert_eq!(now(&i, "auto"), "b");
    // `x` is all `exits` has, and it works again through `b`.
    bulk_echo(socks_connect(port(&i, "in"), echo().await).await, 1 << 20).await;
    reader.abort();
    i.shutdown();
    exit.shutdown();
}

/// The entry is the only one its group has, so the group cannot leave it.
/// The exit is demoted all the same, and the group over the exits moves on.
#[tokio::test]
async fn an_entry_that_cannot_be_left_does_not_keep_its_exit() {
    let exit = exit_server().await;
    let (i, a) = behind_entries(port(&exit, "in"), &["a"], &["x", "y"]).await;
    let groups = i.engine.groups();
    a.set(FREEZE);
    let reader = stalled(&i).await;
    let bound = STALL + sbr_engine::fetch::PROBE_GAP + Duration::from_secs(6);
    let demoted = until(bound, async || groups.degraded("x").is_some()).await;
    assert!(demoted.is_some(), "the exit is demoted within {bound:?}");
    assert_eq!(now(&i, "exits"), "y");
    bulk_echo(socks_connect(port(&i, "in"), echo().await).await, 1 << 20).await;
    let (t, d) = degraded(&i, sbr_engine::fetch::PROBE_GAP + Duration::from_secs(6)).await;
    assert!(t.is_some(), "the entry is checked as well");
    assert_eq!(d.unwrap().reason.as_str(), "frozen");
    assert_eq!(now(&i, "auto"), "a");
    assert_eq!(now(&i, "exits"), "y");
    reader.abort();
    i.shutdown();
    exit.shutdown();
}

/// An exit that is down is demoted as before. Its healthy entry is checked
/// once for all its failures, and stays selected.
#[tokio::test]
async fn a_dead_exit_costs_its_entry_one_check() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = l.accept().await {
            held.push(s);
        }
    });
    let (i, a) = behind_entries(dead, &["a", "b"], &[]).await;
    let before = a.flows.load(Ordering::SeqCst);
    let mut held = Vec::new();
    for _ in 0..6 {
        let mut c = socks_connect(port(&i, "in"), echo().await).await;
        c.write_all(b"anyone?").await.unwrap();
        held.push(c);
    }
    let groups = i.engine.groups();
    let bound = STALL + Duration::from_secs(6);
    let demoted = until(bound, async || groups.degraded("x").is_some()).await;
    assert!(demoted.is_some(), "the exit is demoted within {bound:?}");
    assert_eq!(groups.degraded("x").unwrap().reason.as_str(), "no_response");
    // Time for more checks than the one, were they not held off.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(groups.degraded("a").is_none());
    assert_eq!(now(&i, "auto"), "a");
    let flows = a.flows.load(Ordering::SeqCst) - before;
    assert_eq!(flows, 6 + 2, "six connections, one delay probe and one data probe");
    i.shutdown();
}
