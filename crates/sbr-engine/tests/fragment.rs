//! ClientHello fragmentation against a model SNI filter
//! (`common/sni_censor.rs`): the automatic mode against resets and silence,
//! configured fragmentation, and the `route-options` form for connections
//! routed `direct`; and the ClientHello as it leaves the client, segment by
//! segment, for `fragment_split`.

mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::sni_censor::{self, Records};
use common::{echo, port, socks_connect, start};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use sbr_engine::sbr_config::Options;
use sbr_engine::sbr_core::Destination;
use sbr_engine::{Engine, Settings};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const NAME: &str = "blocked.example";

/// Automatic levels are process-wide per network (`network_changed`), so
/// these tests run one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn acceptor() -> tokio_rustls::TlsAcceptor {
    let c = rcgen::generate_simple_self_signed(vec![NAME.into()]).unwrap();
    let certs = CertificateDer::pem_slice_iter(c.cert.pem().as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(c.signing_key.serialize_pem().as_bytes()).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
}

/// An HTTP CONNECT proxy over TLS (the `http` outbound's server).
async fn https_proxy() -> SocketAddr {
    let acceptor = acceptor();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut t) = acceptor.accept(s).await else { return };
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if t.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(b[0]);
                }
                let line = String::from_utf8_lossy(&head);
                let target = line.split_whitespace().nth(1).unwrap().to_owned();
                let Ok(mut up) = TcpStream::connect(target).await else {
                    return;
                };
                t.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut t, &mut up).await;
            });
        }
    });
    addr
}

/// A TLS echo server for `NAME`.
async fn tls_echo() -> SocketAddr {
    let acceptor = acceptor();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(t) = acceptor.accept(s).await else { return };
                let (mut r, mut w) = tokio::io::split(t);
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

fn engine(censor_port: u16, tls: Value) -> Engine {
    let mut t = json!({"enabled": true, "server_name": NAME, "insecure": true, "fragment_fallback_delay": "50ms"});
    t.as_object_mut().unwrap().extend(tls.as_object().unwrap().clone());
    let opts = Options::from_value(json!({"outbounds": [{
        "type": "http", "tag": "out", "server": "127.0.0.1", "server_port": censor_port, "tls": t,
    }]}))
    .unwrap();
    Engine::new(&opts, &Settings::default()).unwrap()
}

async fn echo_through(e: &Engine, target: SocketAddr) -> std::io::Result<()> {
    let mut s = e.outbound("out").unwrap().connect(&Destination::from(target)).await?;
    let msg = vec![7u8; 64 * 1024];
    s.write_all(&msg).await?;
    let mut got = vec![0u8; msg.len()];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut got))
        .await
        .map_err(|_| std::io::Error::other("echo timed out"))??;
    assert!(got == msg);
    Ok(())
}

#[tokio::test]
async fn auto_splits_records_when_the_filter_reads_one_record() {
    let _serial = SERIAL.lock().await;
    let c = sni_censor::start(https_proxy().await, NAME, Records::First).await;
    let e = engine(c.port, json!({}));
    let target = echo().await;
    // The first connection is reset once, retried with split records, and
    // succeeds without the caller seeing the reset.
    echo_through(&e, target).await.unwrap();
    assert_eq!((c.resets(), c.passed()), (1, 1));
    // Later connections start split.
    for _ in 0..3 {
        echo_through(&e, target).await.unwrap();
    }
    assert_eq!((c.resets(), c.passed()), (1, 4));
}

#[tokio::test]
async fn auto_splits_records_when_the_filter_drops_silently() {
    let _serial = SERIAL.lock().await;
    let c = sni_censor::start_silent(https_proxy().await, NAME, Records::First).await;
    let e = engine(c.port, json!({}));
    let target = echo().await;
    // The silent first attempt counts as a cut once SILENT_HELLO passes,
    // well inside the 15 s handshake timeout, and the retry splits records.
    let t = std::time::Instant::now();
    echo_through(&e, target).await.unwrap();
    assert!(t.elapsed() < Duration::from_secs(12), "{:?}", t.elapsed());
    assert_eq!((c.resets(), c.passed()), (1, 1));
    echo_through(&e, target).await.unwrap();
    assert_eq!((c.resets(), c.passed()), (1, 2));
}

#[tokio::test]
async fn auto_splits_segments_when_the_filter_joins_records() {
    let _serial = SERIAL.lock().await;
    let c = sni_censor::start(https_proxy().await, NAME, Records::Joined).await;
    let e = engine(c.port, json!({}));
    let target = echo().await;
    echo_through(&e, target).await.unwrap();
    assert_eq!((c.resets(), c.passed()), (2, 1), "records first, then segments");
    echo_through(&e, target).await.unwrap();
    assert_eq!((c.resets(), c.passed()), (2, 2));
    // A network change starts over.
    e.network_changed();
    echo_through(&e, target).await.unwrap();
    assert_eq!((c.resets(), c.passed()), (4, 3));
}

#[tokio::test]
async fn auto_off_or_configured_fragmentation_never_escalates() {
    let _serial = SERIAL.lock().await;
    let target = echo().await;
    let c = sni_censor::start(https_proxy().await, NAME, Records::First).await;
    let e = engine(c.port, json!({"disable_auto_fragment": true}));
    for _ in 0..2 {
        let err = echo_through(&e, target).await.unwrap_err();
        assert!(!err.to_string().contains("retrying"), "{err}");
    }
    assert_eq!((c.resets(), c.passed()), (2, 0));

    // Explicit record fragmentation is not raised to segments.
    let c = sni_censor::start(https_proxy().await, NAME, Records::Joined).await;
    let e = engine(c.port, json!({"record_fragment": true}));
    assert!(echo_through(&e, target).await.is_err());
    assert_eq!((c.resets(), c.passed()), (1, 0));
    let e = engine(c.port, json!({"fragment": true}));
    echo_through(&e, target).await.unwrap();
    assert_eq!((c.resets(), c.passed()), (1, 1));
}

#[tokio::test]
async fn auto_ignores_servers_that_answer() {
    let _serial = SERIAL.lock().await;
    // A server that answers with garbage is not SNI filtering.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                tokio::time::sleep(Duration::from_millis(200)).await;
            });
        }
    });
    let e = engine(p, json!({}));
    let target = echo().await;
    assert!(echo_through(&e, target).await.is_err());
    assert!(echo_through(&e, target).await.is_err());
}

/// sing-box `route-options` `tls_record_fragment` on a `direct` route: the
/// app's own ClientHello is split.
#[tokio::test]
async fn route_options_fragment_direct_connections() {
    let _serial = SERIAL.lock().await;
    let c = sni_censor::start(tls_echo().await, NAME, Records::First).await;
    let target: SocketAddr = ([127, 0, 0, 1], c.port).into();
    let connector = {
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert))
            .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(cfg))
    };
    let split = json!({"mode": "record", "pieces": "3-4"});
    for (rule, ok) in [
        (None, false),
        (Some(json!({"tls_record_fragment": true})), true),
        (Some(json!({"tls_fragment_split": split})), true),
    ] {
        let rules = match rule {
            Some(mut r) => {
                r["inbound"] = json!(["in"]);
                r["action"] = json!("route-options");
                json!([r])
            }
            None => json!([]),
        };
        let cfg = json!({
            "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 0}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"rules": rules, "final": "direct"},
        });
        let i = start(&cfg.to_string()).await;
        let s = socks_connect(port(&i, "in"), target).await;
        let r = connector.connect(ServerName::try_from(NAME).unwrap(), s).await;
        match r {
            Ok(mut t) => {
                assert!(ok, "handshake passed the filter without fragmentation");
                t.write_all(b"ping").await.unwrap();
                let mut b = [0u8; 4];
                t.read_exact(&mut b).await.unwrap();
                assert_eq!(&b, b"ping");
            }
            Err(e) => assert!(!ok, "fragmented handshake failed: {e}"),
        }
    }
    assert_eq!((c.resets(), c.passed()), (1, 2));
}

/// What clients sent before the server's first byte, per connection, one
/// entry per read. Pieces sent 30 ms or more apart arrive as separate reads.
type Seen = Arc<Mutex<Vec<Vec<Vec<u8>>>>>;

/// Relays to `upstream`, recording into the returned [`Seen`].
async fn capture(upstream: SocketAddr) -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Seen::default();
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let (c, _) = l.accept().await.unwrap();
            c.set_nodelay(true).unwrap();
            let seen = s2.clone();
            let i = {
                let mut s = seen.lock().unwrap();
                s.push(Vec::new());
                s.len() - 1
            };
            tokio::spawn(async move {
                let up = TcpStream::connect(upstream).await.unwrap();
                up.set_nodelay(true).unwrap();
                let (mut cr, mut cw) = c.into_split();
                let (mut ur, mut uw) = up.into_split();
                let answered = Arc::new(AtomicBool::new(false));
                let a = answered.clone();
                let down = tokio::spawn(async move {
                    let mut b = vec![0u8; 16 * 1024];
                    while let Ok(n @ 1..) = ur.read(&mut b).await {
                        a.store(true, Ordering::SeqCst);
                        if cw.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                    }
                });
                let mut b = vec![0u8; 16 * 1024];
                while let Ok(n @ 1..) = cr.read(&mut b).await {
                    if !answered.load(Ordering::SeqCst) {
                        seen.lock().unwrap()[i].push(b[..n].to_vec());
                    }
                    if uw.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = uw.shutdown().await;
                let _ = down.await;
            });
        }
    });
    (port, seen)
}

/// Each connection's reads before the server answered, after a full
/// handshake and echo through the `http` outbound over TLS with `tls`.
async fn wire(tls: Value, conns: usize) -> Vec<Vec<Vec<u8>>> {
    let (port, seen) = capture(https_proxy().await).await;
    let e = engine(port, tls);
    let target = echo().await;
    for _ in 0..conns {
        echo_through(&e, target).await.unwrap();
    }
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), conns);
    seen
}

/// The ClientHello's handshake message and where each record carrying it
/// ends, in offsets into that message. Nothing else was sent.
fn hello(reads: &[Vec<u8>]) -> (Vec<u8>, Vec<usize>) {
    let wire = reads.concat();
    let (mut hs, mut ends) = (Vec::new(), Vec::new());
    let mut d = &wire[..];
    while hs.len() < 4 || hs.len() < 4 + (usize::from(hs[1]) << 16 | usize::from(hs[2]) << 8 | usize::from(hs[3])) {
        assert_eq!(d[0], 22, "not a handshake record");
        let n = u16::from_be_bytes([d[3], d[4]]) as usize;
        hs.extend_from_slice(&d[5..5 + n]);
        ends.push(hs.len());
        d = &d[5 + n..];
    }
    assert!(d.is_empty(), "{} bytes after the ClientHello", d.len());
    assert_eq!(hs[0], 1, "not a ClientHello");
    (hs, ends)
}

/// Whether any of `cuts` (offsets into the handshake message) falls
/// strictly inside the server name.
fn cuts_name(hs: &[u8], cuts: &[usize]) -> bool {
    let at = hs.windows(NAME.len()).position(|w| w == NAME.as_bytes()).unwrap();
    cuts.iter().any(|&c| c > at && c < at + NAME.len())
}

#[tokio::test]
async fn split_pieces_are_records_and_segments() {
    let _serial = SERIAL.lock().await;
    let tls = json!({"fragment_split": {"pieces": "4-6", "delay": "30-40"}});
    for reads in wire(tls, 4).await {
        let (hs, ends) = hello(&reads);
        assert!((4..=6).contains(&ends.len()), "{} records", ends.len());
        assert!(cuts_name(&hs, &ends), "no cut inside the name");
        // Each record goes out as a segment of its own, the delay between
        // them. A read cannot show that exactly: one that runs late, as on
        // a loaded runner, returns every segment that has arrived by then.
        // What does hold is that reads end only where records end, since a
        // segment arrives whole on loopback, and that the pieces arrived
        // apart at all.
        let record_ends: Vec<usize> = ends.iter().enumerate().map(|(k, e)| e + 5 * (k + 1)).collect();
        let mut at = 0;
        for r in &reads {
            at += r.len();
            assert!(record_ends.contains(&at), "a read ended {at} bytes in, inside a record");
        }
        assert!(reads.len() >= 2, "every piece arrived in one read");
    }
}

#[tokio::test]
async fn split_lengths_in_records_only() {
    let _serial = SERIAL.lock().await;
    let tls = json!({"fragment_split": {"mode": "record", "length": "20-40"}});
    for reads in wire(tls, 3).await {
        let (hs, ends) = hello(&reads);
        let mut prev = 0;
        for &e in &ends {
            assert!(e - prev <= 40, "record of {} bytes", e - prev);
            prev = e;
        }
        assert!(ends.len() >= hs.len().div_ceil(40));
        assert!(cuts_name(&hs, &ends), "no cut inside the name");
    }
}

#[tokio::test]
async fn split_segments_only() {
    let _serial = SERIAL.lock().await;
    let tls = json!({"fragment_split": {"mode": "segment", "pieces": 3, "delay": 30}});
    for reads in wire(tls, 3).await {
        assert_eq!(reads.len(), 3);
        let (hs, ends) = hello(&reads);
        assert_eq!(ends, vec![hs.len()], "one record");
        let mut cuts = Vec::new();
        let mut at = 0;
        for r in &reads[..reads.len() - 1] {
            at += r.len();
            cuts.push(at - 5);
        }
        assert!(cuts_name(&hs, &cuts), "no segment boundary inside the name");
    }
}

/// With only sing-box's keys, its shape: two records cut inside the first
/// label, sent as two segments at that cut.
#[tokio::test]
async fn sing_box_keys_keep_their_shape() {
    let _serial = SERIAL.lock().await;
    let tls = json!({"fragment": true, "record_fragment": true});
    for reads in wire(tls, 2).await {
        assert_eq!(reads.len(), 2);
        let (hs, ends) = hello(&reads);
        assert_eq!(ends.len(), 2);
        assert_eq!(reads[0].len(), 5 + ends[0]);
        let at = hs.windows(NAME.len()).position(|w| w == NAME.as_bytes()).unwrap();
        assert!(ends[0] > at && ends[0] < at + "blocked".len());
    }
}

#[derive(Debug)]
struct AnyCert;

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
