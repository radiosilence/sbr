//! XHTTP interop against a real Xray-core server (`$SBR_XRAY`, else `xray`
//! on PATH; the tests skip without one): every mode over HTTP/1.1 and
//! HTTP/2 with TLS, HTTP/2 over REALITY, HTTP/3, and cleartext HTTP/1.1, with VLESS
//! TCP and UDP through each.

mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sbr_engine::sbr_config::Options;
use sbr_engine::sbr_core::{Destination, Outbound};
use sbr_engine::{Engine, Settings};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const MIB: usize = 1024 * 1024;
const UUID: &str = "6f1c2a8e-0b7d-4c55-9e3a-2d4b8f9a1c70";
const SNI: &str = "xhttp.test";
const REALITY_SNI: &str = "www.example.com";
const SHORT_ID: &str = "a1b2c3d4e5f60718";
const MODES: [&str; 3] = ["packet-up", "stream-up", "stream-one"];

fn find_xray() -> Option<PathBuf> {
    let p = std::env::var_os("SBR_XRAY").map(PathBuf::from).or_else(|| {
        std::env::split_paths(&std::env::var_os("PATH")?)
            .map(|d| d.join("xray"))
            .find(|f| f.is_file())
    });
    match p {
        Some(p) if p.is_file() => Some(p),
        _ => {
            eprintln!("SKIP: no xray binary (set SBR_XRAY or put it on PATH)");
            None
        }
    }
}

fn log_stdio() -> Stdio {
    if std::env::var_os("SBR_UPSTREAM_LOG").is_some() {
        Stdio::inherit()
    } else {
        Stdio::null()
    }
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn x25519(bin: &Path) -> (String, String) {
    let out = Command::new(bin).arg("x25519").output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let field = |pred: &dyn Fn(&str) -> bool| {
        text.lines()
            .find(|l| pred(&l.to_ascii_lowercase()))
            .and_then(|l| l.split_once(':'))
            .map(|(_, v)| v.trim().to_string())
            .unwrap_or_else(|| panic!("unexpected `xray x25519` output"))
    };
    (field(&|l| l.starts_with("private")), field(&|l| l.contains("public")))
}

fn pattern(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Push `size` bytes through an echo in varied write sizes and compare.
async fn roundtrip<S: AsyncRead + AsyncWrite + Send + 'static>(s: S, size: usize) -> Result<(), String> {
    let (mut r, mut w) = tokio::io::split(s);
    let data = Arc::new(pattern(size, size as u64 + 7));
    let d = data.clone();
    let writer = tokio::spawn(async move {
        let sizes = [1usize, 100, 16 * 1024, 64 * 1024, 3000, 15000, 15001, 40000];
        let (mut off, mut i) = (0, 0);
        while off < d.len() {
            let n = sizes[i % sizes.len()].min(d.len() - off);
            w.write_all(&d[off..off + n]).await?;
            off += n;
            i += 1;
        }
        w.flush().await?;
        Ok::<_, std::io::Error>(w)
    });
    let mut got = vec![0u8; size];
    tokio::time::timeout(Duration::from_secs(60), r.read_exact(&mut got))
        .await
        .map_err(|_| "read timed out".to_string())?
        .map_err(|e| format!("read: {e}"))?;
    let _w = writer.await.unwrap().map_err(|e| format!("write: {e}"))?;
    if got != *data {
        let first = got.iter().zip(data.iter()).position(|(a, b)| a != b);
        return Err(format!("data mismatch at {first:?}"));
    }
    Ok(())
}

async fn tcp_roundtrip(out: &Arc<dyn Outbound>, echo: SocketAddr, size: usize) -> Result<(), String> {
    let s = out
        .connect(&Destination::from(echo))
        .await
        .map_err(|e| format!("connect: {e}"))?;
    roundtrip(s, size).await
}

async fn udp_roundtrip(out: &Arc<dyn Outbound>, echo: SocketAddr, sizes: &[usize]) -> Result<(), String> {
    let dest = Destination::from(echo);
    let c = out.connect_udp(&dest).await.map_err(|e| format!("udp connect: {e}"))?;
    let mut buf = vec![0u8; 65536];
    for (i, &size) in sizes.iter().enumerate() {
        let p = pattern(size, i as u64 + 99);
        let mut ok = false;
        for _ in 0..3 {
            c.send_to(&p, &dest)
                .await
                .map_err(|e| format!("udp send ({size} bytes): {e}"))?;
            let Ok(r) = tokio::time::timeout(Duration::from_secs(3), c.recv_from(&mut buf)).await else {
                continue;
            };
            let (n, _) = r.map_err(|e| format!("udp recv: {e}"))?;
            if buf[..n] != p[..] {
                return Err(format!("udp packet {i} mismatch ({n} vs {size} bytes)"));
            }
            ok = true;
            break;
        }
        if !ok {
            return Err(format!("udp packet {i} ({size} bytes) never echoed"));
        }
    }
    Ok(())
}

struct Xray {
    _proc: Proc,
    _dir: PathBuf,
    /// Inbound ports by name: `tls`, `reality`, `plain`, `custom`, `h3`.
    ports: Vec<(&'static str, u16)>,
    public_key: String,
    cert_pem: String,
}

impl Xray {
    fn port(&self, name: &str) -> u16 {
        self.ports.iter().find(|(n, _)| *n == name).unwrap().1
    }
}

/// Server options of the `custom` inbound: everything moved off its default.
fn custom_server_settings() -> Value {
    json!({
        "path": "/c",
        "sessionIDPlacement": "header",
        "seqPlacement": "query",
        "seqKey": "n",
        "xPaddingObfsMode": true,
        "xPaddingPlacement": "cookie",
        "xPaddingKey": "pad",
        "xPaddingMethod": "tokenish",
        "xPaddingBytes": "200-400",
        "serverMaxHeaderBytes": 65536,
    })
}

/// The REALITY `dest`: a site with a certificate for the borrowed name and
/// a browser's ALPN, which the REALITY server mirrors.
async fn reality_dest() -> SocketAddr {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let ck = rcgen::generate_simple_self_signed(vec![REALITY_SNI.into()]).unwrap();
    let certs = CertificateDer::pem_slice_iter(ck.cert.pem().as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(ck.signing_key.serialize_pem().as_bytes()).unwrap();
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut t) = acceptor.accept(s).await {
                    let mut b = [0u8; 4096];
                    while matches!(t.read(&mut b).await, Ok(n) if n > 0) {}
                }
            });
        }
    });
    a
}

async fn start_xray(bin: &Path) -> Xray {
    let (private_key, public_key) = x25519(bin);
    let cert = rcgen::generate_simple_self_signed(vec![SNI.into()]).unwrap();
    let (cert_pem, key_pem) = (cert.cert.pem(), cert.signing_key.serialize_pem());
    let dir = std::env::temp_dir().join(format!("sbr-xhttp-{}-{}", std::process::id(), common::free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();
    let dest = reality_dest().await;

    for _ in 0..3 {
        let ports = vec![
            ("tls", common::free_port()),
            ("reality", common::free_port()),
            ("plain", common::free_port()),
            ("custom", common::free_port()),
            ("h3", common::free_udp_port()),
        ];
        let tls_settings = json!({
            "alpn": ["h2", "http/1.1"],
            "certificates": [{"certificateFile": cert_path, "keyFile": key_path}],
        });
        let inbound = |port: u16, stream: Value| {
            json!({
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                "streamSettings": stream,
            })
        };
        let config = json!({
            "log": {"loglevel": if std::env::var_os("SBR_UPSTREAM_LOG").is_some() { "debug" } else { "warning" }},
            "inbounds": [
                inbound(ports[0].1, json!({
                    "network": "xhttp", "xhttpSettings": {"path": "/xh"},
                    "security": "tls", "tlsSettings": tls_settings,
                })),
                inbound(ports[1].1, json!({
                    "network": "xhttp", "xhttpSettings": {"path": "/xh"},
                    "security": "reality",
                    "realitySettings": {
                        "dest": dest.to_string(),
                        "serverNames": [REALITY_SNI],
                        "privateKey": private_key,
                        "shortIds": [SHORT_ID],
                    },
                })),
                inbound(ports[2].1, json!({"network": "xhttp", "xhttpSettings": {"path": "/xh"}})),
                inbound(ports[3].1, json!({
                    "network": "xhttp", "xhttpSettings": custom_server_settings(),
                    "security": "tls", "tlsSettings": tls_settings,
                })),
                inbound(ports[4].1, json!({
                    "network": "xhttp", "xhttpSettings": {"path": "/xh"},
                    "security": "tls",
                    "tlsSettings": {
                        "alpn": ["h3"],
                        "certificates": [{"certificateFile": cert_path, "keyFile": key_path}],
                    },
                })),
            ],
            "outbounds": [
                {"protocol": "freedom", "tag": "direct",
                 "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}},
            ],
        });
        let path = dir.join("xray.json");
        std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        let child = Command::new(bin)
            .arg("run")
            .arg("-c")
            .arg(&path)
            .stdout(log_stdio())
            .stderr(log_stdio())
            .spawn()
            .unwrap();
        let mut p = Proc(child);
        let mut up = false;
        for _ in 0..200 {
            if p.0.try_wait().ok().flatten().is_some() {
                break;
            }
            let mut all = true;
            // The HTTP/3 inbound listens on UDP only.
            for (_, port) in ports.iter().filter(|(n, _)| *n != "h3") {
                all &= TcpStream::connect(("127.0.0.1", *port)).await.is_ok();
            }
            if all {
                up = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if up && p.0.try_wait().ok().flatten().is_none() {
            return Xray {
                _proc: p,
                _dir: dir,
                ports,
                public_key,
                cert_pem,
            };
        }
    }
    panic!("xray failed to start");
}

#[derive(Clone, Copy)]
enum Sec {
    TlsH2,
    TlsH1,
    Reality,
    Plain,
    TlsH3,
}

impl Sec {
    fn name(self) -> &'static str {
        match self {
            Sec::TlsH2 => "tls-h2",
            Sec::TlsH1 => "tls-h1",
            Sec::Reality => "reality-h2",
            Sec::Plain => "plain-h1",
            Sec::TlsH3 => "tls-h3",
        }
    }
}

fn tls_json(x: &Xray, sec: Sec) -> Option<Value> {
    match sec {
        Sec::TlsH2 => Some(json!({"enabled": true, "server_name": SNI, "certificate": x.cert_pem})),
        Sec::TlsH1 => Some(json!({
            "enabled": true, "server_name": SNI, "certificate": x.cert_pem, "alpn": ["http/1.1"],
        })),
        Sec::Reality => Some(json!({
            "enabled": true,
            "server_name": REALITY_SNI,
            "utls": {"enabled": true, "fingerprint": "chrome"},
            "reality": {"enabled": true, "public_key": x.public_key, "short_id": SHORT_ID},
        })),
        Sec::TlsH3 => Some(json!({
            "enabled": true, "server_name": SNI, "certificate": x.cert_pem, "alpn": ["h3"],
        })),
        Sec::Plain => None,
    }
}

fn outbound(x: &Xray, tag: &str, sec: Sec, inbound: &str, transport: Value) -> Value {
    let mut o = json!({
        "type": "vless",
        "tag": tag,
        "server": "127.0.0.1",
        "server_port": x.port(inbound),
        "uuid": UUID,
        "transport": transport,
    });
    if let Some(t) = tls_json(x, sec) {
        o["tls"] = t;
    }
    o
}

fn engine(outbounds: Vec<Value>) -> Engine {
    let opts = Options::from_value(json!({ "outbounds": outbounds })).unwrap();
    Engine::new(&opts, &Settings::default()).unwrap()
}

const UDP_SIZES: [usize; 6] = [1, 64, 512, 1200, 1400, 8000];

async fn exercise(out: &Arc<dyn Outbound>, techo: SocketAddr, uecho: SocketAddr, size: usize) -> Result<(), String> {
    tcp_roundtrip(out, techo, size).await?;
    // Several connections at once share XMUX slots.
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let out = out.clone();
        set.spawn(async move { tcp_roundtrip(&out, techo, 64 * 1024).await });
    }
    while let Some(r) = set.join_next().await {
        r.unwrap().map_err(|e| format!("parallel: {e}"))?;
    }
    udp_roundtrip(out, uecho, &UDP_SIZES)
        .await
        .map_err(|e| format!("xudp: {e}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xray_xhttp_modes() {
    let Some(bin) = find_xray() else { return };
    let x = start_xray(&bin).await;
    let (techo, uecho) = (common::echo().await, common::udp_echo().await);

    let mut cases = Vec::new();
    for sec in [Sec::TlsH2, Sec::TlsH1, Sec::Reality, Sec::Plain, Sec::TlsH3] {
        let inbound = match sec {
            Sec::Reality => "reality",
            Sec::TlsH3 => "h3",
            Sec::Plain => "plain",
            _ => "tls",
        };
        for mode in MODES.iter().copied().chain(["auto"]) {
            let tag = format!("{}-{mode}", sec.name());
            cases.push((
                tag.clone(),
                outbound(
                    &x,
                    &tag,
                    sec,
                    inbound,
                    json!({"type": "xhttp", "path": "/xh", "mode": mode}),
                ),
            ));
        }
    }
    let engine = engine(cases.iter().map(|(_, o)| o.clone()).collect());

    let mut failures = Vec::new();
    for (tag, _) in &cases {
        let out = engine.outbound(tag).unwrap().clone();
        let t = Instant::now();
        match exercise(&out, techo, uecho, MIB).await {
            Ok(()) => eprintln!("ok   {tag} ({:?})", t.elapsed()),
            Err(e) => {
                eprintln!("FAIL {tag}: {e}");
                failures.push(format!("{tag}: {e}"));
            }
        }
    }
    assert!(failures.is_empty(), "failures:\n{}", failures.join("\n"));
}

/// Non-default placements, padding and data in headers or cookies; plain
/// VLESS UDP; `extra`; and a separate download endpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xray_xhttp_options() {
    let Some(bin) = find_xray() else { return };
    let x = start_xray(&bin).await;
    let (techo, uecho) = (common::echo().await, common::udp_echo().await);

    let mut custom = custom_server_settings();
    custom["type"] = json!("xhttp");
    let mut cases: Vec<(String, Value, usize)> = Vec::new();
    for mode in MODES {
        let mut t = custom.clone();
        t["mode"] = json!(mode);
        let tag = format!("custom-{mode}");
        cases.push((tag.clone(), outbound(&x, &tag, Sec::TlsH2, "custom", t), MIB));
    }
    for placement in ["header", "cookie"] {
        let mut t = custom.clone();
        t["mode"] = json!("packet-up");
        t["uplinkDataPlacement"] = json!(placement);
        t["scMaxEachPostBytes"] = json!(6000);
        t["scMinPostsIntervalMs"] = json!(5);
        // The server's `auto` placement reads `X-Data`; a client with cookie
        // placement defaults to `x_data`, as in Xray, so the key is set.
        t["uplinkDataKey"] = json!("X-Data");
        let tag = format!("data-in-{placement}");
        cases.push((tag.clone(), outbound(&x, &tag, Sec::TlsH2, "custom", t), 128 * 1024));
    }
    // Xray share links carry everything but host, path and mode in `extra`.
    let mut extra = custom_server_settings();
    extra.as_object_mut().unwrap().remove("path");
    cases.push((
        "extra".into(),
        outbound(
            &x,
            "extra",
            Sec::TlsH2,
            "custom",
            json!({"type": "xhttp", "path": "/c", "mode": "packet-up", "extra": extra}),
        ),
        MIB,
    ));
    // Upload over HTTP/1.1, download over HTTP/2, same server.
    for mode in ["packet-up", "stream-up"] {
        let tag = format!("download-settings-{mode}");
        let o = outbound(
            &x,
            &tag,
            Sec::TlsH1,
            "tls",
            json!({
                "type": "xhttp", "path": "/xh", "mode": mode,
                "downloadSettings": {
                    "server": "127.0.0.1",
                    "server_port": x.port("tls"),
                    "tls": tls_json(&x, Sec::TlsH2),
                    "transport": {"type": "xhttp", "path": "/xh"},
                },
            }),
        );
        cases.push((tag, o, MIB));
    }
    let mut plain_udp = outbound(
        &x,
        "plain-udp",
        Sec::Reality,
        "reality",
        json!({"type": "xhttp", "path": "/xh"}),
    );
    plain_udp["packet_encoding"] = json!("");
    let mut outbounds: Vec<Value> = cases.iter().map(|(_, o, _)| o.clone()).collect();
    outbounds.push(plain_udp);
    let engine = engine(outbounds);

    let mut failures = Vec::new();
    for (tag, _, size) in &cases {
        let out = engine.outbound(tag).unwrap().clone();
        match exercise(&out, techo, uecho, *size).await {
            Ok(()) => eprintln!("ok   {tag}"),
            Err(e) => {
                eprintln!("FAIL {tag}: {e}");
                failures.push(format!("{tag}: {e}"));
            }
        }
    }
    let out = engine.outbound("plain-udp").unwrap().clone();
    match udp_roundtrip(&out, uecho, &UDP_SIZES).await {
        Ok(()) => eprintln!("ok   plain VLESS UDP"),
        Err(e) => failures.push(format!("plain VLESS UDP: {e}")),
    }
    assert!(failures.is_empty(), "failures:\n{}", failures.join("\n"));
}

/// A wrong path is refused by the server (404) and surfaces as an error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xray_xhttp_wrong_path() {
    let Some(bin) = find_xray() else { return };
    let x = start_xray(&bin).await;
    let techo = common::echo().await;
    let engine = engine(vec![outbound(
        &x,
        "wrong",
        Sec::TlsH2,
        "tls",
        json!({"type": "xhttp", "path": "/nope", "mode": "stream-up"}),
    )]);
    let out = engine.outbound("wrong").unwrap().clone();
    let r = tokio::time::timeout(Duration::from_secs(10), tcp_roundtrip(&out, techo, 1024))
        .await
        .expect("refused connection hung");
    assert!(r.is_err(), "wrong path should fail");
}

/// Bytes read from the client before TLS, kept for their record boundaries.
struct Tap<S> {
    io: S,
    seen: Arc<std::sync::Mutex<Vec<u8>>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Tap<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut this.io).poll_read(cx, buf);
        this.seen.lock().unwrap().extend_from_slice(&buf.filled()[before..]);
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tap<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

/// XHTTP's HTTP/2 connection is Chrome's (Chrome 158, Chromium `net/spdy`):
/// SETTINGS, the connection WINDOW_UPDATE and pseudo-header order as the
/// Akamai fingerprint, the HEADERS priority fields of a `fetch()`, Chrome's
/// header order, and the preface, SETTINGS and WINDOW_UPDATE in one TLS
/// record ahead of the HEADERS. A raw TLS listener reads what the client
/// sends; no Xray needed.
#[tokio::test]
async fn xhttp_h2_chrome_fingerprint() {
    chrome_fingerprint(false).await;
}

/// The same, with the server's SETTINGS sent in TLS 1.3 0.5-RTT data, so it
/// is readable before the client's first write: the SETTINGS ACK must not
/// join the first record.
#[tokio::test]
async fn xhttp_h2_chrome_fingerprint_early_server_settings() {
    chrome_fingerprint(true).await;
}

type TappedTls = tokio_rustls::server::TlsStream<Tap<TcpStream>>;

/// A TLS 1.3 h2 listener with a fresh self-signed certificate, and an XHTTP
/// outbound (browser TLS, the default) pointed at it in `mode`. The client
/// runs `drive` on the connected stream. Returns the server side after the
/// handshake and the raw bytes read from the client.
async fn raw_h2_server<F, Fut>(
    mode: &str,
    early_settings: bool,
    drive: F,
) -> (TappedTls, Arc<std::sync::Mutex<Vec<u8>>>, tokio::task::JoinHandle<()>)
where
    F: FnOnce(sbr_engine::sbr_core::Stream) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    use std::io::Write as _;

    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let ck = rcgen::generate_simple_self_signed(vec![SNI.into()]).unwrap();
    let cert_pem = ck.cert.pem();
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            PrivateKeyDer::from_pem_slice(ck.signing_key.serialize_pem().as_bytes()).unwrap(),
        )
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    cfg.send_half_rtt_data = early_settings;
    let cfg = Arc::new(cfg);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();

    let engine = engine(vec![json!({
        "type": "vless",
        "tag": "x",
        "server": "127.0.0.1",
        "server_port": port,
        "uuid": UUID,
        "tls": {"enabled": true, "server_name": SNI, "certificate": cert_pem},
        "transport": {"type": "xhttp", "path": "/xh", "mode": mode},
    })]);
    let out = engine.outbound("x").unwrap().clone();
    let client = tokio::spawn(async move {
        let _engine = engine;
        if let Ok(s) = out
            .connect(&Destination::from(SocketAddr::from(([127, 0, 0, 1], 9))))
            .await
        {
            drive(s).await;
        }
    });

    let (tcp, _) = tokio::time::timeout(Duration::from_secs(10), l.accept())
        .await
        .expect("no connection")
        .unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let tap = Tap {
        io: tcp,
        seen: seen.clone(),
    };
    let start = tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tap)
        .await
        .unwrap();
    let s = start
        .into_stream_with(cfg, |conn| {
            if early_settings {
                // An empty SETTINGS frame, queued before the handshake runs.
                conn.writer().write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).unwrap();
            }
        })
        .await
        .unwrap();
    assert_eq!(s.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    (s, seen, client)
}

/// One HTTP/2 frame: (type, flags, stream, payload).
async fn read_frame(s: &mut TappedTls) -> (u8, u8, u32, Vec<u8>) {
    let mut h = [0u8; 9];
    s.read_exact(&mut h).await.unwrap();
    let len = u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize;
    let mut p = vec![0u8; len];
    s.read_exact(&mut p).await.unwrap();
    let sid = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff;
    (h[3], h[4], sid, p)
}

/// Lengths of the client's sealed TLS 1.3 records (outer type 23), the
/// encrypted Finished first.
fn sealed_records(raw: &[u8]) -> Vec<usize> {
    let mut sealed = Vec::new();
    let mut i = 0;
    while i + 5 <= raw.len() {
        let len = u16::from_be_bytes([raw[i + 3], raw[i + 4]]) as usize;
        if raw[i] == 23 {
            sealed.push(len);
        }
        i += 5 + len;
    }
    sealed
}

async fn chrome_fingerprint(early_settings: bool) {
    // The client keeps its stream, and the engine with it, until the end.
    let (mut s, seen, client) = raw_h2_server("packet-up", early_settings, |_s| std::future::pending()).await;

    let mut preface = [0u8; 24];
    s.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

    // Frames up to and including the first HEADERS.
    let mut frames = Vec::new();
    loop {
        let f = read_frame(&mut s).await;
        let headers = f.0 == 1;
        frames.push(f);
        if headers {
            break;
        }
    }
    client.abort();

    // A SETTINGS ACK may come before the HEADERS when the server's SETTINGS
    // arrived early; Chrome's ACK goes wherever its read loop puts it too.
    frames.retain(|f| !(f.0 == 4 && f.1 & 1 == 1));
    let types: Vec<u8> = frames.iter().map(|f| f.0).collect();
    assert_eq!(types, [4, 8, 1], "SETTINGS, WINDOW_UPDATE, then HEADERS");
    let settings = frames[0]
        .3
        .chunks(6)
        .map(|c| {
            format!(
                "{}:{}",
                u16::from_be_bytes([c[0], c[1]]),
                u32::from_be_bytes([c[2], c[3], c[4], c[5]])
            )
        })
        .collect::<Vec<_>>()
        .join(";");
    let (_, _, wu_sid, wu) = &frames[1];
    assert_eq!(*wu_sid, 0);
    let window = u32::from_be_bytes([wu[0], wu[1], wu[2], wu[3]]) & 0x7fff_ffff;

    let (_, flags, sid, p) = &frames[2];
    assert_eq!(*sid, 1);
    assert_eq!(flags & 0x4, 0x4, "END_HEADERS");
    assert_eq!(flags & 0x8, 0, "no padding");
    assert_eq!(flags & 0x20, 0x20, "PRIORITY flag");
    let dep = u32::from_be_bytes([p[0], p[1], p[2], p[3]]);
    // Chrome's is exclusive; sbr's is not, so older streams keep their share.
    assert_eq!(dep >> 31, 0, "not exclusive");
    assert_eq!(dep & 0x7fff_ffff, 0, "depends on stream 0");
    assert_eq!(p[4] as u32 + 1, 220, "weight of a fetch() at u=1");
    let fields: Vec<(String, String)> = loona_hpack::Decoder::new()
        .decode(&p[5..])
        .unwrap()
        .into_iter()
        .map(|(k, v)| (String::from_utf8(k).unwrap(), String::from_utf8(v).unwrap()))
        .collect();
    let pseudo: String = fields
        .iter()
        .filter_map(|(k, _)| k.strip_prefix(':').and_then(|k| k.chars().next()))
        .map(String::from)
        .collect::<Vec<_>>()
        .join(",");

    // iOS, tvOS and visionOS keep smaller windows and header limit for the
    // extension's memory.
    let expected = if cfg!(any(target_os = "ios", target_os = "tvos", target_os = "visionos")) {
        "1:65536;2:0;4:2097152;6:65536|4128769|0|m,a,s,p"
    } else {
        "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
    };
    assert_eq!(format!("{settings}|{window}|0|{pseudo}"), expected);
    let names: Vec<&str> = fields
        .iter()
        .map(|(k, _)| k.as_str())
        .filter(|k| !k.starts_with(':'))
        .collect();
    assert_eq!(
        names,
        [
            "pragma",
            "cache-control",
            "sec-ch-ua-platform",
            "user-agent",
            "sec-ch-ua",
            "dnt",
            "sec-ch-ua-mobile",
            "accept",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "referer",
            "accept-language",
            "priority",
        ]
    );
    let priority = fields.iter().find(|(k, _)| k == "priority").map(|(_, v)| v.as_str());
    assert_eq!(priority, Some("u=1, i"));

    // The client's TLS 1.3 records: after its encrypted Finished, the first
    // application record holds exactly the preface, SETTINGS and
    // WINDOW_UPDATE (70 bytes, plus the content type and a 16-byte tag).
    let sealed = sealed_records(&seen.lock().unwrap());
    assert!(sealed.len() >= 3, "records: {sealed:?}");
    assert_eq!(sealed[1], 24 + 9 + 24 + 9 + 4 + 17, "records: {sealed:?}");
}

/// A frame type set aside for greasing HTTP/2 (`0x0b + 0x1f * N`), which
/// XHTTP uploads use for padding.
fn is_grease(ty: u8) -> bool {
    ty >= 0x0b && (ty - 0x0b).is_multiple_of(0x1f)
}

/// packet-up pads the POSTs that carry the start of the proxied connection,
/// the session's first eight, and not every packet after them.
#[tokio::test]
async fn xhttp_h2_packet_up_pads_only_the_first_posts() {
    const POSTS: usize = 12;
    // Each write waits for the previous POST's answer, so each is a POST.
    let answered = Arc::new(tokio::sync::Notify::new());
    let next = answered.clone();
    let (mut s, _seen, client) = raw_h2_server("packet-up", false, |mut s| async move {
        for _ in 0..POSTS {
            s.write_all(&[0x55; 60]).await.unwrap();
            next.notified().await;
        }
        std::future::pending::<()>().await;
    })
    .await;

    let mut preface = [0u8; 24];
    s.read_exact(&mut preface).await.unwrap();
    // An empty SETTINGS, so the client takes responses.
    s.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
    // Whether each DATA frame came after a padding frame. Each POST is
    // answered, as at most eight are in flight.
    let padded = tokio::time::timeout(Duration::from_secs(20), async {
        let (mut padded, mut pad) = (Vec::new(), false);
        while padded.len() < POSTS {
            let (ty, flags, sid, _) = read_frame(&mut s).await;
            if is_grease(ty) {
                pad = true;
            } else if ty == 0 {
                padded.push(pad);
                pad = false;
                if flags & 1 == 1 {
                    // HEADERS, END_STREAM and END_HEADERS: `:status: 200`.
                    let mut f = vec![0, 0, 1, 1, 5];
                    f.extend(sid.to_be_bytes());
                    f.push(0x88);
                    s.write_all(&f).await.unwrap();
                    s.flush().await.unwrap();
                    answered.notify_one();
                }
            }
        }
        padded
    })
    .await
    .expect("uploads incomplete");
    client.abort();
    assert_eq!(padded, [[true; 8].as_slice(), &[false; POSTS - 8]].concat());
}

/// XHTTP uploads are framed as Chrome 158's (captured from a `fetch()` POST
/// and a streaming upload): DATA payloads of at most 16375 bytes, and each
/// frame after the first flight in TLS records of its own, so a full DATA
/// frame is one 16 KiB record with its header. Bulk writes fill frames
/// across write boundaries; a short write is sent without a flush. The
/// body's first DATA frames share their records with a padding frame of a
/// reserved (GREASE) type.
#[tokio::test]
async fn xhttp_h2_upload_records_are_chromes() {
    const BULK: usize = 40_000;
    let (mut s, seen, client) = raw_h2_server("stream-one", false, |mut s| async move {
        // No flushes: a short write goes out by itself.
        s.write_all(&[0x55; 3000]).await.unwrap();
        // Relay-sized writes, as iOS reads them: full frames, no small
        // frame after each write, and the last short write carries the
        // held tail.
        for chunk in [0x66u8; BULK].chunks(16 * 1024) {
            s.write_all(chunk).await.unwrap();
        }
        std::future::pending::<()>().await;
    })
    .await;

    let mut preface = [0u8; 24];
    s.read_exact(&mut preface).await.unwrap();
    let frames = tokio::time::timeout(Duration::from_secs(10), async {
        let mut frames = Vec::new();
        let mut data = 0;
        while data < 3000 + BULK {
            let (ty, _, _, p) = read_frame(&mut s).await;
            if ty == 0 {
                data += p.len();
            }
            frames.push((ty, p.len()));
        }
        frames
    })
    .await
    .expect("upload incomplete");
    client.abort();

    let data: Vec<usize> = frames.iter().filter(|f| f.0 == 0).map(|f| f.1).collect();
    assert!(data.iter().all(|&n| n <= 16375), "DATA frames: {data:?}");
    // Every frame but the last is full, however the writes were timed
    // against the stream's flow-control grants.
    let (last, full) = data.split_last().unwrap();
    assert!(
        full.iter().all(|&n| n == 16375) && *last <= 16375,
        "DATA frames: {data:?}"
    );
    assert!(full.len() >= 2, "DATA frames: {data:?}");
    // After the encrypted Finished and the first flight (SETTINGS and
    // WINDOW_UPDATE), one record per frame: its header and payload plus the
    // content type and tag, and a padding frame shares the record of the
    // frame after it.
    assert!(
        frames.iter().any(|f| is_grease(f.0)),
        "the first DATA frame is padded: {frames:?}"
    );
    let mut expected = Vec::new();
    let mut pad = 0;
    for &(ty, len) in &frames[2..] {
        if is_grease(ty) {
            pad = 9 + len;
            continue;
        }
        expected.push(pad + 9 + len + 17);
        pad = 0;
    }
    let sealed = sealed_records(&seen.lock().unwrap());
    assert_eq!(sealed[2..], expected[..], "frames {frames:?}");
    assert!(sealed.contains(&(16 * 1024 + 17)));
}
