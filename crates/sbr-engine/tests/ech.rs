//! ECH against an OpenSSL (4.0 or later) `s_server`, which, unlike Go's
//! crypto/tls in sing-box, sends `retry_configs` when it rejects an offer.
//! Covers a static config, one from DNS, a stale (rotated) config recovered
//! through `retry_configs`, the single retry per connection, and a
//! HelloRetryRequest, each through rustls and the Chrome and Firefox
//! browser handshakes.
//!
//! Needs an `openssl` with ECH: `$SBR_OPENSSL_ECH`, else Homebrew's
//! `openssl@4`, else `openssl` on `PATH`. Without one the tests print a
//! note and pass.
//!
//! The browser handshakes also run against Go's crypto/tls
//! (`tests/go/echserver.go`), a second server implementation that reports
//! from its side whether it accepted ECH and which name it saw. Needs Go
//! 1.25 or later as `go` on `PATH` or through mise; skipped without it.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_proto::rr::rdata::HTTPS;
use hickory_proto::rr::rdata::svcb::{EchConfigList, SVCB, SvcParamKey, SvcParamValue};
use hickory_proto::rr::{Name, RData, Record};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use sbr_dns::msg;
use sbr_engine::outbound::Upstream;
use sbr_engine::sbr_config::{DomainStrategy, Ech, TlsOutbound, Utls};
use sbr_engine::sbr_core::dial::DialOptions;
use sbr_engine::sbr_core::dns::Dns;
use sbr_engine::sbr_core::{BoxFuture, Destination, Metadata};
use sbr_engine::tls::{TlsClient, TlsConn};
use sbr_engine::transport::ServerDialer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn openssl() -> Option<PathBuf> {
    let candidates = std::env::var_os("SBR_OPENSSL_ECH")
        .map(PathBuf::from)
        .into_iter()
        .chain([
            PathBuf::from("/opt/homebrew/opt/openssl@4/bin/openssl"),
            PathBuf::from("openssl"),
        ]);
    for bin in candidates {
        let Ok(out) = Command::new(&bin).args(["s_server", "-help"]).output() else {
            continue;
        };
        if String::from_utf8_lossy(&out.stderr).contains("-ech_key")
            || String::from_utf8_lossy(&out.stdout).contains("-ech_key")
        {
            return Some(bin);
        }
    }
    eprintln!("note: no openssl with ECH found; skipping ECH tests");
    None
}

struct Fixture {
    bin: PathBuf,
    dir: PathBuf,
    ca_pem: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Fixture {
    fn new(bin: PathBuf, name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("sbr-ech-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["example.com".to_owned(), "inner.test".to_owned()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        std::fs::write(dir.join("cert.pem"), leaf.pem()).unwrap();
        std::fs::write(dir.join("key.pem"), leaf_key.serialize_pem()).unwrap();
        Self {
            bin,
            dir,
            ca_pem: ca.pem(),
        }
    }

    /// A fresh ECH key pair for public name `example.com`; returns the key
    /// file and its ECHConfigList.
    fn ech_key(&self, name: &str) -> (PathBuf, Vec<u8>) {
        use base64::Engine as _;
        let path = self.dir.join(format!("{name}.pem"));
        let st = Command::new(&self.bin)
            .args(["ech", "-public_name", "example.com", "-out"])
            .arg(&path)
            .status()
            .unwrap();
        assert!(st.success());
        let text = std::fs::read_to_string(&path).unwrap();
        let b64: String = text
            .split("-----BEGIN ECHCONFIG-----")
            .nth(1)
            .and_then(|r| r.split("-----END ECHCONFIG-----").next())
            .unwrap()
            .split_whitespace()
            .collect();
        (path, base64::engine::general_purpose::STANDARD.decode(b64).unwrap())
    }

    /// `s_server -www` with `args` for its ECH keys.
    async fn server(&self, args: &[&std::ffi::OsStr]) -> Counted {
        for _ in 0..3 {
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let child = Command::new(&self.bin)
                .args(["s_server", "-www", "-tls1_3", "-quiet", "-accept"])
                .arg(format!("127.0.0.1:{port}"))
                .arg("-cert")
                .arg(self.dir.join("cert.pem"))
                .arg("-key")
                .arg(self.dir.join("key.pem"))
                .args(args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let mut s = Server(child);
            for _ in 0..200 {
                if s.0.try_wait().ok().flatten().is_some() {
                    break;
                }
                if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                    return s.counted(port).await;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let _ = s.0.kill();
        }
        panic!("s_server failed to start");
    }

    /// Options for `client`: a `utls.fingerprint`, or `None` for rustls.
    fn tls(&self, ech: Ech, client: Option<&str>) -> TlsOutbound {
        TlsOutbound {
            enabled: true,
            server_name: Some("inner.test".into()),
            certificate: Some(self.ca_pem.clone()),
            ech: Some(Ech { enabled: true, ..ech }),
            utls: Some(Utls {
                enabled: client.is_some(),
                fingerprint: client.map(str::to_owned),
            }),
            ..Default::default()
        }
    }
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The server behind a forwarder that counts the connections made to it.
struct Counted {
    _server: Server,
    port: u16,
    addr: SocketAddr,
    conns: Arc<AtomicUsize>,
}

impl Server {
    async fn counted(self, port: u16) -> Counted {
        let (addr, conns) = forward(vec![port]).await;
        Counted {
            _server: self,
            port,
            addr,
            conns,
        }
    }
}

/// A forwarder handing connections to `ports` in turn, counting them.
async fn forward(ports: Vec<u16>) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let conns = Arc::new(AtomicUsize::new(0));
    let c = conns.clone();
    tokio::spawn(async move {
        while let Ok((mut a, _)) = l.accept().await {
            let port = ports[c.fetch_add(1, Ordering::Relaxed) % ports.len()];
            tokio::spawn(async move {
                if let Ok(mut b) = TcpStream::connect(("127.0.0.1", port)).await {
                    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                }
            });
        }
    });
    (addr, conns)
}

fn pem(list: &[u8]) -> String {
    use base64::Engine as _;
    format!(
        "-----BEGIN ECH CONFIGS-----\n{}\n-----END ECH CONFIGS-----\n",
        base64::engine::general_purpose::STANDARD.encode(list)
    )
}

/// Answers HTTPS queries for `ech.test` with `list`.
struct HttpsRecord {
    list: Vec<u8>,
    queries: AtomicUsize,
}

impl Dns for HttpsRecord {
    fn lookup<'a>(&'a self, _: &'a str, _: Option<DomainStrategy>) -> BoxFuture<'a, io::Result<Vec<std::net::IpAddr>>> {
        Box::pin(async { Err(io::Error::other("no lookups expected")) })
    }
    fn exchange<'a>(&'a self, query: &'a [u8], _: &'a Metadata) -> BoxFuture<'a, io::Result<Vec<u8>>> {
        Box::pin(async move {
            self.queries.fetch_add(1, Ordering::Relaxed);
            let q = msg::decode(query)?;
            if msg::domain_of(&q.queries[0]) != "ech.test" {
                return msg::encode(&msg::status(&q, 3));
            }
            let mut m = msg::status(&q, 0);
            let ech = (
                SvcParamKey::EchConfigList,
                SvcParamValue::EchConfigList(EchConfigList(self.list.clone())),
            );
            m.answers.push(Record::from_rdata(
                q.queries[0].name().clone(),
                300,
                RData::HTTPS(HTTPS(SVCB::new(1, Name::root(), vec![ech]))),
            ));
            msg::encode(&m)
        })
    }
}

fn dialer(t: &TlsOutbound, addr: SocketAddr, dns: Arc<dyn Dns>) -> ServerDialer {
    let tls = TlsClient::new(t, "127.0.0.1", None::<&Path>, &dns).unwrap();
    ServerDialer::new(
        Upstream::System(DialOptions::default(), dns),
        Destination::from(addr),
        Some(tls),
    )
}

/// The clients each test runs through: rustls, then the browser handshake
/// with every profile that offers ECH.
const CLIENTS: [Option<&str>; 3] = [None, Some("chrome"), Some("firefox")];

/// One handshake with ECH accepted, and an HTTP request over it. The
/// browser handshake fails unless the server accepts ECH.
async fn fetch(d: &ServerDialer) -> io::Result<()> {
    let mut conn = tokio::time::timeout(Duration::from_secs(10), d.tls())
        .await
        .map_err(|_| io::Error::other("handshake timed out"))??;
    match &conn {
        TlsConn::Rustls(t) => assert_eq!(t.get_ref().1.ech_status(), rustls::client::EchStatus::Accepted),
        TlsConn::Browser(_) => {}
    }
    conn.write_all(b"GET / HTTP/1.0\r\n\r\n").await?;
    let mut body = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), conn.read_to_end(&mut body)).await;
    let body = String::from_utf8_lossy(&body);
    assert!(body.starts_with("HTTP/1.0 200 ok"), "{body}");
    Ok(())
}

fn no_dns() -> Arc<dyn Dns> {
    Arc::new(HttpsRecord {
        list: Vec::new(),
        queries: AtomicUsize::new(0),
    })
}

#[tokio::test]
async fn static_config_and_rotated_key() {
    let Some(bin) = openssl() else { return };
    let f = Fixture::new(bin, "static");
    let (key, current) = f.ech_key("current");
    let (_, stale) = f.ech_key("stale");
    let s = f.server(&["-ech_key".as_ref(), key.as_os_str()]).await;

    for client in CLIENTS {
        let before = s.conns.load(Ordering::Relaxed);
        let d = dialer(
            &f.tls(
                Ech {
                    config: Some(pem(&current)),
                    ..Default::default()
                },
                client,
            ),
            s.addr,
            no_dns(),
        );
        fetch(&d).await.unwrap();
        assert_eq!(s.conns.load(Ordering::Relaxed) - before, 1, "{client:?}");

        // The server rejects the stale config and sends the current one; the
        // client retries once on a fresh connection and keeps the new list.
        let d = dialer(
            &f.tls(
                Ech {
                    config: Some(pem(&stale)),
                    ..Default::default()
                },
                client,
            ),
            s.addr,
            no_dns(),
        );
        fetch(&d).await.unwrap();
        assert_eq!(s.conns.load(Ordering::Relaxed) - before, 3, "{client:?}");
        fetch(&d).await.unwrap();
        assert_eq!(s.conns.load(Ordering::Relaxed) - before, 4, "{client:?}");
    }
}

#[tokio::test]
async fn config_from_dns() {
    let Some(bin) = openssl() else { return };
    let f = Fixture::new(bin, "dns");
    let (key, current) = f.ech_key("current");
    let (_, stale) = f.ech_key("stale");
    let s = f.server(&["-ech_key".as_ref(), key.as_os_str()]).await;
    for client in CLIENTS {
        let opts = f.tls(
            Ech {
                query_server_name: Some("ech.test".into()),
                ..Default::default()
            },
            client,
        );

        let dns = Arc::new(HttpsRecord {
            list: current.clone(),
            queries: AtomicUsize::new(0),
        });
        let d = dialer(&opts, s.addr, dns.clone());
        fetch(&d).await.unwrap();
        fetch(&d).await.unwrap();
        assert_eq!(
            dns.queries.load(Ordering::Relaxed),
            1,
            "{client:?}: cached for the record's TTL"
        );

        let dns = Arc::new(HttpsRecord {
            list: stale.clone(),
            queries: AtomicUsize::new(0),
        });
        let before = s.conns.load(Ordering::Relaxed);
        let d = dialer(&opts, s.addr, dns.clone());
        fetch(&d).await.unwrap();
        assert_eq!(
            s.conns.load(Ordering::Relaxed) - before,
            2,
            "{client:?}: retried with retry_configs"
        );
    }
}

#[tokio::test]
async fn one_retry_per_connection() {
    let Some(bin) = openssl() else { return };
    let f = Fixture::new(bin, "once");
    let (key, _) = f.ech_key("current");
    let (_, stale) = f.ech_key("stale");
    let (other_key, _) = f.ech_key("other");
    let noretry = f.dir.join("noretry");
    std::fs::create_dir_all(&noretry).unwrap();
    std::fs::copy(&key, noretry.join("current.pem")).unwrap();

    for client in CLIENTS {
        let opts = f.tls(
            Ech {
                config: Some(pem(&stale)),
                ..Default::default()
            },
            client,
        );

        // Two servers in turn, each with its own key: the retry meets the
        // other server, which rejects it as well, and the error surfaces.
        let s1 = f.server(&["-ech_key".as_ref(), key.as_os_str()]).await;
        let s2 = f.server(&["-ech_key".as_ref(), other_key.as_os_str()]).await;
        let (addr, conns) = forward(vec![s1.port, s2.port]).await;
        let d = dialer(&opts, addr, no_dns());
        let err = fetch(&d).await.unwrap_err();
        assert!(err.to_string().contains("ECH"), "{client:?}: {err}");
        assert_eq!(conns.load(Ordering::Relaxed), 2, "{client:?}");

        // No retry_configs at all: no retry.
        let s = f.server(&["-ech_noretry_dir".as_ref(), noretry.as_os_str()]).await;
        let d = dialer(&opts, s.addr, no_dns());
        assert!(fetch(&d).await.is_err(), "{client:?}");
        assert_eq!(s.conns.load(Ordering::Relaxed), 1, "{client:?}");
    }
}

/// A server that only takes P-384 answers every client with a
/// HelloRetryRequest. Accepted, ECH confirms in the HelloRetryRequest and
/// again in the ServerHello, and the second ClientHelloOuter reuses the
/// HPKE context; rejected, the retry_configs still arrive.
#[tokio::test]
async fn hello_retry_request() {
    let Some(bin) = openssl() else { return };
    let f = Fixture::new(bin, "hrr");
    let (key, current) = f.ech_key("current");
    let (_, stale) = f.ech_key("stale");
    let s = f
        .server(&[
            "-ech_key".as_ref(),
            key.as_os_str(),
            "-groups".as_ref(),
            "P-384".as_ref(),
        ])
        .await;
    for client in CLIENTS {
        let before = s.conns.load(Ordering::Relaxed);
        for (list, conns) in [(&current, 1), (&stale, 3)] {
            let d = dialer(
                &f.tls(
                    Ech {
                        config: Some(pem(list)),
                        ..Default::default()
                    },
                    client,
                ),
                s.addr,
                no_dns(),
            );
            fetch(&d).await.unwrap();
            assert_eq!(s.conns.load(Ordering::Relaxed) - before, conns, "{client:?}");
        }
    }
}

/// The Go server: its process, address, certificate and ECH lists.
struct GoServer {
    _child: Server,
    addr: SocketAddr,
    ca_pem: String,
    current: Vec<u8>,
    stale: Vec<u8>,
}

fn go_server(hrr: bool) -> Option<GoServer> {
    use base64::Engine as _;
    use std::io::BufRead as _;
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/go/echserver.go");
    // Built first and run directly: `go run` would leave the server running
    // as its child when the test kills it.
    let bin = std::env::temp_dir().join(format!("sbr-ech-go-{}", std::process::id()));
    let mut go_cmds = [Command::new("go"), Command::new("mise")];
    go_cmds[1].args(["exec", "go", "--", "go"]);
    let built = go_cmds.into_iter().any(|mut cmd| {
        cmd.arg("build")
            .arg("-o")
            .arg(&bin)
            .arg(&src)
            .env("GOTOOLCHAIN", "local")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    });
    if !built {
        eprintln!("note: could not build the Go ECH server (no Go 1.25 or later); skipping");
        return None;
    }
    let mut child = Command::new(&bin)
        .args(hrr.then_some("-hrr"))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let mut field = |name: &str| -> Option<String> {
        let line = lines.next()?.ok()?;
        line.strip_prefix(&format!("{name}=")).map(str::to_owned)
    };
    let b64 = |s: String| base64::engine::general_purpose::STANDARD.decode(s).unwrap();
    let fields = (field("addr"), field("ca"), field("ech"), field("stale"));
    // macOS checks a binary's pages as they load, so it goes once the server is up.
    let _ = std::fs::remove_file(&bin);
    let (Some(addr), Some(ca), Some(current), Some(stale)) = fields else {
        let _ = child.kill();
        let _ = child.wait();
        panic!("the Go ECH server did not start");
    };
    let ca_pem = format!("-----BEGIN CERTIFICATE-----\n{ca}\n-----END CERTIFICATE-----\n");
    Some(GoServer {
        _child: Server(child),
        addr: addr.parse().unwrap(),
        ca_pem,
        current: b64(current),
        stale: b64(stale),
    })
}

/// One connection's response from the Go server.
async fn go_fetch(d: &ServerDialer) -> io::Result<String> {
    let mut conn = tokio::time::timeout(Duration::from_secs(10), d.tls())
        .await
        .map_err(|_| io::Error::other("handshake timed out"))??;
    conn.write_all(b"GET / HTTP/1.0\r\n\r\n").await?;
    let mut body = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), conn.read_to_end(&mut body)).await;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Go accepts the browser hello's ECH and sees the real name; a stale
/// config is recovered through retry_configs (Go sends them for keys marked
/// SendAsRetry); and with a HelloRetryRequest (P-384) both hold too.
#[tokio::test]
async fn go_server_sees_the_inner_hello() {
    for hrr in [false, true] {
        let Some(g) = go_server(hrr) else { return };
        let (addr, conns) = forward(vec![g.addr.port()]).await;
        let want = format!("ech=true sni=inner.test group={}", if hrr { 24 } else { 4588 });
        for client in CLIENTS.into_iter().flatten() {
            for (list, new_conns) in [(&g.current, 1), (&g.stale, 2)] {
                let t = TlsOutbound {
                    enabled: true,
                    server_name: Some("inner.test".into()),
                    certificate: Some(g.ca_pem.clone()),
                    ech: Some(Ech {
                        enabled: true,
                        config: Some(pem(list)),
                        ..Default::default()
                    }),
                    utls: Some(Utls {
                        enabled: true,
                        fingerprint: Some(client.to_owned()),
                    }),
                    ..Default::default()
                };
                let before = conns.load(Ordering::Relaxed);
                let body = go_fetch(&dialer(&t, addr, no_dns())).await.unwrap();
                assert!(body.contains(&want), "{client} hrr={hrr}: {body}");
                assert_eq!(conns.load(Ordering::Relaxed) - before, new_conns, "{client} hrr={hrr}");
            }
        }
    }
}
