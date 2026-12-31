//! The outbound against russh's own server in this process, over links with
//! a rate and a delay. The clock is tokio's paused one, so what is measured
//! is the time the links take and not the machine's.

use std::sync::atomic::AtomicUsize;

use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server;
use sbr_config::ServerAddr;
use sbr_core::dns::SystemDns;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, sleep_until, timeout};

use super::*;

const SEGMENT: usize = 16 * 1024;
/// The limits on iOS and elsewhere.
const LIMITS: [usize; 2] = [4 << 20, 16 << 20];
/// What is on its way to a client that has stopped reading: a segment, a
/// packet of each connection, and the framing of what it did read.
const SLACK: usize = 256 * 1024;

/// An SSH server and the links to it.
struct Server {
    /// Bytes per second, each way.
    rate: f64,
    /// One way.
    delay: Duration,
    /// Bytes that clients took off the link.
    delivered: Arc<AtomicUsize>,
    dials: AtomicUsize,
}

impl Server {
    fn new(rate: f64, delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            rate,
            delay,
            delivered: Arc::default(),
            dials: AtomicUsize::new(0),
        })
    }

    fn delivered(&self) -> usize {
        self.delivered.load(Ordering::Relaxed)
    }
}

impl Outbound for Server {
    fn tag(&self) -> &str {
        "server"
    }
    fn kind(&self) -> &'static str {
        "test"
    }
    fn connect<'a>(&'a self, _: &'a Destination) -> BoxFuture<'a, io::Result<Stream>> {
        self.dials.fetch_add(1, Ordering::Relaxed);
        let (client, near) = tokio::io::duplex(SEGMENT);
        let (far, server) = tokio::io::duplex(SEGMENT);
        let (near_r, near_w) = tokio::io::split(near);
        let (far_r, far_w) = tokio::io::split(far);
        tokio::spawn(link(near_r, far_w, self.rate, self.delay, Arc::default()));
        tokio::spawn(link(far_r, near_w, self.rate, self.delay, self.delivered.clone()));
        let mut config = server::Config::default();
        config.keys = vec![Ed25519Keypair::from_seed(&[7; 32]).into()];
        config.inactivity_timeout = None;
        tokio::spawn(async move {
            if let Ok(session) = server::run_stream(Arc::new(config), server, Endless).await {
                let _ = session.await;
            }
        });
        Box::pin(async move { Ok(Box::new(client) as Stream) })
    }
}

/// One direction of a link. It holds no more than 4 MiB, so a client that
/// stops reading stops the server.
async fn link(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    rate: f64,
    delay: Duration,
    delivered: Arc<AtomicUsize>,
) {
    let (tx, mut rx) = mpsc::channel::<(Instant, Vec<u8>)>((4 << 20) / SEGMENT);
    let send = async move {
        let mut free = Instant::now();
        let mut buf = vec![0; SEGMENT];
        while let Ok(n @ 1..) = from.read(&mut buf).await {
            // Timers fire up to a millisecond late, in which the link was not idle.
            let now = Instant::now();
            if now > free + Duration::from_millis(2) {
                free = now;
            }
            free += Duration::from_secs_f64(n as f64 / rate);
            sleep_until(free).await;
            if tx.send((free + delay, buf[..n].to_vec())).await.is_err() {
                break;
            }
        }
    };
    let receive = async move {
        while let Some((at, data)) = rx.recv().await {
            sleep_until(at).await;
            if to.write_all(&data).await.is_err() {
                break;
            }
            delivered.fetch_add(data.len(), Ordering::Relaxed);
        }
        let _ = to.shutdown().await;
    };
    tokio::join!(send, receive);
}

/// Every destination waits for a byte, then sends for as long as it can.
struct Endless;

impl server::Handler for Endless {
    type Error = russh::Error;

    async fn auth_password(&mut self, _: &str, _: &str) -> Result<server::Auth, Self::Error> {
        Ok(server::Auth::Accept)
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: russh::Channel<server::Msg>,
        _: &str,
        _: u32,
        _: &str,
        _: u32,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        tokio::spawn(async move {
            let mut s = channel.into_stream();
            if s.read_u8().await.is_ok() {
                let data = vec![b'x'; MAX_PACKET as usize];
                while s.write_all(&data).await.is_ok() {}
            }
        });
        Ok(())
    }
}

fn outbound(server: &Arc<Server>, limit: usize) -> Ssh {
    let c = SshOutbound {
        server: ServerAddr {
            server: "192.0.2.1".into(),
            server_port: 22,
        },
        dial: Default::default(),
        user: "user".into(),
        password: Some("password".into()),
        private_key: None,
        private_key_path: None,
        private_key_passphrase: None,
        host_key: Vec::new(),
        host_key_algorithms: Vec::new(),
        client_version: None,
    };
    let ctx = BuildContext {
        dns: Arc::new(SystemDns),
        base_dir: None,
        groups: Arc::default(),
        default_resolver: None,
    };
    Ssh::with_limit("ssh".into(), &c, Upstream::Detour(server.clone()), &ctx, limit).unwrap()
}

async fn open(ssh: &Ssh) -> Stream {
    ssh.connect(&Destination::from_host_port("192.0.2.2", 80))
        .await
        .unwrap()
}

async fn take(s: &mut Stream, mut len: usize) {
    let mut buf = vec![0; 64 * 1024];
    while len > 0 {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0, "the stream ended");
        len = len.saturating_sub(n);
    }
}

/// russh 0.66 announced the same window and returned it once half was spent,
/// whether or not the data had been read. That keeps this link full, and no
/// flow control is faster than the link.
#[tokio::test(start_paused = true)]
async fn a_stream_that_is_read_fills_a_long_slow_link() {
    // 40 Mbit/s at 200 ms: 1 MB in flight.
    const RATE: f64 = 5e6;
    const ONE_WAY: Duration = Duration::from_millis(100);
    const LEN: usize = 16 << 20;
    for limit in LIMITS {
        let server = Server::new(RATE, ONE_WAY);
        let ssh = outbound(&server, limit);
        let mut s = open(&ssh).await;
        let start = Instant::now();
        s.write_all(b"x").await.unwrap();
        take(&mut s, LEN).await;
        let took = start.elapsed();
        let least = 2 * ONE_WAY + Duration::from_secs_f64(LEN as f64 / RATE);
        assert!(took < least.mul_f64(1.05), "{took:?} where the link needs {least:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn streams_that_stall_hold_no_more_than_the_limit() {
    const STREAMS: usize = 64;
    for limit in LIMITS {
        let server = Server::new(1e9, Duration::from_millis(1));
        let ssh = outbound(&server, limit);
        let unread = ssh.inner.dialer.unread.clone();
        let mut stalled = Vec::new();
        for _ in 0..STREAMS {
            stalled.push(open(&ssh).await);
        }
        for s in &mut stalled {
            s.write_all(b"x").await.unwrap();
        }
        sleep(Duration::from_secs(30)).await;
        let held = server.delivered();
        assert!(held <= limit + SLACK, "{held} bytes held, of {limit}");
        assert!(
            held >= limit / 2,
            "{held} bytes held: the streams did not reach {limit}"
        );
        assert_eq!(server.dials.load(Ordering::Relaxed), 1);

        // Their connection is stopped. The one that replaces it is not, and
        // what stalls there counts against the same limit.
        const READ: usize = 1 << 20;
        for _ in 0..4 {
            let mut s = open(&ssh).await;
            s.write_all(b"x").await.unwrap();
            timeout(Duration::from_secs(5), take(&mut s, READ))
                .await
                .expect("a stream that is read, beside those that are not");
            stalled.push(s);
            sleep(Duration::from_secs(30)).await;
        }
        assert!(server.dials.load(Ordering::Relaxed) > 1);
        let held = server.delivered() - 4 * READ;
        assert!(held <= limit + 2 * SLACK, "{held} bytes held, of {limit}");

        // Every one of them carries on when it is read again.
        let resumed = stalled.into_iter().map(|mut s| async move {
            take(&mut s, 512 * 1024).await;
        });
        timeout(Duration::from_secs(60), futures_util::future::join_all(resumed))
            .await
            .expect("streams that are read again");
        sleep(Duration::from_secs(1)).await;
        assert_eq!(unread.free(), limit, "bytes still counted with no stream left");
    }
}

#[tokio::test(start_paused = true)]
async fn data_waits_for_room() {
    let unread = Arc::new(Unread::new(400));
    // `ChannelId` has no public constructor, so the connection tells these apart.
    let id = channel_id().await;
    let [a, b, c, d] = [0, 1, 2, 3].map(|conn| (conn, id));
    let waits = async |key, len| {
        timeout(Duration::from_secs(1), unread.received(key, len))
            .await
            .is_err()
    };
    for key in [a, b, c, d] {
        unread.confirmed(key);
    }
    let [a_, b_, c_, d_] = [a, b, c, d].map(|key| unread.claim(key));

    assert!(!waits(a, 200).await);
    assert!(!waits(a, 100).await);
    // The last quarter is for channels that hold nothing.
    assert!(waits(a, 1).await);
    assert!(!waits(b, 60).await);
    assert!(waits(b, 1).await);
    assert!(waits(c, 50).await);
    b_.read(61);
    assert_eq!(unread.free(), 100);

    // Reading what is waited for ends the wait, as does dropping the stream.
    let (waited, ()) = tokio::join!(waits(a, 100), async { a_.read(401) });
    assert!(!waited);
    assert_eq!(unread.free(), 400);
    assert!(!waits(b, 400).await);
    let (waited, ()) = tokio::join!(waits(c, 50), async { drop(c_) });
    assert!(!waited);
    assert_eq!(unread.free(), 0);

    // A read may come before its packet is counted.
    drop(b_);
    d_.read(30);
    assert!(!waits(d, 30).await);
    assert_eq!(unread.free(), 400);
    drop(d_);
    // Data for a stream that is gone is not kept.
    assert!(!waits(d, 1000).await);
    assert_eq!(unread.free(), 400);
}

/// A channel's id, from a channel.
async fn channel_id() -> ChannelId {
    let server = Server::new(1e9, Duration::ZERO);
    let ssh = outbound(&server, LIMITS[0]);
    let conn = ssh.inner.conn().await.unwrap();
    let channel = conn.handle.channel_open_direct_tcpip("192.0.2.2", 80, "127.0.0.1", 0);
    channel.await.unwrap().id()
}
