//! Resumable streams (sbr extension, `resume` on an outbound).
//!
//! An outbound with `resume` carries each TCP stream as a session with an
//! sbr server instead of a plain proxied connection. The server holds the
//! destination connection and what each side has not yet acknowledged, so
//! when the connection carrying the session fails (the phone moves from
//! Wi-Fi to cellular, an entry server goes away) the client opens another,
//! over whatever path now works, and both ends resend what the other is
//! missing. The app's connection never sees the break. The session ID is
//! random and travels only inside the outbound's encryption.
//!
//! The protocol runs to the reserved destination [`HOST`]:[`PORT`] through
//! the outbound's own protocol (Shadowsocks, SOCKS or HTTP CONNECT), which
//! an sbr proxy inbound answers itself instead of routing. A server that
//! is not sbr fails the stream at once.

mod client;
pub(crate) mod frame;
mod server;
pub(crate) mod session;

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use sbr_core::{Destination, Host};
use sbr_tun::tcp::buf::{CHUNK, Pool};

pub(crate) use client::Resume;
pub(crate) use server::Server;
use session::Sizes;

use crate::MOBILE;

/// The reserved destination resume connections are made to.
pub(crate) const HOST: &str = "resume.sbr.arpa";
pub(crate) const PORT: u16 = 1;

/// How long the server keeps a session without a connection.
pub(crate) const GRACE: Duration = Duration::from_secs(60);
/// How long the client tries to reconnect; inside [`GRACE`], so it stops
/// before the server would answer that the session is gone.
pub(crate) const GIVE_UP: Duration = Duration::from_secs(50);

const CLIENT: Sizes = if MOBILE {
    Sizes {
        buffer: 512 * 1024,
        window: 1024 * 1024,
    }
} else {
    Sizes {
        buffer: 4 * 1024 * 1024,
        window: 4 * 1024 * 1024,
    }
};

const SERVER: Sizes = Sizes {
    buffer: 4 * 1024 * 1024,
    window: 4 * 1024 * 1024,
};

/// Cap on what every session's buffers hold together. A session may
/// always hold a little more (see `session`), so it is not a hard ceiling.
const MEMORY: usize = if MOBILE { 8 << 20 } else { 256 << 20 };

pub(crate) fn dest() -> Destination {
    Destination::new(Host::Domain(HOST.into()), PORT)
}

pub(crate) fn is_dest(d: &Destination) -> bool {
    d.port == PORT && matches!(&d.host, Host::Domain(h) if h.eq_ignore_ascii_case(HOST))
}

/// Buffer memory shared by every session in the process.
fn pool() -> Arc<Pool> {
    static POOL: OnceLock<Arc<Pool>> = OnceLock::new();
    POOL.get_or_init(|| Pool::new(if MOBILE { 64 << 10 } else { 1 << 20 }, MEMORY))
        .clone()
}

/// Buffer memory the sessions hold now.
pub fn memory_in_use() -> usize {
    pool().used()
}

/// Spare buffer memory kept for reuse, shared by every session.
pub fn memory_cached() -> usize {
    pool().spare() * CHUNK
}

fn session_id() -> [u8; 16] {
    let mut id = [0u8; 16];
    aws_lc_rs::rand::fill(&mut id).expect("system RNG");
    id
}

/// For fuzzing: a server session fed whatever a hostile client sends, or
/// a client session fed whatever a hostile server sends.
pub async fn fuzz_session(data: &[u8]) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Some((&sel, mut input)) = data.split_first() else {
        return;
    };
    let (local, remote) = tokio::io::duplex(64 * 1024);
    let dest = Destination::new(Host::Domain("example.com".into()), 443);
    let (mut core, mut link, mut handle) = if sel & 1 == 1 {
        let (mut core, handle) = session::Core::new(true, [1; 16], dest, CLIENT, pool());
        let link = core.client_link(Box::new(local), 0, None);
        (core, link, handle)
    } else {
        let Ok(hello) = frame::read_hello(&mut input).await else {
            return;
        };
        let (mut core, handle) = session::Core::new(false, hello.id, dest, SERVER, pool());
        let Ok(link) = core.server_link(Box::new(local), &hello) else {
            return;
        };
        (core, link, handle)
    };
    let (mut rr, mut rw) = tokio::io::split(remote);
    let input = input.to_vec();
    tokio::spawn(async move {
        let _ = rw.write_all(&input).await;
        let _ = rw.shutdown().await;
    });
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut rr, &mut tokio::io::sink()).await;
    });
    let app = async {
        let _ = handle.write_all(b"hello").await;
        let mut buf = [0u8; 4096];
        while let Ok(n) = handle.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    };
    tokio::select! {
        _ = std::future::poll_fn(|cx| core.poll_link(&mut link, cx)) => {}
        _ = app => {}
    }
    core.close();
}
