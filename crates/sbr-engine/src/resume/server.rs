//! The server: sessions by ID, each holding its destination connection
//! while its client finds a new way back.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sbr_core::{Metadata, Network, Stream};
use tokio::io::AsyncWriteExt;
use tokio::time::Instant;
use tracing::debug;

use super::frame::{self, Hello, code};
use super::session::{Core, End, Incoming, Link, Shared};
use crate::Engine;
use crate::inbound::HANDSHAKE_TIMEOUT;

/// How long an ended session's ID is remembered, so a late connection for
/// it is told it is gone instead of creating anything.
const REMEMBER: Duration = Duration::from_secs(2 * super::GRACE.as_secs());
const MAX_REMEMBERED: usize = 1 << 16;

#[derive(Default)]
pub(crate) struct Server {
    table: Arc<Mutex<Table>>,
}

#[derive(Default)]
struct Table {
    live: HashMap<[u8; 16], Entry>,
    /// Ended sessions, oldest first.
    ended: VecDeque<([u8; 16], Instant)>,
    ended_ids: HashSet<[u8; 16]>,
}

struct Entry {
    shared: Arc<Shared>,
    owner: Owner,
}

/// Who may resume a session: whoever created it, through the same inbound.
#[derive(Clone, PartialEq, Eq)]
struct Owner {
    inbound: Arc<str>,
    user: Option<Arc<str>>,
}

enum Attach {
    Created(Box<(Core, Link, super::session::Handle)>),
    Handed,
    /// Older than the connection the session has: closed unanswered.
    Stale,
    Refused(Stream, u8),
}

impl Table {
    fn forget_old(&mut self, now: Instant) {
        while let Some((id, at)) = self.ended.front()
            && (now.duration_since(*at) > REMEMBER || self.ended.len() > MAX_REMEMBERED)
        {
            self.ended_ids.remove(id);
            self.ended.pop_front();
        }
    }

    fn end(&mut self, id: [u8; 16]) {
        self.live.remove(&id);
        if self.ended_ids.insert(id) {
            self.ended.push_back((id, Instant::now()));
        }
        self.forget_old(Instant::now());
    }
}

impl Server {
    /// Sessions open now.
    pub(crate) fn len(&self) -> usize {
        self.table.lock().unwrap_or_else(|e| e.into_inner()).live.len()
    }

    fn attach(&self, owner: Owner, hello: Hello, io: Stream) -> Attach {
        let mut t = self.table.lock().unwrap_or_else(|e| e.into_inner());
        t.forget_old(Instant::now());
        if let Some(e) = t.live.get(&hello.id) {
            if e.owner != owner {
                return Attach::Refused(io, code::GONE);
            }
            // A CREATE for a live session is a client that moved before it
            // heard the ACCEPT: it resumes like any other connection.
            let mut st = e.shared.lock();
            if hello.seq <= st.seq {
                return Attach::Stale;
            }
            st.seq = hello.seq;
            st.incoming = Some(Incoming { io, hello });
            st.wake_task();
            return Attach::Handed;
        }
        if !hello.create || t.ended_ids.contains(&hello.id) {
            return Attach::Refused(io, code::GONE);
        }
        let Some(dest) = hello.dest.clone().filter(|d| !super::is_dest(d)) else {
            return Attach::Refused(io, code::REJECTED);
        };
        // Nothing reaches a client before the server's first ACCEPT.
        if hello.rx != 0 {
            return Attach::Refused(io, code::PROTOCOL);
        }
        let (mut core, handle) = Core::new(false, hello.id, dest, super::SERVER, super::pool());
        core.shared.lock().seq = hello.seq;
        let link = match core.server_link(io, &hello) {
            Ok(l) => l,
            Err(io) => return Attach::Refused(io, code::PROTOCOL),
        };
        t.live.insert(
            hello.id,
            Entry {
                shared: core.shared.clone(),
                owner,
            },
        );
        Attach::Created(Box::new((core, link, handle)))
    }
}

impl Engine {
    /// A connection to the resume destination through a proxy inbound:
    /// create a session and route its destination like any connection, or
    /// hand the connection to the session it resumes.
    pub(crate) async fn serve_resume(&self, meta: Metadata, mut io: Stream) -> io::Result<()> {
        let hello = tokio::time::timeout(HANDSHAKE_TIMEOUT, frame::read_hello(&mut io))
            .await
            .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "resume: no HELLO")))?;
        let owner = Owner {
            inbound: meta.inbound.clone(),
            user: meta.user.clone(),
        };
        match self.resume.attach(owner, hello, io) {
            Attach::Created(created) => {
                let (core, link, handle) = *created;
                debug!(inbound = %meta.inbound, dest = %core.dest, "resume: session created");
                let mut m = Metadata::new(
                    meta.inbound.clone(),
                    meta.inbound_type,
                    Network::Tcp,
                    meta.source,
                    core.dest.clone(),
                );
                m.user = meta.user.clone();
                tokio::spawn(run(self.resume.table.clone(), core, link));
                self.route_tcp(m, handle).await
            }
            Attach::Handed | Attach::Stale => Ok(()),
            Attach::Refused(io, c) => {
                debug!(inbound = %meta.inbound, code = c, "resume: refused");
                refuse(io, c).await;
                Ok(())
            }
        }
    }
}

async fn refuse(mut io: Stream, c: u8) {
    let mut out = Vec::new();
    frame::put_rst(&mut out, c);
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        io.write_all(&out).await?;
        io.shutdown().await
    })
    .await;
}

/// Drive a session until it ends, waiting [`super::GRACE`] for a new
/// connection whenever it loses one.
async fn run(table: Arc<Mutex<Table>>, mut core: Core, mut link: Link) {
    loop {
        let incoming = match std::future::poll_fn(|cx| core.poll_link(&mut link, cx)).await {
            End::Done => break,
            End::Recheck => continue,
            End::Replaced => core.shared.lock().incoming.take(),
            End::Lost(why) => {
                debug!(dest = %core.dest, reason = ?why, "resume: connection lost; holding the session");
                drop(link);
                tokio::time::timeout(super::GRACE, std::future::poll_fn(|cx| core.poll_incoming(cx)))
                    .await
                    .unwrap_or_else(|_| {
                        debug!(dest = %core.dest, "resume: no connection within the grace period");
                        None
                    })
            }
        };
        let Some(Incoming { io, hello }) = incoming else {
            break;
        };
        link = match core.server_link(io, &hello) {
            Ok(l) => l,
            Err(io) => {
                refuse(io, code::PROTOCOL).await;
                break;
            }
        };
    }
    core.close();
    table.lock().unwrap_or_else(|e| e.into_inner()).end(core.id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use sbr_core::{Destination, Host};

    fn hello(id: u8, seq: u32) -> Hello {
        Hello {
            id: [id; 16],
            create: true,
            seq,
            rx: 0,
            limit: frame::INITIAL,
            buffer: 1 << 20,
            dest: Some(Destination::new(Host::Domain("example.com".into()), 443)),
        }
    }

    fn conn() -> Stream {
        Box::new(tokio::io::duplex(64).0)
    }

    /// A client that moves before the ACCEPT reaches it sends CREATE again,
    /// on a later connection: that resumes the session it already has.
    #[tokio::test]
    async fn a_repeated_create_resumes_the_session() {
        let server = Server::default();
        let owner = Owner {
            inbound: "in".into(),
            user: None,
        };
        let _created = match server.attach(owner.clone(), hello(1, 0), conn()) {
            Attach::Created(c) => c,
            _ => panic!("first CREATE"),
        };
        assert!(matches!(
            server.attach(owner.clone(), hello(1, 2), conn()),
            Attach::Handed
        ));
        assert!(matches!(
            server.attach(owner.clone(), hello(1, 1), conn()),
            Attach::Stale
        ));
        // The first connection never arrived: a later one creates it.
        let created = match server.attach(owner.clone(), hello(2, 3), conn()) {
            Attach::Created(c) => c,
            _ => panic!("CREATE on a later connection"),
        };
        assert_eq!(created.0.shared.lock().seq, 3);
        assert!(matches!(server.attach(owner, hello(2, 3), conn()), Attach::Stale));
    }
}
