//! Observe the TCP stream to the exit server. A pooled session keeps this
//! stream across selection changes, while a reconnect gets a new observer.
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Instant;

use sbr_core::{Destination, Outbound, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{DETOUR, GroupEnv};
use crate::health::{self, Activity, Finish, Observed, Signal, Watched};

impl GroupEnv {
    pub(super) async fn connect_member(
        self: &Arc<Self>,
        member: &Arc<dyn Outbound>,
        dest: &Destination,
    ) -> io::Result<Stream> {
        if DETOUR.try_with(|_| ()).is_err() || member.as_group().is_some() || self.containing(member.tag()).is_empty() {
            return member.connect(dest).await;
        }
        let opened = Instant::now();
        let stream = member
            .connect(dest)
            .await
            .inspect_err(|_| self.suspect_carrier(member.tag(), Signal::Connect))?;
        let flow = Arc::new(Flow {
            env: Arc::downgrade(self),
            tag: member.tag().into(),
            activity: Arc::default(),
            sent: AtomicU64::new(0),
            received: AtomicU64::new(0),
        });
        let watch = flow.clone();
        let task = tokio::spawn(async move {
            health::watch_activity(&watch.activity, &watch.sent, &watch.received, |event| {
                if let Watched::Stalled(signal) = event {
                    watch.suspect(signal);
                }
            })
            .await
        });
        Ok(Box::new(Carrier {
            inner: Observed::new(stream, flow.activity.clone()),
            flow,
            opened,
            last_proof: None,
            task: task.abort_handle(),
        }))
    }

    fn suspect_carrier(self: &Arc<Self>, tag: &str, signal: Signal) {
        let Some(leaf) = self.leaf(tag) else { return };
        let carrying = signal == Signal::Closed && self.tracker.carrying(tag, None);
        if self.health.with(tag, |r| {
            let now = Instant::now();
            if carrying {
                r.carrying(now);
            }
            r.carrier_probe(now, signal)
        }) {
            let url = self.containing(tag).iter().find_map(|g| g.url.clone());
            let env = self.clone();
            self.spawn(async move { env.check(leaf, url, true).await });
        }
    }
}

struct Flow {
    env: Weak<GroupEnv>,
    tag: String,
    activity: Arc<Activity>,
    sent: AtomicU64,
    received: AtomicU64,
}

impl Flow {
    fn suspect(&self, signal: Signal) {
        if let Some(env) = self.env.upgrade() {
            env.suspect_carrier(&self.tag, signal);
        }
    }
}

struct Carrier {
    inner: Observed<Stream, Arc<Activity>>,
    flow: Arc<Flow>,
    opened: Instant,
    last_proof: Option<Instant>,
    task: tokio::task::AbortHandle,
}

impl Drop for Carrier {
    fn drop(&mut self) {
        self.task.abort();
        let flow = &self.flow;
        if let Some(Finish::Failed(signal)) = flow
            .activity
            .finish(flow.sent.load(Relaxed), flow.received.load(Relaxed))
        {
            flow.suspect(signal);
        }
    }
}

impl AsyncRead for Carrier {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        let n = (buf.filled().len() - before) as u64;
        if n > 0 {
            let f = &self.flow;
            let prior = f.received.fetch_add(n, Relaxed);
            let refresh = self.last_proof.is_none_or(|t| t.elapsed() >= health::STALL);
            f.activity.on_down();
            if prior + n >= health::PROOF_BYTES
                && (prior < health::PROOF_BYTES || refresh)
                && let Some(env) = f.env.upgrade()
            {
                env.health.with(&f.tag, |r| {
                    r.prove(self.opened);
                    r.carrying(Instant::now());
                });
                self.last_proof = Some(Instant::now());
            }
        }
        result
    }
}

impl AsyncWrite for Carrier {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result
            && n > 0
        {
            self.flow.sent.fetch_add(n as u64, Relaxed);
            self.flow.activity.on_up();
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
