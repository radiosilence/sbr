//! HTTP/2 for XHTTP: one lazily dialed connection per XMUX slot, a response
//! body reader and a request body writer.

use std::future::{Future as _, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker, ready};

use bytes::{Buf, Bytes};
use http2::client::{ResponseFuture, SendRequest};
use http2::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OnceCell, oneshot};
use tracing::debug;

use super::super::ServerDialer;
use super::super::h2::h2_err;

/// Chrome's windows: 6 MiB per stream and 15 MiB per connection. iOS, tvOS
/// and visionOS keep 2 MiB and 4 MiB, because a server can park a whole
/// connection window unread while the app stalls, XMUX opens several
/// connections, and the extension is killed at about 50 MB. Only the CDN and
/// the server see these values, inside TLS; the frames' sizes are the same.
const STREAM_WINDOW: u32 = if crate::MOBILE { 2 } else { 6 } * 1024 * 1024;
const CONN_WINDOW: u32 = if crate::MOBILE { 4 } else { 15 } * 1024 * 1024;
/// Advertised and enforced on responses: Chrome's 256 KiB, or on mobile
/// the 64 KiB every other HTTP/2 and HTTP/3 client in sbr accepts.
const MAX_HEADER_LIST: u32 = if crate::MOBILE {
    crate::transport::MAX_RESPONSE_HEADERS
} else {
    256 * 1024
};

/// Chrome's HTTP/2 connection as the CDN, a TLS-terminating middlebox or
/// (through the first records' sizes) a passive observer sees it: Chromium's
/// `net/http/http_network_session.cc` and `net/spdy`, checked against
/// Chrome 158. The Akamai-format fingerprint is
/// `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p` (on mobile
/// `4:2097152`, `6:65536` and `4128769`, from the limits above), and every HEADERS
/// frame carries the PRIORITY flag, a dependency on stream 0 and the weight
/// Chrome gives a `fetch()` (`Priority: u=1`, weight 220).
///
/// The dependency is not exclusive, where Chrome's is. `http2` applies one
/// dependency to every HEADERS, and an exclusive one on stream 0 makes each
/// new stream the root's only child with every open stream beneath it
/// (RFC 7540, 5.3.3): a front that honours the tree, as Cloudflare does
/// without its own prioritisation, would give the newest stream all the
/// bandwidth on a slow link and freeze older XMUX sessions. Siblings of equal
/// weight share it. Only the CDN sees the bit, and Chrome's later streams,
/// exclusive on the newest open one, would not match sbr's anyway.
fn chrome() -> http2::client::Builder {
    use http2::frame::{PseudoId, PseudoOrder, SettingId, SettingsOrder, StreamDependency, StreamId};
    let mut b = http2::client::Builder::new();
    b.header_table_size(64 * 1024)
        .enable_push(false)
        .initial_window_size(STREAM_WINDOW)
        .max_header_list_size(MAX_HEADER_LIST)
        .initial_connection_window_size(CONN_WINDOW)
        .settings_order(
            SettingsOrder::builder()
                .extend([
                    SettingId::HeaderTableSize,
                    SettingId::EnablePush,
                    SettingId::InitialWindowSize,
                    SettingId::MaxHeaderListSize,
                ])
                .build(),
        )
        .headers_pseudo_order(
            PseudoOrder::builder()
                .extend([PseudoId::Method, PseudoId::Authority, PseudoId::Scheme, PseudoId::Path])
                .build(),
        )
        // The wire carries weight - 1.
        .headers_stream_dependency(StreamDependency::new(StreamId::zero(), 219, false));
    b
}

/// Chrome's largest DATA payload (`kMaxSpdyFrameChunkSize` in Chromium's
/// `net/spdy/spdy_session.h`): with its 9-byte header, a full frame is one
/// 16 KiB TLS record, whatever frame size the server allows.
pub const MAX_DATA: usize = 16 * 1024 - 9;

/// Holds the client's writes until its first flush and hands them to the
/// stream as one write, so the preface, SETTINGS and WINDOW_UPDATE share a
/// TLS record as Chrome's do (`SpdySession::SendInitialData`); `http2`
/// writes the preface on its own. `flushed` fires once that write is out.
/// Reads wait for it too: a server SETTINGS already readable (TLS 1.3
/// 0.5-RTT data) would otherwise put its ACK into that first write.
///
/// After that, each write reaching the stream ends at a frame boundary, one
/// frame per write as Chrome's `SpdySession` writes them, so every frame is
/// sealed in TLS records of its own: a DATA frame of up to [`MAX_DATA`]
/// bytes is one record with its header, and a control frame `http2`
/// queued ahead of it does not push it across a record boundary.
struct ChromeWrites<S> {
    io: S,
    buf: Option<Vec<u8>>,
    flushed: Option<oneshot::Sender<()>>,
    reader: Option<Waker>,
    frame: FramePos,
}

/// Where the writes are within the current HTTP/2 frame.
#[derive(Clone, Copy, Default)]
struct FramePos {
    head: [u8; 9],
    seen: usize,
    left: usize,
}

impl FramePos {
    /// Moves over `data`, stopping at the end of the frame. Returns the bytes
    /// taken and whether the frame ended there.
    fn advance(&mut self, data: &[u8]) -> (usize, bool) {
        let mut i = 0;
        while i < data.len() {
            if self.seen < 9 {
                self.head[self.seen] = data[i];
                self.seen += 1;
                i += 1;
                if self.seen < 9 {
                    continue;
                }
                self.left = u32::from_be_bytes([0, self.head[0], self.head[1], self.head[2]]) as usize;
            } else {
                let k = self.left.min(data.len() - i);
                self.left -= k;
                i += k;
            }
            if self.left == 0 {
                *self = Self::default();
                return (i, true);
            }
        }
        (i, false)
    }

    /// How many bytes of `bufs` reach the end of the current frame (all of
    /// them if it continues past them).
    fn limit(mut self, bufs: &[io::IoSlice<'_>]) -> usize {
        let mut total = 0;
        for s in bufs {
            let (n, end) = self.advance(s);
            total += n;
            if end {
                break;
            }
        }
        total
    }

    fn consume(&mut self, bufs: &[io::IoSlice<'_>], mut n: usize) {
        for s in bufs {
            if n == 0 {
                break;
            }
            let k = s.len().min(n);
            self.advance(&s[..k]);
            n -= k;
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ChromeWrites<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.buf.is_some() {
            this.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_read(cx, out)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ChromeWrites<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[io::IoSlice::new(data)])
    }

    // Vectored, so a DATA frame's header and payload share a TLS record.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(b) = &mut this.buf {
            let n = bufs.iter().map(|s| s.len()).sum();
            for s in bufs {
                b.extend_from_slice(s);
            }
            return Poll::Ready(Ok(n));
        }
        let mut left = this.frame.limit(bufs);
        let mut frame = [io::IoSlice::new(&[]); 64];
        let mut k = 0;
        for s in bufs.iter().filter(|s| !s.is_empty()) {
            if left == 0 || k == frame.len() {
                break;
            }
            let take = s.len().min(left);
            frame[k] = io::IoSlice::new(&s[..take]);
            left -= take;
            k += 1;
        }
        let frame = &frame[..k];
        let n = ready!(Pin::new(&mut this.io).poll_write_vectored(cx, frame))?;
        this.frame.consume(frame, n);
        Poll::Ready(Ok(n))
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(b) = &mut this.buf {
            while !b.is_empty() {
                let n = ready!(Pin::new(&mut this.io).poll_write(cx, b))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                b.drain(..n);
            }
            this.buf = None;
            if let Some(w) = this.reader.take() {
                w.wake();
            }
        }
        ready!(Pin::new(&mut this.io).poll_flush(cx))?;
        if let Some(tx) = this.flushed.take() {
            let _ = tx.send(());
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[derive(Default)]
pub struct H2Conn {
    send: OnceCell<SendRequest<Bytes>>,
    dead: Arc<AtomicBool>,
}

impl H2Conn {
    pub fn is_closed(&self) -> bool {
        self.dead.load(Ordering::Relaxed)
    }

    async fn dial(
        &self,
        dialer: &ServerDialer,
        keepalive: Option<std::time::Duration>,
    ) -> io::Result<SendRequest<Bytes>> {
        let s = dialer
            .connect()
            .await
            .inspect_err(|_| self.dead.store(true, Ordering::Relaxed))?;
        let (flushed, first_flight) = oneshot::channel();
        let s = ChromeWrites {
            io: s,
            buf: Some(Vec::with_capacity(128)),
            flushed: Some(flushed),
            reader: None,
            frame: FramePos::default(),
        };
        let (send, mut conn) = chrome().handshake::<_, Bytes>(s).await.map_err(|e| {
            self.dead.store(true, Ordering::Relaxed);
            h2_err(e)
        })?;
        let dead = self.dead.clone();
        let ping = keepalive.and_then(|p| conn.ping_pong().map(|pp| (pp, p)));
        tokio::spawn(async move {
            let r = match ping {
                // Only when configured (`xmux.hKeepAlivePeriod`): pings wake
                // the radio even when the connection is idle.
                Some((mut pp, period)) => {
                    let pinger = async move {
                        loop {
                            tokio::time::sleep(period).await;
                            if pp.ping(http2::Ping::opaque()).await.is_err() {
                                break;
                            }
                        }
                    };
                    tokio::select! {
                        r = &mut conn => r,
                        () = pinger => Ok(()),
                    }
                }
                None => conn.await,
            };
            if let Err(e) = r {
                debug!(error = %e, "xhttp h2 connection closed");
            }
            dead.store(true, Ordering::Relaxed);
        });
        // The first HEADERS start a record of their own, as Chrome's do. An
        // error means the connection ended first, which the request reports.
        let _ = first_flight.await;
        Ok(send)
    }

    /// Send request headers (dialing first if this slot has no connection
    /// yet). With `end`, the request has no body.
    pub async fn request(
        &self,
        dialer: &ServerDialer,
        keepalive: Option<std::time::Duration>,
        req: http::Request<()>,
        end: bool,
    ) -> io::Result<(ResponseFuture, SendStream<Bytes>)> {
        let send = self
            .send
            .get_or_try_init(|| self.dial(dialer, keepalive))
            .await?
            .clone();
        let r = async {
            let mut send = send.ready().await?;
            send.send_request(req, end)
        }
        .await;
        r.map_err(|e| {
            self.dead.store(true, Ordering::Relaxed);
            h2_err(e)
        })
    }
}

/// Write `data` as the whole request body, waiting for flow-control
/// capacity so the caller learns when it has been handed to the connection.
pub async fn send_body(send: &mut SendStream<Bytes>, mut data: Bytes) -> io::Result<()> {
    if data.is_empty() {
        return send.send_data(Bytes::new(), true).map_err(h2_err);
    }
    while !data.is_empty() {
        // Capacity left over from the last grant first: `poll_capacity` only
        // reports new capacity, and a DATA frame takes at most MAX_DATA.
        let cap = match send.capacity() {
            0 => {
                send.reserve_capacity(data.len());
                super::progress("upload", async {
                    poll_fn(|cx| send.poll_capacity(cx))
                        .await
                        .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?
                        .map_err(h2_err)
                })
                .await?
            }
            cap => cap,
        };
        if cap == 0 {
            continue;
        }
        let chunk = data.split_to(cap.min(data.len()).min(MAX_DATA));
        send.send_data(chunk, data.is_empty()).map_err(h2_err)?;
    }
    Ok(())
}

/// Wait for a response, check it is 200, then read and discard its body
/// (stream-up's upload response carries only padding).
pub async fn drain(resp: ResponseFuture) -> io::Result<()> {
    let resp = resp.await.map_err(h2_err)?;
    if resp.status() != http::StatusCode::OK {
        return Err(io::Error::other(format!("xhttp: bad status code: {}", resp.status())));
    }
    let mut body = resp.into_body();
    while let Some(d) = body.data().await {
        let d = d.map_err(h2_err)?;
        let _ = body.flow_control().release_capacity(d.len());
    }
    Ok(())
}

enum Recv {
    Response(ResponseFuture),
    Body(RecvStream),
    Done,
}

/// A download: the body of a 200 response.
pub struct H2Down {
    recv: Recv,
    cur: Bytes,
}

impl H2Down {
    pub fn new(resp: ResponseFuture) -> Self {
        Self {
            recv: Recv::Response(resp),
            cur: Bytes::new(),
        }
    }
}

impl AsyncRead for H2Down {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.cur.is_empty() {
                let n = this.cur.len().min(out.remaining());
                out.put_slice(&this.cur[..n]);
                this.cur.advance(n);
                return Poll::Ready(Ok(()));
            }
            match &mut this.recv {
                Recv::Response(f) => {
                    let resp = ready!(Pin::new(f).poll(cx)).map_err(h2_err)?;
                    if resp.status() != http::StatusCode::OK {
                        this.recv = Recv::Done;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            format!("xhttp: unexpected status: {}", resp.status()),
                        )));
                    }
                    this.recv = Recv::Body(resp.into_body());
                }
                Recv::Body(b) => match ready!(b.poll_data(cx)) {
                    Some(Ok(d)) => {
                        let _ = b.flow_control().release_capacity(d.len());
                        this.cur = d;
                    }
                    Some(Err(e)) if e.reason() == Some(http2::Reason::NO_ERROR) => this.recv = Recv::Done,
                    Some(Err(e)) => return Poll::Ready(Err(h2_err(e))),
                    None => this.recv = Recv::Done,
                },
                Recv::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::IoSlice;

    use super::FramePos;

    fn frame(len: usize) -> Vec<u8> {
        let mut f = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, 0, 0, 0, 0, 0, 1];
        f.resize(9 + len, 7);
        f
    }

    #[test]
    fn a_write_stops_at_the_end_of_its_frame() {
        let a = frame(13);
        let b = frame(4);
        let pos = FramePos::default();
        assert_eq!(pos.limit(&[IoSlice::new(&a), IoSlice::new(&b)]), a.len());
        // A frame header and payload in separate slices, as http2 chains them.
        let c = frame(2000);
        assert_eq!(
            pos.limit(&[IoSlice::new(&c[..9]), IoSlice::new(&c[9..]), IoSlice::new(&a)]),
            c.len()
        );
        // An empty frame (a SETTINGS ACK) ends with its header.
        let ack = frame(0);
        assert_eq!(pos.limit(&[IoSlice::new(&[ack.clone(), a.clone()].concat())]), 9);
    }

    #[test]
    fn partial_writes_keep_the_position() {
        let a = [frame(100), frame(5)].concat();
        let mut pos = FramePos::default();
        // 4 bytes of the header, then the rest of the first frame.
        pos.consume(&[IoSlice::new(&a[..4])], 4);
        assert_eq!(pos.limit(&[IoSlice::new(&a[4..])]), 105);
        pos.consume(&[IoSlice::new(&a[4..109])], 105);
        assert_eq!(pos.limit(&[IoSlice::new(&a[109..])]), 14);
    }
}
