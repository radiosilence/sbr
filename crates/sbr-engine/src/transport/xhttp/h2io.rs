//! HTTP/2 for XHTTP: one lazily dialed connection per XMUX slot, a response
//! body reader and a request body writer.

use std::collections::HashMap;
use std::future::{Future as _, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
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
/// queued ahead of it does not push it across a record boundary, except
/// for the [`Padding`] sealed with a stream's first DATA frames.
struct ChromeWrites<S> {
    io: S,
    buf: Option<Vec<u8>>,
    flushed: Option<oneshot::Sender<()>>,
    reader: Option<Waker>,
    frame: FramePos,
    pad: Padding,
}

/// Where the writes are within the current HTTP/2 frame.
#[derive(Clone, Copy, Default)]
struct FramePos {
    head: [u8; 9],
    seen: usize,
    left: usize,
}

impl FramePos {
    fn is_start(&self) -> bool {
        self.seen == 0
    }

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

/// The HTTP/2 frame types draft-bishop-httpbis-grease sets aside for
/// greasing (`0x0b + 0x1f * N`), the values Chromium picks its own GREASE
/// frames from. No RFC reserves them, but none is assigned. A receiver
/// discards a frame of a type it does not know (RFC 9113, 5.5), and such a
/// frame is not flow-controlled.
const GREASE_TYPES: [u8; 8] = [0x0b, 0x2a, 0x49, 0x68, 0x87, 0xa6, 0xc5, 0xe4];
/// DATA frames padded at the start of each XHTTP upload: Vision's
/// `NumberOfPacketToFilter`. packet-up pads its first this many POSTs.
pub const PADDED_FRAMES: u8 = 8;
/// Streams tracked at once. Past it, the lowest (oldest) is dropped: an
/// upload the server reset before all its padded frames were sent.
const PADDED_STREAMS: usize = 1024;
const RECORD: usize = 16 * 1024;

/// Uploads to pad, by stream, with the DATA frames padded so far. Marked by
/// [`H2Conn::request`] and read by the connection's writer.
type PadStreams = Arc<Mutex<HashMap<u32, u8>>>;

/// Hides the sizes of the inner connection's handshake records. The first
/// [`PADDED_FRAMES`] DATA frames of an upload carry the first records of a
/// proxied connection (its ClientHello and Finished), and each is sealed
/// together with a frame of a [`GREASE_TYPES`] type, so the TLS record
/// holding both no longer gives their size away. The lengths are Vision's:
/// for a frame under 900 bytes the DATA and padding payloads come to 900 to
/// 1399 bytes, and a longer frame grows by 9 to 264. Only the server (or the
/// CDN) sees the extra frame, inside TLS, and discards it.
///
/// The padding hides a frame only when the TLS stream takes both in one
/// write. Under backpressure it may take part of them, and the rest of the
/// frame is then sealed in a record of its own.
#[derive(Default)]
struct Padding {
    /// The frame to write ahead of the current one, and how much of it is
    /// written.
    frame: Vec<u8>,
    sent: usize,
    /// Whether the current frame has been looked at.
    decided: bool,
    streams: PadStreams,
}

impl Padding {
    /// Looks at the header of the frame about to be written, and queues the
    /// padding frame for it if it gets one. Without `vectored` the padding
    /// could not share the frame's record, so none is queued, but the
    /// streams are still counted down.
    fn next_frame(&mut self, head: &[u8; 9], vectored: bool) {
        self.decided = true;
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let (ty, end_stream) = (head[3], head[4] & 1 == 1);
        let sid = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
        // DATA, or RST_STREAM ending an upload early.
        if ty != 0 && ty != 3 {
            return;
        }
        {
            let mut streams = self.streams.lock().unwrap_or_else(PoisonError::into_inner);
            if ty == 3 {
                streams.remove(&sid);
                return;
            }
            let Some(count) = streams.get_mut(&sid) else {
                return;
            };
            *count += 1;
            if end_stream || *count == PADDED_FRAMES {
                streams.remove(&sid);
            }
        }
        if !vectored {
            return;
        }
        let pad = if len < 900 {
            900 + fastrand::usize(..500) - len
        } else {
            fastrand::usize(..256)
        };
        if 9 + len + 9 + pad > RECORD {
            return;
        }
        self.frame.clear();
        self.sent = 0;
        self.frame.extend_from_slice(&(pad as u32).to_be_bytes()[1..]);
        self.frame.push(GREASE_TYPES[fastrand::usize(..GREASE_TYPES.len())]);
        // No flags, stream 0, and a zeroed payload.
        self.frame.resize(9 + pad, 0);
    }

    fn pending(&self) -> &[u8] {
        &self.frame[self.sent..]
    }

    fn wrote(&mut self, n: usize) {
        self.sent += n;
        if self.sent == self.frame.len() {
            self.frame.clear();
            self.sent = 0;
        }
    }
}

/// The first 9 bytes of `bufs`, if there are that many.
fn frame_head(bufs: &[io::IoSlice<'_>]) -> Option<[u8; 9]> {
    let mut head = [0; 9];
    let mut n = 0;
    for b in bufs.iter().flat_map(|s| s.iter()) {
        head[n] = *b;
        n += 1;
        if n == 9 {
            return Some(head);
        }
    }
    None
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
        if !this.pad.decided
            && this.frame.is_start()
            && let Some(head) = frame_head(bufs)
        {
            this.pad.next_frame(&head, this.io.is_write_vectored());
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
        loop {
            let pad = this.pad.pending().len();
            let n = if pad == 0 {
                ready!(Pin::new(&mut this.io).poll_write_vectored(cx, frame))?
            } else {
                let mut all = [io::IoSlice::new(&[]); 65];
                all[0] = io::IoSlice::new(this.pad.pending());
                all[1..=k].copy_from_slice(frame);
                ready!(Pin::new(&mut this.io).poll_write_vectored(cx, &all[..=k]))?
            };
            if n == 0 {
                return Poll::Ready(Ok(0));
            }
            this.pad.wrote(n.min(pad));
            let n = n.saturating_sub(pad);
            if n == 0 && k > 0 {
                continue;
            }
            this.frame.consume(frame, n);
            if this.frame.is_start() {
                this.pad.decided = false;
            }
            return Poll::Ready(Ok(n));
        }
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
        // Part of a padding frame is finished, so the stream stays at a frame
        // boundary. One not yet started waits for its DATA frame's write.
        while this.pad.sent > 0 {
            let n = ready!(Pin::new(&mut this.io).poll_write(cx, this.pad.pending()))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            this.pad.wrote(n);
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
    pad: PadStreams,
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
            pad: Padding {
                streams: self.pad.clone(),
                ..Padding::default()
            },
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
    /// yet). With `end`, the request has no body. With `pad`, the body's
    /// first DATA frames are padded ([`Padding`]): set for the requests that
    /// carry the start of a proxied connection.
    pub async fn request(
        &self,
        dialer: &ServerDialer,
        keepalive: Option<std::time::Duration>,
        req: http::Request<()>,
        end: bool,
        pad: bool,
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
        let (resp, send) = r.map_err(|e| {
            self.dead.store(true, Ordering::Relaxed);
            h2_err(e)
        })?;
        // Marked before the caller can send DATA, so its first frame is
        // padded.
        if pad && !end {
            let mut streams = self.pad.lock().unwrap_or_else(PoisonError::into_inner);
            if streams.len() >= PADDED_STREAMS
                && let Some(&oldest) = streams.keys().min()
            {
                streams.remove(&oldest);
            }
            streams.insert(send.stream_id().into(), 0);
        }
        Ok((resp, send))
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
    use std::io::{self, IoSlice};
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncWrite, AsyncWriteExt};

    use super::{ChromeWrites, FramePos, GREASE_TYPES, MAX_DATA, PADDED_FRAMES, Padding};

    fn frame_of(ty: u8, flags: u8, sid: u32, len: usize) -> Vec<u8> {
        let mut f = (len as u32).to_be_bytes()[1..].to_vec();
        f.extend([ty, flags]);
        f.extend(sid.to_be_bytes());
        f.resize(9 + len, 7);
        f
    }

    fn frame(len: usize) -> Vec<u8> {
        frame_of(0, 0, 1, len)
    }

    fn head(ty: u8, flags: u8, sid: u32, len: usize) -> [u8; 9] {
        frame_of(ty, flags, sid, len)[..9].try_into().unwrap()
    }

    /// Splits `out` into (type, payload length) per frame.
    fn frames(mut out: &[u8]) -> Vec<(u8, usize)> {
        let mut v = Vec::new();
        while out.len() >= 9 {
            let len = u32::from_be_bytes([0, out[0], out[1], out[2]]) as usize;
            v.push((out[3], len));
            out = &out[9 + len..];
        }
        assert!(out.is_empty());
        v
    }

    fn mark(p: &Padding, sid: u32) {
        p.streams.lock().unwrap().insert(sid, 0);
    }

    #[test]
    fn a_marked_uploads_first_frames_are_padded() {
        let mut p = Padding::default();
        p.next_frame(&head(0, 0, 1, 80), true);
        assert!(p.frame.is_empty(), "stream 1 is not marked");
        mark(&p, 3);
        for _ in 0..PADDED_FRAMES {
            p.next_frame(&head(0, 0, 3, 80), true);
            let payloads = 80 + p.frame.len() - 9;
            assert!((900..1400).contains(&payloads), "payloads {payloads}");
            assert!(GREASE_TYPES.contains(&p.frame[3]));
            assert_eq!(p.frame[4..9], [0; 5], "no flags, stream 0");
            assert_eq!(frames(&p.frame), [(p.frame[3], p.frame.len() - 9)]);
            p.frame.clear();
        }
        p.next_frame(&head(0, 0, 3, 80), true);
        assert!(p.frame.is_empty(), "past the padded frames");
        assert!(p.streams.lock().unwrap().is_empty());
    }

    #[test]
    fn without_vectored_writes_nothing_is_padded_but_streams_count_down() {
        let mut p = Padding::default();
        mark(&p, 1);
        for _ in 0..PADDED_FRAMES {
            p.next_frame(&head(0, 0, 1, 80), false);
            assert!(p.frame.is_empty());
        }
        assert!(p.streams.lock().unwrap().is_empty());
    }

    #[test]
    fn long_frames_get_less_and_full_ones_none() {
        let mut p = Padding::default();
        mark(&p, 1);
        p.next_frame(&head(0, 0, 1, 2000), true);
        assert!((9..9 + 256).contains(&p.frame.len()), "{}", p.frame.len());
        p.frame.clear();
        p.next_frame(&head(0, 0, 1, MAX_DATA), true);
        assert!(p.frame.is_empty(), "a full frame fills its record");
    }

    #[test]
    fn end_stream_and_reset_end_an_uploads_padding() {
        let mut p = Padding::default();
        mark(&p, 3);
        p.next_frame(&head(0, 1, 3, 80), true);
        assert!(!p.frame.is_empty(), "the last frame is padded");
        p.frame.clear();
        p.next_frame(&head(0, 0, 3, 80), true);
        assert!(p.frame.is_empty());
        mark(&p, 5);
        p.next_frame(&head(3, 0, 5, 4), true);
        assert!(p.frame.is_empty(), "RST_STREAM is not padded");
        p.next_frame(&head(0, 0, 5, 80), true);
        assert!(p.frame.is_empty());
        assert!(p.streams.lock().unwrap().is_empty());
    }

    /// Records each write, taking at most `max` bytes of it.
    struct Rec {
        writes: Vec<Vec<u8>>,
        max: usize,
    }

    impl AsyncWrite for Rec {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            self.poll_write_vectored(cx, &[IoSlice::new(buf)])
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let w: Vec<u8> = bufs.iter().flat_map(|s| s.iter().copied()).take(this.max).collect();
            let n = w.len();
            this.writes.push(w);
            Poll::Ready(Ok(n))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn writer(max: usize) -> ChromeWrites<Rec> {
        ChromeWrites {
            io: Rec {
                writes: Vec::new(),
                max,
            },
            buf: None,
            flushed: None,
            reader: None,
            frame: FramePos::default(),
            pad: Padding::default(),
        }
    }

    #[tokio::test]
    async fn padding_shares_the_data_frames_write() {
        let mut w = writer(usize::MAX);
        mark(&w.pad, 1);
        let headers = frame_of(1, 4, 1, 20);
        let data = frame_of(0, 0, 1, 100);
        w.write_all(&headers).await.unwrap();
        let n = w
            .write_vectored(&[IoSlice::new(&data[..9]), IoSlice::new(&data[9..])])
            .await
            .unwrap();
        assert_eq!(n, data.len());
        let writes = &w.io.writes;
        assert_eq!(writes.len(), 2);
        assert_eq!(writes[0], headers);
        let f = frames(&writes[1]);
        assert_eq!(f.len(), 2);
        assert!(GREASE_TYPES.contains(&f[0].0));
        assert!(writes[1].ends_with(&data));
        assert!((900..1400).contains(&(f[0].1 + f[1].1)));
    }

    #[tokio::test]
    async fn partial_writes_finish_the_padding_before_the_frame() {
        let mut w = writer(7);
        mark(&w.pad, 1);
        let headers = frame_of(1, 4, 1, 20);
        let data = frame_of(0, 0, 1, 100);
        w.write_all(&headers).await.unwrap();
        w.write_all(&data).await.unwrap();
        w.flush().await.unwrap();
        let out = w.io.writes.concat();
        let f = frames(&out);
        assert_eq!(f.len(), 3, "{f:?}");
        assert_eq!(f[0], (1, 20));
        assert!(GREASE_TYPES.contains(&f[1].0));
        assert_eq!(f[2], (0, 100));
        assert!(out.ends_with(&data));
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
