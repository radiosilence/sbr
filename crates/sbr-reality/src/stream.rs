//! The established connection: TLS 1.3 application data records over `S`.

use std::io::{self, IoSlice};
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf as TokioReadBuf};

use crate::keys::{CipherSuite, RecordKey, TAG_LEN};
use crate::record::{
    CT_ALERT, CT_APPLICATION_DATA, CT_HANDSHAKE, HEADER_LEN, HandshakeBuf, MAX_WRITE_RECORD, ReadBuf, alert_error,
    invalid, seal_record, seal_record_with,
};

const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_KEY_UPDATE: u8 = 24;

/// Write at most this much ciphertext per underlying write: a 64 KiB relay
/// write goes out in one syscall. The buffer only grows this large when the
/// caller writes this much at once (iOS relays 16 KiB).
const MAX_WRITE_BATCH: usize = 4 * MAX_WRITE_RECORD;

/// Rotate AES-GCM write keys well before the RFC 8446 §5.5 limit (2^24.5 records).
const REKEY_AFTER_RECORDS: u64 = 1 << 23;

/// A TLS 1.3 client connection over `S` (REALITY or browser-fingerprinted TLS).
///
/// Reads decrypt in place in one fixed buffer; writes encrypt into one reused
/// buffer. Writes return as soon as data is encrypted; `poll_flush` pushes it
/// out. KeyUpdate and NewSessionTicket are handled internally.
pub struct TlsStream<S> {
    io: S,
    rb: ReadBuf,
    read_key: RecordKey,
    write_key: RecordKey,
    /// Decrypted application data not yet returned, inside `rb`.
    plaintext: Range<usize>,
    /// Post-handshake handshake messages split across records (rare).
    hs: HandshakeBuf,
    wbuf: Vec<u8>,
    wpos: usize,
    /// KeyUpdate to send before the next application data: Some(request_update).
    key_update: Option<bool>,
    read_closed: bool,
    /// An error met while handing out further buffered records, reported
    /// on the next read.
    read_error: Option<io::Error>,
    /// Decrypt one record per read (XTLS Vision may leave TLS after any record).
    one_record: bool,
    write_closed: bool,
    alpn: Option<Vec<u8>>,
    group: u16,
    /// Largest plaintext per record (the server's record_size_limit, if any).
    max_fragment: usize,
}

impl<S> TlsStream<S> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        io: S,
        rb: ReadBuf,
        read_key: RecordKey,
        write_key: RecordKey,
        wbuf: Vec<u8>,
        alpn: Option<Vec<u8>>,
        group: u16,
        max_fragment: usize,
    ) -> Self {
        Self {
            io,
            rb,
            read_key,
            write_key,
            plaintext: 0..0,
            hs: HandshakeBuf::default(),
            wbuf,
            wpos: 0,
            key_update: None,
            read_closed: false,
            read_error: None,
            one_record: false,
            write_closed: false,
            alpn,
            group,
            max_fragment,
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.io
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.io
    }

    /// The protocol the server picked from our ALPN list, if any.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// The key exchange group of the handshake (IANA id: 0x001d X25519,
    /// 0x11ec X25519MLKEM768, 0x0017 secp256r1).
    pub fn key_exchange_group(&self) -> u16 {
        self.group
    }

    pub fn cipher_suite(&self) -> CipherSuite {
        self.write_key.suite
    }

    /// Leaves TLS for the raw stream (XTLS Vision "direct" mode): returns the
    /// decrypted bytes not yet read, then the ciphertext bytes read past the
    /// last processed record, which belong to whatever follows on the raw
    /// stream. Records are processed one at a time, so nothing past the
    /// current one has been decrypted. Don't read from this stream afterwards.
    pub fn take_buffered(&mut self) -> Vec<u8> {
        let mut out = self.rb.slice(self.plaintext.clone()).to_vec();
        self.plaintext = 0..0;
        out.extend_from_slice(&self.rb.take_unread());
        out
    }

    /// Decrypt at most one record per read, so that [`TlsStream::take_buffered`]
    /// never holds decrypted bytes past the record just read. Off by default:
    /// a read then drains every complete record already buffered.
    pub fn limit_to_records(&mut self, on: bool) {
        self.one_record = on;
    }

    /// Queues a KeyUpdate (update_requested) sent before the next write or flush:
    /// both directions move to fresh traffic keys.
    pub fn refresh_traffic_keys(&mut self) {
        self.key_update = Some(true);
    }

    fn queue_key_update(&mut self) {
        if let Some(request) = self.key_update.take() {
            seal_record(
                &mut self.write_key,
                &mut self.wbuf,
                CT_HANDSHAKE,
                &[HS_KEY_UPDATE, 0, 0, 1, request as u8],
            );
            self.write_key = self.write_key.updated();
        }
    }

    /// Handles one record; may expose plaintext.
    fn process_record(&mut self) -> io::Result<bool> {
        let Some(rec) = self.rb.next()? else { return Ok(false) };
        if rec.typ != CT_APPLICATION_DATA {
            return Err(match rec.typ {
                CT_ALERT => alert_error(self.rb.body(&rec)),
                _ => invalid("unprotected TLS record after handshake"),
            });
        }
        let (ty, range) = self.rb.open(&mut self.read_key, &rec)?;
        match ty {
            CT_APPLICATION_DATA => {
                if !self.hs.is_empty() {
                    return Err(invalid("application data inside a fragmented handshake message"));
                }
                self.plaintext = range;
            }
            CT_HANDSHAKE => {
                self.hs.push(self.rb.slice(range));
                while let Some(msg) = self.hs.next_message()? {
                    match msg[0] {
                        HS_NEW_SESSION_TICKET => {} // sessions are not resumed
                        HS_KEY_UPDATE => {
                            let request = match &msg[4..] {
                                [0] => false,
                                [1] => true,
                                _ => return Err(invalid("malformed KeyUpdate")),
                            };
                            if !self.hs.is_empty() {
                                return Err(invalid("KeyUpdate not at a record boundary"));
                            }
                            self.read_key = self.read_key.updated();
                            if request && self.key_update.is_none() {
                                self.key_update = Some(false);
                            }
                        }
                        _ => return Err(invalid("unexpected post-handshake message")),
                    }
                }
            }
            CT_ALERT => match self.rb.slice(range.clone()) {
                [_, 0] => self.read_closed = true, // close_notify
                b => return Err(alert_error(b)),
            },
            _ => return Err(invalid("unexpected TLS record type")),
        }
        Ok(true)
    }

    fn rekey_if_needed(&mut self) {
        if self.write_key.seq >= REKEY_AFTER_RECORDS && self.write_key.suite.needs_rekey() && self.key_update.is_none()
        {
            self.key_update = Some(false);
        }
    }
}

impl<S: AsyncWrite + Unpin> TlsStream<S> {
    fn poll_write_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.wpos < self.wbuf.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.wbuf[self.wpos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.wpos += n;
        }
        self.wbuf.clear();
        self.wpos = 0;
        Poll::Ready(Ok(()))
    }

    /// Encrypts the slices' bytes as consecutive records of up to
    /// `max_fragment` bytes. Returns the bytes taken: all of them, or as many
    /// whole records as fit in one batch.
    ///
    /// `vectored` is a caller writing a frame header and its payload
    /// together (HTTP/2). Its records never end in a small tail: the last two
    /// share what remains evenly, and a write at most one record past a batch
    /// is taken whole, so a 9-byte header never ends up sealed alone.
    fn poll_seal(&mut self, cx: &mut Context<'_>, bufs: &[IoSlice<'_>], vectored: bool) -> Poll<io::Result<usize>> {
        ready!(self.poll_write_out(cx))?;
        if self.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let total: usize = bufs.iter().map(|b| b.len()).sum();
        if total == 0 {
            return Poll::Ready(Ok(0));
        }
        self.queue_key_update();
        let mut src = bufs.iter().map(|b| &b[..]);
        let mut cur: &[u8] = &[];
        let fragment = self.max_fragment;
        let whole = vectored && total.div_ceil(fragment) <= MAX_WRITE_BATCH / MAX_WRITE_RECORD + 1;
        let mut n = 0;
        while n < total {
            let left = total - n;
            let chunk = if vectored && left > fragment && left <= 2 * fragment {
                left.div_ceil(2)
            } else {
                left.min(fragment)
            };
            if n > 0 && !whole && self.wbuf.len() + HEADER_LEN + chunk + 1 + TAG_LEN > MAX_WRITE_BATCH {
                break;
            }
            seal_record_with(&mut self.write_key, &mut self.wbuf, CT_APPLICATION_DATA, chunk, |out| {
                let mut need = chunk;
                while need > 0 {
                    while cur.is_empty() {
                        cur = src.next().expect("the slices hold `total` bytes");
                    }
                    let k = need.min(cur.len());
                    out.extend_from_slice(&cur[..k]);
                    cur = &cur[k..];
                    need -= k;
                }
            });
            n += chunk;
            self.rekey_if_needed();
            self.queue_key_update();
        }
        // Best effort: the data is accepted; anything left goes out on the next
        // write or flush.
        if let Poll::Ready(Err(e)) = self.poll_write_out(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut TokioReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.plaintext.is_empty() {
                let n = this.plaintext.len().min(buf.remaining());
                let start = this.plaintext.start;
                buf.put_slice(this.rb.slice(start..start + n));
                this.plaintext.start += n;
                // Records already in the buffer go out in the same read: one
                // call per record would multiply the caller's writes.
                while !this.one_record && this.plaintext.is_empty() && buf.remaining() > 0 && !this.read_closed {
                    match this.process_record() {
                        Ok(true) => {
                            let n = this.plaintext.len().min(buf.remaining());
                            let start = this.plaintext.start;
                            buf.put_slice(this.rb.slice(start..start + n));
                            this.plaintext.start += n;
                        }
                        Ok(false) => break,
                        Err(e) => {
                            this.read_error = Some(e);
                            break;
                        }
                    }
                }
                return Poll::Ready(Ok(()));
            }
            if let Some(e) = this.read_error.take() {
                return Poll::Ready(Err(e));
            }
            if this.read_closed {
                return Poll::Ready(Ok(()));
            }
            if this.process_record()? {
                continue;
            }
            let n = ready!(this.rb.poll_fill(&mut this.io, cx))?;
            if n == 0 {
                if this.rb.has_partial() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated TLS record",
                    )));
                }
                // EOF without close_notify reads as EOF, like Go's crypto/tls.
                this.read_closed = true;
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.get_mut().poll_seal(cx, &[IoSlice::new(buf)], false)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_seal(cx, bufs, true)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.write_closed {
            this.queue_key_update();
        }
        ready!(this.poll_write_out(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.write_closed {
            ready!(this.poll_write_out(cx))?;
            this.queue_key_update();
            seal_record(&mut this.write_key, &mut this.wbuf, CT_ALERT, &[1, 0]);
            this.write_closed = true;
        }
        ready!(this.poll_write_out(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use tokio::io::{AsyncReadExt, DuplexStream};

    use super::*;
    use crate::keys::Secret;
    use crate::record::MAX_PLAINTEXT;

    const SUITE: CipherSuite = CipherSuite::Aes128GcmSha256;

    fn key() -> RecordKey {
        RecordKey::new(SUITE, Secret::from_slice(&[7; 32]))
    }

    fn stream(max_fragment: usize) -> (TlsStream<DuplexStream>, DuplexStream) {
        let (a, b) = tokio::io::duplex(1 << 20);
        (
            TlsStream::new(a, ReadBuf::new(), key(), key(), Vec::new(), None, 0, max_fragment),
            b,
        )
    }

    async fn write_vectored(tls: &mut TlsStream<DuplexStream>, parts: &[&[u8]]) -> usize {
        let slices: Vec<IoSlice<'_>> = parts.iter().map(|p| IoSlice::new(p)).collect();
        let n = poll_fn(|cx| Pin::new(&mut *tls).poll_write_vectored(cx, &slices))
            .await
            .unwrap();
        poll_fn(|cx| Pin::new(&mut *tls).poll_flush(cx)).await.unwrap();
        n
    }

    /// Reads everything written so far and returns each record's plaintext.
    async fn records(peer: &mut DuplexStream) -> Vec<Vec<u8>> {
        let mut wire = vec![0; 1 << 20];
        let len = peer.read(&mut wire).await.unwrap();
        let mut wire = &mut wire[..len];
        let mut key = key();
        let mut out = Vec::new();
        while !wire.is_empty() {
            let body = u16::from_be_bytes([wire[3], wire[4]]) as usize;
            let header: [u8; HEADER_LEN] = wire[..HEADER_LEN].try_into().unwrap();
            let (rec, rest) = wire.split_at_mut(HEADER_LEN + body);
            let n = key.open(header, &mut rec[HEADER_LEN..]).unwrap();
            assert_eq!(rec[HEADER_LEN + n - 1], CT_APPLICATION_DATA);
            out.push(rec[HEADER_LEN..HEADER_LEN + n - 1].to_vec());
            wire = rest;
        }
        out
    }

    #[tokio::test]
    async fn frame_header_and_payload_share_a_record() {
        let (mut tls, mut peer) = stream(MAX_PLAINTEXT);
        assert!(tls.is_write_vectored());
        let header = [9u8; 9];
        let payload = [1u8; 2000];
        assert_eq!(write_vectored(&mut tls, &[&header, &payload]).await, 2009);
        assert_eq!(records(&mut peer).await, vec![[&header[..], &payload[..]].concat()]);
    }

    fn lens(recs: &[Vec<u8>]) -> Vec<usize> {
        recs.iter().map(Vec::len).collect()
    }

    #[tokio::test]
    async fn a_full_size_frame_leaves_no_small_tail() {
        let (mut tls, mut peer) = stream(MAX_PLAINTEXT);
        let header = [9u8; 9];
        let payload = vec![1u8; MAX_PLAINTEXT];
        assert_eq!(write_vectored(&mut tls, &[&header, &payload]).await, 9 + MAX_PLAINTEXT);
        let recs = records(&mut peer).await;
        assert_eq!(lens(&recs), [8197, 8196]);
        assert_eq!(recs.concat(), [&header[..], &payload[..]].concat());
    }

    #[tokio::test]
    async fn slices_over_the_limit_fill_records_and_balance_the_last_two() {
        let (mut tls, mut peer) = stream(MAX_PLAINTEXT);
        let parts: Vec<Vec<u8>> = [9usize, 20_000, 30_000].iter().map(|&n| vec![n as u8; n]).collect();
        let refs: Vec<&[u8]> = parts.iter().map(|p| &p[..]).collect();
        assert_eq!(write_vectored(&mut tls, &refs).await, 50_009);
        let recs = records(&mut peer).await;
        assert_eq!(lens(&recs), [MAX_PLAINTEXT, MAX_PLAINTEXT, 8621, 8620]);
        assert_eq!(recs.concat(), parts.concat());
    }

    #[tokio::test]
    async fn a_frame_one_record_past_a_batch_is_taken_whole() {
        let (mut tls, mut peer) = stream(MAX_PLAINTEXT);
        let header = [9u8; 9];
        let payload = vec![1u8; 4 * MAX_PLAINTEXT];
        assert_eq!(
            write_vectored(&mut tls, &[&header, &payload]).await,
            9 + 4 * MAX_PLAINTEXT
        );
        let recs = records(&mut peer).await;
        assert_eq!(lens(&recs), [MAX_PLAINTEXT, MAX_PLAINTEXT, MAX_PLAINTEXT, 8197, 8196]);
    }

    #[tokio::test]
    async fn a_write_past_one_batch_takes_whole_records_only() {
        let (mut tls, mut peer) = stream(MAX_PLAINTEXT);
        let a = vec![1u8; 9];
        let b = vec![2u8; 100_000];
        assert_eq!(write_vectored(&mut tls, &[&a, &b]).await, 4 * MAX_PLAINTEXT);
        let recs = records(&mut peer).await;
        assert_eq!(lens(&recs), [MAX_PLAINTEXT; 4]);
        assert_eq!(recs.concat(), [&a[..], &b[..4 * MAX_PLAINTEXT - 9]].concat());
    }

    #[tokio::test]
    async fn records_follow_the_servers_record_size_limit() {
        let (mut tls, mut peer) = stream(1000);
        let a = vec![1u8; 9];
        let b = vec![2u8; 2500];
        assert_eq!(write_vectored(&mut tls, &[&a, &b]).await, 2509);
        assert_eq!(lens(&records(&mut peer).await), [1000, 755, 754]);
    }

    #[tokio::test]
    async fn plain_writes_keep_full_records() {
        let (mut tls, mut peer) = stream(MAX_PLAINTEXT);
        let buf = vec![3u8; 9 + MAX_PLAINTEXT];
        let n = poll_fn(|cx| Pin::new(&mut tls).poll_write(cx, &buf)).await.unwrap();
        poll_fn(|cx| Pin::new(&mut tls).poll_flush(cx)).await.unwrap();
        assert_eq!(n, buf.len());
        assert_eq!(lens(&records(&mut peer).await), [MAX_PLAINTEXT, 9]);
    }

    #[tokio::test]
    async fn empty_slices() {
        let (mut tls, mut peer) = stream(MAX_PLAINTEXT);
        assert_eq!(write_vectored(&mut tls, &[]).await, 0);
        assert_eq!(write_vectored(&mut tls, &[b"", b""]).await, 0);
        assert_eq!(write_vectored(&mut tls, &[b"", b"abc", b"", b"de"]).await, 5);
        assert_eq!(records(&mut peer).await, vec![b"abcde".to_vec()]);
    }
}
