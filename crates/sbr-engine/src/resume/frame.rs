//! The resume protocol's frames. Every integer is big-endian.
//!
//! ```text
//! DATA    0x00 len:u16 payload            1 ≤ len ≤ MAX_DATA
//! ACK     0x01 rx:u64 limit:u64
//! FIN     0x02
//! RST     0x03 code:u8
//! PING    0x04
//! PONG    0x05
//! HELLO   0x06 version:u8 flags:u8 id:[16] seq:u32 rx:u64 limit:u64 buffer:u32 [address]
//! ACCEPT  0x07 rx:u64 limit:u64 buffer:u32
//! BLOCKED 0x08 limit:u64
//! ```
//!
//! HELLO is the client's first frame on every connection and ACCEPT (or
//! RST) the server's. `rx` counts what a side has received, in sequence
//! numbers: one per payload byte and one for the FIN. `limit` is the
//! sequence number the other side may send up to; each HELLO and ACCEPT
//! states it afresh, and the latest ACK stands even when it is lower.
//! `buffer` is how much the sender holds unacknowledged at most, so the
//! receiver acknowledges at least every quarter of it. The address (SOCKS
//! form) follows only with the CREATE flag, which a client sets until it
//! has heard an ACCEPT: whichever of its connections reaches the server
//! first creates the session, and later ones resume it.
//!
//! BLOCKED says the sender is waiting on the receiver: it has data and no
//! credit past `limit`, or it has sent everything its buffer holds. The
//! receiver acknowledges at once, and in the first case learns that its
//! window, rather than the path, holds the stream back.
//!
//! A connection resumes the session where the other end's count says the
//! last one stopped: the server sends from the HELLO's `rx`, the client
//! from the ACCEPT's, so neither side ever receives a byte twice. Until it
//! has heard the server's window, a client may send [`INITIAL`] bytes.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use sbr_core::Destination;
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

use crate::outbound::proto::{put_socks_addr, read_socks_addr};

pub(crate) const VERSION: u8 = 1;

pub(crate) const DATA: u8 = 0;
pub(crate) const ACK: u8 = 1;
pub(crate) const FIN: u8 = 2;
pub(crate) const RST: u8 = 3;
pub(crate) const PING: u8 = 4;
pub(crate) const PONG: u8 = 5;
pub(crate) const HELLO: u8 = 6;
pub(crate) const ACCEPT: u8 = 7;
pub(crate) const BLOCKED: u8 = 8;

/// Largest DATA payload.
pub(crate) const MAX_DATA: usize = 16 * 1024;
/// What a client may send on a new session before the server's ACCEPT
/// grants a window; the server's first grant is at least this.
pub(crate) const INITIAL: u64 = 64 * 1024;
/// HELLO flag: create the session if the server does not have it.
pub(crate) const CREATE: u8 = 1;

/// RST codes.
pub(crate) mod code {
    /// The other end reset or abandoned the stream.
    pub const ABORT: u8 = 0;
    /// The server has no such session: it expired, ended or never existed.
    pub const GONE: u8 = 1;
    pub const REFUSED: u8 = 2;
    pub const UNREACHABLE: u8 = 3;
    pub const TIMED_OUT: u8 = 4;
    /// The server's route rules rejected the destination.
    pub const REJECTED: u8 = 5;
    pub const PROTOCOL: u8 = 6;
}

/// What a RST code means to the stream's reader.
pub(crate) fn error_kind(code: u8) -> io::ErrorKind {
    match code {
        code::REFUSED => io::ErrorKind::ConnectionRefused,
        code::UNREACHABLE => io::ErrorKind::HostUnreachable,
        code::TIMED_OUT => io::ErrorKind::TimedOut,
        code::REJECTED => io::ErrorKind::PermissionDenied,
        code::PROTOCOL => io::ErrorKind::InvalidData,
        _ => io::ErrorKind::ConnectionReset,
    }
}

/// The RST code that reports `kind` to the other end.
pub(crate) fn code_for(kind: io::ErrorKind) -> u8 {
    match kind {
        io::ErrorKind::ConnectionRefused => code::REFUSED,
        io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => code::UNREACHABLE,
        io::ErrorKind::TimedOut => code::TIMED_OUT,
        io::ErrorKind::PermissionDenied => code::REJECTED,
        _ => code::ABORT,
    }
}

pub(crate) fn protocol(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("resume: {msg}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hello {
    pub id: [u8; 16],
    /// Create the session if the server does not have it.
    pub create: bool,
    /// Which connection of the session this is; the server ignores one
    /// older than the connection it holds.
    pub seq: u32,
    pub rx: u64,
    pub limit: u64,
    pub buffer: u32,
    /// With `create`: where the stream goes.
    pub dest: Option<Destination>,
}

pub(crate) fn put_hello(out: &mut Vec<u8>, h: &Hello) {
    out.push(HELLO);
    out.push(VERSION);
    out.push(if h.create { CREATE } else { 0 });
    out.extend_from_slice(&h.id);
    out.extend_from_slice(&h.seq.to_be_bytes());
    out.extend_from_slice(&h.rx.to_be_bytes());
    out.extend_from_slice(&h.limit.to_be_bytes());
    out.extend_from_slice(&h.buffer.to_be_bytes());
    if let (true, Some(d)) = (h.create, &h.dest) {
        put_socks_addr(out, d);
    }
}

/// The client's first frame. Fails on anything else, an unknown version
/// or flag, or CREATE without an address.
pub(crate) async fn read_hello<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Hello> {
    let mut b = [0u8; 42];
    r.read_exact(&mut b[..1]).await?;
    if b[0] != HELLO {
        return Err(protocol("expected HELLO"));
    }
    r.read_exact(&mut b).await?;
    if b[0] != VERSION {
        return Err(protocol("unsupported version"));
    }
    if b[1] & !CREATE != 0 {
        return Err(protocol("unknown HELLO flags"));
    }
    let u32_at = |i: usize| u32::from_be_bytes(b[i..i + 4].try_into().unwrap());
    let u64_at = |i: usize| u64::from_be_bytes(b[i..i + 8].try_into().unwrap());
    let create = b[1] & CREATE != 0;
    let h = Hello {
        id: b[2..18].try_into().unwrap(),
        create,
        seq: u32_at(18),
        rx: u64_at(22),
        limit: u64_at(30),
        buffer: u32_at(38),
        dest: if create { Some(read_socks_addr(r).await?) } else { None },
    };
    Ok(h)
}

pub(crate) fn put_accept(out: &mut Vec<u8>, rx: u64, limit: u64, buffer: u32) {
    out.push(ACCEPT);
    out.extend_from_slice(&rx.to_be_bytes());
    out.extend_from_slice(&limit.to_be_bytes());
    out.extend_from_slice(&buffer.to_be_bytes());
}

pub(crate) fn put_ack(out: &mut Vec<u8>, rx: u64, limit: u64) {
    out.push(ACK);
    out.extend_from_slice(&rx.to_be_bytes());
    out.extend_from_slice(&limit.to_be_bytes());
}

pub(crate) fn put_data_header(out: &mut Vec<u8>, len: usize) {
    debug_assert!((1..=MAX_DATA).contains(&len));
    out.push(DATA);
    out.extend_from_slice(&(len as u16).to_be_bytes());
}

pub(crate) fn put_rst(out: &mut Vec<u8>, code: u8) {
    out.push(RST);
    out.push(code);
}

pub(crate) fn put_blocked(out: &mut Vec<u8>, limit: u64) {
    out.push(BLOCKED);
    out.extend_from_slice(&limit.to_be_bytes());
}

/// A frame read by [`Decoder`], other than HELLO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Item {
    /// A DATA frame of this many payload bytes begins; read them with
    /// [`Decoder::poll_data`].
    Data(usize),
    Ack {
        rx: u64,
        limit: u64,
    },
    Fin,
    Rst(u8),
    Ping,
    Pong,
    Accept {
        rx: u64,
        limit: u64,
        buffer: u32,
    },
    Blocked(u64),
    /// The connection ended between frames.
    Eof,
}

/// Reads frames incrementally from a connection, holding only a frame
/// header between polls. Payloads are read straight into the caller's
/// buffer.
#[derive(Debug, Default)]
pub(crate) struct Decoder {
    head: [u8; 21],
    have: usize,
    /// DATA payload bytes still to read.
    data: usize,
}

/// Total header length of a frame of type `t`, its type byte included.
fn header_len(t: u8) -> io::Result<usize> {
    Ok(match t {
        DATA => 3,
        ACK => 17,
        FIN | PING | PONG => 1,
        RST => 2,
        BLOCKED => 9,
        ACCEPT => 21,
        _ => return Err(protocol("unknown frame type")),
    })
}

impl Decoder {
    /// Inside a DATA payload: the next read needs [`Self::poll_data`].
    pub(crate) fn in_data(&self) -> bool {
        self.data > 0
    }

    /// Read the next frame header. Not to be called [`Self::in_data`].
    pub(crate) fn poll_header<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        r: &mut R,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Item>> {
        debug_assert!(!self.in_data());
        loop {
            let need = if self.have == 0 { 1 } else { header_len(self.head[0])? };
            if self.have == need {
                self.have = 0;
                return Poll::Ready(self.parse());
            }
            let mut rb = ReadBuf::new(&mut self.head[self.have..need]);
            ready!(Pin::new(&mut *r).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                return Poll::Ready(if self.have == 0 {
                    Ok(Item::Eof)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            self.have += n;
        }
    }

    fn parse(&mut self) -> io::Result<Item> {
        let h = &self.head;
        let u64_at = |i: usize| u64::from_be_bytes(h[i..i + 8].try_into().unwrap());
        Ok(match h[0] {
            DATA => {
                let len = u16::from_be_bytes([h[1], h[2]]) as usize;
                if len == 0 || len > MAX_DATA {
                    return Err(protocol("bad DATA length"));
                }
                self.data = len;
                Item::Data(len)
            }
            ACK => Item::Ack {
                rx: u64_at(1),
                limit: u64_at(9),
            },
            FIN => Item::Fin,
            RST => Item::Rst(h[1]),
            PING => Item::Ping,
            PONG => Item::Pong,
            ACCEPT => Item::Accept {
                rx: u64_at(1),
                limit: u64_at(9),
                buffer: u32::from_be_bytes(h[17..21].try_into().unwrap()),
            },
            BLOCKED => Item::Blocked(u64_at(1)),
            _ => unreachable!("header_len rejected it"),
        })
    }

    /// Read payload of the current DATA frame into `room` (not empty);
    /// returns how many bytes arrived.
    pub(crate) fn poll_data<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        r: &mut R,
        cx: &mut Context<'_>,
        room: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        debug_assert!(self.in_data() && !room.is_empty());
        let want = room.len().min(self.data);
        let mut rb = ReadBuf::new(&mut room[..want]);
        ready!(Pin::new(&mut *r).poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        self.data -= n;
        Poll::Ready(Ok(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sbr_core::Host;

    async fn items(mut wire: &[u8]) -> io::Result<Vec<(Item, Vec<u8>)>> {
        let mut d = Decoder::default();
        let mut out = Vec::new();
        loop {
            let item = std::future::poll_fn(|cx| d.poll_header(&mut wire, cx)).await?;
            let mut payload = Vec::new();
            if let Item::Data(_) = item {
                while d.in_data() {
                    let mut room = [0u8; 7];
                    let n = std::future::poll_fn(|cx| d.poll_data(&mut wire, cx, &mut room)).await?;
                    payload.extend_from_slice(&room[..n]);
                }
            }
            out.push((item, payload));
            if item == Item::Eof {
                return Ok(out);
            }
        }
    }

    #[tokio::test]
    async fn frames_round_trip() {
        let mut w = Vec::new();
        put_data_header(&mut w, 20);
        w.extend_from_slice(&[7u8; 20]);
        put_ack(&mut w, 1 << 40, (1 << 40) + 5);
        w.push(FIN);
        put_rst(&mut w, code::GONE);
        w.push(PING);
        w.push(PONG);
        put_accept(&mut w, 3, 4, 5);
        put_blocked(&mut w, 1 << 33);
        let got = items(&w).await.unwrap();
        let kinds: Vec<Item> = got.iter().map(|(i, _)| *i).collect();
        assert_eq!(
            kinds,
            [
                Item::Data(20),
                Item::Ack {
                    rx: 1 << 40,
                    limit: (1 << 40) + 5
                },
                Item::Fin,
                Item::Rst(code::GONE),
                Item::Ping,
                Item::Pong,
                Item::Accept {
                    rx: 3,
                    limit: 4,
                    buffer: 5
                },
                Item::Blocked(1 << 33),
                Item::Eof,
            ]
        );
        assert_eq!(got[0].1, [7u8; 20]);
    }

    #[tokio::test]
    async fn rejects_bad_frames() {
        for wire in [
            &[0x0au8][..],
            &[DATA, 0, 0][..],
            &[DATA, 0x40, 0x01][..],
            &[ACK, 1, 2][..],
        ] {
            assert!(items(wire).await.is_err(), "{wire:?}");
        }
    }

    #[tokio::test]
    async fn hello_round_trip() {
        let h = Hello {
            id: [9; 16],
            create: true,
            seq: 3,
            rx: 10,
            limit: 20,
            buffer: 40,
            dest: Some(Destination::new(Host::Domain("example.com".into()), 443)),
        };
        let mut w = Vec::new();
        put_hello(&mut w, &h);
        assert_eq!(read_hello(&mut &w[..]).await.unwrap(), h);
        let resume = Hello {
            create: false,
            dest: None,
            ..h
        };
        w.clear();
        put_hello(&mut w, &resume);
        assert_eq!(read_hello(&mut &w[..]).await.unwrap(), resume);
        w[1] = 2;
        assert!(read_hello(&mut &w[..]).await.is_err(), "unknown version");
    }
}
