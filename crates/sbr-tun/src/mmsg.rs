//! Darwin's `sendmsg_x` and `recvmsg_x`: many datagrams in one system call,
//! as Linux does with `sendmmsg` and `recvmmsg`. They are private (XNU's
//! `<sys/socket.h>`, not the SDK's) and have no libc wrapper, so they go
//! through `syscall(2)`, which tvOS does not have. quinn-udp's
//! `fast-apple-datapath` uses them too.
//!
//! Only the forms every kernel since their introduction accepts are used:
//! no address and no control messages, so a socket must be connected.
//! `recv` serves a utun as well; `send` must never be given one, since
//! `sendmsg_x` on a Network Extension's utun leaks mbufs (`Device::try_send`).

use std::io;
use std::os::fd::RawFd;

const SYS_RECVMSG_X: libc::c_int = 480;
const SYS_SENDMSG_X: libc::c_int = 481;

/// Datagrams per call. The kernel clips a larger count to its own limit.
pub const MAX: usize = 64;

/// `struct msghdr_x`: a `msghdr` and the datagram's length.
#[repr(C)]
struct MsgHdrX {
    msg: libc::msghdr,
    datalen: libc::size_t,
}

/// Send each of `bufs`, up to [`MAX`] of them, as one datagram, in order.
/// Returns how many went, fewer than given when the socket's queue filled
/// part way; `WouldBlock` or `ENOBUFS` when none did.
pub fn send<'a>(fd: RawFd, bufs: impl IntoIterator<Item = &'a [u8]>) -> io::Result<usize> {
    // SAFETY: both are plain C structs, valid when zeroed. Older kernels
    // validate every header field, so the unused ones must be zero.
    let mut iov: [libc::iovec; MAX] = unsafe { std::mem::zeroed() };
    let mut hdrs: [MsgHdrX; MAX] = unsafe { std::mem::zeroed() };
    let mut n = 0;
    for buf in bufs.into_iter().take(MAX) {
        iov[n] = libc::iovec {
            iov_base: buf.as_ptr().cast_mut().cast(),
            iov_len: buf.len(),
        };
        n += 1;
    }
    if n == 0 {
        return Ok(0);
    }
    for (hdr, iov) in hdrs.iter_mut().zip(iov.iter_mut()).take(n) {
        hdr.datalen = iov.iov_len;
        hdr.msg.msg_iov = iov;
        hdr.msg.msg_iovlen = 1;
    }
    // SAFETY: sendmsg_x(fd, const struct msghdr_x *, count, flags). The
    // headers, and the buffers they point to, outlive the call.
    #[allow(deprecated)]
    let r = unsafe { libc::syscall(SYS_SENDMSG_X, fd, hdrs.as_ptr(), n as libc::c_uint, libc::MSG_DONTWAIT) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r as usize)
    }
}

/// Receive up to [`MAX`] datagrams, one into each of `bufs`, writing each
/// one's length to `lens`. Returns how many arrived; `WouldBlock` when none
/// had.
///
/// Darwin flags no datagram as cut short (no `MSG_TRUNC`): one longer than
/// its buffer reads as the buffer's length, and the rest of it is dropped.
/// So a datagram that fills its buffer is taken as cut short, and its
/// length is given as 0. Give each buffer at least a byte more than the
/// largest datagram it must hold whole.
///
/// The kernel sets up every buffer it is given before it reads, so asking
/// for many when one has arrived costs more than a plain `recv`: size each
/// request with a [`crate::device::BatchSize`].
pub fn recv<'a>(fd: RawFd, bufs: impl IntoIterator<Item = &'a mut [u8]>, lens: &mut [usize]) -> io::Result<usize> {
    // SAFETY: as in `send`.
    let mut iov: [libc::iovec; MAX] = unsafe { std::mem::zeroed() };
    let mut hdrs: [MsgHdrX; MAX] = unsafe { std::mem::zeroed() };
    let mut n = 0;
    for buf in bufs.into_iter().take(MAX.min(lens.len())) {
        iov[n] = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        n += 1;
    }
    if n == 0 {
        return Ok(0);
    }
    for (hdr, iov) in hdrs.iter_mut().zip(iov.iter_mut()).take(n) {
        hdr.msg.msg_iov = iov;
        hdr.msg.msg_iovlen = 1;
    }
    // SAFETY: recvmsg_x(fd, struct msghdr_x *, count, flags). The kernel
    // writes at most `n` headers, and into the buffers they point to.
    #[allow(deprecated)]
    let r = unsafe {
        libc::syscall(
            SYS_RECVMSG_X,
            fd,
            hdrs.as_mut_ptr(),
            n as libc::c_uint,
            libc::MSG_DONTWAIT,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    let got = r as usize;
    for ((len, hdr), iov) in lens.iter_mut().zip(&hdrs[..got]).zip(&iov) {
        *len = if hdr.datalen >= iov.iov_len { 0 } else { hdr.datalen };
    }
    Ok(got)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;

    use super::*;

    /// A connected pair on loopback, as the QUIC and WireGuard outbounds
    /// connect theirs.
    fn pair() -> (UdpSocket, UdpSocket) {
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        a.connect(b.local_addr().unwrap()).unwrap();
        b.connect(a.local_addr().unwrap()).unwrap();
        b.set_nonblocking(true).unwrap();
        (a, b)
    }

    #[test]
    fn a_batch_crosses_in_order_and_one_call_reads_it() {
        let (a, b) = pair();
        let sent: Vec<Vec<u8>> = (0..40u8).map(|i| vec![i; 100 + usize::from(i) * 30]).collect();
        let n = send(a.as_raw_fd(), sent.iter().map(Vec::as_slice)).unwrap();
        assert_eq!(n, sent.len());
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut bufs = vec![vec![0u8; 2048]; MAX];
        let mut lens = [0usize; MAX];
        let got = recv(b.as_raw_fd(), bufs.iter_mut().map(Vec::as_mut_slice), &mut lens).unwrap();
        assert_eq!(got, sent.len());
        for (i, want) in sent.iter().enumerate() {
            assert_eq!(&bufs[i][..lens[i]], &want[..], "datagram {i}");
        }
    }

    #[test]
    fn a_short_buffer_reads_as_zero_and_an_empty_socket_would_block() {
        let (a, b) = pair();
        assert_eq!(send(a.as_raw_fd(), [&[7u8; 600][..]]).unwrap(), 1);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut small = [0u8; 100];
        let mut lens = [9usize; 1];
        assert_eq!(recv(b.as_raw_fd(), [&mut small[..]], &mut lens).unwrap(), 1);
        assert_eq!(lens[0], 0, "truncated");
        let e = recv(b.as_raw_fd(), [&mut small[..]], &mut lens).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(send(a.as_raw_fd(), std::iter::empty()).unwrap(), 0);
    }

    /// Every datagram is reported once, in order, whole or as 0 when its
    /// buffer cut it short, however many calls the kernel takes over them:
    /// a cut one in the middle of a batch spoils none after it.
    #[test]
    fn a_cut_datagram_spoils_only_itself() {
        let (a, b) = pair();
        let sent = [vec![1u8; 50], vec![2; 600], vec![3; 60], vec![4; 70]];
        assert_eq!(send(a.as_raw_fd(), sent.iter().map(Vec::as_slice)).unwrap(), 4);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut seen = Vec::new();
        loop {
            let mut bufs = [[0u8; 100]; 4];
            let mut lens = [usize::MAX; 4];
            match recv(b.as_raw_fd(), bufs.iter_mut().map(|b| b.as_mut_slice()), &mut lens) {
                Ok(n) => seen.extend((0..n).map(|i| (lens[i], bufs[i][0]))),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e}"),
            }
        }
        assert_eq!(
            seen,
            [(50, 1), (0, 2), (60, 3), (70, 4)],
            "(length, first byte) per datagram"
        );
    }
}
