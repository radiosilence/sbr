//! Darwin's batched system calls against one per datagram, on connected
//! UDP sockets over loopback, as hysteria2's and WireGuard's outbounds use
//! them: `send` and `recv` per datagram against `sendmsg_x` and `recvmsg_x`
//! (`sbr_tun::mmsg`), 64 datagrams per call.
//!
//! ```text
//! cargo run --release -p sbr-tun --example udp_batch -- [seconds] [rounds]
//! ```
//!
//! Each mode runs for `seconds` (default 3), the modes alternating, `rounds`
//! times (default 3), for 1200-byte datagrams (QUIC's floor) and 1452-byte
//! ones (WireGuard at MTU 1420). CPU is per GB moved: the sending and the
//! receiving thread's own, and the whole machine's from its tick counters.
//! macOS and iOS only.

#[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
mod bench {
    use std::net::UdpSocket;
    use std::os::fd::{AsRawFd, RawFd};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use sbr_tun::mmsg;

    /// Busy CPU ticks across the machine, and ticks per second.
    fn machine_ticks() -> (u64, f64) {
        let mut info = libc::host_cpu_load_info { cpu_ticks: [0; 4] };
        let mut count = libc::HOST_CPU_LOAD_INFO_COUNT;
        // SAFETY: host_statistics64 with a buffer of the flavor's size.
        unsafe {
            #[allow(deprecated)]
            let host = libc::mach_host_self();
            libc::host_statistics64(host, libc::HOST_CPU_LOAD_INFO, (&raw mut info).cast(), &mut count);
        }
        let t = info.cpu_ticks.map(u64::from); // user, system, idle, nice
        // SAFETY: sysconf has no preconditions.
        (t[0] + t[1] + t[3], unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64)
    }

    /// CPU-seconds this thread has run.
    fn thread_cpu() -> f64 {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: clock_gettime with a valid timespec.
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
        ts.tv_sec as f64 + ts.tv_nsec as f64 / 1e9
    }

    /// Wait up to a millisecond for `fd` to be ready for `events`.
    fn wait(fd: RawFd, events: libc::c_short) {
        let mut p = libc::pollfd { fd, events, revents: 0 };
        // SAFETY: one valid pollfd.
        unsafe { libc::poll(&mut p, 1, 1) };
    }

    fn full(e: &std::io::Error) -> bool {
        e.kind() == std::io::ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::ENOBUFS)
    }

    /// What the receiving thread counted.
    struct Received {
        bytes: u64,
        packets: u64,
        cpu: f64,
    }

    /// Count datagrams on `sock` until `stop`: one `recv` each, or up to 64
    /// per `recvmsg_x`.
    fn receive(sock: UdpSocket, batched: bool, stop: Arc<AtomicBool>) -> std::thread::JoinHandle<Received> {
        std::thread::spawn(move || {
            let fd = sock.as_raw_fd();
            let cpu0 = thread_cpu();
            let (mut bytes, mut packets) = (0u64, 0u64);
            let mut bufs = vec![vec![0u8; 2048]; mmsg::MAX];
            let mut lens = [0usize; mmsg::MAX];
            while !stop.load(Ordering::Relaxed) {
                let r = if batched {
                    mmsg::recv(fd, bufs.iter_mut().map(Vec::as_mut_slice), &mut lens)
                } else {
                    sock.recv(&mut bufs[0]).map(|n| {
                        lens[0] = n;
                        1
                    })
                };
                match r {
                    Ok(n) => {
                        packets += n as u64;
                        bytes += lens[..n].iter().sum::<usize>() as u64;
                    }
                    Err(e) if full(&e) => wait(fd, libc::POLLIN),
                    Err(e) => panic!("recv: {e}"),
                }
            }
            Received {
                bytes,
                packets,
                cpu: thread_cpu() - cpu0,
            }
        })
    }

    /// Datagrams of `size` bytes over loopback for `secs`.
    fn run(secs: f64, size: usize, batched: bool) {
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        a.connect(b.local_addr().unwrap()).unwrap();
        b.connect(a.local_addr().unwrap()).unwrap();
        for s in [&a, &b] {
            let size: libc::c_int = 4 << 20;
            // SAFETY: setsockopt with an int on a valid fd.
            unsafe {
                libc::setsockopt(
                    s.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&raw const size).cast(),
                    4,
                );
                libc::setsockopt(
                    s.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&raw const size).cast(),
                    4,
                );
            }
            s.set_nonblocking(true).unwrap();
        }
        let stop = Arc::new(AtomicBool::new(false));
        let rx = receive(b, batched, stop.clone());
        // Distinct buffers, as real datagrams are.
        let payloads = vec![vec![0x5au8; size]; mmsg::MAX];
        let (fd, m0, cpu0, t0) = (a.as_raw_fd(), machine_ticks(), thread_cpu(), Instant::now());
        let end = t0 + Duration::from_secs_f64(secs);
        let (mut sent, mut k) = (0u64, 0);
        while Instant::now() < end {
            let r = if batched {
                mmsg::send(fd, payloads.iter().map(Vec::as_slice))
            } else {
                k = (k + 1) % payloads.len();
                a.send(&payloads[k]).map(|_| 1)
            };
            match r {
                Ok(n) => sent += n as u64,
                Err(e) if full(&e) => wait(fd, libc::POLLOUT),
                Err(e) => panic!("send: {e}"),
            }
        }
        let send_cpu = thread_cpu() - cpu0;
        std::thread::sleep(Duration::from_millis(50));
        stop.store(true, Ordering::Relaxed);
        let got = rx.join().unwrap();
        let machine = (machine_ticks().0 - m0.0) as f64 / m0.1;
        let secs = t0.elapsed().as_secs_f64();
        let gb = |b: u64| b as f64 / 1e9;
        let what = if batched {
            "sendmsg_x / recvmsg_x"
        } else {
            "send / recv per datagram"
        };
        println!(
            "  {size} B, {what:<26} {:>6.2} Gbit/s  send {:.2} s/GB  recv {:.2} s/GB  machine {:.2} s/GB  ({:.1}% delivered)",
            got.bytes as f64 * 8.0 / secs / 1e9,
            send_cpu / gb(sent * size as u64),
            got.cpu / gb(got.bytes),
            machine / gb(got.bytes),
            got.packets as f64 * 100.0 / sent.max(1) as f64,
        );
    }

    pub fn main(secs: f64, rounds: usize) {
        for round in 1..=rounds {
            println!("UDP over loopback, round {round}");
            for size in [1200, 1452] {
                for batched in [false, true] {
                    run(secs, size, batched);
                }
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let secs: f64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(3.0);
    let rounds: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(3);
    #[cfg(all(target_vendor = "apple", not(target_os = "tvos")))]
    bench::main(secs, rounds);
    #[cfg(not(all(target_vendor = "apple", not(target_os = "tvos"))))]
    println!("macOS and iOS only (sendmsg_x and recvmsg_x); {secs} s × {rounds} rounds not run");
}
