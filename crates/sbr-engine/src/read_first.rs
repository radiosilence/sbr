//! Streams whose request rides with the client's first write, or goes out on
//! the first read when the client waits for the server to speak.

use std::task::Poll;

/// Which side of such a stream flushes a request the reader sent. The write
/// side may live in another task (split streams), and a socket keeps one
/// write wakeup, so only one side may wait on it: the reader, retrying on
/// each read while it goes on to read, until the writer is first used.
#[derive(Default)]
pub(crate) struct FlushTurn {
    /// The reader sent the request and still has to flush it.
    reader: bool,
    /// The writer is waiting in `poll_flush`, which will also send whatever
    /// the reader queues meanwhile.
    writer_parked: bool,
}

impl FlushTurn {
    /// The reader has queued the request.
    pub fn request_queued(&mut self) {
        self.reader = !self.writer_parked;
    }

    pub fn is_readers(&self) -> bool {
        self.reader
    }

    /// The reader's flush completed.
    pub fn reader_flushed(&mut self) {
        self.reader = false;
    }

    /// The writer writes or shuts down: flushing is its job from here on.
    pub fn writer_used(&mut self) {
        *self = Self::default();
    }

    /// As [`Self::writer_used`], for the outcome `r` of the writer's flush.
    pub fn writer_flushed<T>(&mut self, r: Poll<T>) -> Poll<T> {
        self.reader = false;
        self.writer_parked = r.is_pending();
        r
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::io;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker, ready};
    use std::time::Duration;

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
    use tokio::task::{JoinHandle, yield_now};
    use tokio::time::timeout;

    /// What the server says first.
    pub const GREETING: &[u8] = b"SSH-2.0-test";

    #[derive(Default)]
    struct Gate {
        open: bool,
        shut: bool,
        buffered: Vec<u8>,
        wire: Vec<u8>,
        reply: Vec<u8>,
        replied: usize,
        read_waker: Option<Waker>,
        write_waker: Option<Waker>,
    }

    /// A server that sends `reply` once anything reaches it, behind a writer
    /// that buffers one write and then, like its flush, waits for
    /// [`Self::open`]. Like a socket, it keeps one wakeup per direction.
    #[derive(Clone)]
    pub struct Gated(Arc<Mutex<Gate>>);

    impl Gated {
        pub fn new(reply: Vec<u8>) -> Self {
            Self(Arc::new(Mutex::new(Gate {
                reply,
                ..Gate::default()
            })))
        }

        fn open(&self) {
            let mut g = self.0.lock().unwrap();
            g.open = true;
            g.write_waker.take().expect("nobody waits for the flush").wake();
        }

        /// Have the reader poll again with nothing to read.
        fn wake_reader(&self) {
            let mut g = self.0.lock().unwrap();
            g.read_waker.take().expect("nobody reads").wake();
        }

        fn wire(&self) -> Vec<u8> {
            self.0.lock().unwrap().wire.clone()
        }
    }

    impl AsyncRead for Gated {
        fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            let g = &mut *self.0.lock().unwrap();
            if g.wire.is_empty() || g.replied == g.reply.len() {
                g.read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let n = buf.remaining().min(g.reply.len() - g.replied);
            buf.put_slice(&g.reply[g.replied..g.replied + n]);
            g.replied += n;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Gated {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            let mut g = self.0.lock().unwrap();
            if g.shut {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if !g.open && !g.buffered.is_empty() {
                g.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            g.buffered.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let g = &mut *self.0.lock().unwrap();
            if !g.open {
                g.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            g.wire.append(&mut g.buffered);
            if let Some(w) = g.read_waker.take() {
                w.wake();
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            ready!(self.as_mut().poll_flush(cx))?;
            self.0.lock().unwrap().shut = true;
            Poll::Ready(Ok(()))
        }
    }

    /// A stream on a [`Gated`] whose reply reads as [`GREETING`].
    pub struct Opened<S> {
        pub stream: S,
        pub gate: Gated,
        pub request: Vec<u8>,
        /// The request and payload the server makes of the bytes it got.
        pub decode: Box<dyn FnOnce(Vec<u8>) -> Vec<u8>>,
    }

    impl<S> Opened<S> {
        /// For a stream that sends the request and payload as they are.
        pub fn plain(stream: S, gate: Gated, request: Vec<u8>) -> Self {
            Self {
                stream,
                gate,
                request,
                decode: Box::new(|wire| wire),
            }
        }
    }

    pub trait Io: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
    impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Io for S {}

    fn greeted<R: AsyncRead + Unpin + Send + 'static>(mut r: R) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut b = [0u8; GREETING.len()];
            r.read_exact(&mut b).await.unwrap();
            assert_eq!(b, GREETING);
        })
    }

    async fn finish(what: &str, task: JoinHandle<()>) {
        let r = timeout(Duration::from_secs(5), task).await;
        r.unwrap_or_else(|_| panic!("{what} stalled")).unwrap();
    }

    pub async fn silent_client_retries_a_pending_flush<S: Io>(o: Opened<S>) {
        let reader = greeted(o.stream);
        yield_now().await;
        assert!(o.gate.wire().is_empty());
        o.gate.open();
        finish("reader", reader).await;
        assert_eq!((o.decode)(o.gate.wire()), o.request);
    }

    /// The reader owes the flush, then a writer in another task waits on it:
    /// a reader polled again must leave the write wakeup with the writer.
    pub async fn split_reader_leaves_the_flush_to_the_writer<S: Io>(o: Opened<S>) {
        let (r, mut w) = tokio::io::split(o.stream);
        let reader = greeted(r);
        yield_now().await;
        let writer = tokio::spawn(async move { w.flush().await.unwrap() });
        yield_now().await;
        o.gate.wake_reader();
        yield_now().await;
        o.gate.open();
        finish("writer", writer).await;
        finish("reader", reader).await;
        assert_eq!((o.decode)(o.gate.wire()), o.request);
    }

    /// As above, with the writer waiting to write, plainly or vectored.
    pub async fn split_reader_leaves_the_wakeup_to_a_write<S: Io>(o: Opened<S>, vectored: bool) {
        let (r, mut w) = tokio::io::split(o.stream);
        let reader = greeted(r);
        yield_now().await;
        let writer = tokio::spawn(async move {
            let n = if vectored {
                w.write_vectored(&[io::IoSlice::new(b"!")]).await.unwrap()
            } else {
                w.write(b"!").await.unwrap()
            };
            assert_eq!(n, 1);
            w.flush().await.unwrap();
        });
        yield_now().await;
        o.gate.wake_reader();
        yield_now().await;
        o.gate.open();
        finish("writer", writer).await;
        finish("reader", reader).await;
        assert_eq!((o.decode)(o.gate.wire()), [&o.request[..], b"!"].concat());
    }

    /// The writer waits on a flush before the reader queues the request: its
    /// flush carries the request too.
    pub async fn split_writer_flushing_first_sends_the_request<S: Io>(o: Opened<S>) {
        let (r, mut w) = tokio::io::split(o.stream);
        let writer = tokio::spawn(async move { w.flush().await.unwrap() });
        yield_now().await;
        let reader = greeted(r);
        yield_now().await;
        o.gate.open();
        finish("writer", writer).await;
        finish("reader", reader).await;
        assert_eq!((o.decode)(o.gate.wire()), o.request);
    }

    /// A client that closes its side without a word, before anything is read,
    /// still gets an answer.
    pub async fn shutdown_sends_the_request<S: Io>(o: Opened<S>) {
        o.gate.0.lock().unwrap().open = true;
        let (r, mut w) = tokio::io::split(o.stream);
        w.shutdown().await.unwrap();
        finish("reader", greeted(r)).await;
        assert_eq!((o.decode)(o.gate.wire()), o.request);
    }

    /// The cases above for the streams the async function `$open` returns.
    macro_rules! read_first_tests {
        ($open:path) => {
            mod read_first {
                use crate::read_first::testing;

                #[tokio::test(start_paused = true)]
                async fn silent_client_retries_a_pending_flush() {
                    testing::silent_client_retries_a_pending_flush($open().await).await;
                }

                #[tokio::test(start_paused = true)]
                async fn split_reader_leaves_the_flush_to_the_writer() {
                    testing::split_reader_leaves_the_flush_to_the_writer($open().await).await;
                }

                #[tokio::test(start_paused = true)]
                async fn split_reader_leaves_the_wakeup_to_a_write() {
                    for vectored in [false, true] {
                        testing::split_reader_leaves_the_wakeup_to_a_write($open().await, vectored).await;
                    }
                }

                #[tokio::test(start_paused = true)]
                async fn split_writer_flushing_first_sends_the_request() {
                    testing::split_writer_flushing_first_sends_the_request($open().await).await;
                }

                #[tokio::test(start_paused = true)]
                async fn shutdown_sends_the_request() {
                    testing::shutdown_sends_the_request($open().await).await;
                }
            }
        };
    }
    pub(crate) use read_first_tests;
}
