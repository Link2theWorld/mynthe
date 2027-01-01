//! XHTTP（SplitHTTP）走 HTTP/1.1 时的实现。
//!
//! 管：TLS 显式只允许 `http/1.1` 时，按 HTTP/1.1 的 chunked / Content-Length 发 `packet-up`、
//! `stream-up`、`stream-one` 请求，并带上 `Referer` 里的 `x_padding`。
//! 不管：HTTP/2 模式（在 `xhttp.rs`）。

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use pool::Held;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::http::{ChunkStep, ChunkedDecoder, parse_response};
use super::secure::Secure;
use super::xhttp::{
    Mode, SC_MAX_BUFFERED_POSTS, SC_MAX_EACH_POST_BYTES, SC_MIN_POSTS_INTERVAL, XhttpMeta,
    new_session_id,
};
use super::xhttp_up::UpBuf;
use crate::{Dial, LineError, Stream};
use model::Dest;

pub struct XhttpH1 {
    meta: Arc<XhttpMeta>,
    secure: Arc<Secure>,
    dial: Arc<dyn Dial>,
    hello: Arc<hello::Hello>,
    server: Dest,
}

impl XhttpH1 {
    pub fn new(
        meta: Arc<XhttpMeta>,
        secure: Arc<Secure>,
        dial: Arc<dyn Dial>,
        hello: Arc<hello::Hello>,
        server: Dest,
    ) -> Self {
        Self { meta, secure, dial, hello, server }
    }

    pub async fn connect(&self) -> Result<Stream, LineError> {
        match self.meta.resolved_mode() {
            Mode::StreamOne => self.connect_stream_one().await,
            Mode::StreamUp => self.connect_stream_up().await,
            Mode::PacketUp => self.connect_packet_up().await,
        }
    }

    async fn connect_stream_one(&self) -> Result<Stream, LineError> {
        let mut io = self.secure.connect(&*self.dial, &self.hello, &self.server).await?;
        let head = self.meta.h1_request(
            "POST",
            &self.meta.base_path,
            Some("application/grpc"),
            None,
            true,
        )?;
        io.write_all(&head).await.map_err(|_| LineError::Closed)?;
        io.flush().await.map_err(|_| LineError::Closed)?;
        Ok(Box::new(H1ChunkedStream::new(io)) as Stream)
    }

    async fn connect_stream_up(&self) -> Result<Stream, LineError> {
        let session = new_session_id()?;
        let path = format!("{}{session}", self.meta.base_path);
        let (mut down_io, mut up_io) = tokio::try_join!(
            self.secure.connect(&*self.dial, &self.hello, &self.server),
            self.secure.connect(&*self.dial, &self.hello, &self.server),
        )?;
        let get_head = self.meta.h1_request("GET", &path, None, None, false)?;
        let post_head =
            self.meta.h1_request("POST", &path, Some("application/grpc"), None, true)?;
        down_io.write_all(&get_head).await.map_err(|_| LineError::Closed)?;
        down_io.flush().await.map_err(|_| LineError::Closed)?;
        up_io.write_all(&post_head).await.map_err(|_| LineError::Closed)?;
        up_io.flush().await.map_err(|_| LineError::Closed)?;
        Ok(Box::new(H1SplitStream {
            down: H1ResponseReader::new(down_io),
            up: H1ChunkedWriter::new(up_io),
        }) as Stream)
    }

    async fn connect_packet_up(&self) -> Result<Stream, LineError> {
        let session = new_session_id()?;
        let path = format!("{}{session}", self.meta.base_path);
        let mut down_io = self.secure.connect(&*self.dial, &self.hello, &self.server).await?;
        let get_head = self.meta.h1_request("GET", &path, None, None, false)?;
        down_io.write_all(&get_head).await.map_err(|_| LineError::Closed)?;
        down_io.flush().await.map_err(|_| LineError::Closed)?;

        let up = Arc::new(UpBuf::new());
        let ctx = H1PostCtx {
            meta: self.meta.clone(),
            secure: self.secure.clone(),
            dial: self.dial.clone(),
            hello: self.hello.clone(),
            server: self.server.clone(),
            base_session_path: path,
        };
        tokio::spawn(run_h1_uploader(ctx, up.clone()));
        Ok(Box::new(H1PacketUpStream { down: H1ResponseReader::new(down_io), up }) as Stream)
    }
}

struct H1PostCtx {
    meta: Arc<XhttpMeta>,
    secure: Arc<Secure>,
    dial: Arc<dyn Dial>,
    hello: Arc<hello::Hello>,
    server: Dest,
    base_session_path: String,
}

async fn run_h1_uploader(ctx: H1PostCtx, up: Arc<UpBuf>) {
    let ctx = Arc::new(ctx);
    let permits = Arc::new(Semaphore::new(SC_MAX_BUFFERED_POSTS));
    let mut in_flight: JoinSet<Result<(), LineError>> = JoinSet::new();
    let mut seq = 0u64;
    let mut last_sent: Option<Instant> = None;
    loop {
        if up.wait_ready().await {
            break;
        }
        if let Some(prev) = last_sent {
            let due = prev + SC_MIN_POSTS_INTERVAL;
            if Instant::now() < due && up.sleep_until_or_abort(due).await {
                break;
            }
        }
        let Some(chunk) = up.take_chunk(SC_MAX_EACH_POST_BYTES) else {
            if up.is_closed() {
                break;
            }
            continue;
        };
        let Ok(permit) = permits.clone().acquire_owned().await else { break };
        if up.is_aborted() {
            break;
        }
        let this_seq = seq;
        seq += 1;
        last_sent = Some(Instant::now());
        let c = ctx.clone();
        in_flight.spawn(async move {
            let _permit = permit;
            send_h1_post(&c, this_seq, &chunk).await
        });
        while let Some(res) = in_flight.try_join_next() {
            if let Ok(Err(e)) = res {
                up.set_error(e);
                return;
            }
        }
    }
    if up.is_aborted() {
        in_flight.abort_all();
        return;
    }
    while let Some(res) = in_flight.join_next().await {
        if let Ok(Err(e)) = res {
            up.set_error(e);
            return;
        }
    }
    up.mark_done();
}

async fn send_h1_post(ctx: &H1PostCtx, seq: u64, body: &[u8]) -> Result<(), LineError> {
    let path = format!("{}/{seq}", ctx.base_session_path);
    let mut io = ctx.secure.connect(&*ctx.dial, &ctx.hello, &ctx.server).await?;
    let head = ctx.meta.h1_request(
        "POST",
        &path,
        Some("application/octet-stream"),
        Some(body.len()),
        false,
    )?;
    let mut packet = Vec::with_capacity(head.len() + body.len());
    packet.extend_from_slice(&head);
    packet.extend_from_slice(body);
    io.write_all(&packet).await.map_err(|_| LineError::Closed)?;
    io.flush().await.map_err(|_| LineError::Closed)?;
    let mut down = Held::default();
    loop {
        if let Some(resp) = parse_response(down.data()).map_err(LineError::Protocol)? {
            return if (200..300).contains(&resp.code) {
                Ok(())
            } else {
                Err(LineError::Protocol("XHTTP 上行包被拒绝"))
            };
        }
        down.compact();
        let n = io.read(down.room()).await.map_err(|_| LineError::Closed)?;
        down.fill(n);
        down.release_if_empty();
        if n == 0 {
            return Err(LineError::Closed);
        }
    }
}

/// 剥掉 HTTP/1.1 回应头，按是否带 `Transfer-Encoding: chunked` 解出正文流。
struct H1ResponseReader {
    io: Stream,
    down: Held,
    mode: ReadMode,
}

enum ReadMode {
    Head,
    Raw,
    Chunked(ChunkedDecoder),
    Done,
}

impl H1ResponseReader {
    fn new(io: Stream) -> Self {
        Self { io, down: Held::default(), mode: ReadMode::Head }
    }

    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 || matches!(self.mode, ReadMode::Done) {
            return Poll::Ready(Ok(()));
        }
        loop {
            match &mut self.mode {
                ReadMode::Done => return Poll::Ready(Ok(())),
                ReadMode::Raw => {
                    if !self.down.is_empty() {
                        let n = self.down.len().min(out.remaining());
                        out.put_slice(self.down.data().get(..n).unwrap_or(&[]));
                        self.down.eat(n);
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut self.io).poll_read(cx, out);
                }
                ReadMode::Chunked(dec) => {
                    match dec
                        .next(self.down.data(), out.remaining())
                        .map_err(|e| io::Error::other(LineError::Protocol(e)))?
                    {
                        ChunkStep::Data { skip, take } => {
                            out.put_slice(self.down.data().get(skip..skip + take).unwrap_or(&[]));
                            self.down.eat(skip + take);
                            return Poll::Ready(Ok(()));
                        }
                        ChunkStep::Done(used) => {
                            self.down.eat(used);
                            self.mode = ReadMode::Done;
                            return Poll::Ready(Ok(()));
                        }
                        ChunkStep::More(used) => {
                            self.down.eat(used);
                        }
                    }
                }
                ReadMode::Head => {
                    if let Some(resp) = parse_response(self.down.data())
                        .map_err(|e| io::Error::other(LineError::Protocol(e)))?
                    {
                        if !(200..300).contains(&resp.code) {
                            return Poll::Ready(Err(
                                LineError::Protocol("XHTTP 回应状态不对").into()
                            ));
                        }
                        let chunked = resp.has_token("Transfer-Encoding", "chunked");
                        self.down.eat(resp.head_len);
                        self.mode = if chunked {
                            ReadMode::Chunked(ChunkedDecoder::default())
                        } else {
                            ReadMode::Raw
                        };
                        continue;
                    }
                }
            }
            self.down.compact();
            let mut room = ReadBuf::new(self.down.room());
            let polled = Pin::new(&mut self.io).poll_read(cx, &mut room);
            let n = room.filled().len();
            self.down.fill(n);
            self.down.release_if_empty();
            ready!(polled)?;
            if n == 0 {
                if matches!(self.mode, ReadMode::Head) {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                self.mode = ReadMode::Done;
                return Poll::Ready(Ok(()));
            }
        }
    }
}

struct H1ChunkedWriter {
    io: Stream,
    out: Vec<u8>,
    at: usize,
    ended: bool,
}

impl H1ChunkedWriter {
    fn new(io: Stream) -> Self {
        Self { io, out: Vec::new(), at: 0, ended: false }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.at < self.out.len() {
            let slice = self.out.get(self.at..).unwrap_or(&[]);
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, slice))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.at += n;
        }
        if !self.out.is_empty() {
            self.out = Vec::new();
            self.at = 0;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_write_chunk(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.ended {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.poll_drain(cx))?;
        let take = data.len().min(16 * 1024);
        let piece = data.get(..take).unwrap_or(data);
        let head = format!("{:x}\r\n", piece.len());
        self.out.reserve(head.len() + piece.len() + 2);
        self.out.extend_from_slice(head.as_bytes());
        self.out.extend_from_slice(piece);
        self.out.extend_from_slice(b"\r\n");
        self.at = 0;
        if let Poll::Ready(Err(e)) = self.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        if !self.ended {
            self.out.extend_from_slice(b"0\r\n\r\n");
            self.at = 0;
            self.ended = true;
        }
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

struct H1SplitStream {
    down: H1ResponseReader,
    up: H1ChunkedWriter,
}

impl AsyncRead for H1SplitStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.down.poll_read_inner(cx, out)
    }
}

impl AsyncWrite for H1SplitStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.up.poll_write_chunk(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.up.poll_drain(cx))?;
        Pin::new(&mut self.up.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.up.poll_finish(cx)
    }
}

/// 单连接双工 HTTP/1.1 chunked（用于 `stream-one` 走 HTTP/1.1 时）。
struct H1ChunkedStream {
    inner: H1SplitStream,
}

impl H1ChunkedStream {
    fn new(io: Stream) -> Self {
        let (r, w) = tokio::io::split(io);
        Self {
            inner: H1SplitStream {
                down: H1ResponseReader::new(Box::new(ReadOnly(r)) as Stream),
                up: H1ChunkedWriter::new(Box::new(WriteOnly(w)) as Stream),
            },
        }
    }
}

impl AsyncRead for H1ChunkedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, out)
    }
}

impl AsyncWrite for H1ChunkedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct ReadOnly(tokio::io::ReadHalf<Stream>);
impl AsyncRead for ReadOnly {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for ReadOnly {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::ErrorKind::Unsupported.into()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct WriteOnly(tokio::io::WriteHalf<Stream>);
impl AsyncRead for WriteOnly {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::ErrorKind::Unsupported.into()))
    }
}
impl AsyncWrite for WriteOnly {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

struct H1PacketUpStream {
    down: H1ResponseReader,
    up: Arc<UpBuf>,
}

impl AsyncRead for H1PacketUpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(err) = self.up.error() {
            return Poll::Ready(Err(err.into()));
        }
        self.down.poll_read_inner(cx, out)
    }
}

impl AsyncWrite for H1PacketUpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.up.poll_push(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.up.error().map_or(Ok(()), |e| Err(e.into())))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.up.poll_close(cx)
    }
}

impl Drop for H1PacketUpStream {
    fn drop(&mut self) {
        self.up.abort();
    }
}

// 避免未使用导入告警的占位检查。
const _: fn(&Mutex<()>) -> Result<(), PoisonError<()>> = |_| Ok(());
const _: Duration = SC_MIN_POSTS_INTERVAL;
