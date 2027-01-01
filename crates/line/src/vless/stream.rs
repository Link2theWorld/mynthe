//! 把 VLESS 的请求头、Vision 的填充和脱壳接到外层连接上，对外就是一条普通连接。
//!
//! 外层分三种：
//! - `Reality`：自研 TLS 1.3，自带 `stepwise`/`read_raw`/`write_raw`，走原来的最快路径。
//! - `TlsVision`：BoringSSL（`tokio_boring::SslStream<TcpStream>`）。BoringSSL 不做预读、
//!   每次严格按单条 TLS 记录边界从底层读取，脱壳后直接读写 `get_mut()` 底下的 `TcpStream`。
//! - `Plain`：非 Vision，接任意传输层 `Stream`。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use hello::browser::SslStream;
use hello::tls13::TlsStream;
use pool::Held;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::vision::{self, CONTINUE, DIRECT, Piece, Unpad, Watch};
use crate::Stream;

enum Outer {
    Reality(Box<TlsStream>),
    TlsVision {
        ssl: SslStream<TcpStream>,
        read_raw: bool,
        write_raw: bool,
        /// 还没被 `SslStream::poll_write` 完整收下的块：BoringSSL 要求重调时缓冲不变。
        pending: Vec<u8>,
        /// 当前 `pending` 发完后就切到直接写底层 TCP。
        raw_after_pending: bool,
    },
    Plain {
        io: Stream,
        pending: Vec<u8>,
        at: usize,
    },
}

impl Outer {
    fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self {
            Outer::Reality(tls) => Pin::new(&mut **tls).poll_read(cx, out),
            Outer::TlsVision { ssl, read_raw, .. } => {
                if *read_raw && ssl.ssl().pending() == 0 {
                    Pin::new(ssl.get_mut()).poll_read(cx, out)
                } else {
                    Pin::new(ssl).poll_read(cx, out)
                }
            }
            Outer::Plain { io, .. } => Pin::new(io).poll_read(cx, out),
        }
    }
}

pub struct VlessStream {
    outer: Outer,
    /// 还没发出去的请求头，和第一块内容一起发。
    head: Vec<u8>,
    /// 往外发：还在加填充时有值，结束后清掉。
    pad: Option<Pad>,
    /// 往里收：还没去完回应头和填充时有值。
    unpad: Option<Unpad>,
    /// 收到、已解密、还没整理完的字节。
    down: Held,
    vision: bool,
}

struct Pad {
    /// 只在头一块里带上。
    user: Option<[u8; 16]>,
    watch: Watch,
}

impl VlessStream {
    pub fn new_reality(mut tls: TlsStream, head: Vec<u8>, user: [u8; 16]) -> Self {
        tls.stepwise(true);
        Self {
            outer: Outer::Reality(Box::new(tls)),
            head,
            pad: Some(Pad { user: Some(user), watch: Watch::default() }),
            unpad: Some(Unpad::new(user, true)),
            down: Held::default(),
            vision: true,
        }
    }

    pub fn new_tls(ssl: SslStream<TcpStream>, head: Vec<u8>, user: [u8; 16]) -> Self {
        Self {
            outer: Outer::TlsVision {
                ssl,
                read_raw: false,
                write_raw: false,
                pending: Vec::new(),
                raw_after_pending: false,
            },
            head,
            pad: Some(Pad { user: Some(user), watch: Watch::default() }),
            unpad: Some(Unpad::new(user, true)),
            down: Held::default(),
            vision: true,
        }
    }

    pub fn new_plain(io: Stream, head: Vec<u8>) -> Self {
        Self {
            outer: Outer::Plain { io, pending: Vec::new(), at: 0 },
            head,
            pad: None,
            unpad: Some(Unpad::new([0; 16], false)),
            down: Held::default(),
            vision: false,
        }
    }

    /// 哪个方向已经脱壳，剩下的就是套接字里的原样字节。
    pub fn bare(&self) -> pool::Bare<'_> {
        let outer = match &self.outer {
            Outer::Reality(tls) => tls.bare(),
            Outer::TlsVision { ssl, read_raw, write_raw, pending, .. } => {
                let read = *read_raw && ssl.ssl().pending() == 0;
                let write = *write_raw && pending.is_empty();
                pool::Bare {
                    read: read.then_some(ssl.get_ref()),
                    write: write.then_some(ssl.get_ref()),
                }
            }
            Outer::Plain { .. } => pool::Bare::default(),
        };
        pool::Bare {
            read: outer.read.filter(|_| self.unpad.is_none() && self.down.is_empty()),
            write: outer.write.filter(|_| self.pad.is_none() && self.head.is_empty()),
        }
    }

    /// 把外层暂存的写缓冲发干净。
    fn poll_ready_outer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.outer {
            Outer::Reality(tls) => tls.poll_ready(cx),
            Outer::TlsVision { ssl, write_raw, pending, raw_after_pending, .. } => {
                while !pending.is_empty() {
                    let n = ready!(Pin::new(&mut *ssl).poll_write(cx, pending))?;
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    if n >= pending.len() {
                        *pending = Vec::new();
                    } else {
                        pending.drain(..n);
                    }
                }
                if *raw_after_pending {
                    *write_raw = true;
                    *raw_after_pending = false;
                }
                Poll::Ready(Ok(()))
            }
            Outer::Plain { io, pending, at } => {
                while *at < pending.len() {
                    let slice = pending.get(*at..).unwrap_or(&[]);
                    let n = ready!(Pin::new(&mut *io).poll_write(cx, slice))?;
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    *at += n;
                }
                if !pending.is_empty() {
                    *pending = Vec::new();
                    *at = 0;
                }
                Poll::Ready(Ok(()))
            }
        }
    }

    /// 发一块，返回用掉了多少内容。调用前已确认外层没有积压。
    fn send_block(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let mut out = std::mem::take(&mut self.head);
        let Some(pad) = &mut self.pad else {
            let take = data.len().min(vision::MAX_CONTENT);
            out.extend_from_slice(data.get(..take).unwrap_or(data));
            self.write_block(cx, out, false)?;
            return Poll::Ready(Ok(take));
        };
        let plan = if data.is_empty() {
            vision::Plan { command: CONTINUE, take: 0, long: true }
        } else {
            pad.watch.plan(data)
        };
        let content = data.get(..plan.take).unwrap_or(data);
        let user = pad.user.take();
        out.reserve(content.len() + 1500);
        vision::block(&mut out, user.as_ref(), plan.command, content, plan.long)
            .map_err(io::Error::other)?;
        let go_direct = plan.command == DIRECT;
        if plan.command != CONTINUE {
            self.pad = None;
        }
        self.write_block(cx, out, go_direct)?;
        Poll::Ready(Ok(plan.take))
    }

    /// 交出一整块待发内容并尝试立刻刷出去；没刷完的留在外层状态里，下次续写。
    fn write_block(
        &mut self,
        cx: &mut Context<'_>,
        block: Vec<u8>,
        direct: bool,
    ) -> io::Result<()> {
        match &mut self.outer {
            Outer::Reality(tls) => {
                match Pin::new(&mut **tls).poll_write(cx, &block) {
                    Poll::Ready(Ok(n)) if n == block.len() => {}
                    Poll::Ready(Err(e)) => return Err(e),
                    _ => return Err(io::Error::other("外层没有整块收下")),
                }
                if direct {
                    tls.write_raw();
                }
                Ok(())
            }
            Outer::TlsVision { pending, raw_after_pending, .. } => {
                *pending = block;
                *raw_after_pending = direct;
                if let Poll::Ready(Err(e)) = self.poll_ready_outer(cx) {
                    return Err(e);
                }
                Ok(())
            }
            Outer::Plain { pending, at, .. } => {
                *pending = block;
                *at = 0;
                if let Poll::Ready(Err(e)) = self.poll_ready_outer(cx) {
                    return Err(e);
                }
                Ok(())
            }
        }
    }

    fn finish_unpad(&mut self, direct: bool) {
        self.unpad = None;
        match &mut self.outer {
            Outer::Reality(tls) => {
                tls.stepwise(false);
                if direct {
                    tls.read_raw();
                }
            }
            Outer::TlsVision { read_raw, .. } => {
                if direct {
                    *read_raw = true;
                }
            }
            Outer::Plain { .. } => {}
        }
    }

    /// 把 `down` 里的内容整理进 `out`。返回真表示交出了东西。
    fn sort(&mut self, out: &mut ReadBuf<'_>) -> io::Result<bool> {
        let before = out.filled().len();
        while out.remaining() > 0 {
            let Some(unpad) = &mut self.unpad else {
                let n = self.down.len().min(out.remaining());
                out.put_slice(self.down.data().get(..n).unwrap_or(&[]));
                self.down.eat(n);
                break;
            };
            let window = self.down.len().min(out.remaining().max(64));
            let data = self.down.data().get(..window).unwrap_or(&[]);
            match unpad.next(data).map_err(io::Error::other)? {
                Piece::Content { skip: 0, take: 0 } => break,
                Piece::Content { skip, take } => {
                    let content = data.get(skip..skip + take).unwrap_or(&[]);
                    // `window` 不超过空位时一定放得下；只有空位不到 64 字节时要分两次。
                    let n = content.len().min(out.remaining());
                    let content = content.get(..n).unwrap_or(content);
                    if let Some(pad) = &mut self.pad {
                        pad.watch.received(content);
                    }
                    out.put_slice(content);
                    unpad.give_back(take - n);
                    self.down.eat(skip + n);
                }
                Piece::Finished { skip, direct } => {
                    self.down.eat(skip);
                    self.finish_unpad(direct);
                }
            }
        }
        Ok(out.filled().len() > before)
    }
}

impl AsyncRead for VlessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if me.sort(out)? {
                return Poll::Ready(Ok(()));
            }
            if me.unpad.is_none() {
                return me.outer.poll_read(cx, out);
            }
            // 先整理，确保 `room()` 至少有 16 KB 以上，让 BoringSSL 一次把整条记录的明文全部交出来。
            me.down.compact();
            let mut room = ReadBuf::new(me.down.room());
            let polled = me.outer.poll_read(cx, &mut room);
            let n = room.filled().len();
            me.down.fill(n);
            me.down.release_if_empty();
            ready!(polled)?;
            if n == 0 {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        while me.pad.is_some() || !me.head.is_empty() {
            ready!(me.poll_ready_outer(cx))?;
            let used = ready!(me.send_block(cx, data))?;
            if used > 0 {
                return Poll::Ready(Ok(used));
            }
        }
        ready!(me.poll_ready_outer(cx))?;
        match &mut me.outer {
            Outer::Reality(tls) => Pin::new(&mut **tls).poll_write(cx, data),
            Outer::TlsVision { ssl, write_raw, .. } => {
                if *write_raw {
                    Pin::new(ssl.get_mut()).poll_write(cx, data)
                } else {
                    Pin::new(ssl).poll_write(cx, data)
                }
            }
            Outer::Plain { io, .. } => Pin::new(io).poll_write(cx, data),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if !me.head.is_empty() {
            ready!(me.poll_ready_outer(cx))?;
            if me.vision {
                ready!(me.send_block(cx, &[]))?;
            } else {
                let head = std::mem::take(&mut me.head);
                me.write_block(cx, head, false)?;
            }
        }
        ready!(me.poll_ready_outer(cx))?;
        match &mut me.outer {
            Outer::Reality(tls) => Pin::new(&mut **tls).poll_flush(cx),
            Outer::TlsVision { ssl, write_raw, .. } => {
                if *write_raw {
                    Pin::new(ssl.get_mut()).poll_flush(cx)
                } else {
                    Pin::new(ssl).poll_flush(cx)
                }
            }
            Outer::Plain { io, .. } => Pin::new(io).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        match &mut self.outer {
            Outer::Reality(tls) => Pin::new(&mut **tls).poll_shutdown(cx),
            Outer::TlsVision { ssl, write_raw, .. } => {
                if *write_raw {
                    Pin::new(ssl.get_mut()).poll_shutdown(cx)
                } else {
                    Pin::new(ssl).poll_shutdown(cx)
                }
            }
            Outer::Plain { io, .. } => Pin::new(io).poll_shutdown(cx),
        }
    }
}
