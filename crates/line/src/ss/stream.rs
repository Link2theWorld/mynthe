//! Shadowsocks TCP 客户端流：把 `frame` 的报文读写接到异步传输上。
//!
//! 管：首批数据与请求头合并发送、收发两端按 `pool::Held` 批量处理多块、
//! 空闲（`Pending`）时不攥着缓冲、解不开或半截断开立刻报错且不再发任何字节。
//! 不管：加解密算法（在 `crypto`）、报文格式（在 `frame`）、插件伪装（在 `obfs`）。

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use model::Dest;
use pool::Held;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::Clock;
use super::crypto::{Keys, SaltFilter};
use super::frame::{TcpDecoder, TcpEncoder};

pub struct SsStream<T> {
    io: T,
    keys: Arc<Keys>,
    clock: Clock,
    client_salt: [u8; 32],
    /// 还没发请求头时存着目标地址；发出后置为 `None`，交由 `encoder` 续写后续块。
    pending_dest: Option<Dest>,
    encoder: Option<TcpEncoder>,
    decoder: TcpDecoder,
    /// 待发送密文缓冲；发空自动归还缓冲池。
    out: Held,
    /// 已收密文 / 已解未取明文缓冲；取空自动归还缓冲池。
    raw: Held,
    /// `raw` 开头有多少字节是已经解好、等待交给调用方的明文，以及其后要跳过的标签长度。
    plain: usize,
    tail: usize,
    /// 发生协议错误或认证失败后置真，立刻停止一切后续读写且绝不回写任何字节。
    broken: bool,
}

impl<T> SsStream<T> {
    pub fn new(
        io: T,
        keys: Arc<Keys>,
        salts: Arc<SaltFilter>,
        dest: Dest,
        clock: Clock,
    ) -> Result<Self, &'static str> {
        let mut client_salt = [0u8; 32];
        let salt_len = keys.method.salt_len();
        if salt_len > 0 {
            let slot = client_salt.get_mut(..salt_len).ok_or("盐长度不对")?;
            hello::random(slot).map_err(|_| "随机数失败")?;
        }
        let decoder = TcpDecoder::new(keys.clone(), salts, client_salt);
        Ok(Self {
            io,
            keys,
            clock,
            client_salt,
            pending_dest: Some(dest),
            encoder: None,
            decoder,
            out: Held::default(),
            raw: Held::default(),
            plain: 0,
            tail: 0,
            broken: false,
        })
    }

    #[cfg(test)]
    pub fn buffers_empty(&self) -> bool {
        self.out.is_empty() && self.raw.is_empty()
    }

    fn fail(&mut self, msg: &'static str) -> io::Error {
        self.broken = true;
        self.out = Held::default();
        self.raw = Held::default();
        self.plain = 0;
        self.tail = 0;
        io::Error::new(io::ErrorKind::InvalidData, msg)
    }

    fn give_plain(&mut self, out: &mut ReadBuf<'_>) {
        let take = self.plain.min(out.remaining());
        out.put_slice(self.raw.data().get(..take).unwrap_or(&[]));
        self.plain -= take;
        if self.plain == 0 {
            self.raw.eat(take + std::mem::take(&mut self.tail));
        } else {
            self.raw.eat(take);
        }
    }

    fn seal_initial(&mut self, data: &[u8]) -> io::Result<usize> {
        let Some(dest) = self.pending_dest.take() else {
            return Ok(0);
        };
        let salt_len = self.keys.method.salt_len();
        let salt = self.client_salt.get(..salt_len).unwrap_or(&[]);
        let now = self.clock.now();
        let (encoder, written, used) =
            TcpEncoder::start_request(&self.keys, salt, &dest, data, now, self.out.room())
                .map_err(|e| self.fail(e))?;
        self.out.fill(written);
        self.encoder = Some(encoder);
        // 还有余下明文且发送缓冲还有空位，就继续封后面的块，一次发多块。
        if used < data.len()
            && let Some(enc) = &mut self.encoder
        {
            let rest = data.get(used..).unwrap_or(&[]);
            let (more_w, more_u) =
                enc.encode_chunks(rest, self.out.room()).map_err(|e| self.fail(e))?;
            self.out.fill(more_w);
            return Ok(used + more_u);
        }
        Ok(used)
    }
}

impl<T: AsyncWrite + Unpin> SsStream<T> {
    fn poll_flush_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.out.is_empty() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, self.out.data()))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out.eat(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for SsStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if me.broken {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = out.filled().len();
        loop {
            if me.plain > 0 {
                me.give_plain(out);
            }
            if out.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            // 循环在 `raw` 里连续解多个已收到的块，直到装满 `out` 或不够下一块为止。
            let now = me.clock.now();
            match me.decoder.step(&mut me.raw, now) {
                Ok(Some(chunk)) => {
                    me.plain = chunk.plain;
                    me.tail = chunk.tail;
                    continue;
                }
                Ok(None) => {}
                Err(msg) => return Poll::Ready(Err(me.fail(msg))),
            }
            if out.filled().len() > before {
                return Poll::Ready(Ok(()));
            }
            me.raw.compact();
            let mut room = ReadBuf::new(me.raw.room());
            let polled = Pin::new(&mut me.io).poll_read(cx, &mut room);
            let n = room.filled().len();
            me.raw.fill(n);
            // 还没收到任何字节就遇上 Pending 时，立刻把借来的缓冲还给池子。
            me.raw.release_if_empty();
            ready!(polled)?;
            if n == 0 {
                return if me.decoder.is_clean_eof(&me.raw) {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(me.fail("连接在半截断开")))
                };
            }
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for SsStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if me.broken {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(me.poll_flush_out(cx))?;
        let used = if me.pending_dest.is_some() {
            me.seal_initial(data)?
        } else {
            let Some(enc) = &mut me.encoder else {
                return Poll::Ready(Err(me.fail("缺少编码器")));
            };
            let (written, used) = enc.encode_chunks(data, me.out.room()).map_err(|e| me.fail(e))?;
            me.out.fill(written);
            used
        };
        if let Poll::Ready(Err(e)) = me.poll_flush_out(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(used))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if me.broken {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(me.poll_flush_out(cx))?;
        // 遵守 pool::Duplex 第 2 条：即使还没写应用数据，poll_flush 也必须发出请求头。
        if me.pending_dest.is_some() {
            me.seal_initial(&[])?;
        }
        ready!(me.poll_flush_out(cx))?;
        Pin::new(&mut me.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
