//! Shadowsocks 2022 服务端 TCP 数据流：把请求头之后的加解密块接到 `pool::Duplex`。
//!
//! 管：先交出请求头自带的首批明文，再用 `pool::Held` 批量解后续上传块；
//! 下载方向把回应头（含请求盐）和首批数据合在一起发出，后续一次加密多块、少复制，
//! 空闲（`Pending`）时归还全部缓冲，两方向半关闭语义正确。
//! 不管：握手、防重放与防乱连（在 `header`）。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use line::parts::ss::crypto::{Aead, KeyBuf, Method, Nonce, TAG_LEN};
use line::parts::ss::frame::{
    LEN_CHUNK_LEN, MAX_CHUNK_2022, TcpEncoder, open_chunk_body, open_chunk_len,
};
use pool::Held;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::Clock;
use super::header::StreamInit;

/// 下载方向攒块阈值：发送缓冲剩余空间不足这么多时先刷出去，确保流量控制传到底。
const BATCH_MIN_ROOM: usize = 16 * 1024 + LEN_CHUNK_LEN + TAG_LEN;

enum OutState {
    /// 还没发过回应数据：记住用户密钥和请求盐，等第一批非空数据一起封进回应头。
    Pending { user_key: KeyBuf, request_salt: [u8; 32] },
    /// 回应头已发出，直接复用客户端同一套 `TcpEncoder` 批量封块。
    Active(TcpEncoder),
    /// 已经出错或放弃。
    Closed,
}

pub(crate) struct SsServerStream {
    io: TcpStream,
    method: Method,
    clock: Clock,
    dec: Aead,
    dec_nonce: Nonce,
    dec_pending_len: Option<usize>,
    out_state: OutState,
    /// 待发送密文缓冲；发空自动归还 `pool::Buf`。
    out: Held,
    /// 待解密密文 / 已解未取明文缓冲；取空自动归还 `pool::Buf`。
    raw: Held,
    /// 变长请求头里附带的首批明文，消费完立即释放。
    initial: Vec<u8>,
    initial_at: usize,
    plain: usize,
    tail: usize,
    broken: bool,
}

impl SsServerStream {
    pub(crate) fn new(
        io: TcpStream,
        method: Method,
        user_key: KeyBuf,
        init: StreamInit,
        clock: Clock,
    ) -> Self {
        Self {
            io,
            method,
            clock,
            dec: init.dec,
            dec_nonce: init.dec_nonce,
            dec_pending_len: None,
            out_state: OutState::Pending { user_key, request_salt: init.request_salt },
            out: Held::default(),
            raw: init.leftover,
            initial: init.initial,
            initial_at: 0,
            plain: 0,
            tail: 0,
            broken: false,
        }
    }

    fn fail(&mut self, msg: &'static str) -> io::Error {
        self.broken = true;
        self.out_state = OutState::Closed;
        self.out = Held::default();
        self.raw = Held::default();
        self.initial = Vec::new();
        self.initial_at = 0;
        self.plain = 0;
        self.tail = 0;
        io::Error::new(io::ErrorKind::InvalidData, msg)
    }

    fn give_initial(&mut self, out: &mut ReadBuf<'_>) {
        let rest = self.initial.get(self.initial_at..).unwrap_or(&[]);
        let take = rest.len().min(out.remaining());
        out.put_slice(rest.get(..take).unwrap_or(&[]));
        self.initial_at += take;
        if self.initial_at >= self.initial.len() {
            self.initial = Vec::new();
            self.initial_at = 0;
        }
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

    fn decode_next(&mut self) -> Result<bool, &'static str> {
        if self.dec_pending_len.is_none() {
            let Some(len) =
                open_chunk_len(&mut self.dec, &mut self.dec_nonce, MAX_CHUNK_2022, &mut self.raw)?
            else {
                return Ok(false);
            };
            self.dec_pending_len = Some(len);
        }
        let Some(len) = self.dec_pending_len else { return Ok(false) };
        let Some(chunk) = open_chunk_body(&mut self.dec, &mut self.dec_nonce, len, &mut self.raw)?
        else {
            return Ok(false);
        };
        self.dec_pending_len = None;
        self.plain = chunk.plain;
        self.tail = chunk.tail;
        Ok(true)
    }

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

    fn start_response(&mut self, data: &[u8]) -> io::Result<usize> {
        let OutState::Pending { user_key, request_salt } =
            std::mem::replace(&mut self.out_state, OutState::Closed)
        else {
            return Err(self.fail("回应状态不对"));
        };
        let salt_len = self.method.salt_len();
        let req_salt = request_salt.get(..salt_len).unwrap_or(&[]);
        let mut server_salt = [0u8; 32];
        let s_slot = server_salt.get_mut(..salt_len).ok_or_else(|| self.fail("盐长度不对"))?;
        loop {
            hello::random(s_slot).map_err(|_| self.fail("随机数失败"))?;
            if !boring::memcmp::eq(s_slot, req_salt) {
                break;
            }
        }
        let now = self.clock.unix_secs();
        let (mut enc, written, used) = TcpEncoder::start_2022_response(
            self.method,
            &user_key,
            s_slot,
            req_salt,
            data,
            now,
            self.out.room(),
        )
        .map_err(|e| self.fail(e))?;
        self.out.fill(written);
        let mut total_used = used;
        if total_used < data.len() {
            let rest = data.get(total_used..).unwrap_or(&[]);
            let (more_w, more_u) =
                enc.encode_chunks(rest, self.out.room()).map_err(|e| self.fail(e))?;
            self.out.fill(more_w);
            total_used += more_u;
        }
        self.out_state = OutState::Active(enc);
        Ok(total_used)
    }
}

impl AsyncRead for SsServerStream {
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
        if me.initial_at < me.initial.len() {
            me.give_initial(out);
            if out.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        }
        loop {
            if me.plain > 0 {
                me.give_plain(out);
            }
            if out.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            match me.decode_next() {
                Ok(true) => continue,
                Ok(false) => {}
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
            me.raw.release_if_empty();
            ready!(polled)?;
            if n == 0 {
                return if me.raw.is_empty() && me.dec_pending_len.is_none() {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(me.fail("连接在半截断开")))
                };
            }
        }
    }
}

impl AsyncWrite for SsServerStream {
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
        let used = if matches!(me.out_state, OutState::Pending { .. }) {
            ready!(me.poll_flush_out(cx))?;
            me.start_response(data)?
        } else {
            let need = data.len().min(MAX_CHUNK_2022) + LEN_CHUNK_LEN + TAG_LEN;
            if !me.out.is_empty()
                && pool::LARGE.saturating_sub(me.out.len()) < need.min(BATCH_MIN_ROOM)
            {
                ready!(me.poll_flush_out(cx))?;
            }
            if !me.out.is_empty() {
                me.out.compact();
            }
            let OutState::Active(enc) = &mut me.out_state else {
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
        Pin::new(&mut me.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
