//! 握手完成后的连接：读写时顺手加密解密。
//!
//! 比普通 TLS 多一个本事：两个方向可以各自“脱壳”，之后直接收发原始字节。
//! `xtls-rprx-vision` 要用它，见 `line/vless`。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use pool::Held;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::keys::{Keys, MAX_PLAIN, kind, sealed_len};
use super::records;
use crate::HelloError;
use crate::wire::Reader;

/// 握手后对方还能发来的握手报文：会话票据、换钥匙。
const NEW_TICKET: u8 = 4;
const KEY_UPDATE: u8 = 24;
/// 这类报文最长允许多少，防止对方拿它占内存。
const MAX_POST: usize = 1 << 16;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Sealed,
    Raw,
    Done,
}

pub struct TlsStream {
    io: TcpStream,
    raw: Held,
    /// `raw` 开头有多少字节已经解密、还没交出去，以及它后面要跳过多少。
    plain: usize,
    tail: usize,
    reading: Mode,
    writing: Mode,
    out: Held,
    open: Keys,
    seal: Keys,
    /// 没收全的握手后报文，平时是空的。
    post: Vec<u8>,
    owe_update: bool,
    stepwise: bool,
}

impl TlsStream {
    pub fn new(io: TcpStream, raw: Held, open: Keys, seal: Keys) -> Self {
        Self {
            io,
            raw,
            plain: 0,
            tail: 0,
            reading: Mode::Sealed,
            writing: Mode::Sealed,
            out: Held::default(),
            open,
            seal,
            post: Vec::new(),
            owe_update: false,
            stepwise: false,
        }
    }

    /// 打开后，每次读最多交出一条记录的内容。对方随时可能在两条记录之间脱壳时要用。
    pub fn stepwise(&mut self, on: bool) {
        self.stepwise = on;
    }

    /// 哪个方向已经脱壳、攒着的也都交出去了。
    pub fn bare(&self) -> pool::Bare<'_> {
        let read = self.reading == Mode::Raw && self.plain == 0 && self.raw.is_empty();
        let write = self.writing == Mode::Raw && self.out.is_empty();
        pool::Bare { read: read.then_some(&self.io), write: write.then_some(&self.io) }
    }

    /// 从下一个字节起不再解密。已经解开的明文仍会先交出去。
    pub fn read_raw(&mut self) {
        self.reading = Mode::Raw;
    }

    /// 从下一个字节起不再加密。已经加密好的仍会先发出去。
    pub fn write_raw(&mut self) {
        self.writing = Mode::Raw;
    }

    /// 等到之前加密好的都发出去。之后一次不超过 16 KB 的写入一定能整个收下。
    pub fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush_out(cx)
    }

    fn give(&mut self, out: &mut ReadBuf<'_>) {
        let n = self.plain.min(out.remaining());
        out.put_slice(self.raw.data().get(..n).unwrap_or(&[]));
        self.plain -= n;
        if self.plain == 0 {
            self.raw.eat(n + std::mem::take(&mut self.tail));
        } else {
            self.raw.eat(n);
        }
    }

    /// 处理一条记录。返回 `false` 表示对方正常关闭了。
    fn accept(&mut self, record: &records::Record) -> io::Result<bool> {
        let body = self.raw.data().get(..record.len).unwrap_or(&[]);
        match record.kind {
            kind::DATA => {
                self.plain = record.len;
                self.tail = record.tail;
                if record.len == 0 {
                    // 只有填充的空记录：REALITY 服务器会发来凑长度，跳过就行。
                    self.raw.eat(std::mem::take(&mut self.tail));
                }
                return Ok(true);
            }
            kind::HANDSHAKE => {
                if self.post.len() + body.len() > MAX_POST {
                    return Err(bad(HelloError::Peer("握手后的报文太长")));
                }
                self.post.extend_from_slice(body);
                self.post_handshake().map_err(bad)?;
            }
            kind::ALERT => {
                let code = records::alert(body);
                self.raw.eat(record.len + record.tail);
                return if code == 0 { Ok(false) } else { Err(bad(HelloError::Alert(code))) };
            }
            _ => return Err(bad(HelloError::Peer("不该出现的记录"))),
        }
        self.raw.eat(record.len + record.tail);
        Ok(true)
    }

    fn post_handshake(&mut self) -> Result<(), HelloError> {
        loop {
            let mut r = Reader::new(&self.post);
            let (Some(kind), Some(mut body)) = (r.u8(), r.vec24()) else { return Ok(()) };
            let used = self.post.len() - r.rest().len();
            match kind {
                // 我们不做会话恢复，票据用不上。
                NEW_TICKET => {}
                KEY_UPDATE => {
                    self.owe_update |= body.u8() == Some(1);
                    self.open.next()?;
                }
                _ => return Err(HelloError::Peer("不该出现的握手报文")),
            }
            self.post.drain(..used);
            if self.post.is_empty() {
                self.post = Vec::new();
            }
        }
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

    fn seal(&mut self, kind: u8, plain: &[u8]) -> io::Result<()> {
        let n = self.seal.seal(kind, plain, self.out.room()).map_err(bad)?;
        self.out.fill(n);
        Ok(())
    }

    /// 把 `data` 尽量多地加密进 `out`，返回用掉多少。
    fn seal_some(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.owe_update || self.seal.worn_out() {
            // 换钥匙的报文用旧钥匙发，之后立刻换（RFC 8446 第 4.6.3 节）。
            self.seal(kind::HANDSHAKE, &[KEY_UPDATE, 0, 0, 1, 0])?;
            self.seal.next().map_err(bad)?;
            self.owe_update = false;
        }
        let mut used = 0;
        for piece in data.chunks(MAX_PLAIN) {
            if self.out.room().len() < sealed_len(piece.len()) {
                break;
            }
            self.seal(kind::DATA, piece)?;
            used += piece.len();
        }
        Ok(used)
    }
}

fn bad(e: HelloError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

impl AsyncRead for TlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        let before = out.filled().len();
        loop {
            if me.plain > 0 {
                me.give(out);
            }
            let got = out.filled().len() > before;
            if out.remaining() == 0 || me.reading == Mode::Done {
                return Poll::Ready(Ok(()));
            }
            if me.reading == Mode::Raw {
                if !me.raw.is_empty() {
                    me.plain = me.raw.len();
                    continue;
                }
                return if got {
                    Poll::Ready(Ok(()))
                } else {
                    Pin::new(&mut me.io).poll_read(cx, out)
                };
            }
            if got && me.stepwise {
                return Poll::Ready(Ok(()));
            }
            if let Some(record) = records::next(&mut me.raw, Some(&mut me.open)).map_err(bad)? {
                if !me.accept(&record)? {
                    me.reading = Mode::Done;
                }
                continue;
            }
            if got {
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
                // 没说再见就断了，可能是被人掐断的，不能当成正常结束。
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }
}

impl AsyncWrite for TlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        ready!(me.poll_flush_out(cx))?;
        match me.writing {
            Mode::Raw => Pin::new(&mut me.io).poll_write(cx, data),
            Mode::Done => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Mode::Sealed => {
                let used = me.seal_some(data)?;
                // 先试着发一次；发不完的下次再发，数据已经算收下了。
                if let Poll::Ready(Err(e)) = me.poll_flush_out(cx) {
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(used))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_flush_out(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if me.writing == Mode::Sealed {
            ready!(me.poll_flush_out(cx))?;
            me.seal(kind::ALERT, &[1, 0])?; // close_notify
            me.writing = Mode::Done;
        }
        ready!(me.poll_flush_out(cx))?;
        Pin::new(&mut me.io).poll_shutdown(cx)
    }
}
