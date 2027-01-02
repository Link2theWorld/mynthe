//! 服务端 VLESS 数据流：把回应头（以及 Vision 填充/脱壳）接到外层 TLS/REALITY 连接上。
//!
//! 管：首包附带两字节回应头、把解析请求头时多读的字节交给上层、空闲释放缓冲、
//! 以及 `xtls-rprx-vision` 两方向的去填充/加填充和内层 TLS 1.3 脱壳。
//! 不管：握手、鉴权和目标拨号。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use hello::wire::Reader;
use line::parts::vless::header::VERSION;
use line::parts::vless::vision::{
    self, CONTINUE, DIRECT, END, MAX_CONTENT, Piece, Plan, Unpad, block,
};
use pool::Held;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::front::transport::Transport;

const HANDSHAKE: u8 = 22;
const DATA: u8 = 23;
/// 看不出内层是 TLS 1.3 时，填充这么多块就停。
const PAD_BLOCKS: u8 = 8;
/// CCM-8 校验码短，按 XTLS Vision 规矩不脱壳。
const CCM_8: u16 = 0x1305;

pub struct ServerStream {
    transport: Transport,
    /// 还没发出去的 VLESS 回应头（`[0, 0]`），和第一块数据一起发。
    head: Vec<u8>,
    /// 正在往外层写但还没写完的一块（遇 `Pending` 时暂存，写完立刻清空释放）。
    pending_out: Option<PendingOut>,
    /// 写方向（服务端 -> 访客）还在 Vision 填充期时有值。
    pad: Option<Pad>,
    /// 读方向（访客 -> 服务端）还在 Vision 去填充期时有值。
    unpad: Option<Unpad>,
    /// 解析请求头时顺手多读出来的一小段尾巴，不为此提前借 64 KB 大缓冲；消费完立刻释放。
    leftover: Vec<u8>,
    leftover_at: usize,
    /// 还没交出去的明文。空时自动还掉缓冲。
    down: Held,
    vision: bool,
}

struct PendingOut {
    bytes: Vec<u8>,
    sent: usize,
    go_raw: bool,
}

struct Pad {
    user: Option<[u8; 16]>,
    watch: ServerWatch,
}

impl ServerStream {
    /// `vision_user` 有值表示这条连接走 `xtls-rprx-vision`。`leftover` 是请求头之后已经读出来的字节。
    pub fn new(mut transport: Transport, leftover: &[u8], vision_user: Option<[u8; 16]>) -> Self {
        let unpad = vision_user.map(|user| {
            let mut u = Unpad::new(user, true);
            // 复用客户端 `Unpad`：服务端已读完请求头，先喂两字节空回应头跳到校验用户编号。
            let _ = u.next(&[VERSION, 0]);
            u
        });
        transport.stepwise(vision_user.is_some());
        Self {
            transport,
            head: vec![VERSION, 0],
            pending_out: None,
            pad: vision_user.map(|u| Pad { user: Some(u), watch: ServerWatch::default() }),
            unpad,
            leftover: leftover.to_vec(),
            leftover_at: 0,
            down: Held::default(),
            vision: vision_user.is_some(),
        }
    }

    /// 哪个方向已经脱壳，剩下的就是套接字里的原样字节。
    pub fn bare(&self) -> pool::Bare<'_> {
        let outer = self.transport.bare();
        let read =
            self.unpad.is_none() && self.leftover_at >= self.leftover.len() && self.down.is_empty();
        let write = self.pad.is_none() && self.head.is_empty() && self.pending_out.is_none();
        pool::Bare { read: outer.read.filter(|_| read), write: outer.write.filter(|_| write) }
    }

    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(pending) = &mut self.pending_out {
            while pending.sent < pending.bytes.len() {
                let slice = pending.bytes.get(pending.sent..).unwrap_or(&[]);
                let n = ready!(Pin::new(&mut self.transport).poll_write(cx, slice))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                pending.sent += n;
            }
            if pending.go_raw {
                ready!(self.transport.poll_ready(cx))?;
                self.transport.write_raw();
            }
            self.pending_out = None;
        }
        Poll::Ready(Ok(()))
    }

    fn queue_block(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut out = std::mem::take(&mut self.head);
        let Some(pad) = &mut self.pad else {
            let take = data.len().min(MAX_CONTENT);
            out.extend_from_slice(data.get(..take).unwrap_or(data));
            self.pending_out = Some(PendingOut { bytes: out, sent: 0, go_raw: false });
            return Ok(take);
        };
        let plan = if data.is_empty() {
            Plan { command: CONTINUE, take: 0, long: true }
        } else {
            pad.watch.plan(data)
        };
        let content = data.get(..plan.take).unwrap_or(data);
        let user = pad.user.take();
        out.reserve(content.len() + 1500);
        block(&mut out, user.as_ref(), plan.command, content, plan.long)
            .map_err(io::Error::other)?;
        let go_raw = plan.command == DIRECT;
        if plan.command != CONTINUE {
            self.pad = None;
        }
        self.pending_out = Some(PendingOut { bytes: out, sent: 0, go_raw });
        Ok(plan.take)
    }

    fn sort(&mut self, out: &mut ReadBuf<'_>) -> io::Result<bool> {
        let before = out.filled().len();
        // 先消费解析请求头时留下的小段尾巴，排空后立刻释放内存。
        if self.leftover_at < self.leftover.len() {
            self.sort_leftover(out)?;
        }
        while out.remaining() > 0 && self.leftover_at == self.leftover.len() {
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
                    let n = content.len().min(out.remaining());
                    let delivered = content.get(..n).unwrap_or(content);
                    // 只把真正交出去的那段喂给观察器，避免 `give_back` 退回的字节下次被重复喂一遍。
                    if let Some(pad) = &mut self.pad {
                        pad.watch.client_sent(delivered);
                    }
                    out.put_slice(delivered);
                    unpad.give_back(take - n);
                    self.down.eat(skip + n);
                }
                Piece::Finished { skip, direct } => {
                    self.down.eat(skip);
                    self.unpad = None;
                    self.transport.stepwise(false);
                    if direct {
                        self.transport.read_raw();
                    }
                }
            }
        }
        Ok(out.filled().len() > before)
    }

    fn sort_leftover(&mut self, out: &mut ReadBuf<'_>) -> io::Result<()> {
        while out.remaining() > 0 && self.leftover_at < self.leftover.len() {
            let tail = self.leftover.get(self.leftover_at..).unwrap_or(&[]);
            let Some(unpad) = &mut self.unpad else {
                let n = tail.len().min(out.remaining());
                out.put_slice(tail.get(..n).unwrap_or(&[]));
                self.leftover_at += n;
                break;
            };
            let window = tail.len().min(out.remaining().max(64));
            let data = tail.get(..window).unwrap_or(&[]);
            match unpad.next(data).map_err(io::Error::other)? {
                Piece::Content { skip: 0, take: 0 } => break,
                Piece::Content { skip, take } => {
                    let content = data.get(skip..skip + take).unwrap_or(&[]);
                    let n = content.len().min(out.remaining());
                    let delivered = content.get(..n).unwrap_or(content);
                    if let Some(pad) = &mut self.pad {
                        pad.watch.client_sent(delivered);
                    }
                    out.put_slice(delivered);
                    unpad.give_back(take - n);
                    self.leftover_at += skip + n;
                }
                Piece::Finished { skip, direct } => {
                    self.leftover_at += skip;
                    self.unpad = None;
                    self.transport.stepwise(false);
                    if direct {
                        self.transport.read_raw();
                    }
                }
            }
        }
        if self.leftover_at >= self.leftover.len() {
            self.leftover = Vec::new();
            self.leftover_at = 0;
        }
        Ok(())
    }
}

impl AsyncRead for ServerStream {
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
                return Pin::new(&mut me.transport).poll_read(cx, out);
            }
            let mut room = ReadBuf::new(me.down.room());
            let polled = Pin::new(&mut me.transport).poll_read(cx, &mut room);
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

impl AsyncWrite for ServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(me.poll_drain_pending(cx))?;
        while me.pad.is_some() || !me.head.is_empty() {
            ready!(me.transport.poll_ready(cx))?;
            let used = me.queue_block(data)?;
            // 这一块已经按 `used` 消费了调用方数据；先试着往外写，没写完的下一次接着推。
            if let Poll::Ready(Err(e)) = me.poll_drain_pending(cx) {
                return Poll::Ready(Err(e));
            }
            if used > 0 {
                return Poll::Ready(Ok(used));
            }
            // `used == 0`（如首条内层记录超长时的空 DIRECT 块）必须先发完并脱壳再写明文。
            ready!(me.poll_drain_pending(cx))?;
        }
        Pin::new(&mut me.transport).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        ready!(me.poll_drain_pending(cx))?;
        if !me.head.is_empty() {
            ready!(me.transport.poll_ready(cx))?;
            if me.vision {
                me.queue_block(&[])?;
            } else {
                let head = std::mem::take(&mut me.head);
                me.pending_out = Some(PendingOut { bytes: head, sent: 0, go_raw: false });
            }
            ready!(me.poll_drain_pending(cx))?;
        }
        Pin::new(&mut me.transport).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.transport).poll_shutdown(cx)
    }
}

/// 服务端写方向的 Vision 观察器：盯住内层是不是 TLS 1.3，并在第一条加密数据记录边界切到脱壳。
#[derive(Default)]
struct ServerWatch {
    inner: Inner,
    client_head: [u8; 6],
    client_seen: usize,
    left: usize,
    head: Vec<u8>,
    blocks: u8,
    greeting: Vec<u8>,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Inner {
    #[default]
    Waiting,
    Tls13,
    Other,
}

impl ServerWatch {
    /// 访客发给目标的明文开头：不是 TLS ClientHello 就不用等内层 ServerHello 了。
    fn client_sent(&mut self, data: &[u8]) {
        if self.client_seen >= self.client_head.len() {
            return;
        }
        let need = self.client_head.len() - self.client_seen;
        let take = need.min(data.len());
        if let Some(dst) = self.client_head.get_mut(self.client_seen..self.client_seen + take) {
            dst.copy_from_slice(data.get(..take).unwrap_or(&[]));
            self.client_seen += take;
        }
        if self.client_seen == self.client_head.len()
            && !matches!(self.client_head, [HANDSHAKE, 3, _, _, _, 1])
        {
            self.inner = Inner::Other;
            self.greeting = Vec::new();
        }
    }

    /// 决定目标发给访客的下一块怎么发。`data` 非空。
    fn plan(&mut self, data: &[u8]) -> Plan {
        if self.inner == Inner::Waiting {
            let room = 4096usize.saturating_sub(self.greeting.len());
            self.greeting.extend_from_slice(data.get(..room.min(data.len())).unwrap_or(data));
            match server_hello(&self.greeting) {
                Verdict::More if room > data.len() => {}
                Verdict::Tls13 => {
                    self.inner = Inner::Tls13;
                    self.greeting = Vec::new();
                }
                _ => {
                    self.inner = Inner::Other;
                    self.greeting = Vec::new();
                }
            }
        }
        let tls = self.inner != Inner::Other;
        self.blocks = self.blocks.saturating_add(1);
        let limit = data.len().min(MAX_CONTENT);
        if self.inner == Inner::Tls13 && self.at_edge() && data.first() == Some(&DATA) {
            return Plan { command: DIRECT, take: whole_records(data, limit), long: true };
        }
        let give_up = self.blocks >= PAD_BLOCKS && self.inner != Inner::Tls13;
        let old_tls = self.inner == Inner::Other && self.blocks > 1 && data.first() == Some(&DATA);
        if give_up || old_tls {
            return Plan { command: END, take: limit, long: false };
        }
        let take = if tls { self.until_before_data(data, limit) } else { limit };
        self.follow(data.get(..take).unwrap_or(data));
        Plan { command: CONTINUE, take, long: tls }
    }

    fn at_edge(&self) -> bool {
        self.left == 0 && self.head.is_empty()
    }

    /// 走到尽量靠后的记录边界，但在第一条 `ApplicationData`（23）前停住，好在下一块立刻脱壳。
    fn until_before_data(&self, data: &[u8], limit: usize) -> usize {
        let mut probe = Self { left: self.left, head: self.head.clone(), ..Self::default() };
        let (mut at, mut last) = (0, None);
        while at < limit {
            if probe.at_edge() && at > 0 && data.get(at) == Some(&DATA) {
                return at;
            }
            let step = probe.stride(data.get(at..limit).unwrap_or(&[]));
            probe.follow(data.get(at..at + step).unwrap_or(&[]));
            at += step;
            if probe.at_edge() {
                last = Some(at);
            }
        }
        last.unwrap_or(limit)
    }

    fn stride(&self, data: &[u8]) -> usize {
        let want = if self.left > 0 { self.left } else { 5 - self.head.len().min(4) };
        want.min(data.len()).max(1)
    }

    fn follow(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let (now, rest) = data.split_at_checked(self.stride(data)).unwrap_or((data, &[]));
            data = rest;
            if self.left > 0 {
                self.left -= now.len().min(self.left);
                continue;
            }
            self.head.extend_from_slice(now);
            if let [_, _, _, hi, lo] = *self.head.as_slice() {
                self.left = u16::from_be_bytes([hi, lo]).into();
                self.head = Vec::new();
            }
        }
    }
}

fn whole_records(data: &[u8], limit: usize) -> usize {
    let mut at = 0;
    while let Some([DATA, 3, 3, hi, lo, ..]) = data.get(at..) {
        let end = at + 5 + usize::from(u16::from_be_bytes([*hi, *lo]));
        if end > limit {
            break;
        }
        at = end;
    }
    at
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    More,
    Tls13,
    No,
}

fn server_hello(data: &[u8]) -> Verdict {
    if data.first().is_some_and(|b| *b != HANDSHAKE) {
        return Verdict::No;
    }
    let mut r = Reader::new(data);
    let (Some(_), Some(_), Some(mut r)) = (r.u8(), r.u16(), r.vec16()) else {
        return Verdict::More;
    };
    let mut read = || {
        (r.u8()? == 2).then_some(())?;
        let mut r = r.vec24()?;
        r.take(2 + 32)?;
        r.vec8()?;
        let cipher = r.u16()?;
        r.u8()?;
        let mut list = r.vec16()?;
        while !list.is_empty() {
            let id = list.u16()?;
            let body = list.vec16()?.rest();
            if id == hello::shape::ext::VERSIONS {
                return Some(body == [3, 4] && cipher != CCM_8);
            }
        }
        Some(false)
    };
    if read() == Some(true) { Verdict::Tls13 } else { Verdict::No }
}

/// 乱数据测试入口：把任意字节喂给服务端 Vision 观察器和 `Unpad`。
pub fn fuzz(data: &[u8]) {
    vision::fuzz(data);
    let mut watch = ServerWatch::default();
    watch.client_sent(data);
    let mut rest = data;
    while !rest.is_empty() {
        let plan = watch.plan(rest);
        if plan.command != CONTINUE {
            break;
        }
        rest = rest.get(plan.take.max(1)..).unwrap_or(&[]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(cipher: u16, version: Option<u16>) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([5; 32]);
        body.push(0);
        body.extend(cipher.to_be_bytes());
        body.push(0);
        let ext =
            version.map_or(vec![0, 0], |v| [&[0, 6, 0, 43, 0, 2][..], &v.to_be_bytes()].concat());
        body.extend(ext);
        let len = u8::try_from(body.len()).unwrap();
        [&[22, 3, 3, 0, len + 4, 2, 0, 0, len][..], &body].concat()
    }

    #[test]
    fn server_watch_splits_before_first_app_data_then_goes_direct() {
        let mut w = ServerWatch::default();
        w.client_sent(&[22, 3, 1, 0, 100, 1, 0, 0]);
        let sh = sh(0x1301, Some(0x0304));
        let ccs = [20, 3, 3, 0, 1, 1];
        let app = [&[23, 3, 3, 0, 20][..], &[9u8; 20]].concat();
        let flight = [sh.as_slice(), &ccs, &app].concat();

        let p1 = w.plan(&flight);
        assert_eq!(p1, Plan { command: CONTINUE, take: sh.len() + ccs.len(), long: true });
        let p2 = w.plan(&flight[p1.take..]);
        assert_eq!(p2, Plan { command: DIRECT, take: app.len(), long: true });
    }

    #[test]
    fn server_watch_stops_padding_for_non_tls() {
        let mut w = ServerWatch::default();
        w.client_sent(b"GET / HTTP/1.1\r\n");
        let cmds: Vec<u8> = (0..8).map(|_| w.plan(b"HTTP/1.1 200 OK\r\n").command).collect();
        assert_eq!(cmds, [0, 0, 0, 0, 0, 0, 0, END]);
    }
}
