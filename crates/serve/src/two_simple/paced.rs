//! 夹在 HTTP/2 和 TLS 之间：客户端按节奏表说“请回应”时，补上那一拍该有的填充；记录切成合适的大小。
//!
//! 管：在两个方向上数帧、找出“请回应”、在两个帧之间插填充帧。
//! 不管：帧里面的内容（原样放行，HTTP/2 那一层会跳过不认识的帧）。
//!
//! 数字照 2Simple 原版（Apache-2.0，`cmd/2simple/servconn.go`）。

use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use line::parts::two_simple::rhythm::{FRAME_ASK, append_pad, rhythms};
use pool::Buf;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

/// 客户端开场的那一句（RFC 9113 第 3.4 节）有多长，后面才是帧。
const PREFACE: usize = 24;
const FRAME_HEAD: usize = 9;
/// 一条记录最多装多少（RFC 8446 第 5.1 节）。
const FULL_RECORD: usize = 16 << 10;
/// 小记录的正文，和发够多少就改用大的。
const SMALL_RECORD: usize = 1378;
const SMALL_UNTIL: usize = 2 << 20;
/// 每条连接起步可以补多少填充，之后按真数据的一成增加。用完了只补很小的。
const PAD_BUDGET: usize = 300 << 10;
const CHEAP_PAD: usize = 400;
/// TLS 1.3 每条记录多出来的字节。节奏表里的数是连它一起算的。
const RECORD_COST: usize = 17;
/// 最多记几个还没回的。
const MAX_ASKS: usize = 4;
/// 这么短的时间里真数据已经够一拍那么多，就不用补。
const FRESH: Duration = Duration::from_millis(60);
const RECENT: Duration = Duration::from_millis(100);

/// 这条连接上有人登录过了没有。在那之前不理会“请回应”。
#[derive(Clone, Default)]
pub struct Known(Arc<AtomicBool>);

impl Known {
    pub fn set(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn get(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// 顺着字节数帧。
#[derive(Default)]
struct Frames {
    head: [u8; FRAME_HEAD],
    have: usize,
    /// 当前这一帧还剩多少正文。
    left: usize,
    /// “请回应”的正文：哪一份、哪一拍。
    ask: Vec<u8>,
}

impl Frames {
    fn between(&self) -> bool {
        self.have == 0 && self.left == 0
    }

    /// 走过这一段，返回里面说完了的“请回应”。
    fn pass(&mut self, mut bytes: &[u8], asks: &mut Vec<(u8, u8)>) {
        while !bytes.is_empty() {
            if self.left > 0 {
                let (body, rest) = bytes.split_at(self.left.min(bytes.len()));
                self.left -= body.len();
                bytes = rest;
                if self.head.get(3) == Some(&FRAME_ASK) {
                    self.ask.extend(body.iter().take(2 - self.ask.len().min(2)));
                    if let (0, &[rhythm, beat]) = (self.left, self.ask.as_slice())
                        && asks.len() < MAX_ASKS
                    {
                        asks.push((rhythm, beat));
                    }
                }
                continue;
            }
            let (head, rest) = bytes.split_at((FRAME_HEAD - self.have).min(bytes.len()));
            if let Some(room) = self.head.get_mut(self.have..self.have + head.len()) {
                room.copy_from_slice(head);
            }
            self.have += head.len();
            bytes = rest;
            if self.have == FRAME_HEAD {
                let [a, b, c, ..] = self.head;
                self.left = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
                self.have = 0;
                self.ask.clear();
            }
        }
    }
}

pub struct Paced<S> {
    io: S,
    known: Known,
    /// 客户端先开口，这边才说话。
    heard: bool,
    preface: usize,
    read: Frames,
    wrote: Frames,
    asks: Vec<(u8, u8)>,
    /// 接下来要插的填充，每个是连记录头一起的长度。
    pads: VecDeque<usize>,
    /// 正在发的一条记录：装了多少、发了多少。发不动时原样留着，再发还是同一块。
    record: Option<(Buf, usize, usize)>,
    small: bool,
    total: usize,
    budget: usize,
    /// 从 `since` 起发了多少真数据。
    recent: usize,
    since: Instant,
}

impl<S> Paced<S> {
    pub fn new(io: S, known: Known) -> Self {
        Self {
            io,
            known,
            heard: false,
            preface: PREFACE,
            read: Frames::default(),
            wrote: Frames::default(),
            asks: Vec::new(),
            pads: VecDeque::new(),
            record: None,
            small: false,
            total: 0,
            budget: PAD_BUDGET,
            recent: 0,
            since: Instant::now(),
        }
    }

    fn listen(&mut self, got: &[u8]) {
        self.heard |= !got.is_empty();
        let skip = self.preface.min(got.len());
        self.preface -= skip;
        self.read.pass(got.get(skip..).unwrap_or_default(), &mut self.asks);
    }

    /// 把“请回应”换成要补的填充。没登录的先记着。
    fn plan(&mut self) {
        if self.total == 0 || self.asks.is_empty() || !self.known.get() {
            return;
        }
        for (rhythm, beat) in std::mem::take(&mut self.asks) {
            let Some(rhythm) = rhythms().get(usize::from(rhythm)) else { continue };
            let Some(beat) = rhythm.beats.get(usize::from(beat)) else { continue };
            self.small = rhythm.small;
            if self.since.elapsed() < FRESH && self.recent >= beat.size {
                continue; // 真数据正在大量地发，不用补
            }
            for &size in &beat.down {
                let shortest = FRAME_HEAD + RECORD_COST;
                if size < shortest || self.budget == 0 && size > CHEAP_PAD {
                    continue;
                }
                self.budget = self.budget.saturating_sub(size);
                self.pads.push_back(size);
            }
        }
    }

    /// 收下一条记录那么多，返回收了多少。
    fn take(&mut self, pieces: &[IoSlice<'_>]) -> usize {
        let small = self.small && self.total < SMALL_UNTIL;
        let most = if small { SMALL_RECORD } else { FULL_RECORD };
        let (mut buf, mut len, sent) = self.record.take().unwrap_or_else(|| (Buf::record(), 0, 0));
        let before = len;
        for piece in pieces {
            let n = piece.len().min(most.saturating_sub(len));
            if let (Some(room), Some(part)) = (buf.get_mut(len..len + n), piece.get(..n)) {
                room.copy_from_slice(part);
                self.wrote.pass(part, &mut Vec::new());
                len += n;
            }
        }
        self.record = (len > 0).then_some((buf, len, sent));
        let taken = len - before;
        if self.since.elapsed() > RECENT {
            (self.since, self.recent) = (Instant::now(), 0);
        }
        self.recent += taken;
        self.total = self.total.saturating_add(taken);
        self.budget += taken / 10;
        taken
    }

    /// 两个帧之间才能插填充。
    fn next_pad(&mut self) -> bool {
        if !self.wrote.between() {
            return false;
        }
        let Some(size) = self.pads.pop_front() else { return false };
        let mut frame = Vec::new();
        append_pad(&mut frame, (size - RECORD_COST).min(FULL_RECORD));
        let mut buf = Buf::record();
        if let Some(room) = buf.get_mut(..frame.len()) {
            room.copy_from_slice(&frame);
        }
        self.record = Some((buf, frame.len(), 0));
        true
    }
}

impl<S: AsyncWrite + Unpin> Paced<S> {
    /// 把收下的发完，再把该补的补上。
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.heard {
            return Poll::Ready(Ok(()));
        }
        loop {
            while let Some((buf, len, sent)) = &mut self.record {
                let left = buf.get(*sent..*len).unwrap_or_default();
                if left.is_empty() {
                    self.record = None;
                    break;
                }
                let n = ready!(Pin::new(&mut self.io).poll_write(cx, left))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                *sent += n;
            }
            self.plan();
            if !self.next_pad() {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Paced<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        let before = out.filled().len();
        let polled = Pin::new(&mut me.io).poll_read(cx, out);
        me.listen(out.filled().get(before..).unwrap_or_default());
        // 填充没有人催，趁读的时候发。发不动、出错都不碍着读，写的时候会再遇到。
        let _ = me.poll_drain(cx);
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Paced<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[IoSlice::new(data)])
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        pieces: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        ready!(me.poll_drain(cx))?;
        let taken = me.take(pieces);
        if taken == 0 && pieces.iter().any(|piece| !piece.is_empty()) {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into())); // 对方没开口，话已经攒太多了
        }
        // 已经收下了，没发完的下一次接着发。
        match me.poll_drain(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            _ => Poll::Ready(Ok(taken)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// 乱数据：切成什么样走过去，数出来的都一样。
pub fn fuzz(data: &[u8]) {
    let count = |step: usize| {
        let (mut frames, mut asks) = (Frames::default(), Vec::new());
        for piece in data.chunks(step) {
            frames.pass(piece, &mut asks);
        }
        (frames.have, frames.left, asks)
    };
    assert_eq!(count(1), count(data.len().max(1)));
    let _ = line::parts::two_simple::wire::Hello::parse(&String::from_utf8_lossy(data));
}
