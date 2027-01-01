//! `xtls-rprx-vision` 的规矩：开头几个包加填充，内层是 TLS 1.3 时脱掉外层加密。
//!
//! 没有逐字的官方说明，这里按 XTLS 作者公开的介绍（XTLS/Xray-core 讨论区 1295 号）
//! 和对官方服务端的实测写成。
//!
//! 每一块的格式：`[用户编号 16，只有头一块有] [命令 1] [内容长度 2] [填充长度 2] 内容 填充`。
//! 命令：0 后面还有这样的块；1 填充到此为止，后面是原样的内容；
//! 2 填充到此为止，而且从这条 TLS 记录之后，这个方向不再加外层加密。
//!
//! 为什么可以脱壳：内层已经是 TLS 1.3 加密过的，再加一层只是浪费；
//! 而且脱掉以后，外面看到的记录长度就是一条普通 TLS 连接的样子。

use hello::HelloError;
use hello::wire::{Put, Reader};

pub const CONTINUE: u8 = 0;
pub const END: u8 = 1;
pub const DIRECT: u8 = 2;

/// 一块最多装多少内容。官方实现的缓冲是 8192 字节，减去头 21 字节；跟它一样才不显眼。
pub const MAX_CONTENT: usize = 8192 - 21;
/// 看不出内层是 TLS 时，填充这么多块就停。
const PAD_BLOCKS: u8 = 8;
/// 内层握手的小包补到这么长左右，这是 Vision 的约定。
const LONG: usize = 900;

const HANDSHAKE: u8 = 22;
const DATA: u8 = 23;
/// 这个套件的校验码比较短，官方不对它脱壳。
const CCM_8: u16 = 0x1305;

/// 写一块。
pub fn block(
    out: &mut Vec<u8>,
    user: Option<&[u8; 16]>,
    command: u8,
    content: &[u8],
    long: bool,
) -> Result<(), HelloError> {
    let mut noise = [0; 2];
    hello::random(&mut noise)?;
    let noise = usize::from(u16::from_be_bytes(noise));
    let room = MAX_CONTENT.saturating_sub(content.len());
    let padding =
        if long && content.len() < LONG { LONG - content.len() + noise % 500 } else { noise % 256 };
    let padding = padding.min(room);
    if let Some(user) = user {
        out.bytes(user);
    }
    out.u8(command);
    out.u16(u16::try_from(content.len()).map_err(|_| HelloError::Crypto)?);
    out.u16(u16::try_from(padding).map_err(|_| HelloError::Crypto)?);
    out.bytes(content);
    out.resize(out.len() + padding, 0);
    Ok(())
}

/// 从收到的字节里去掉回应头和填充。
pub struct Unpad {
    step: Step,
    user: [u8; 16],
    /// 没用 vision 时只有回应头，后面直接是内容。
    padded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    /// VLESS 回应头：版本、附加信息长度，然后跳过附加信息。
    Version,
    AddonsLen,
    Addons(usize),
    /// 头一块开头应当是我们的用户编号，收到了几个字节。
    User(usize),
    Head([u8; 5], usize),
    Content {
        command: u8,
        left: usize,
        padding: usize,
    },
    Padding {
        command: u8,
        left: usize,
    },
    Finished(u8),
}

/// 处理一段字节的结果。
#[derive(Debug, PartialEq, Eq)]
pub enum Piece {
    /// 前 `skip` 字节丢掉，接着 `take` 字节是内容。
    Content { skip: usize, take: usize },
    /// 填充结束，丢掉前 `skip` 字节，后面全是内容。`direct` 表示对方从此不再加外层加密。
    Finished { skip: usize, direct: bool },
}

impl Unpad {
    pub fn new(user: [u8; 16], padded: bool) -> Self {
        Self { step: Step::Version, user, padded }
    }

    /// 看一段字节。每次最多交出一段内容，调用者用掉以后把剩下的再传进来。
    pub fn next(&mut self, data: &[u8]) -> Result<Piece, &'static str> {
        let mut r = Reader::new(data);
        let used = |r: &Reader<'_>| data.len() - r.rest().len();
        loop {
            if let Step::Finished(command) = self.step {
                return Ok(Piece::Finished { skip: used(&r), direct: command == DIRECT });
            }
            if let Step::Content { command, left, padding } = &mut self.step
                && *left > 0
            {
                let (skip, take) = (used(&r), r.rest().len().min(*left));
                *left -= take;
                if *left == 0 {
                    self.step = Step::Padding { command: *command, left: *padding };
                }
                return Ok(Piece::Content { skip, take });
            }
            let nothing = Piece::Content { skip: data.len(), take: 0 };
            // 填充长度是零时，不用等下一个字节就能往下走。
            if let Step::Padding { command, left: 0 } = self.step {
                self.step = match command {
                    CONTINUE => Step::Head([0; 5], 0),
                    END | DIRECT => Step::Finished(command),
                    _ => return Err("填充块的命令不认识"),
                };
                continue;
            }
            if r.is_empty() {
                return Ok(nothing);
            }
            self.advance(&mut r)?;
        }
    }

    /// 上一次说是内容的那段，有 `n` 个字节没放下，下次还要再给一遍。
    pub fn give_back(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        self.step = match self.step.clone() {
            Step::Content { command, left, padding } => {
                Step::Content { command, left: left + n, padding }
            }
            Step::Padding { command, left } => Step::Content { command, left: n, padding: left },
            other => other,
        };
    }

    fn advance(&mut self, r: &mut Reader<'_>) -> Result<(), &'static str> {
        let mut skip = |left: usize| {
            let n = left.min(r.rest().len());
            r.take(n);
            left - n
        };
        self.step = match self.step.clone() {
            Step::Version => match r.u8() {
                Some(super::header::VERSION) => Step::AddonsLen,
                _ => return Err("回应的版本不对"),
            },
            Step::AddonsLen => match r.u8() {
                Some(n) if n > 0 => Step::Addons(n.into()),
                _ => self.after_addons(),
            },
            Step::Addons(left) => match skip(left) {
                0 => self.after_addons(),
                left => Step::Addons(left),
            },
            Step::User(got) => {
                if r.u8() != self.user.get(got).copied() {
                    return Err("回应里的用户编号不对");
                }
                if got + 1 == self.user.len() { Step::Head([0; 5], 0) } else { Step::User(got + 1) }
            }
            Step::Head(mut head, got) => {
                if let (Some(slot), Some(b)) = (head.get_mut(got), r.u8()) {
                    *slot = b;
                }
                if got + 1 < head.len() {
                    Step::Head(head, got + 1)
                } else {
                    let [command, a, b, c, d] = head;
                    if !matches!(command, CONTINUE | END | DIRECT) {
                        return Err("填充块的命令不认识");
                    }
                    let left = u16::from_be_bytes([a, b]).into();
                    let padding = u16::from_be_bytes([c, d]).into();
                    if left == 0 {
                        Step::Padding { command, left: padding }
                    } else {
                        Step::Content { command, left, padding }
                    }
                }
            }
            Step::Padding { command, left } => Step::Padding { command, left: skip(left) },
            done @ (Step::Content { .. } | Step::Finished(_)) => done,
        };
        Ok(())
    }

    fn after_addons(&self) -> Step {
        if self.padded { Step::User(0) } else { Step::Finished(END) }
    }
}

/// 盯着内层的内容，判断它是不是 TLS 1.3，以及发到了哪条记录的哪个位置。
#[derive(Default)]
pub struct Watch {
    inner: Inner,
    /// 我们这个方向：当前这条内层记录还差多少字节结束；头 5 个字节可能分两次来。
    left: usize,
    head: Vec<u8>,
    blocks: u8,
    /// 服务器打的招呼可能分几次收到，凑齐再看。
    greeting: Vec<u8>,
}

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
enum Inner {
    #[default]
    Unknown,
    /// 我们这边看着像 TLS，还没看到服务器选了什么版本。
    Offered,
    Tls13,
    Other,
}

/// 这一次写要怎么发。
#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    pub command: u8,
    /// 这一块装多少字节的内容。
    pub take: usize,
    pub long: bool,
}

impl Watch {
    /// 服务器发来的内容。只看开头，为了认出 ServerHello 里的版本。
    pub fn received(&mut self, data: &[u8]) {
        if self.inner != Inner::Offered {
            return;
        }
        let room = 4096usize.saturating_sub(self.greeting.len());
        self.greeting.extend_from_slice(data.get(..room.min(data.len())).unwrap_or(data));
        let verdict = match server_hello(&self.greeting) {
            Verdict::More if room > data.len() => return,
            Verdict::Tls13 => Inner::Tls13,
            _ => Inner::Other,
        };
        self.inner = verdict;
        self.greeting = Vec::new();
    }

    /// 决定下一块怎么发。`data` 不为空。
    pub fn plan(&mut self, data: &[u8]) -> Plan {
        if self.inner == Inner::Unknown {
            let hello = matches!(data, [HANDSHAKE, 3, _, _, _, 1, ..]);
            self.inner = if hello { Inner::Offered } else { Inner::Other };
        }
        let tls = self.inner != Inner::Other;
        self.blocks = self.blocks.saturating_add(1);
        let limit = data.len().min(MAX_CONTENT);
        if self.inner == Inner::Tls13 && self.at_edge() && data.first() == Some(&DATA) {
            // 正好在两条记录之间，后面全是加密过的内容：能整条装下的装进来，然后脱壳。
            return Plan { command: DIRECT, take: whole_records(data, limit), long: true };
        }
        let give_up = self.blocks >= PAD_BLOCKS && (!tls || self.inner == Inner::Offered);
        let old_tls = self.inner == Inner::Other && self.blocks > 1 && data.first() == Some(&DATA);
        if give_up || old_tls {
            return Plan { command: END, take: limit, long: false };
        }
        let take = if self.inner == Inner::Tls13 { self.until_edge(data, limit) } else { limit };
        self.follow(data.get(..take).unwrap_or(data));
        Plan { command: CONTINUE, take, long: tls }
    }

    fn at_edge(&self) -> bool {
        self.left == 0 && self.head.is_empty()
    }

    /// 尽量停在一条记录结束的地方，这样下一次就可以脱壳。
    fn until_edge(&self, data: &[u8], limit: usize) -> usize {
        let mut probe = Self { left: self.left, head: self.head.clone(), ..Self::default() };
        let (mut at, mut last) = (0, None);
        while at < limit {
            let step = probe.stride(data.get(at..limit).unwrap_or(&[]));
            probe.follow(data.get(at..at + step).unwrap_or(&[]));
            at += step;
            if probe.at_edge() {
                last = Some(at);
            }
        }
        last.unwrap_or(limit)
    }

    /// 从现在的位置走到下一个转折点（头收齐，或者记录结束）还有几个字节。
    fn stride(&self, data: &[u8]) -> usize {
        let want = if self.left > 0 { self.left } else { 5 - self.head.len().min(4) };
        want.min(data.len()).max(1)
    }

    /// 跟着内容往前走，记住走到了内层记录的哪里。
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

/// `data` 开头有几条完整的加密记录，合计多长，不超过 `limit`。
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

/// 看内层服务器的招呼：选了 TLS 1.3，而且套件可以脱壳。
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

pub fn fuzz(data: &[u8]) {
    for padded in [true, false] {
        let mut unpad = Unpad::new([0; 16], padded);
        let mut at = 0;
        while let Some(rest) = data.get(at..).filter(|r| !r.is_empty()) {
            match unpad.next(rest) {
                Ok(Piece::Content { skip, take }) => at += (skip + take).max(1),
                _ => break,
            }
        }
    }
    let mut watch = Watch { inner: Inner::Offered, ..Watch::default() };
    watch.received(data);
    watch.inner = Inner::Tls13;
    let mut rest = data;
    while !rest.is_empty() {
        let plan = watch.plan(rest);
        if plan.command != CONTINUE {
            break;
        }
        rest = rest.get(plan.take.max(1)..).unwrap_or(&[]);
    }
}
