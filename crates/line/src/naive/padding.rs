//! Naive 的填充：两个方向各自的前八块内容加上随机长度的零，让开头几个包的大小看不出规律。
//!
//! 每一块的样子：内容长度（两字节，大端）、填充长度（一字节）、内容、填充。八块以后原样传。
//! 照 NaiveProxy 说明里“Proxy payload padding”一节。

use hello::wire::Put;
use tokio::io::ReadBuf;

use crate::LineError;

/// 每个方向给前几块加填充。
pub const PADDED: u8 = 8;
/// 每一块前面多出来的字节。
pub const HEAD: usize = 3;

/// 双方说好的填充方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Off,
    On,
}

impl Mode {
    fn blocks(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::On => PADDED,
        }
    }
}

/// 往外发：还有几块要加填充。
#[derive(Debug, Clone, Copy)]
pub struct Pad {
    left: u8,
}

impl Pad {
    pub fn new(mode: Mode) -> Self {
        Self { left: mode.blocks() }
    }

    pub fn active(self) -> bool {
        self.left > 0
    }

    /// 封好一块。内容不能超过 65535 字节。
    pub fn block(&mut self, content: &[u8], padding: u8) -> Result<Vec<u8>, LineError> {
        let length =
            u16::try_from(content.len()).map_err(|_| LineError::Protocol("一块内容太长"))?;
        let mut out = Vec::with_capacity(HEAD + content.len() + usize::from(padding));
        out.u16(length);
        out.u8(padding);
        out.bytes(content);
        out.resize(out.len() + usize::from(padding), 0);
        self.left = self.left.saturating_sub(1);
        Ok(out)
    }
}

/// 往里收：把填充去掉，剩下的写进给的缓冲。
#[derive(Debug, Clone, Copy)]
pub struct Unpad {
    /// 还有几块带填充，算上正在收的这块。
    blocks: u8,
    head: [u8; HEAD],
    /// 头收到了几个字节。
    have: u8,
    /// 这一块还差多少内容、多少填充。
    content: u16,
    padding: u8,
}

impl Unpad {
    pub fn new(mode: Mode) -> Self {
        Self { blocks: mode.blocks(), head: [0; HEAD], have: 0, content: 0, padding: 0 }
    }

    /// 返回用掉了多少输入。全是头和填充时，可能用掉了输入但没有写出东西。
    pub fn read(&mut self, input: &[u8], out: &mut ReadBuf<'_>) -> usize {
        let mut used = 0;
        while let Some(rest) = input.get(used..).filter(|r| !r.is_empty()) {
            if self.blocks == 0 {
                return used + copy(rest, usize::MAX, out);
            }
            if usize::from(self.have) < HEAD {
                self.take_head(rest);
                used += 1;
            } else if self.content > 0 {
                let n = copy(rest, self.content.into(), out);
                if n == 0 {
                    return used; // 没有地方放了
                }
                self.content -= u16::try_from(n).unwrap_or(self.content);
                used += n;
            } else {
                let n = rest.len().min(self.padding.into());
                self.padding -= u8::try_from(n).unwrap_or(self.padding);
                used += n;
            }
            if usize::from(self.have) == HEAD && self.content == 0 && self.padding == 0 {
                self.have = 0;
                self.blocks -= 1;
            }
        }
        used
    }

    fn take_head(&mut self, rest: &[u8]) {
        if let (Some(slot), Some(byte)) = (self.head.get_mut(usize::from(self.have)), rest.first())
        {
            *slot = *byte;
        }
        self.have += 1;
        if usize::from(self.have) == HEAD {
            let [high, low, padding] = self.head;
            self.content = u16::from_be_bytes([high, low]);
            self.padding = padding;
        }
    }

    /// 对方说完了的时候，是不是正好停在两块之间。
    /// 带填充的几块都收完了，后面是原样的内容。
    pub fn finished(&self) -> bool {
        self.blocks == 0
    }

    pub fn between_blocks(&self) -> bool {
        self.blocks == 0 || self.have == 0
    }
}

fn copy(from: &[u8], limit: usize, to: &mut ReadBuf<'_>) -> usize {
    let n = from.len().min(limit).min(to.remaining());
    to.put_slice(from.get(..n).unwrap_or(&[]));
    n
}

/// 乱数据测试：怎么切碎了喂，结果都要一样，而且不会原地打转。
pub fn fuzz(data: &[u8]) {
    let whole = unpad_all(data, data.len().max(1), 4096);
    let step = data.first().map_or(1, |b| usize::from(*b % 13) + 1);
    let room = data.last().map_or(1, |b| usize::from(*b) + 1);
    assert_eq!(whole, unpad_all(data, step, room));
}

fn unpad_all(data: &[u8], step: usize, room: usize) -> (Vec<u8>, bool) {
    let (mut unpad, mut all) = (Unpad::new(Mode::On), Vec::new());
    let mut space = vec![0; room];
    for mut piece in data.chunks(step) {
        while !piece.is_empty() {
            let mut out = ReadBuf::new(&mut space);
            let used = unpad.read(piece, &mut out);
            assert!(used > 0);
            all.extend_from_slice(out.filled());
            piece = piece.get(used..).unwrap_or(&[]);
        }
    }
    (all, unpad.between_blocks())
}
