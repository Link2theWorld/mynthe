//! 照数据文件拼一份 ClientHello（RFC 8446 第 4.1.2 节）。走 REALITY 时用。

use crate::HelloError;
use crate::shape::{ExtId, Shape};
use crate::template::{Part, Slot, Template};
use crate::wire::Put;

const CLIENT_HELLO: u8 = 1;
/// 会话编号在报文里的位置：1 类型 + 3 长度 + 2 版本 + 32 随机数 + 1 编号长度。
pub const SESSION_ID_AT: usize = 39;
pub const SESSION_ID_LEN: usize = 32;

/// 每次握手都不同的内容。
pub struct Fresh<'a> {
    pub random: [u8; 32],
    pub server_name: &'a str,
    /// 按编号取公钥。
    pub share: &'a dyn Fn(u16) -> Option<Vec<u8>>,
}

struct Greases([u16; Slot::ALL.len()]);

impl Greases {
    fn pick() -> Result<Self, HelloError> {
        let mut raw = [0u8; Slot::ALL.len()];
        crate::random(&mut raw)?;
        let mut out = raw.map(|b| u16::from_be_bytes([b & 0xf0 | 0x0a; 2]));
        // 头尾两个扩展的编号不能一样，否则同一个扩展出现两次。Chrome 的做法是把后一个翻一位。
        let [.., first, last] = &mut out;
        if first == last {
            *last ^= 0x1010;
        }
        Ok(Self(out))
    }

    fn get(&self, slot: Slot) -> u16 {
        let at = Slot::ALL.iter().position(|(s, _)| *s == slot).unwrap_or(0);
        self.0.get(at).copied().unwrap_or(0x0a0a)
    }
}

/// 拼出整条握手报文（不含记录头）。会话编号先填零，由 REALITY 再写进去。
pub fn client_hello(shape: &Shape, fresh: &Fresh<'_>) -> Result<Vec<u8>, HelloError> {
    let greases = Greases::pick()?;
    let mut blocks = Vec::with_capacity(shape.extensions.len());
    for e in &shape.extensions {
        let mut block = Vec::new();
        block.u16(match e.name {
            ExtId::Known(id) => id,
            ExtId::Grease(slot) => greases.get(slot),
        });
        let body = render(&e.body, &greases, fresh)?;
        block.sized(2, |v| v.bytes(&body));
        blocks.push((matches!(e.name, ExtId::Known(_)), block));
    }
    if shape.shuffle {
        shuffle(&mut blocks)?;
    }
    let ciphers = render(&shape.ciphers, &greases, fresh)?;

    let mut out = Vec::with_capacity(2048);
    out.u8(CLIENT_HELLO);
    out.sized(3, |v| {
        v.u16(0x0303); // legacy_version 固定写 TLS 1.2
        v.bytes(&fresh.random);
        v.sized(1, |v| v.bytes(&[0; SESSION_ID_LEN]));
        v.sized(2, |v| v.bytes(&ciphers));
        v.sized(1, |v| v.u8(0)); // 不压缩
        v.sized(2, |v| blocks.iter().for_each(|(_, b)| v.bytes(b)));
    });
    Ok(out)
}

/// 只打乱真的扩展，头尾的随机编号留在原位。
fn shuffle(blocks: &mut [(bool, Vec<u8>)]) -> Result<(), HelloError> {
    let from = blocks.iter().position(|(real, _)| *real).unwrap_or(0);
    let to = blocks.iter().rposition(|(real, _)| *real).map_or(0, |at| at + 1);
    let real = blocks.get_mut(from..to).unwrap_or(&mut []);
    for at in (1..real.len()).rev() {
        real.swap(at, below(at + 1)?);
    }
    Ok(())
}

/// 0 到 `n - 1` 之间的随机数。
fn below(n: usize) -> Result<usize, HelloError> {
    let mut raw = [0; 8];
    crate::random(&mut raw)?;
    let n = u64::try_from(n).unwrap_or(u64::MAX).max(1);
    Ok(usize::try_from(u64::from_be_bytes(raw) % n).unwrap_or(0))
}

fn render(t: &Template, greases: &Greases, fresh: &Fresh<'_>) -> Result<Vec<u8>, HelloError> {
    let mut out = Vec::new();
    let noise = |out: &mut Vec<u8>, n: u16| {
        let at = out.len();
        out.resize(at + usize::from(n), 0);
        crate::random(out.get_mut(at..).unwrap_or(&mut []))
    };
    for part in &t.0 {
        match part {
            Part::Bytes(b) => out.bytes(b),
            Part::Grease(slot) => out.u16(greases.get(*slot)),
            Part::Share(group) => {
                out.bytes(&(fresh.share)(*group).ok_or(HelloError::Shape("不会算的密钥交换"))?);
            }
            Part::Names => out.sized(2, |v| {
                v.u8(0); // host_name
                v.sized(2, |v| v.bytes(fresh.server_name.as_bytes()));
            }),
            Part::Random(n) => noise(&mut out, *n)?,
            Part::EchPayload(sizes) => {
                let size = sizes.get(below(sizes.len())?).copied().unwrap_or(0);
                out.u16(size);
                noise(&mut out, size)?;
            }
        }
    }
    Ok(out)
}
