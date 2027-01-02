//! 节奏表（`rhythm.bin`）和两种自定义 HTTP/2 帧（`0xfa` 填充、`0xfb` 请回应）。
//!
//! 管：解析节奏表数据、生成填充帧和请回应帧。
//! 不管：何时发哪一拍（在 `shape`）。
//!
//! 节奏表 `rhythm.bin` 与帧定义取自 2Simple 原版（Apache-2.0，`wire/rhythm.bin`、`wire/rhythm.go`）。

use std::sync::OnceLock;

use hello::wire::{Put, Reader};

/// 节奏表原始数据，取自 2Simple 原版（Apache-2.0，`wire/rhythm.bin`）。
const RAW: &[u8] = include_bytes!("rhythm.bin");

/// 两种自定义 HTTP/2 帧类型：不认识的一方按 RFC 9113 第 4.1 节跳过。
pub const FRAME_PAD: u8 = 0xfa;
pub const FRAME_ASK: u8 = 0xfb;

/// 一份完整的收发节奏。
#[derive(Debug, Clone)]
pub struct Rhythm {
    /// 上行是否出现较大的记录（换份时挑同类）。
    pub large: bool,
    /// 下行用小记录。
    pub small: bool,
    pub beats: Vec<Beat>,
}

/// 一拍：上行发哪几段、下行随后回哪几段。数字是 TLS 记录长度。
#[derive(Debug, Clone)]
pub struct Beat {
    pub up: Vec<usize>,
    /// 正数是下行记录；负数是夹在中间的上行小填充（这里只留上行那部分的正数）。
    pub tail: Vec<usize>,
    /// 下行的记录，按次序。
    pub down: Vec<usize>,
    /// 下行合计长度，用来给候选拍打分。
    pub size: usize,
}

/// 解析好的全部节奏表，只解析一次。
pub fn rhythms() -> &'static [Rhythm] {
    static LIST: OnceLock<Vec<Rhythm>> = OnceLock::new();
    LIST.get_or_init(|| parse(RAW).unwrap_or_default())
}

/// 从二进制节奏表解出节奏列表。读越界返回 `None`，不会崩溃。
pub fn parse(data: &[u8]) -> Option<Vec<Rhythm>> {
    let mut r = Reader::new(data);
    let count = usize::from(r.u8()?);
    let mut list = Vec::with_capacity(count);
    for _ in 0..count {
        let small = r.u8()? == 1;
        let beat_count = usize::from(r.u8()?);
        let mut beats = Vec::with_capacity(beat_count);
        let mut large = false;
        for _ in 0..beat_count {
            let up_count = usize::from(r.u8()?);
            let mut up = Vec::with_capacity(up_count);
            for _ in 0..up_count {
                let v = usize::from(u16::from_le_bytes(r.array::<2>()?));
                large |= v > 700;
                up.push(v);
            }
            let runs = usize::from(r.u8()?);
            let (mut tail, mut down) = (Vec::new(), Vec::new());
            let mut size = 0usize;
            for _ in 0..runs {
                let z = i32::from(i16::from_le_bytes(r.array::<2>()?));
                let repeat = usize::from(r.u8()?);
                if z > 0 {
                    let z = usize::try_from(z).ok()?;
                    down.resize(down.len() + repeat, z);
                    size = size.saturating_add(z.saturating_mul(repeat));
                } else if z < 0 {
                    let abs = usize::try_from(-z).ok()?;
                    for _ in 0..repeat {
                        tail.push(abs);
                    }
                }
            }
            beats.push(Beat { up, tail, down, size });
        }
        list.push(Rhythm { large, small, beats });
    }
    Some(list)
}

/// 往 `out` 追加一个总长 `total` 字节的填充帧（`total >= 9`）。
pub fn append_pad(out: &mut Vec<u8>, total: usize) {
    let payload = total.saturating_sub(9);
    out.reserve(9 + payload);
    out.u8(((payload >> 16) & 0xff) as u8);
    out.u8(((payload >> 8) & 0xff) as u8);
    out.u8((payload & 0xff) as u8);
    out.u8(FRAME_PAD);
    out.bytes(&[0, 0, 0, 0, 0]);
    out.resize(out.len() + payload, 0);
}

/// 往 `out` 追加一个 11 字节的“请回应”帧。
pub fn append_ask(out: &mut Vec<u8>, rhythm_id: u8, beat_index: u8) {
    out.bytes(&[0, 0, 2, FRAME_ASK, 0, 0, 0, 0, 0, rhythm_id, beat_index]);
}
