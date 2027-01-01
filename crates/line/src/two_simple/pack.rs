//! 上行第一帧的字典压缩与解压。
//!
//! 管：用共享字典压缩常见的 TLS 握手开头，以及安全地还原（先查长度再分配）。
//! 不管：帧头、填充、分路（那些在 `wire`）。
//!
//! 字典 `hello.dict` 与格式均取自 2Simple 原版（Apache-2.0，`wire/hello.dict`、`wire/pack.go`）。

use std::collections::HashMap;
use std::sync::OnceLock;

use hello::wire::{Put, Reader};

use crate::LineError;

/// 两端共用的握手字典，取自 2Simple 原版（Apache-2.0，`wire/hello.dict`）。
pub const DICT: &[u8] = include_bytes!("hello.dict");

/// 低于这个长度不值得压，超过这个长度就不是小握手了（2Simple `wire/pack.go`）。
pub const PACK_MIN: usize = 300;
pub const PACK_MAX: usize = 4 << 10;
/// 放在帧的数据长度最高位，表示这一帧用字典压过。
pub const PACK_FLAG: u16 = 1 << 15;

/// 最长一段原样字节是 128；最短引用 5 字节（编码偏移 4），最长 131 字节。
const MAX_LIT: usize = 128;
const MIN_MATCH: usize = 5;
const REF_BIAS: usize = 4;
const MAX_MATCH: usize = 127 + REF_BIAS;

/// 字典里每个 4 字节片段出现的位置，只建一次。
fn index() -> &'static HashMap<[u8; 4], Vec<u16>> {
    static INDEX: OnceLock<HashMap<[u8; 4], Vec<u16>>> = OnceLock::new();
    INDEX.get_or_init(|| {
        let mut map: HashMap<[u8; 4], Vec<u16>> = HashMap::new();
        for (at, win) in DICT.windows(4).enumerate() {
            if let (Ok(key), Ok(pos)) = (<[u8; 4]>::try_from(win), u16::try_from(at)) {
                map.entry(key).or_default().push(pos);
            }
        }
        map
    })
}

/// 压成 `0xxxxxxx`(原样 x+1 字节) 和 `1xxxxxxx 位置(2)`(从字典抄 x+4 字节) 两种指令。
pub fn pack(input: &[u8]) -> Vec<u8> {
    let idx = index();
    let mut out = Vec::with_capacity(input.len() + input.len() / MAX_LIT + 1);
    let (mut i, mut lit) = (0usize, 0usize);
    while i + 4 <= input.len() {
        let best = best_match(idx, input, i);
        if best.0 < MIN_MATCH {
            i += 1;
            continue;
        }
        flush_lit(&mut out, input, &mut lit, i);
        let len_code = u8::try_from(best.0 - REF_BIAS).unwrap_or(0x7f);
        out.u8(0x80 | len_code);
        out.u16(best.1);
        i += best.0;
        lit = i;
    }
    flush_lit(&mut out, input, &mut lit, input.len());
    out
}

fn best_match(idx: &HashMap<[u8; 4], Vec<u16>>, input: &[u8], at: usize) -> (usize, u16) {
    let Some(key) = input.get(at..at + 4).and_then(|s| <[u8; 4]>::try_from(s).ok()) else {
        return (0, 0);
    };
    let Some(positions) = idx.get(&key) else {
        return (0, 0);
    };
    let (mut best_len, mut best_pos) = (0usize, 0u16);
    for &pos in positions {
        let start = usize::from(pos);
        let limit = MAX_MATCH.min(input.len() - at).min(DICT.len() - start);
        let a = input.get(at..at + limit).unwrap_or_default();
        let b = DICT.get(start..start + limit).unwrap_or_default();
        let n = a.iter().zip(b).take_while(|(x, y)| x == y).count();
        if n > best_len {
            best_len = n;
            best_pos = pos;
        }
    }
    (best_len, best_pos)
}

fn flush_lit(out: &mut Vec<u8>, input: &[u8], lit: &mut usize, end: usize) {
    while *lit < end {
        let n = (end - *lit).min(MAX_LIT);
        let code = u8::try_from(n - 1).unwrap_or(0x7f);
        out.u8(code);
        out.bytes(input.get(*lit..*lit + n).unwrap_or_default());
        *lit += n;
    }
}

/// 解压；还原后的长度绝不超过 `PACK_MAX`。
pub fn unpack(input: &[u8]) -> Result<Vec<u8>, LineError> {
    const BAD: LineError = LineError::Protocol("压缩的数据不对");
    let mut r = Reader::new(input);
    let mut out = Vec::new();
    while !r.is_empty() {
        let code = r.u8().ok_or(BAD)?;
        if code < 0x80 {
            let n = usize::from(code) + 1;
            if out.len().saturating_add(n) > PACK_MAX {
                return Err(BAD);
            }
            let slice = r.take(n).ok_or(BAD)?;
            out.extend_from_slice(slice);
        } else {
            let pos = usize::from(r.u16().ok_or(BAD)?);
            let n = usize::from(code & 0x7f) + REF_BIAS;
            if out.len().saturating_add(n) > PACK_MAX {
                return Err(BAD);
            }
            let end = pos.checked_add(n).ok_or(BAD)?;
            let slice = DICT.get(pos..end).ok_or(BAD)?;
            out.extend_from_slice(slice);
        }
    }
    Ok(out)
}

/// 乱数据测试：任意字节解压不崩溃且不超上限；合规长度压完再解要原样还原。
pub fn fuzz(data: &[u8]) {
    if let Ok(out) = unpack(data) {
        assert!(out.len() <= PACK_MAX);
    }
    if data.len() <= PACK_MAX {
        let packed = pack(data);
        assert_eq!(unpack(&packed).ok().as_deref(), Some(data));
    }
}
