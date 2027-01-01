//! HTTP/2 头部压缩（HPACK，RFC 7541）：编码器与解码器。
//!
//! 管：静态表、动态表、整数与哈夫曼编解码，严格按调用方给的顺序写出伪头和普通头。
//! 不管：HTTP/2 帧头与 `CONTINUATION` 拼装（在 `h2_conn`）。

use std::collections::VecDeque;
use std::sync::OnceLock;

use hello::wire::Reader;

use crate::LineError;

/// 动态表每条记录固定占 32 字节开销（RFC 7541 第 4.1 节）。
const ENTRY_OVERHEAD: usize = 32;
const BAD: LineError = LineError::Protocol("HTTP/2 头部解不开");

/// 静态表第 1 到 61 项（RFC 7541 附录 A）。
const STATIC: [(&[u8], &[u8]); 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

/// 哈夫曼编码表（RFC 7541 附录 B）。
const HUFF_CODES: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
    0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
    0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
    0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8,
    0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb,
    0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0,
    0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
    0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe,
    0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4,
    0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb,
    0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda,
    0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd,
    0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
    0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4,
    0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7,
    0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf,
    0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7,
    0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4,
    0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
    0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
    0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];

const HUFF_BITS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

#[derive(Clone, Copy)]
struct Node {
    next: [u16; 2],
    sym: Option<u8>,
}

/// 建一棵哈夫曼解码树：节点很少（约 513 个），只建一次，能严格检查结尾补位。
fn huff_tree() -> &'static [Node] {
    static TREE: OnceLock<Vec<Node>> = OnceLock::new();
    TREE.get_or_init(|| {
        let mut nodes = vec![Node { next: [0, 0], sym: None }];
        for sym in 0..=255u8 {
            let code = HUFF_CODES.get(usize::from(sym)).copied().unwrap_or(0);
            let bits = HUFF_BITS.get(usize::from(sym)).copied().unwrap_or(0);
            let mut cur = 0usize;
            for shift in (0..bits).rev() {
                let bit = usize::from((code >> shift) & 1 != 0);
                let child = nodes.get(cur).and_then(|n| n.next.get(bit)).copied().unwrap_or(0);
                if child == 0 {
                    let idx = u16::try_from(nodes.len()).unwrap_or(0);
                    nodes.push(Node { next: [0, 0], sym: None });
                    if let Some(slot) = nodes.get_mut(cur).and_then(|n| n.next.get_mut(bit)) {
                        *slot = idx;
                    }
                    cur = usize::from(idx);
                } else {
                    cur = usize::from(child);
                }
            }
            if let Some(node) = nodes.get_mut(cur) {
                node.sym = Some(sym);
            }
        }
        nodes
    })
}

fn huff_len(data: &[u8]) -> usize {
    let bits: usize = data
        .iter()
        .map(|b| usize::from(HUFF_BITS.get(usize::from(*b)).copied().unwrap_or(0)))
        .sum();
    bits.div_ceil(8)
}

fn huff_encode(data: &[u8], out: &mut Vec<u8>) {
    let (mut acc, mut have) = (0u64, 0u8);
    for &b in data {
        let code = u64::from(HUFF_CODES.get(usize::from(b)).copied().unwrap_or(0));
        let bits = HUFF_BITS.get(usize::from(b)).copied().unwrap_or(0);
        acc = (acc << bits) | code;
        have += bits;
        while have >= 8 {
            have -= 8;
            out.push((acc >> have) as u8);
        }
    }
    if have > 0 {
        let pad = 8 - have;
        out.push(((acc << pad) | ((1u64 << pad) - 1)) as u8);
    }
}

fn huff_decode(input: &[u8], limit: usize) -> Result<Vec<u8>, LineError> {
    let tree = huff_tree();
    let mut out = Vec::with_capacity(input.len());
    let (mut cur, mut pad_bits, mut all_ones) = (0usize, 0u8, true);
    for &byte in input {
        for shift in (0..8).rev() {
            let bit = usize::from((byte >> shift) & 1 != 0);
            all_ones &= bit == 1;
            pad_bits = pad_bits.saturating_add(1);
            let next = tree.get(cur).and_then(|n| n.next.get(bit)).copied().unwrap_or(0);
            if next == 0 {
                return Err(BAD);
            }
            cur = usize::from(next);
            if let Some(sym) = tree.get(cur).and_then(|n| n.sym) {
                if out.len() >= limit {
                    return Err(BAD);
                }
                out.push(sym);
                cur = 0;
                pad_bits = 0;
                all_ones = true;
            }
        }
    }
    // RFC 7541 第 5.2 节：尾部补位必须少于 8 位且全是 1。
    if cur != 0 && (pad_bits >= 8 || !all_ones) {
        return Err(BAD);
    }
    Ok(out)
}

/// 动态表：头是最新的，尾是最旧的。
struct Table {
    entries: VecDeque<(Vec<u8>, Vec<u8>)>,
    size: usize,
    max: usize,
}

impl Table {
    fn new(max: usize) -> Self {
        Self { entries: VecDeque::new(), size: 0, max }
    }

    fn set_max(&mut self, max: usize) {
        self.max = max;
        self.evict(0);
    }

    fn evict(&mut self, needed: usize) {
        while self.size + needed > self.max {
            let Some((k, v)) = self.entries.pop_back() else { break };
            self.size = self.size.saturating_sub(k.len() + v.len() + ENTRY_OVERHEAD);
        }
    }

    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let cost = name.len().saturating_add(value.len()).saturating_add(ENTRY_OVERHEAD);
        if cost > self.max {
            self.entries.clear();
            self.size = 0;
            return;
        }
        self.evict(cost);
        self.entries.push_front((name, value));
        self.size += cost;
    }

    fn get(&self, index: usize) -> Option<(&[u8], &[u8])> {
        if index == 0 {
            return None;
        }
        if index <= STATIC.len() {
            return STATIC.get(index - 1).copied();
        }
        self.entries.get(index - STATIC.len() - 1).map(|(k, v)| (k.as_slice(), v.as_slice()))
    }

    fn find(&self, name: &[u8], value: &[u8]) -> (Option<usize>, Option<usize>) {
        let mut name_hit = None;
        for (i, &(k, v)) in STATIC.iter().enumerate() {
            if k == name {
                if v == value {
                    return (Some(i + 1), None);
                }
                name_hit.get_or_insert(i + 1);
            }
        }
        for (i, (k, v)) in self.entries.iter().enumerate() {
            if k.as_slice() == name {
                let idx = STATIC.len() + i + 1;
                if v.as_slice() == value {
                    return (Some(idx), None);
                }
                name_hit.get_or_insert(idx);
            }
        }
        (None, name_hit)
    }
}

/// 编码器：按 RFC 7541 把头字段依次编成字节。
pub struct Encoder {
    table: Table,
    pending_resize: Option<(usize, usize)>,
}

impl Encoder {
    /// 初始动态表上限 4096（RFC 9113 第 6.5.2 节）。
    pub fn new() -> Self {
        Self { table: Table::new(4096), pending_resize: None }
    }

    /// 收到对方的 `SETTINGS_HEADER_TABLE_SIZE` 后调用。
    pub fn set_max_table_size(&mut self, limit: usize) {
        self.table.set_max(limit);
        self.pending_resize = Some(match self.pending_resize {
            Some((low, _)) => (low.min(limit), limit),
            None => (limit, limit),
        });
    }

    /// 编码一组头字段；保持传入的精确次序。
    pub fn encode<'a>(
        &mut self,
        fields: impl IntoIterator<Item = (&'a [u8], &'a [u8], bool)>,
        out: &mut Vec<u8>,
    ) {
        if let Some((low, final_max)) = self.pending_resize.take() {
            if low < final_max {
                encode_int(low, 5, 0x20, out);
            }
            encode_int(final_max, 5, 0x20, out);
        }
        for (name, value, sensitive) in fields {
            self.encode_one(name, value, sensitive, out);
        }
    }

    fn encode_one(&mut self, name: &[u8], value: &[u8], sensitive: bool, out: &mut Vec<u8>) {
        let (exact, name_idx) = self.table.find(name, value);
        if !sensitive && let Some(idx) = exact {
            encode_int(idx, 7, 0x80, out);
            return;
        }
        if sensitive {
            // RFC 7541 第 6.2.3 节：敏感字段永不进动态表。
            let idx = STATIC.iter().position(|(k, _)| *k == name).map_or(0, |i| i + 1);
            encode_int(idx, 4, 0x10, out);
            if idx == 0 {
                encode_str(name, out);
            }
            encode_str(value, out);
            return;
        }
        let idx = name_idx.unwrap_or(0);
        encode_int(idx, 6, 0x40, out);
        if idx == 0 {
            encode_str(name, out);
        }
        encode_str(value, out);
        self.table.insert(name.to_vec(), value.to_vec());
    }
}

/// 解码器：维护动态表并校验总长度上限。
pub struct Decoder {
    table: Table,
    protocol_max: usize,
}

impl Decoder {
    pub fn new(protocol_max: usize) -> Self {
        Self { table: Table::new(protocol_max), protocol_max }
    }

    /// 解开一个头块，每解出一个字段就交给 `on_field`。
    pub fn decode(
        &mut self,
        block: &[u8],
        max_list_size: usize,
        mut on_field: impl FnMut(&[u8], &[u8]),
    ) -> Result<(), LineError> {
        let mut r = Reader::new(block);
        let mut list_size = 0usize;
        let mut may_resize = true;
        while !r.is_empty() {
            let first = *r.rest().first().ok_or(BAD)?;
            if first & 0x80 != 0 {
                may_resize = false;
                let idx = decode_int(&mut r, 7)?;
                let (k, v) = self.table.get(idx).ok_or(BAD)?;
                list_size = check_list(list_size, k.len(), v.len(), max_list_size)?;
                on_field(k, v);
            } else if first & 0xc0 == 0x40 {
                may_resize = false;
                let (k, v) = self.decode_literal(&mut r, 6, max_list_size)?;
                list_size = check_list(list_size, k.len(), v.len(), max_list_size)?;
                on_field(&k, &v);
                self.table.insert(k, v);
            } else if first & 0xe0 == 0x20 {
                // RFC 7541 第 4.2 节：调表大小只能出现在头块开头。
                if !may_resize {
                    return Err(BAD);
                }
                let size = decode_int(&mut r, 5)?;
                if size > self.protocol_max {
                    return Err(BAD);
                }
                self.table.set_max(size);
            } else {
                may_resize = false;
                let (k, v) = self.decode_literal(&mut r, 4, max_list_size)?;
                list_size = check_list(list_size, k.len(), v.len(), max_list_size)?;
                on_field(&k, &v);
            }
        }
        Ok(())
    }

    fn decode_literal(
        &self,
        r: &mut Reader<'_>,
        prefix: u8,
        limit: usize,
    ) -> Result<(Vec<u8>, Vec<u8>), LineError> {
        let idx = decode_int(r, prefix)?;
        let name = if idx > 0 {
            self.table.get(idx).ok_or(BAD)?.0.to_vec()
        } else {
            decode_str(r, limit)?
        };
        let value = decode_str(r, limit)?;
        Ok((name, value))
    }
}

fn check_list(cur: usize, k: usize, v: usize, max: usize) -> Result<usize, LineError> {
    let next = cur
        .checked_add(k)
        .and_then(|n| n.checked_add(v))
        .and_then(|n| n.checked_add(ENTRY_OVERHEAD))
        .ok_or(BAD)?;
    if next > max { Err(BAD) } else { Ok(next) }
}

fn encode_int(mut value: usize, prefix: u8, mask: u8, out: &mut Vec<u8>) {
    let limit = (1usize << prefix) - 1;
    if value < limit {
        out.push(mask | (value as u8));
        return;
    }
    out.push(mask | (limit as u8));
    value -= limit;
    while value >= 128 {
        out.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn decode_int(r: &mut Reader<'_>, prefix: u8) -> Result<usize, LineError> {
    let mask = (1u8 << prefix) - 1;
    let first = r.u8().ok_or(BAD)? & mask;
    if first < mask {
        return Ok(usize::from(first));
    }
    let (mut val, mut shift) = (usize::from(mask), 0u32);
    loop {
        let b = r.u8().ok_or(BAD)?;
        if shift >= 28 {
            return Err(BAD);
        }
        let add = usize::from(b & 0x7f).checked_shl(shift).ok_or(BAD)?;
        val = val.checked_add(add).ok_or(BAD)?;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

fn encode_str(data: &[u8], out: &mut Vec<u8>) {
    let hlen = huff_len(data);
    if hlen < data.len() {
        encode_int(hlen, 7, 0x80, out);
        huff_encode(data, out);
    } else {
        encode_int(data.len(), 7, 0x00, out);
        out.extend_from_slice(data);
    }
}

fn decode_str(r: &mut Reader<'_>, limit: usize) -> Result<Vec<u8>, LineError> {
    let first = *r.rest().first().ok_or(BAD)?;
    let huffman = first & 0x80 != 0;
    let len = decode_int(r, 7)?;
    if len > limit {
        return Err(BAD);
    }
    let raw = r.take(len).ok_or(BAD)?;
    if huffman { huff_decode(raw, limit) } else { Ok(raw.to_vec()) }
}

/// 乱数据测试：任意头块都不崩溃、不越界、不超内存上限。
pub fn fuzz(data: &[u8]) {
    let mut dec = Decoder::new(4096);
    let _ = dec.decode(data, 64 << 10, |_, _| {});
}
