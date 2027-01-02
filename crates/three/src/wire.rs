//! QUIC 的变长整数（RFC 9000 第 16 节）。

use hello::wire::{Put, Reader};

pub fn number(r: &mut Reader<'_>) -> Option<u64> {
    let first = r.u8()?;
    let rest = r.take((1 << (first >> 6)) - 1)?;
    Some(rest.iter().fold(u64::from(first & 0x3f), |n, b| n << 8 | u64::from(*b)))
}

/// 读一个长度，再读这么多字节。
pub fn sized<'a>(r: &mut Reader<'a>) -> Option<&'a [u8]> {
    let len = number(r)?;
    r.take(usize::try_from(len).ok()?)
}

pub fn put_number(out: &mut Vec<u8>, n: u64) {
    match n {
        0..0x40 => out.bytes(&[n as u8]),
        0x40..0x4000 => out.bytes(&(n as u16 | 0x4000).to_be_bytes()),
        0x4000..0x4000_0000 => out.bytes(&(n as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.bytes(&(n | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

pub fn put_sized(out: &mut Vec<u8>, body: &[u8]) {
    put_number(out, body.len() as u64);
    out.bytes(body);
}
