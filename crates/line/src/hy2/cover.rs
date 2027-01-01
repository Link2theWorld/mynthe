//! salamander 混淆：每个 UDP 包前面加 8 字节随机数，内容和“密码加随机数”的摘要逐字节异或。
//!
//! 协议说明的 "Salamander" Obfuscation 一节。只是让包看不出是 QUIC，保密靠里面的 QUIC 自己。

use blake2::{Blake2b256, Digest};

pub const SALT: usize = 8;

fn mix(password: &[u8], salt: &[u8], data: &mut [u8]) {
    let key: [u8; 32] =
        Blake2b256::new().chain_update(password).chain_update(salt).finalize().into();
    // 整块整块地做，编译器会换成一次算 32 字节的指令。
    let (blocks, tail) = data.as_chunks_mut::<32>();
    blocks.iter_mut().for_each(|b| b.iter_mut().zip(key).for_each(|(b, k)| *b ^= k));
    tail.iter_mut().zip(key).for_each(|(b, k)| *b ^= k);
}

/// 盖上混淆，接在 `out` 后面。
pub fn cover(password: &[u8], salt: [u8; SALT], packet: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&salt);
    let start = out.len();
    out.extend_from_slice(packet);
    mix(password, &salt, out.get_mut(start..).unwrap_or_default());
}

/// 就地揭开一批长度都是 `each`（最后一个可以短些）的包，返回剩下多长。
/// 每个包少了 8 字节，后面的要往前挪，好让它们还是一个挨一个。
pub fn uncover(password: &[u8], data: &mut [u8], each: usize) -> usize {
    let (mut from, mut to) = (0, 0);
    while from < data.len() {
        let end = from.saturating_add(each).min(data.len());
        let salt = data.get(from..end).and_then(|p| p.first_chunk::<SALT>()).copied();
        let Some(salt) = salt else { break };
        data.copy_within(from + SALT..end, to);
        let size = end - from - SALT;
        mix(password, &salt, data.get_mut(to..to + size).unwrap_or_default());
        (from, to) = (end, to + size);
    }
    to
}

pub fn fuzz(data: &[u8]) {
    if let Some((each, data)) = data.split_first() {
        let left = uncover(b"password", &mut data.to_vec(), usize::from(*each) + 1);
        assert!(left <= data.len());
    }
}
