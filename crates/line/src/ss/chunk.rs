//! 就地解开一个数据块，客户端和服务端共用。

use pool::Held;

use super::crypto::{Aead, Nonce, TAG_LEN};
use super::frame::LEN_CHUNK_LEN;

/// 解出的一个明文块：内容在 `raw.data()[..plain]`，用完要连同后面的 `tail`（认证标签）一起跳过。
pub struct DecodedChunk {
    pub plain: usize,
    pub tail: usize,
}

/// 就地解密 `slot`（末尾 16 字节是认证标签），返回明文切片。
pub fn open_tail<'a>(
    aead: &mut Aead,
    nonce: &mut Nonce,
    slot: &'a mut [u8],
) -> Result<&'a mut [u8], &'static str> {
    let body_len = slot.len().checked_sub(TAG_LEN).ok_or("密文不完整")?;
    let (body, tag_slice) = slot.split_at_mut_checked(body_len).ok_or("密文不完整")?;
    let tag = tag_slice.first_chunk::<TAG_LEN>().copied().ok_or("密文不完整")?;
    let n = nonce.take()?;
    aead.open_in_place(&n, body, &tag)?;
    Ok(body)
}

/// 就地解出一个数据块的 2 字节长度头并消费 `LEN_CHUNK_LEN`；字节不够返回 `Ok(None)`。
pub fn open_chunk_len(
    aead: &mut Aead,
    nonce: &mut Nonce,
    max_len: usize,
    raw: &mut Held,
) -> Result<Option<usize>, &'static str> {
    let Some(chunk) = raw.data_mut().get_mut(..LEN_CHUNK_LEN) else { return Ok(None) };
    let body = open_tail(aead, nonce, chunk)?;
    let len = usize::from(u16::from_be_bytes(body.first_chunk::<2>().copied().ok_or("长度不对")?));
    if len == 0 || len > max_len {
        return Err("数据块长度越界");
    }
    raw.eat(LEN_CHUNK_LEN);
    Ok(Some(len))
}

/// 就地解出 `len` 字节数据块密文；字节不够返回 `Ok(None)`。
pub fn open_chunk_body(
    aead: &mut Aead,
    nonce: &mut Nonce,
    len: usize,
    raw: &mut Held,
) -> Result<Option<DecodedChunk>, &'static str> {
    let Some(chunk) = raw.data_mut().get_mut(..len + TAG_LEN) else { return Ok(None) };
    let _ = open_tail(aead, nonce, chunk)?;
    Ok(Some(DecodedChunk { plain: len, tail: TAG_LEN }))
}
