//! QUIC Initial CRYPTO 流的乱序重组与 ClientHello 完整性判定。
//!
//! 管：接收可能乱序、分片、重叠的 `(offset, data)` CRYPTO 帧片段，按上限拼出从 0 开始的连续前缀，
//! 并交给 `tls::parse_client_hello` 认出域名。
//! 不管：QUIC 包头、加解密或其它帧类型。

use crate::{Peek, tls};

/// 最多保留多少段互不相连的区间，防止恶意构造上千个 1 字节空洞片段拖慢合并。
const MAX_RANGES: usize = 512;

#[derive(Default)]
pub(crate) struct CryptoStream {
    buf: Vec<u8>,
    /// 按起点升序、互不重叠且已合并相邻区间的半开区间 `[start, end)`。
    ranges: Vec<(usize, usize)>,
}

impl CryptoStream {
    pub(crate) fn clear(&mut self) {
        self.buf.clear();
        self.ranges.clear();
    }

    /// 插入一段 CRYPTO 数据；超过字节上限或碎片过多时返回 `Err(())`。
    pub(crate) fn insert(&mut self, offset: u64, data: &[u8], limit: usize) -> Result<(), ()> {
        let start = usize::try_from(offset).map_err(|_| ())?;
        let end = start.checked_add(data.len()).ok_or(())?;
        if end > limit {
            return Err(());
        }
        if data.is_empty() {
            return Ok(());
        }
        if end > self.buf.len() {
            self.buf.resize(end, 0);
        }
        if let Some(slot) = self.buf.get_mut(start..end) {
            slot.copy_from_slice(data);
        }
        self.merge_range(start, end)
    }

    /// 检查目前已拼出的从偏移 0 开始的连续字节里是否已有完整 ClientHello。
    pub(crate) fn check_client_hello(&self, limit: usize) -> Peek {
        check_crypto_prefix(self.contiguous_prefix(), limit)
    }

    fn contiguous_prefix(&self) -> &[u8] {
        match self.ranges.first() {
            Some(&(0, end)) => self.buf.get(..end).unwrap_or(&[]),
            _ => &[],
        }
    }

    fn merge_range(&mut self, mut start: usize, mut end: usize) -> Result<(), ()> {
        let mut merged = Vec::with_capacity(self.ranges.len() + 1);
        let mut inserted = false;
        for &(lo, hi) in &self.ranges {
            if hi < start {
                merged.push((lo, hi));
            } else if end < lo {
                if !inserted {
                    merged.push((start, end));
                    inserted = true;
                }
                merged.push((lo, hi));
            } else {
                start = start.min(lo);
                end = end.max(hi);
            }
        }
        if !inserted {
            merged.push((start, end));
        }
        if merged.len() > MAX_RANGES {
            return Err(());
        }
        self.ranges = merged;
        Ok(())
    }
}

/// 检查一段从偏移 0 开始的 CRYPTO 握手流前缀。单帧快路径和重组慢路径共用这套判定。
pub(crate) fn check_crypto_prefix(prefix: &[u8], limit: usize) -> Peek {
    if prefix.is_empty() {
        return Peek::More;
    }
    let mut head = [0u8; 6];
    let have = prefix.len().min(head.len());
    if let (Some(dst), Some(src)) = (head.get_mut(..have), prefix.get(..have)) {
        dst.copy_from_slice(src);
    }
    let mut total = None;
    if !tls::check_hs_head(head, have, &mut total, limit) {
        return Peek::Nothing;
    }
    let Some(total) = total else {
        return Peek::More;
    };
    if total > limit {
        return Peek::Nothing;
    }
    let Some(msg) = prefix.get(..total) else {
        return Peek::More;
    };
    tls::parse_client_hello(msg).map_or(Peek::Nothing, Peek::Name)
}
