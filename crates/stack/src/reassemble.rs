//! IPv4 分片重组器，带数量、总内存与超时上限。
//!
//! 管：按（源地址、目的地址、协议号、标识）收齐 IPv4 分片，拒绝重叠分片（RFC 5722 精神），
//!     拼出完整的未分片载荷；超时或超上限时安全清理。
//! 不管：IPv6 分片（调用方直接丢弃）。

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::time::Instant;

use crate::packet::{IPV4_MAX_LEN, IPV4_MIN_HDR, V4Frag};

/// IPv4 最大载荷（65535 - 20）。
const MAX_PAYLOAD: usize = IPV4_MAX_LEN - IPV4_MIN_HDR;
/// 最多同时重组多少个未齐的报文。
const MAX_GROUPS: usize = 64;
/// 所有未齐报文加起来最多占多少字节内存。
const MAX_TOTAL_BYTES: usize = 2 << 20;
/// 单个报文最多收多少片（1280 MTU 下最大 IPv4 载荷约 53 片，128 足够且挡住极小分片攻击）。
const MAX_FRAGS_PER_GROUP: usize = 128;
/// 分片未齐多久后丢弃（RFC 1122 建议 60~120 秒；这里取 30 秒减少占内存时间）。
pub const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FragKey {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    ident: u16,
}

struct Group {
    created_at: Instant,
    /// 已收到的不重叠区间，按起点从小到大排好并合并相邻区间。
    ranges: Vec<(usize, usize)>,
    data: Vec<u8>,
    total_len: Option<usize>,
    frag_count: usize,
}

#[derive(Default)]
pub struct Reassembler {
    groups: HashMap<FragKey, Group>,
    total_bytes: usize,
}

impl Reassembler {
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// 最早一个分片组的过期时间，供事件循环统一设闹钟。
    pub fn next_expiry(&self) -> Option<Instant> {
        self.groups.values().map(|g| g.created_at + REASSEMBLY_TIMEOUT).min()
    }

    /// 清理所有超时的未齐分片组。
    pub fn purge_expired(&mut self, now: Instant) {
        self.groups.retain(|_, g| {
            let keep = now < g.created_at + REASSEMBLY_TIMEOUT;
            if !keep {
                self.total_bytes = self.total_bytes.saturating_sub(g.data.len());
            }
            keep
        });
    }

    /// 送入一片 IPv4 分片。如果这一片刚好凑齐，返回完整的 IP 载荷。
    pub fn insert(&mut self, frag: V4Frag, payload: &[u8], now: Instant) -> Option<Vec<u8>> {
        if payload.is_empty() || (frag.more && !payload.len().is_multiple_of(8)) {
            return None;
        }
        let end = frag.offset.checked_add(payload.len())?;
        if end > MAX_PAYLOAD {
            return None;
        }

        let key = FragKey { src: frag.src, dst: frag.dst, proto: frag.proto, ident: frag.ident };
        if !self.groups.contains_key(&key) {
            if self.groups.len() >= MAX_GROUPS {
                self.purge_expired(now);
            }
            if self.groups.len() >= MAX_GROUPS {
                return None;
            }
            self.groups.insert(
                key,
                Group {
                    created_at: now,
                    ranges: Vec::new(),
                    data: Vec::new(),
                    total_len: None,
                    frag_count: 0,
                },
            );
        }

        let outcome = self.insert_into(key, frag.offset, end, !frag.more, payload, now);
        match outcome {
            InsertOutcome::Pending => None,
            InsertOutcome::Complete => {
                let group = self.groups.remove(&key)?;
                self.total_bytes = self.total_bytes.saturating_sub(group.data.len());
                Some(group.data)
            }
            InsertOutcome::Invalid => {
                if let Some(group) = self.groups.remove(&key) {
                    self.total_bytes = self.total_bytes.saturating_sub(group.data.len());
                }
                None
            }
        }
    }

    fn insert_into(
        &mut self,
        key: FragKey,
        start: usize,
        end: usize,
        is_last: bool,
        payload: &[u8],
        now: Instant,
    ) -> InsertOutcome {
        let Some(group) = self.groups.get_mut(&key) else {
            return InsertOutcome::Invalid;
        };
        if now >= group.created_at + REASSEMBLY_TIMEOUT || group.frag_count >= MAX_FRAGS_PER_GROUP {
            return InsertOutcome::Invalid;
        }
        if is_last {
            if group.total_len.is_some_and(|known| known != end) {
                return InsertOutcome::Invalid;
            }
            group.total_len = Some(end);
        }
        if let Some(total) = group.total_len
            && end > total
        {
            return InsertOutcome::Invalid;
        }
        // 完全重复的分片直接忽略；部分重叠（潜在分片混淆攻击）直接作废整组。
        if group.ranges.iter().any(|&(s, e)| s == start && e == end) {
            return InsertOutcome::Pending;
        }
        if group.ranges.iter().any(|&(s, e)| start < e && end > s) {
            return InsertOutcome::Invalid;
        }
        if end > group.data.len() {
            let grow = end - group.data.len();
            if self.total_bytes.saturating_add(grow) > MAX_TOTAL_BYTES {
                return InsertOutcome::Invalid;
            }
            group.data.resize(end, 0);
            self.total_bytes += grow;
        }
        if let Some(slot) = group.data.get_mut(start..end) {
            slot.copy_from_slice(payload);
        }
        group.frag_count += 1;
        merge_range(&mut group.ranges, start, end);
        if let Some(total) = group.total_len
            && group.ranges.as_slice() == [(0, total)]
        {
            group.data.truncate(total);
            return InsertOutcome::Complete;
        }
        InsertOutcome::Pending
    }
}

enum InsertOutcome {
    Pending,
    Complete,
    Invalid,
}

fn merge_range(ranges: &mut Vec<(usize, usize)>, start: usize, end: usize) {
    let pos = ranges.partition_point(|&(s, _)| s < start);
    ranges.insert(pos, (start, end));
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for &(s, e) in ranges.iter() {
        if let Some(last) = merged.last_mut()
            && last.1 == s
        {
            last.1 = e;
        } else {
            merged.push((s, e));
        }
    }
    *ranges = merged;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{IPV4_MAX_UDP_PAYLOAD, ParsedIp, build_udp_packets, parse_ip};
    use std::net::SocketAddr;

    #[test]
    fn reassembles_out_of_order_65507_udp() {
        let from: SocketAddr = "10.0.0.1:40000".parse().unwrap();
        let to: SocketAddr = "10.0.0.2:50000".parse().unwrap();
        let payload: Vec<u8> = (0..IPV4_MAX_UDP_PAYLOAD).map(|i| (i * 29) as u8).collect();
        let mut id = 7;
        let mut pkts = Vec::new();
        assert!(build_udp_packets(from, to, &payload, 1500, &mut id, &mut pkts));
        pkts.reverse();

        let now = Instant::now();
        let mut r = Reassembler::default();
        let mut done = None;
        for p in &pkts {
            let ParsedIp::V4Fragment(f) = parse_ip(p).unwrap() else { panic!("应为分片") };
            done = r.insert(f, &p[f.header_len..f.total_len], now);
        }
        let full = done.expect("应重组完成");
        let (sp, dp, body) =
            crate::packet::parse_udp(from.ip(), to.ip(), &full).expect("UDP 校验和应对");
        assert_eq!((sp, dp, body), (40000, 50000, payload.as_slice()));
        assert!(r.is_empty());
        assert_eq!(r.total_bytes, 0);
    }

    #[test]
    fn rejects_overlapping_fragments() {
        let now = Instant::now();
        let mut r = Reassembler::default();
        let base = V4Frag {
            src: Ipv4Addr::new(10, 0, 0, 1),
            dst: Ipv4Addr::new(10, 0, 0, 2),
            proto: 17,
            ident: 9,
            offset: 0,
            more: true,
            header_len: 20,
            total_len: 36,
        };
        assert!(r.insert(base, &[1; 16], now).is_none());
        let overlap = V4Frag { offset: 8, more: false, ..base };
        assert!(r.insert(overlap, &[2; 16], now).is_none());
        assert!(r.is_empty());
        assert_eq!(r.total_bytes, 0);
    }
}
