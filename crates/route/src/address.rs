//! 地址集合、地址尾部匹配与内网/保留地址表。
//!
//! 管：IPv4/IPv6 网段的排序合并与二分查找、`AddressTail`（尾部掩码）匹配，
//! 以及 `Country(["LAN"])` 使用的 IANA 特殊用途不可公网路由地址表。
//! 不管：mmdb 或 geoip.dat 文件读取、域名解析。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use model::Net;

/// 排序且已合并相邻/重叠区间的 IP 集合，查找走二分。
#[derive(Debug, Clone)]
pub(crate) struct AddressSet {
    v4: Box<[(u32, u32)]>,
    v6: Box<[(u128, u128)]>,
}

impl AddressSet {
    pub(crate) fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        // 写成 `::ffff:10.0.0.1` 的其实就是 IPv4。
        match ip.to_canonical() {
            IpAddr::V4(v4) => contains_v4(&self.v4, u32::from(v4)),
            IpAddr::V6(v6) => contains_v6(&self.v6, u128::from(v6)),
        }
    }

    /// 一段段的首尾，IPv4 在前。
    pub(crate) fn ranges(&self) -> Vec<(IpAddr, IpAddr)> {
        let v4 = self.v4.iter().map(|&(a, b)| (Ipv4Addr::from(a).into(), Ipv4Addr::from(b).into()));
        let v6 = self.v6.iter().map(|&(a, b)| (Ipv6Addr::from(a).into(), Ipv6Addr::from(b).into()));
        v4.chain(v6).collect()
    }

    /// 换回一个个网段。
    pub(crate) fn nets(&self) -> Vec<Net> {
        let mut nets = Vec::new();
        for &(from, to) in &*self.v4 {
            split(u128::from(from), u128::from(to), 32, |ip, bits| {
                let ip = Ipv4Addr::from(u32::try_from(ip).unwrap_or(u32::MAX));
                nets.extend(Net::new(ip.into(), bits).ok());
            });
        }
        for &(from, to) in &*self.v6 {
            split(from, to, 128, |ip, bits| {
                nets.extend(Net::new(Ipv6Addr::from(ip).into(), bits).ok());
            });
        }
        nets
    }

    /// 供测试检查区间数组与结构体本身占用的内存字节数。
    #[cfg(test)]
    pub(crate) fn memory_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.v4.len() * std::mem::size_of::<(u32, u32)>()
            + self.v6.len() * std::mem::size_of::<(u128, u128)>()
    }
}

/// 一段地址拆成最少的几个网段。`width` 是地址有多少位。
fn split(mut from: u128, to: u128, width: u32, mut each: impl FnMut(u128, u8)) {
    while from <= to {
        // 从这里开始最大能有多大：要对得齐，也不能超过剩下的。
        let left = (to - from).checked_add(1).map_or(128, u128::ilog2);
        let size = from.trailing_zeros().min(left).min(width);
        each(from, u8::try_from(width - size).unwrap_or(0));
        let Some(next) = 1u128.checked_shl(size).and_then(|step| from.checked_add(step)) else {
            return;
        };
        from = next;
    }
}

fn contains_v4(ranges: &[(u32, u32)], ip: u32) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start <= ip);
    idx.checked_sub(1).and_then(|i| ranges.get(i)).is_some_and(|&(_, end)| ip <= end)
}

fn contains_v6(ranges: &[(u128, u128)], ip: u128) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start <= ip);
    idx.checked_sub(1).and_then(|i| ranges.get(i)).is_some_and(|&(_, end)| ip <= end)
}

/// 收集 IP 段并一次性排序合并成 `AddressSet`。
pub(crate) struct AddressSetBuilder {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl AddressSetBuilder {
    pub(crate) fn new() -> Self {
        Self { v4: Vec::new(), v6: Vec::new() }
    }

    pub(crate) fn add_net(&mut self, net: Net) {
        match net.base {
            IpAddr::V4(ip) => self.v4.push(v4_range(u32::from(ip), net.bits)),
            IpAddr::V6(ip) => self.v6.push(v6_range(u128::from(ip), net.bits)),
        }
    }

    pub(crate) fn add_str(&mut self, text: &str) -> bool {
        let Ok(net) = Net::parse(text.trim()) else {
            return false;
        };
        self.add_net(net);
        true
    }

    pub(crate) fn add_raw_v4(&mut self, bytes: [u8; 4], prefix: u8) -> bool {
        if prefix > 32 {
            return false;
        }
        self.v4.push(v4_range(u32::from_be_bytes(bytes), prefix));
        true
    }

    pub(crate) fn add_raw_v6(&mut self, bytes: [u8; 16], prefix: u8) -> bool {
        if prefix > 128 {
            return false;
        }
        self.v6.push(v6_range(u128::from_be_bytes(bytes), prefix));
        true
    }

    /// 首尾都算在里面的一段。首尾不是同一种地址、写反了的不收。
    pub(crate) fn add_range(&mut self, from: IpAddr, to: IpAddr) -> bool {
        match (from, to) {
            (IpAddr::V4(from), IpAddr::V4(to)) if from <= to => {
                self.v4.push((from.into(), to.into()));
            }
            (IpAddr::V6(from), IpAddr::V6(to)) if from <= to => {
                self.v6.push((from.into(), to.into()));
            }
            _ => return false,
        }
        true
    }

    pub(crate) fn build(self) -> AddressSet {
        AddressSet { v4: merge_v4(self.v4), v6: merge_v6(self.v6) }
    }
}

fn v4_range(ip: u32, bits: u8) -> (u32, u32) {
    if bits == 0 {
        return (0, u32::MAX);
    }
    let shift = 32 - u32::from(bits);
    let mask = u32::MAX.wrapping_shl(shift);
    let start = ip & mask;
    (start, start | !mask)
}

fn v6_range(ip: u128, bits: u8) -> (u128, u128) {
    if bits == 0 {
        return (0, u128::MAX);
    }
    let shift = 128 - u32::from(bits);
    let mask = u128::MAX.wrapping_shl(shift);
    let start = ip & mask;
    (start, start | !mask)
}

fn merge_v4(mut ranges: Vec<(u32, u32)>) -> Box<[(u32, u32)]> {
    ranges.sort_unstable_by_key(|&(start, _)| start);
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            if end > last.1 {
                last.1 = end;
            }
        } else {
            merged.push((start, end));
        }
    }
    merged.into_boxed_slice()
}

fn merge_v6(mut ranges: Vec<(u128, u128)>) -> Box<[(u128, u128)]> {
    ranges.sort_unstable_by_key(|&(start, _)| start);
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            if end > last.1 {
                last.1 = end;
            }
        } else {
            merged.push((start, end));
        }
    }
    merged.into_boxed_slice()
}

/// 匹配 IP 地址最低若干位，例如 `0.0.0.8/8` 匹配末 8 位等于 8 的 IPv4。
#[derive(Debug, Clone, Copy)]
pub(crate) enum IpTail {
    V4 { value: u32, mask: u32 },
    V6 { value: u128, mask: u128 },
}

impl IpTail {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let (ip_str, bits_str) = text.split_once('/').map_or((text, None), |(a, b)| (a, Some(b)));
        let ip: IpAddr = ip_str.parse().ok()?;
        match ip {
            IpAddr::V4(v4) => {
                let bits: u8 = match bits_str {
                    Some(b) => b.parse().ok()?,
                    None => 32,
                };
                if bits > 32 {
                    return None;
                }
                let mask = if bits == 0 { 0 } else { u32::MAX >> (32 - u32::from(bits)) };
                Some(Self::V4 { value: u32::from(v4) & mask, mask })
            }
            IpAddr::V6(v6) => {
                let bits: u8 = match bits_str {
                    Some(b) => b.parse().ok()?,
                    None => 128,
                };
                if bits > 128 {
                    return None;
                }
                let mask = if bits == 0 { 0 } else { u128::MAX >> (128 - u32::from(bits)) };
                Some(Self::V6 { value: u128::from(v6) & mask, mask })
            }
        }
    }

    pub(crate) fn matches(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { value, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == value,
            (Self::V6 { value, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == value,
            _ => false,
        }
    }
}

/// `Country(["LAN"])` 对应的内网与保留地址集合。
///
/// 出处：
/// - IANA IPv4 Special-Purpose Address Registry（RFC 6890、RFC 8190）中
///   `Globally Reachable` 不为 `True` 的地址段，以及组播段（RFC 5771）；
/// - IANA IPv6 Special-Purpose Address Registry（RFC 6890、RFC 8190）中
///   `Globally Reachable` 不为 `True` 的地址段，以及组播段（RFC 4291 第 2.7 节）
///   与已废弃站点本地段（RFC 3879）。
pub(crate) fn lan_addresses() -> &'static AddressSet {
    static LAN: LazyLock<AddressSet> = LazyLock::new(build_lan_addresses);
    &LAN
}

/// 哪些算内网。大家的订阅都照现有几款核心的行为来写，所以范围和它们实际的表现一致：
/// 不含运营商内网（100.64.0.0/10）、测试和文档用的地址段。2026 年 12 月逐段问过Concord和 mihomo。
fn build_lan_addresses() -> AddressSet {
    let v4 = [
        (Ipv4Addr::UNSPECIFIED, 32),
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
        (Ipv4Addr::new(224, 0, 0, 0), 4),
    ];
    let v6 = [
        (Ipv6Addr::UNSPECIFIED, 128),
        (Ipv6Addr::LOCALHOST, 128),
        (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
    ];
    AddressSet {
        v4: merge_v4(v4.map(|(ip, bits)| v4_range(u32::from(ip), bits)).into()),
        v6: merge_v6(v6.map(|(ip, bits)| v6_range(u128::from(ip), bits)).into()),
    }
}
