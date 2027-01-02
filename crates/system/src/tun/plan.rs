//! 虚拟网卡配置校验与路由集合计算。
//!
//! 管：校验地址/MTU/各系统网卡名字，根据 `Routes` 与 `except` 算出要下发的最小不相交网段集合。
//! 不管：真正调用操作系统接口开网卡或写路由表。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use model::{Net, Own, Routes, TunSpec};

use crate::tun::TunError;

/// Linux 与 macOS 网卡名长度上限（含末尾 NUL 为 16，见 POSIX `<net/if.h>` `IFNAMSIZ`）。
const UNIX_MAX_NAME_LEN: usize = 15;
/// Windows 适配器别名上限（与 `model::plan::check` 保持一致）。
const WINDOWS_MAX_NAME_LEN: usize = 127;

/// 没写名字时，最多试几个名字。一张网卡开了再关不到一秒。
#[cfg_attr(not(windows), allow(dead_code))]
const MOST_NAMES: usize = 3;
/// 已经花了这么久就不再换名字。
#[cfg_attr(not(windows), allow(dead_code))]
const LONGEST: Duration = Duration::from_secs(10);

/// IPv4 最小 MTU（RFC 791 第 3.1 节）。
const MIN_MTU_V4: u16 = 576;
/// IPv6 最小 MTU（RFC 8200 第 5 节）。
const MIN_MTU_V6: u16 = 1280;

/// 用于名字校验的目标平台（拆成枚举以便在任意系统上做单元测试）。
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetOs {
    MacOs,
    Linux,
    Windows,
}

impl TargetOs {
    #[cfg(target_os = "macos")]
    pub(crate) const CURRENT: Self = Self::MacOs;
    #[cfg(target_os = "linux")]
    pub(crate) const CURRENT: Self = Self::Linux;
    #[cfg(windows)]
    pub(crate) const CURRENT: Self = Self::Windows;
}

/// 单个 IPv4 路由前缀（网络地址已按掩码清零）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct V4Prefix {
    pub(crate) addr: Ipv4Addr,
    pub(crate) bits: u8,
}

/// 单个 IPv6 路由前缀（网络地址已按掩码清零）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct V6Prefix {
    pub(crate) addr: Ipv6Addr,
    pub(crate) bits: u8,
}

/// 经校验后的虚拟网卡打开参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CheckedSpec {
    /// 传给系统的网卡名；`None` 是没写，Mac 由内核挑号，别的系统用 `pick_name` 挑一个。
    pub(crate) name: Option<String>,
    pub(crate) v4_addrs: Vec<(Ipv4Addr, u8)>,
    pub(crate) v6_addrs: Vec<(Ipv6Addr, u8)>,
    pub(crate) mtu: u16,
    pub(crate) routes: RoutePlan,
    /// 让系统查域名都去问这个地址，它在虚拟网卡里。Linux 靠策略规则接，用不着。
    pub(crate) names: Option<Ipv4Addr>,
}

/// 要安装到操作系统的路由清单。所有条目都只指向本虚拟网卡，不改原默认路由。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RoutePlan {
    /// 指向虚拟网卡的 IPv4 路由。
    pub(crate) v4: Vec<V4Prefix>,
    /// 指向虚拟网卡的 IPv6 单播路由（仅当配置了 IPv6 地址时非空）。
    pub(crate) v6: Vec<V6Prefix>,
    /// 拒绝的 IPv6 路由（未配 IPv6 且 `routes = all` 时非空，排除 `fe80::/10`、`ff00::/8` 与 `except`）。
    pub(crate) v6_reject: Vec<V6Prefix>,
    /// 发往 53 端口的全部接过来，问的是局域网里的路由器也一样。只有 Linux 的策略规则做得到。
    pub(crate) take_names: bool,
}

impl RoutePlan {
    pub(crate) fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty() && self.v6_reject.is_empty()
    }
}

/// 校验配置并生成路由计划。
pub(crate) fn prepare(
    spec: &TunSpec,
    os: TargetOs,
) -> Result<CheckedSpec, (&'static str, io::Error)> {
    let name = validate_name(&spec.name, os)?;
    let (v4_addrs, v6_addrs) = split_addresses(&spec.address)?;
    if v4_addrs.is_empty() {
        return Err(("虚拟网卡缺少 IPv4 地址", io::Error::from(io::ErrorKind::InvalidInput)));
    }
    let min_mtu = if v6_addrs.is_empty() { MIN_MTU_V4 } else { MIN_MTU_V6 };
    if spec.mtu < min_mtu {
        return Err(("虚拟网卡 MTU 太小", io::Error::from(io::ErrorKind::InvalidInput)));
    }
    // Mac 上不接 IPv6 时也要先给网卡一个 IPv6 地址，才拒绝得了（见 `macos.rs`）。那是我们自己加的，
    // 写的 MTU 放不下它的话抬高一点，不算写错。
    let adds_v6 = os == TargetOs::MacOs && spec.routes == Routes::All;
    let mtu = if adds_v6 { spec.mtu.max(MIN_MTU_V6) } else { spec.mtu };
    let mut except = spec.except.clone();
    if os == TargetOs::MacOs {
        except.extend(mac_keeps());
    }
    let mut routes = build_routes(&spec.routes, &except, !v6_addrs.is_empty());
    routes.take_names = spec.take_names;
    let names = (spec.take_names && spec.routes != Routes::Outside && os != TargetOs::Linux)
        .then(|| v4_addrs.first().map(|&(ip, bits)| names_server(ip, bits)))
        .flatten();
    // 只接管几段地址时，问域名的那个地址不一定在里面，单独补上。
    if let Some(addr) = names
        && !routes.v4.iter().any(|p| {
            let (start, end) = v4_range(p.addr, p.bits);
            (start..=end).contains(&u32::from(addr))
        })
    {
        routes.v4.push(V4Prefix { addr, bits: 32 });
    }
    Ok(CheckedSpec { name, v4_addrs, v6_addrs, mtu, routes, names })
}

/// Mac 上留给系统的两段。路由的地址部分全是零时（`0.0.0.0/1`、`::/1`），Mac 把它当成默认路由：
/// 绑在真网卡上的套接字去找默认路由，找到的就是它，和自己的网卡对不上，一律连不出去。
/// 所以从 `1.0.0.0/8`、`1::/16` 开始接。留下的里面只有“没写地址”、本机回环和写成 IPv6 的
/// IPv4 地址（RFC 1122 第 3.2.1.3 节、RFC 4291 第 2.4 节），网上没有人用。
fn mac_keeps() -> [Net; 2] {
    [
        Net { base: Ipv4Addr::UNSPECIFIED.into(), bits: 8 },
        Net { base: Ipv6Addr::UNSPECIFIED.into(), bits: 16 },
    ]
}

/// 网卡自己那一段里的邻居。不能用自己的地址：发给自己的包不出网卡，核心看不到。
fn names_server(own: Ipv4Addr, bits: u8) -> Ipv4Addr {
    let (_, end) = v4_range(own, bits);
    let own = u32::from(own);
    // 段里最后一个是广播地址。
    let next = own.saturating_add(1);
    Ipv4Addr::from(if bits < 31 && next >= end || bits == 31 && own == end {
        own.saturating_sub(1)
    } else {
        next
    })
}

/// 没写名字时挑一个没人用的：`base` 加号码，从 `first` 数起。用系统里常见的叫法，
/// 不写软件自己的名字：网卡名是本机每个程序都看得到的。
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn pick_name(base: &str, first: u32, taken: impl Fn(&str) -> bool) -> Option<String> {
    (first..first + 1000).map(|n| format!("{base}{n}")).find(|name| !taken(name))
}

/// 系统认不认这两个名字是同一个：不分大小写。
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn same_name(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// 开好的一张网卡：要的名字、系统真正给的名字。
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) struct Named<T> {
    pub(crate) wanted: String,
    pub(crate) real: String,
    pub(crate) card: T,
}

/// 开一张名字对得上的网卡。`make` 挑一个没试过的名字，记进清单，再去开。
///
/// 计划里写明名字的（`strict`），对不上就算没开成：断网保护是照名字认它的。没写的绝不能因为名字
/// 开不了：换几个再试，都对不上就用系统给的，下面全照真正的名字办。
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn settle_name<T>(
    strict: bool,
    mut make: impl FnMut(&mut Vec<String>) -> Result<Named<T>, TunError>,
) -> Result<Named<T>, TunError> {
    let (start, mut tried) = (Instant::now(), Vec::new());
    loop {
        let before = tried.len();
        let made = make(&mut tried);
        let last = strict || tried.len() >= MOST_NAMES || start.elapsed() > LONGEST;
        match made {
            Ok(made) if same_name(&made.wanted, &made.real) => return Ok(made),
            Ok(made) if strict => return Err(TunError::Renamed(made.real.into())),
            Ok(made) if last => return Ok(made),
            // 挑好以后才被人占了。连挑都没挑成的，是另一个核心开着，换名字没用。
            Err(TunError::Taken(_)) if !last && tried.len() > before => {}
            // 名字不对的那张在这里丢掉，先关了它再开下一张。
            Ok(made) => drop(made),
            Err(e) => return Err(e),
        }
    }
}

/// 编号照系统的写法写出来（RFC 9562 第 4 节）。
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(crate) fn id_text(id: u128) -> String {
    let part = |from: u32, mask: u128| id >> from & mask;
    format!(
        "{:08X}-{:04X}-{:04X}-{:04X}-{:012X}",
        part(96, 0xffff_ffff),
        part(80, 0xffff),
        part(64, 0xffff),
        part(48, 0xffff),
        part(0, 0xffff_ffff_ffff)
    )
}

/// 读别的程序写来的编号，外面带不带花括号都行。全是零的不算编号。
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn parse_id(text: &str) -> Option<u128> {
    let text = text.trim();
    let text = text.strip_prefix('{').map_or(Some(text), |t| t.strip_suffix('}'))?;
    let id = u128::from_str_radix(&text.replace('-', ""), 16).ok()?;
    (id != 0 && id_text(id).eq_ignore_ascii_case(text)).then_some(id)
}

/// Windows 上这张网卡的编号：同一台电脑上同一个名字的总是同一个。系统照编号给网卡存一份记录，
/// 每次换新的，被强行结束一次就多一条没人收的。`machine` 是电脑名，不同的电脑编号就不同，认不出是谁。
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn card_id(name: &str, machine: &str) -> u128 {
    // Windows 的网卡名不分大小写。打散用的是 FNV-1a，换个起点算两遍。
    let text = format!("{}\0{}", name.to_lowercase(), machine.to_lowercase());
    let hash = |start: u64| {
        text.bytes().fold(start, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3))
    };
    let (high, low) = (hash(0xcbf2_9ce4_8422_2325), hash(0x8422_2325_cbf2_9ce4));
    // 第 8 版，怎么算由自己定（RFC 9562 第 5.8 节）。
    let (high, low) = (high & !0xf000 | 0x8000, low & (u64::MAX >> 2) | 1 << 63);
    u128::from(high) << 64 | u128::from(low)
}

/// 按各系统规则校验并规范化网卡名。
pub(crate) fn validate_name(
    raw: &str,
    os: TargetOs,
) -> Result<Option<String>, (&'static str, io::Error)> {
    let bad = |msg| Err((msg, io::Error::from(io::ErrorKind::InvalidInput)));
    match os {
        TargetOs::MacOs => {
            if raw.is_empty() || raw == "utun" {
                return Ok(None);
            }
            let Some(rest) = raw.strip_prefix("utun") else {
                return bad("Mac 虚拟网卡名字必须是 utun 加数字，或留空由系统挑选");
            };
            // 禁止前导零（如 utun01）以及超出内核 sc_unit 范围的数字，避免传入 tun-rs 时溢出。
            let valid_digits = !rest.is_empty()
                && rest.bytes().all(|b| b.is_ascii_digit())
                && (rest == "0" || !rest.starts_with('0'));
            let unit_ok = rest.parse::<u32>().is_ok_and(|n| n <= u32::from(u16::MAX));
            if !valid_digits || !unit_ok || raw.len() > UNIX_MAX_NAME_LEN {
                return bad("Mac 虚拟网卡名字必须是 utun 加数字，或留空由系统挑选");
            }
            Ok(Some(raw.to_owned()))
        }
        TargetOs::Linux => {
            if raw.is_empty() {
                return Ok(None);
            }
            let ok = raw.len() <= UNIX_MAX_NAME_LEN
                && !raw.bytes().any(|b| b == 0 || b == b'/' || b.is_ascii_whitespace());
            if !ok {
                return bad("Linux 虚拟网卡名字不合规或超过 15 字节");
            }
            Ok(Some(raw.to_owned()))
        }
        TargetOs::Windows => {
            if raw.is_empty() {
                return Ok(None);
            }
            if raw.len() > WINDOWS_MAX_NAME_LEN || raw.bytes().any(|b| b == 0) {
                return bad("Windows 虚拟网卡名字不合规或太长");
            }
            Ok(Some(raw.to_owned()))
        }
    }
}

type SplitAddrs = (Vec<(Ipv4Addr, u8)>, Vec<(Ipv6Addr, u8)>);

fn split_addresses(addrs: &[Own]) -> Result<SplitAddrs, (&'static str, io::Error)> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for own in addrs {
        match own.ip {
            IpAddr::V4(ip) if own.bits <= 32 => v4.push((ip, own.bits)),
            IpAddr::V6(ip) if own.bits <= 128 => v6.push((ip, own.bits)),
            _ => {
                return Err((
                    "虚拟网卡地址前缀长度不合规",
                    io::Error::from(io::ErrorKind::InvalidInput),
                ));
            }
        }
    }
    Ok((v4, v6))
}

/// 根据 `routes`、`except` 与是否启用 IPv6 生成路由计划。
///
/// `except` 通过网段差集直接挖掉，这样所有写入系统的路由都只指向虚拟网卡本身：
/// 一方面换网/睡醒后排除网段自动走系统最新的原路由，另一方面程序被强杀时系统会自动清干净所有路由。
pub(crate) fn build_routes(routes: &Routes, except: &[Net], has_v6: bool) -> RoutePlan {
    let mut exc_v4 = Vec::new();
    let mut exc_v6 = Vec::new();
    for net in except {
        match net.base {
            IpAddr::V4(ip) => exc_v4.push(v4_range(ip, net.bits)),
            IpAddr::V6(ip) => exc_v6.push(v6_range(ip, net.bits)),
        }
    }

    match routes {
        Routes::Outside => RoutePlan::default(),
        Routes::All => {
            let v4 = subtract_v4(&[(0, u32::MAX)], &exc_v4);
            if has_v6 {
                let v6 = subtract_v6(&[(0, u128::MAX)], &exc_v6);
                RoutePlan { v4, v6, ..RoutePlan::default() }
            } else {
                // 保留链路本地地址 fe80::/10（RFC 4291 第 2.5.6 节）与组播 ff00::/8；
                // 环回 ::1/128 因 /128 最长前缀匹配天然优先于 /1..=/10 路由，不受影响。
                let mut rej_exc = exc_v6;
                rej_exc.push(v6_range(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10));
                rej_exc.push(v6_range(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8));
                let v6_reject = subtract_v6(&[(0, u128::MAX)], &rej_exc);
                RoutePlan { v4, v6_reject, ..RoutePlan::default() }
            }
        }
        Routes::Only(nets) => {
            let mut inc_v4 = Vec::new();
            let mut inc_v6 = Vec::new();
            for net in nets {
                match net.base {
                    IpAddr::V4(ip) => inc_v4.push(v4_range(ip, net.bits)),
                    IpAddr::V6(ip) if has_v6 => inc_v6.push(v6_range(ip, net.bits)),
                    IpAddr::V6(_) => {}
                }
            }
            RoutePlan {
                v4: subtract_v4(&inc_v4, &exc_v4),
                v6: subtract_v6(&inc_v6, &exc_v6),
                ..RoutePlan::default()
            }
        }
    }
}

fn v4_range(ip: Ipv4Addr, bits: u8) -> (u32, u32) {
    let shift = 32u32.saturating_sub(u32::from(bits));
    let mask = if shift == 32 { 0 } else { u32::MAX << shift };
    let start = u32::from(ip) & mask;
    let end = start | !mask;
    (start, end)
}

fn v6_range(ip: Ipv6Addr, bits: u8) -> (u128, u128) {
    let shift = 128u32.saturating_sub(u32::from(bits));
    let mask = if shift == 128 { 0 } else { u128::MAX << shift };
    let start = u128::from(ip) & mask;
    let end = start | !mask;
    (start, end)
}

fn subtract_v4(include: &[(u32, u32)], exclude: &[(u32, u32)]) -> Vec<V4Prefix> {
    let left = subtract_ranges_u32(include, exclude);
    let mut out = Vec::new();
    for (start, end) in left {
        range_to_v4_prefixes(start, end, &mut out);
    }
    out
}

fn subtract_v6(include: &[(u128, u128)], exclude: &[(u128, u128)]) -> Vec<V6Prefix> {
    let left = subtract_ranges_u128(include, exclude);
    let mut out = Vec::new();
    for (start, end) in left {
        range_to_v6_prefixes(start, end, &mut out);
    }
    out
}

fn merge_u32(ranges: &[(u32, u32)]) -> Vec<(u32, u32)> {
    if ranges.is_empty() {
        return Vec::new();
    }
    let mut sorted = ranges.to_vec();
    sorted.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(sorted.len());
    for (s, e) in sorted {
        if let Some(last) = out.last_mut()
            && s <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(e);
            continue;
        }
        out.push((s, e));
    }
    out
}

fn subtract_ranges_u32(include: &[(u32, u32)], exclude: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let inc = merge_u32(include);
    let exc = merge_u32(exclude);
    let mut out = Vec::new();
    let mut ei = 0;
    for (mut s, e) in inc {
        while let Some(&(es, ee)) = exc.get(ei) {
            if ee < s {
                ei += 1;
                continue;
            }
            if es > e {
                break;
            }
            if es > s {
                out.push((s, es - 1));
            }
            if ee >= e {
                s = e;
                break;
            }
            s = ee + 1;
            ei += 1;
        }
        let fully_covered = exc.get(ei).is_some_and(|&(es, ee)| es <= s && ee >= e);
        if !fully_covered && s <= e {
            out.push((s, e));
        }
    }
    out
}

fn range_to_v4_prefixes(mut start: u32, end: u32, out: &mut Vec<V4Prefix>) {
    loop {
        // 最多 31 位主机位（即最小前缀长度 /1），保证永不生成 /0 从而不碰系统原默认路由。
        let mut host_bits = start.trailing_zeros().min(31);
        let span = end - start;
        while host_bits > 0 && ((1u32 << host_bits) - 1) > span {
            host_bits -= 1;
        }
        let bits = (32 - host_bits) as u8;
        out.push(V4Prefix { addr: Ipv4Addr::from(start), bits });
        let step = 1u32 << host_bits;
        if span < step {
            break;
        }
        start = start.wrapping_add(step);
    }
}

fn merge_u128(ranges: &[(u128, u128)]) -> Vec<(u128, u128)> {
    if ranges.is_empty() {
        return Vec::new();
    }
    let mut sorted = ranges.to_vec();
    sorted.sort_unstable();
    let mut out: Vec<(u128, u128)> = Vec::with_capacity(sorted.len());
    for (s, e) in sorted {
        if let Some(last) = out.last_mut()
            && s <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(e);
            continue;
        }
        out.push((s, e));
    }
    out
}

fn subtract_ranges_u128(include: &[(u128, u128)], exclude: &[(u128, u128)]) -> Vec<(u128, u128)> {
    let inc = merge_u128(include);
    let exc = merge_u128(exclude);
    let mut out = Vec::new();
    let mut ei = 0;
    for (mut s, e) in inc {
        while let Some(&(es, ee)) = exc.get(ei) {
            if ee < s {
                ei += 1;
                continue;
            }
            if es > e {
                break;
            }
            if es > s {
                out.push((s, es - 1));
            }
            if ee >= e {
                s = e;
                break;
            }
            s = ee + 1;
            ei += 1;
        }
        let fully_covered = exc.get(ei).is_some_and(|&(es, ee)| es <= s && ee >= e);
        if !fully_covered && s <= e {
            out.push((s, e));
        }
    }
    out
}

fn range_to_v6_prefixes(mut start: u128, end: u128, out: &mut Vec<V6Prefix>) {
    loop {
        // 最多 127 位主机位（最小前缀 /1），永不生成 ::/0 从而不碰系统原默认路由。
        let mut host_bits = start.trailing_zeros().min(127);
        let span = end - start;
        while host_bits > 0 && ((1u128 << host_bits) - 1) > span {
            host_bits -= 1;
        }
        let bits = (128 - host_bits) as u8;
        out.push(V6Prefix { addr: Ipv6Addr::from(start), bits });
        let step = 1u128 << host_bits;
        if span < step {
            break;
        }
        start = start.wrapping_add(step);
    }
}
