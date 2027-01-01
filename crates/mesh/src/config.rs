//! 组网配置解析、密钥抹零、地址校验与最长前缀路由表。
//!
//! 管：校验 `MeshSpec` 与 `MeshPeer`、严格解析 base64 密钥并自动清零、
//!     按最长前缀查找对端、严格反向路径校验来源地址以及判断是否属于本机或共享网段。
//! 不管：套接字收发、Noise 握手、会合协议与探路（分别在各自模块）。

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use boringtun::x25519::{PublicKey, StaticSecret};
use model::{Dest, MeshPeer, MeshSpec, Net};
use zeroize::Zeroizing;

use crate::MeshError;

/// 组网隧道内层 MTU：1380 字节。
///
/// 推导：常见移动网络与 PPPoE 链路的保守外层 MTU 按 1464 字节计（以太网 1500、PPPoE 1492，
/// 再为运营商隧道/VLAN 留余量），减去外层开销：
/// - IPv6 头（最坏情况，RFC 8200）：40 字节（IPv4 为 20 字节）
/// - UDP 头（RFC 768）：8 字节
/// - 会合点中转封装头（`0x40` + 3 字节对端编号）：4 字节（保证直连与中转切换时不拆包）
/// - WireGuard 传输数据包头与 Poly1305 标签（白皮书第 5.4.6 节）：4 + 4 + 8 + 16 = 32 字节
///
/// 合计开销 84 字节，1464 - 84 = 1380 字节，大于 IPv6 最小 MTU 1280（RFC 8200 第 5 节）。
pub const MESH_MTU: u16 = 1380;

/// 单个组网最多配置的对端数量，防止内存和查找表无限膨胀。
pub const MAX_PEERS: usize = 256;
/// 最多指定的会合点数量（见 `model::MeshPeer::host` 说明）。
pub const MAX_HOSTS: usize = 2;

/// 32 字节敏感密钥：调试输出隐藏内容，释放时由 `zeroize` 原地抹零。
pub struct Key32(Zeroizing<[u8; 32]>);

impl Key32 {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn clone_key(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }
}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<密钥>")
    }
}

/// 单个已校验的对端配置。
pub struct PeerConfig {
    pub idx: usize,
    /// 会合点中转使用的 3 字节编号（从 1 开始，0 保留）。
    pub relay_id: u32,
    pub name: Box<str>,
    pub public: [u8; 32],
    pub preshared: Option<Key32>,
    pub address: Vec<Net>,
    /// 用于会合协议内层 UDP 通信的主 IPv4 地址（优先 `/32`）。
    pub primary_v4: Option<Ipv4Addr>,
    /// 用于会合协议内层 UDP 通信的主 IPv6 地址（优先 `/128`）。
    pub primary_v6: Option<Ipv6Addr>,
    pub endpoint: Option<Dest>,
    pub host: bool,
}

impl fmt::Debug for PeerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerConfig")
            .field("idx", &self.idx)
            .field("host", &self.host)
            .field("address_count", &self.address.len())
            .finish()
    }
}

/// 校验通过的整份组网配置。
pub struct MeshConfig {
    pub private: Key32,
    pub public: [u8; 32],
    pub addresses: Vec<IpAddr>,
    pub own_v4: Option<Ipv4Addr>,
    pub own_v6: Option<Ipv6Addr>,
    pub port: u16,
    pub host: bool,
    pub share: Vec<Net>,
    pub peers: Vec<PeerConfig>,
    pub by_public: HashMap<[u8; 32], usize>,
    pub host_indices: Vec<usize>,
}

impl fmt::Debug for MeshConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeshConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("peers", &self.peers.len())
            .finish()
    }
}

impl MeshConfig {
    pub fn parse(spec: MeshSpec) -> Result<Self, MeshError> {
        let private = decode_base64_32(spec.key.reveal()).ok_or(MeshError::Field("key"))?;
        if private.bytes().iter().all(|&b| b == 0) {
            return Err(MeshError::Field("key"));
        }
        let public = PublicKey::from(&StaticSecret::from(*private.bytes())).to_bytes();

        let own = parse_own_addresses(spec.address)?;
        // 不允许把 `/0` 当共享网段，避免组网变成绕过分流规则的全流量出口。
        if spec.share.iter().any(|n| n.bits == 0) {
            return Err(MeshError::Field("share"));
        }
        if spec.peer.len() > MAX_PEERS {
            return Err(MeshError::Field("peer"));
        }

        let mut peers = Vec::with_capacity(spec.peer.len());
        let mut by_public = HashMap::with_capacity(spec.peer.len());
        let mut host_indices = Vec::new();
        for (idx, raw) in spec.peer.into_iter().enumerate() {
            let peer = parse_peer(idx, raw, &public)?;
            if by_public.insert(peer.public, idx).is_some() {
                return Err(MeshError::Field("peer"));
            }
            if peer.host {
                host_indices.push(idx);
                if host_indices.len() > MAX_HOSTS {
                    return Err(MeshError::Field("peer"));
                }
            }
            peers.push(peer);
        }

        Ok(Self {
            private,
            public,
            addresses: own.all,
            own_v4: own.v4,
            own_v6: own.v6,
            port: spec.port,
            host: spec.host,
            share: spec.share,
            peers,
            by_public,
            host_indices,
        })
    }

    pub fn supports_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => self.own_v4.is_some(),
            IpAddr::V6(_) => self.own_v6.is_some(),
        }
    }

    pub fn is_own(&self, ip: IpAddr) -> bool {
        self.addresses.contains(&ip)
    }

    pub fn is_own_or_shared(&self, ip: IpAddr) -> bool {
        self.is_own(ip) || self.share.iter().any(|net| net.contains(ip))
    }

    /// 按对端 `address` 的最长前缀匹配选出对端下标。
    pub fn select_peer(&self, ip: IpAddr) -> Option<usize> {
        let mut best: Option<(usize, u8)> = None;
        for peer in &self.peers {
            for net in &peer.address {
                if net.contains(ip) && best.is_none_or(|(_, bits)| net.bits > bits) {
                    best = Some((peer.idx, net.bits));
                }
            }
        }
        best.map(|(idx, _)| idx)
    }

    /// 严格校验对端 `idx` 发来的内层源地址：必须属于其 `address`，且最长前缀就是该对端。
    ///
    /// 这样即便会合点在 `address` 里带了整段网段以便转官方 WireGuard 客户端，被攻破的会合点
    /// 也无法冒充已经写进本地对端列表的 `/32` 或 `/128` 设备。
    pub fn peer_allows(&self, idx: usize, src: IpAddr) -> bool {
        let in_peer =
            self.peers.get(idx).is_some_and(|p| p.address.iter().any(|n| n.contains(src)));
        in_peer && self.select_peer(src) == Some(idx)
    }

    pub fn peer_by_public(&self, public: &[u8; 32]) -> Option<usize> {
        self.by_public.get(public).copied()
    }

    pub fn peer_by_relay_id(&self, relay_id: u32) -> Option<usize> {
        let idx = usize::try_from(relay_id.checked_sub(1)?).ok()?;
        (idx < self.peers.len()).then_some(idx)
    }

    /// 返回本机与指定对端跑会合协议时使用的一对同族组网内层地址。
    pub fn meet_pair(&self, peer_idx: usize) -> Option<(IpAddr, IpAddr)> {
        let peer = self.peers.get(peer_idx)?;
        if let (Some(own), Some(remote)) = (self.own_v4, peer.primary_v4) {
            return Some((IpAddr::V4(own), IpAddr::V4(remote)));
        }
        if let (Some(own), Some(remote)) = (self.own_v6, peer.primary_v6) {
            return Some((IpAddr::V6(own), IpAddr::V6(remote)));
        }
        None
    }
}

struct OwnAddresses {
    all: Vec<IpAddr>,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
}

fn parse_own_addresses(raw: Vec<IpAddr>) -> Result<OwnAddresses, MeshError> {
    if raw.is_empty() {
        return Err(MeshError::Field("address"));
    }
    let mut own_v4 = None;
    let mut own_v6 = None;
    for ip in &raw {
        if !is_unicast(*ip) {
            return Err(MeshError::Field("address"));
        }
        match *ip {
            IpAddr::V4(v4) => {
                if own_v4.replace(v4).is_some() {
                    return Err(MeshError::Field("address"));
                }
            }
            IpAddr::V6(v6) => {
                if own_v6.replace(v6).is_some() {
                    return Err(MeshError::Field("address"));
                }
            }
        }
    }
    Ok(OwnAddresses { all: raw, v4: own_v4, v6: own_v6 })
}

fn parse_peer(idx: usize, raw: MeshPeer, own_public: &[u8; 32]) -> Result<PeerConfig, MeshError> {
    let public = decode_base64_32(&raw.public).ok_or(MeshError::Field("public"))?;
    if public.bytes().iter().all(|&b| b == 0) || public.bytes() == own_public {
        return Err(MeshError::Field("public"));
    }
    let preshared = match raw.shared {
        Some(secret) => Some(decode_base64_32(secret.reveal()).ok_or(MeshError::Field("shared"))?),
        None => None,
    };
    // 组网只通组网里的地址，拒绝空地址列表和 `/0` 默认路由。
    if raw.address.is_empty() || raw.address.iter().any(|n| n.bits == 0) {
        return Err(MeshError::Field("address"));
    }
    let endpoint = match raw.endpoint {
        Some(text) => {
            let dest = Dest::parse(&text).map_err(|_| MeshError::Field("endpoint"))?;
            if dest.port == 0 {
                return Err(MeshError::Field("endpoint"));
            }
            Some(dest)
        }
        None => {
            if raw.host {
                return Err(MeshError::Field("endpoint"));
            }
            None
        }
    };
    let (primary_v4, primary_v6) = pick_primary(&raw.address);
    let relay_id = u32::try_from(idx + 1).map_err(|_| MeshError::Field("peer"))?;
    Ok(PeerConfig {
        idx,
        relay_id,
        name: raw.name,
        public: *public.bytes(),
        preshared,
        address: raw.address,
        primary_v4,
        primary_v6,
        endpoint,
        host: raw.host,
    })
}

fn pick_primary(nets: &[Net]) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
    let mut v4_host = None;
    let mut v4_any = None;
    let mut v6_host = None;
    let mut v6_any = None;
    for net in nets {
        match net.base {
            IpAddr::V4(ip) => {
                if net.bits == 32 && v4_host.is_none() {
                    v4_host = Some(ip);
                } else if v4_any.is_none() {
                    v4_any = Some(ip);
                }
            }
            IpAddr::V6(ip) => {
                if net.bits == 128 && v6_host.is_none() {
                    v6_host = Some(ip);
                } else if v6_any.is_none() {
                    v6_any = Some(ip);
                }
            }
        }
    }
    (v4_host.or(v4_any), v6_host.or(v6_any))
}

fn is_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !(v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast()),
        IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_multicast()),
    }
}

/// 严格按标准 base64（RFC 4648 第 4 节与第 3.5 节）解码 32 字节密钥。
pub fn decode_base64_32(text: &str) -> Option<Key32> {
    let text = text.trim();
    let raw = match text.len() {
        44 => text.strip_suffix('=')?,
        43 => text,
        _ => return None,
    };
    let mut out = Key32::from_bytes([0u8; 32]);
    let mut bits = 0u32;
    let mut have = 0u32;
    let mut pos = 0usize;
    for b in raw.bytes() {
        let val = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a' + 26),
            b'0'..=b'9' => u32::from(b - b'0' + 52),
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = (bits << 6) | val;
        have += 6;
        if have >= 8 {
            have -= 8;
            let slot = out.0.get_mut(pos)?;
            *slot = ((bits >> have) & 0xff) as u8;
            pos += 1;
        }
    }
    if pos != 32 || (bits & ((1 << have) - 1)) != 0 {
        return None;
    }
    Some(out)
}
