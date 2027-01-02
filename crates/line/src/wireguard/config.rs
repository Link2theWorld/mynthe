//! WireGuard 线路的配置解析、密钥清理与多对端最长前缀选路。
//!
//! 管：读取并校验 TOML 设置、严格解析 base64 密钥并在释放时抹零、
//!     按 `allowed` 做最长前缀匹配选对端、检查来包源地址是否在对应对端的 `allowed` 里。
//! 不管：UDP 收发、Noise 握手和网络栈（在 `tunnel` 和 `mod`）。

use std::fmt;
use std::net::IpAddr;

use model::{Dest, Host, Net, Secret};
use serde::Deserialize;

use crate::{BuildError, Parts};

/// WireGuard 默认 MTU（IPv4 1500 减去 20 IP + 8 UDP + 32 WG 传输头 = 1440，保守取 1420 兼容 IPv6 传输）。
pub const DEFAULT_MTU: u16 = 1420;
/// 最小 MTU（IPv6 要求，RFC 8200 第 5 节）。
pub const MIN_MTU: u16 = 1280;

/// 32 字节密钥容器：调试输出不泄露内容，丢弃时就地清零。
pub struct WipeKey([u8; 32]);

impl WipeKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for WipeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<密钥>")
    }
}

impl Drop for WipeKey {
    fn drop(&mut self) {
        self.0.fill(0);
        // 阻止编译器把离开作用域前的抹零优化掉。
        std::hint::black_box(&self.0);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    private_key: Secret,
    addresses: Vec<Box<str>>,
    #[serde(default = "default_mtu")]
    mtu: u16,
    #[serde(default)]
    reserved: [u8; 3],
    peers: Vec<PeerSettings>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerSettings {
    public_key: Box<str>,
    shared_key: Option<Secret>,
    allowed: Vec<Box<str>>,
    server: Option<Box<str>>,
    port: Option<u16>,
    keepalive: Option<u16>,
}

const fn default_mtu() -> u16 {
    DEFAULT_MTU
}

/// 单个校验过的 WireGuard 对端配置。
pub struct PeerConfig {
    pub public: [u8; 32],
    pub preshared: Option<WipeKey>,
    pub allowed: Vec<Net>,
    pub endpoint: Dest,
    pub keepalive: Option<u16>,
}

impl fmt::Debug for PeerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerConfig")
            .field("allowed_count", &self.allowed.len())
            .field("keepalive", &self.keepalive)
            .finish()
    }
}

/// 校验过的整条 WireGuard 线路配置。
pub struct WgConfig {
    pub private: WipeKey,
    pub addresses: Vec<IpAddr>,
    pub has_v4: bool,
    pub has_v6: bool,
    pub mtu: u16,
    pub reserved: [u8; 3],
    pub peers: Vec<PeerConfig>,
}

impl fmt::Debug for WgConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WgConfig")
            .field("mtu", &self.mtu)
            .field("peers", &self.peers.len())
            .finish()
    }
}

impl WgConfig {
    pub fn parse(parts: &Parts) -> Result<Self, BuildError> {
        let s: Settings = parts.settings.clone().try_into().map_err(|_| BuildError::Settings)?;
        let private =
            decode_base64_32(s.private_key.reveal()).ok_or(BuildError::Field("private_key"))?;
        if s.mtu < MIN_MTU {
            return Err(BuildError::Field("mtu"));
        }
        if s.addresses.is_empty() {
            return Err(BuildError::Field("addresses"));
        }
        let mut addresses = Vec::with_capacity(s.addresses.len());
        for text in &s.addresses {
            let ip = parse_local_address(text).ok_or(BuildError::Field("addresses"))?;
            addresses.push(ip);
        }
        if s.peers.is_empty() {
            return Err(BuildError::Field("peers"));
        }
        let mut peers = Vec::with_capacity(s.peers.len());
        for p in s.peers {
            peers.push(parse_peer(p, &parts.server)?);
        }
        let has_v4 = addresses.iter().any(IpAddr::is_ipv4);
        let has_v6 = addresses.iter().any(IpAddr::is_ipv6);
        Ok(Self { private, addresses, has_v4, has_v6, mtu: s.mtu, reserved: s.reserved, peers })
    }

    pub fn supports_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => self.has_v4,
            IpAddr::V6(_) => self.has_v6,
        }
    }

    /// 按 `allowed` 里最长前缀匹配挑选对端；没有任何对端匹配时返回 `None`。
    pub fn select_peer(&self, dst: IpAddr) -> Option<usize> {
        let mut best: Option<(usize, u8)> = None;
        for (idx, peer) in self.peers.iter().enumerate() {
            for net in &peer.allowed {
                if net.contains(dst) && best.is_none_or(|(_, bits)| net.bits > bits) {
                    best = Some((idx, net.bits));
                }
            }
        }
        best.map(|(idx, _)| idx)
    }

    /// 校验对端 `idx` 发进来的 IP 包源地址是否在该对端的 `allowed` 里。
    pub fn peer_allows(&self, idx: usize, src: IpAddr) -> bool {
        self.peers.get(idx).is_some_and(|p| p.allowed.iter().any(|n| n.contains(src)))
    }
}

fn parse_peer(p: PeerSettings, fallback: &Dest) -> Result<PeerConfig, BuildError> {
    let public = decode_base64_32(&p.public_key).ok_or(BuildError::Field("public_key"))?;
    let preshared = match p.shared_key {
        Some(secret) => {
            Some(decode_base64_32(secret.reveal()).ok_or(BuildError::Field("shared_key"))?)
        }
        None => None,
    };
    if p.allowed.is_empty() {
        return Err(BuildError::Field("allowed"));
    }
    let mut allowed = Vec::with_capacity(p.allowed.len());
    for text in &p.allowed {
        allowed.push(Net::parse(text).map_err(|_| BuildError::Field("allowed"))?);
    }
    let host = match p.server {
        Some(text) => Host::parse(&text).map_err(|_| BuildError::Field("server"))?,
        None => fallback.host.clone(),
    };
    let port = match p.port {
        Some(0) => return Err(BuildError::Field("port")),
        Some(port) => port,
        None => {
            if fallback.port == 0 {
                return Err(BuildError::Field("port"));
            }
            fallback.port
        }
    };
    let keepalive = p.keepalive.filter(|&k| k > 0);
    Ok(PeerConfig {
        public: *public.bytes(),
        preshared,
        allowed,
        endpoint: Dest::new(host, port),
        keepalive,
    })
}

/// 解析本机隧道地址（如 `10.0.0.2/24`、`fd00::2/128`），保留主机位而不是清成网段基址。
fn parse_local_address(text: &str) -> Option<IpAddr> {
    // 借 `Net::parse` 校验前缀合法性。
    let _ = Net::parse(text).ok()?;
    let ip_part = text.split_once('/').map_or(text, |(ip, _)| ip);
    let ip: IpAddr = ip_part.parse().ok()?;
    let unicast = match ip {
        IpAddr::V4(v4) => !(v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast()),
        IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_multicast()),
    };
    unicast.then_some(ip)
}

/// 严格按标准 base64（RFC 4648 第 4 节）解出 32 字节密钥，并抹掉临时缓冲。
pub fn decode_base64_32(text: &str) -> Option<WipeKey> {
    let text = text.trim();
    // 32 字节标准 base64 固定为 44 字符（末尾 1 个 '='）或无补位 43 字符。
    let raw = match text.len() {
        44 => text.strip_suffix('=')?,
        43 => text,
        _ => return None,
    };
    let mut out = WipeKey([0u8; 32]);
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
    // 最后多出来的 2 个填充位必须为 0（RFC 4648 第 3.5 节），避免同一密钥有多种编码。
    if pos != 32 || (bits & ((1 << have) - 1)) != 0 {
        return None;
    }
    Some(out)
}
