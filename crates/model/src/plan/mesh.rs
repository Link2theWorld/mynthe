//! 组网：自己的几台设备和服务器互相连通。只有独立版认这一节。
//!
//! 每台设备都写明认得哪些别的设备（公钥），没写的连不上，服务器也塞不进来新的。

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::{Net, Ports, Secret};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshSpec {
    /// 规则里用它认是从组网进来的。
    pub name: Box<str>,
    /// 本机的 WireGuard 私钥，base64。
    pub key: Secret,
    /// 本机在组网里的地址，一个 IPv4、一个 IPv6，至少写一样。
    pub address: Vec<IpAddr>,
    /// 听哪个 UDP 端口，零由系统挑。当会合点的要写死。
    #[serde(default)]
    pub port: u16,
    /// 本机当会合点：替别的设备互相介绍，直连不了的由本机转。本机看不到它们之间的内容。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host: bool,
    /// 本机身后的哪些网段也给别的设备用，比如家里的局域网。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub share: Vec<Net>,
    /// 别的设备能连本机的什么。不写就什么都不能连。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open: Vec<MeshOpen>,
    pub peer: Vec<MeshPeer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshPeer {
    pub name: Box<str>,
    /// 它的 WireGuard 公钥，base64。
    pub public: Box<str>,
    /// 两边约好的另一把钥匙，base64。可以不写。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared: Option<Secret>,
    /// 它在组网里的地址，还有它身后给别人用的网段。别的来源地址一律不认。
    pub address: Vec<Net>,
    /// 它有固定的公网地址时写上，`主机:端口`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<Box<str>>,
    /// 它是会合点。最多写两台。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host: bool,
}

/// 放别的设备连本机的哪些端口。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshOpen {
    pub ports: Ports,
    /// 送到本机的哪个地址，不写就是 127.0.0.1 的同一个端口。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<SocketAddr>,
    /// 只给这几台用，写名字。不写就是全部。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub only: Vec<Box<str>>,
}

/// 会合点最多几台。
const MAX_HOSTS: usize = 2;

impl MeshSpec {
    /// 钥匙写得对不对由 `mesh` 自己查，这里查别的。
    pub(super) fn check(&self) -> Result<(), &'static str> {
        let family = |v4: bool| self.address.iter().filter(|a| a.is_ipv4() == v4).count();
        let odd = |a: &IpAddr| a.is_unspecified() || a.is_loopback() || a.is_multicast();
        if self.address.is_empty() || family(true) > 1 || family(false) > 1 {
            return Err("本机的地址要写一个 IPv4、一个 IPv6，至少写一样");
        }
        if self.address.iter().any(odd) {
            return Err("本机的地址不能用");
        }
        if self.host && self.port == 0 {
            return Err("当会合点的要写死端口");
        }
        if self.peer.iter().filter(|p| p.host).count() > MAX_HOSTS {
            return Err("会合点最多写两台");
        }
        // 组网不是上网的出口，不许把大片地址都分享出去；本机自己的也不归这里管，另有名单。
        if self.share.iter().any(too_wide) {
            return Err("分享的网段太大");
        }
        if !self.share.iter().all(is_lan) {
            return Err("分享的网段不能用");
        }
        // 谁的地址就是谁的，重了就分不清该发给哪一台。
        let mut taken: Vec<Net> = self.share.clone();
        for (at, peer) in self.peer.iter().enumerate() {
            let before = self.peer.iter().take(at);
            if before.clone().any(|p| p.name == peer.name || p.public == peer.public) {
                return Err("有两台设备的名字或者公钥一样");
            }
            if peer.address.is_empty() {
                return Err("有一台设备没有写地址");
            }
            if peer.host && peer.endpoint.is_none() {
                return Err("会合点要写固定的公网地址");
            }
            for net in &peer.address {
                if too_wide(net) {
                    return Err("设备的网段太大");
                }
                if self.address.iter().any(|a| net.contains(*a))
                    || taken.iter().any(|t| meet(t, net))
                {
                    return Err("有两台设备的地址重了");
                }
                taken.push(*net);
            }
        }
        for open in &self.open {
            if open.only.iter().any(|name| !self.peer.iter().any(|p| p.name == *name)) {
                return Err("放行名单里写了没有的设备");
            }
            if open.to.is_some() && open.ports.from != open.ports.to {
                return Err("写了送到哪里的，只能写一个端口");
            }
        }
        Ok(())
    }
}

fn too_wide(net: &Net) -> bool {
    net.bits < if net.base.is_ipv4() { 8 } else { 16 }
}

/// 是不是正经的网段。`127.`、`0.`、组播，还有套着 IPv6 外壳的 IPv4 都不是。
fn is_lan(net: &Net) -> bool {
    match net.base {
        IpAddr::V4(ip) => !matches!(ip.octets()[0], 0 | 127 | 224..),
        IpAddr::V6(ip) => matches!(ip.segments()[0], 0x2000..=0x3fff | 0xfc00..=0xfdff),
    }
}

fn meet(a: &Net, b: &Net) -> bool {
    a.contains(b.base) || b.contains(a.base)
}
