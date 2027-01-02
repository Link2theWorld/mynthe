//! 从哪里进来：本机代理端口、虚拟网卡、网页控制接口。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{Aim, Net, Ports, Secret};

/// 本机代理端口，SOCKS5 和 HTTP 共用。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    /// 规则里用它认是从哪个口子进来的。
    #[serde(default)]
    pub name: Box<str>,
    pub address: SocketAddr,
    /// 允许本机以外的设备来连，还要写明谁能连（`users`）。少一样就只听本机地址。
    #[serde(default)]
    pub open: bool,
    /// 写了就要求登录。
    #[serde(default)]
    pub users: Vec<User>,
    /// 从这里进来的全都送到一处，不看规则，也不看总去向。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<Aim>,
}

impl Listen {
    /// 开给别的设备用，却没写谁能连。谁都能借去上网的口子不开，只让本机用。
    pub fn needs_login(&self) -> bool {
        self.open && self.users.is_empty() && !self.address.ip().is_loopback()
    }

    fn shut(&mut self) {
        let here: IpAddr = match self.address.ip() {
            IpAddr::V6(ip) if !ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
            _ => Ipv4Addr::LOCALHOST.into(),
        };
        self.address.set_ip(here);
        self.open = false;
    }
}

/// 缺密码的改成只听本机。本机的那个地址已经有口子了，就不再多开。
pub(super) fn shut_unguarded(listens: &mut Vec<Listen>) {
    let mut at = 0;
    while let Some(listen) = listens.get_mut(at) {
        if listen.needs_login() {
            listen.shut();
            let here = listen.address;
            if listens.iter().enumerate().any(|(i, l)| i != at && l.address == here) {
                listens.remove(at);
                continue;
            }
        }
        at += 1;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub name: Box<str>,
    pub password: Secret,
}

/// 虚拟网卡：接管整台电脑的流量。写了这一节就开。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TunSpec {
    /// 网卡的名字，空着由系统定。断网保护靠它认，所以 Myntra 会写明。
    pub name: Box<str>,
    /// 网卡自己的地址，带长度。至少要有一个 IPv4 的；没有 IPv6 的话，
    /// 去 IPv6 的马上回绝，软件会改用 IPv4，不会从原来的网卡出去。
    pub address: Vec<Own>,
    pub mtu: u16,
    pub routes: Routes,
    /// 不接管的地址段。
    pub except: Vec<Net>,
    /// 把所有发往 53 端口的域名查询截下来自己回答，不管它问的是谁。
    pub take_names: bool,
}

/// 网卡自己的一个地址和它那一段的长度，写成 `198.18.0.1/16`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Own {
    pub ip: IpAddr,
    pub bits: u8,
}

impl Own {
    pub fn net(&self) -> Option<Net> {
        Net::new(self.ip, self.bits).ok()
    }
}

impl Serialize for Own {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&format_args!("{}/{}", self.ip, self.bits))
    }
}

impl<'de> Deserialize<'de> for Own {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = Box::<str>::deserialize(d)?;
        let read = || {
            let (ip, bits) = text.split_once('/')?;
            let own = Self { ip: ip.parse().ok()?, bits: bits.parse().ok()? };
            own.net().map(|_| own)
        };
        read().ok_or_else(|| serde::de::Error::custom("网卡地址写得不对"))
    }
}

/// 哪些地址走虚拟网卡。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Routes {
    All,
    Only(Vec<Net>),
    /// 路由由外面的程序来设。
    Outside,
}

impl Default for TunSpec {
    fn default() -> Self {
        Self {
            name: Box::default(),
            address: Vec::new(),
            mtu: 9000,
            routes: Routes::All,
            except: Vec::new(),
            take_names: true,
        }
    }
}

/// 透明代理入口（只有 Linux）：防火墙把别的设备的连接转到这个口子，软路由用。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TakeSpec {
    /// 规则里用它认是从哪个口子进来的。
    #[serde(default)]
    pub name: Box<str>,
    pub kind: TakeKind,
    pub address: SocketAddr,
    /// 把发往 53 端口的域名查询截下来自己回答。
    #[serde(default = "yes")]
    pub take_names: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TakeKind {
    /// 防火墙用 REDIRECT 转来的，只有 TCP。
    Redirect,
    /// 防火墙用 TPROXY 转来的，TCP 和 UDP 都有。
    Tproxy,
}

const fn yes() -> bool {
    true
}

/// 程序自己带着地址来连时，从它先说的话里认出域名，好套用写着域名的规则。写了这一节就开。
/// 认出来的名字只拿来挑规则，连的还是原来的地址。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PeekSpec {
    /// 只看去这些端口的。别的端口多半是服务器先说话，等也是白等。
    pub ports: Vec<Ports>,
}

impl Default for PeekSpec {
    fn default() -> Self {
        Self { ports: [80, 443, 8080, 8443].map(|p| Ports { from: p, to: p }).into() }
    }
}

/// 网页控制接口。写了这一节就开；口令必须有。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSpec {
    pub address: SocketAddr,
    pub token: Secret,
    /// 允许局域网里别的设备来连。
    #[serde(default)]
    pub open: bool,
    /// 除了本机打开的网页，还允许哪些网页来控制，写成 `https://主机`。
    #[serde(default)]
    pub pages: Vec<Box<str>>,
    /// 控制面板的网页文件放在哪里，写了就在 `/ui/` 下面提供。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<PathBuf>,
}
