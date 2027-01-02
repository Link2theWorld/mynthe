//! 计划：核心只认这一种格式。
//!
//! 有两个样子：`Draft` 是写在文件里、Myntra 发过来的样子，互相之间用名字指；
//! `Plan` 是查过以后的样子，名字都换成了编号，指错的、重名的、绕圈的在换的时候就报错了。
//! 两边共用同样的结构，只有“指向谁”的类型不同：`Aim` 是名字，`To` 是编号。
//!
//! 每条线路里和协议有关的设置原样保存在 `settings`，由那种协议自己的文件夹去读，
//! 这样加减一种协议不用改这里。

mod check;
mod doors;
mod group;
mod line;
mod mesh;
mod names;
mod rule;
mod serve;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::To;

pub use doors::{Listen, Own, PeekSpec, Routes, TakeKind, TakeSpec, TunSpec, User, WebSpec};
pub use group::{Group, GroupSpec, How, Picked, Probe, Spread};
pub use line::{LineDraft, LineSpec, wipe};
pub use mesh::{MeshOpen, MeshPeer, MeshSpec};
pub use names::{Doubt, Fake, NameServer, Names, Only};
pub use rule::{Ports, Rule, SetFormat, SetKind, SetSpec, Update, When};
pub use serve::ServeSpec;

/// 计划的格式版本。对不上就报错，不猜。
pub const FORMAT: u32 = 2;
/// 计划是 Myntra 自己生成的，正常不会超过这个大小。
const MAX_BYTES: usize = 64 << 20;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    #[error("计划太大")]
    TooBig,
    #[error("计划读不懂，出错位置：第 {line} 行")]
    Syntax { line: usize },
    #[error("计划的格式版本不认识")]
    Format,
    /// 哪一类的第几个（从 1 数）出了什么问题。不带内容，里面可能有密码。
    #[error("第 {at} {what}：{why}")]
    At { what: &'static str, at: usize, why: &'static str },
}

impl PlanError {
    /// 给程序认的代码。
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooBig => "too_big",
            Self::Syntax { .. } => "syntax",
            Self::Format => "format_unknown",
            Self::At { .. } => "plan_invalid",
        }
    }

    /// 话里会变的那个数。
    pub fn number(&self) -> Option<(&'static str, usize)> {
        match self {
            Self::Syntax { line } => Some(("line", *line)),
            Self::At { at, .. } => Some(("at", *at)),
            Self::TooBig | Self::Format => None,
        }
    }
}

/// 用名字指一个去处。线路、线路组各在各的名字空间里，怎么取名都不会和保留字撞上。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Aim {
    Direct,
    Refuse,
    Line(Box<str>),
    Group(Box<str>),
}

/// 计划写在文件里的样子。TOML 和 JSON 都能读。
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    pub format: u32,
    #[serde(default)]
    pub send: Send<Aim>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub geo: Geo,
    #[serde(default)]
    pub names: Names<Aim>,
    #[serde(default)]
    pub listen: Vec<Listen>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub take: Vec<TakeSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub serve: Vec<ServeSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh: Option<MeshSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun: Option<TunSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peek: Option<PeekSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<WebSpec>,
    #[serde(default)]
    pub rule: Vec<Rule<Aim>>,
    #[serde(default)]
    pub set: Vec<SetSpec<Aim>>,
    #[serde(default)]
    pub group: Vec<Group<Aim>>,
    #[serde(default)]
    pub line: Vec<LineDraft>,
}

/// 查过的计划。
#[derive(Debug)]
pub struct Plan {
    pub send: Send<To>,
    pub limits: Limits,
    pub geo: Geo,
    pub names: Names<To>,
    pub listen: Vec<Listen>,
    /// 哪些本机口子写明了全都送到哪里，照 `Listen::address` 找。
    pub ways: HashMap<SocketAddr, To>,
    pub take: Vec<TakeSpec>,
    pub serve: Vec<ServeSpec>,
    pub mesh: Option<MeshSpec>,
    pub tun: Option<TunSpec>,
    pub peek: Option<PeekSpec>,
    pub web: Option<WebSpec>,
    pub rules: Vec<Rule<To>>,
    pub sets: Vec<SetSpec<To>>,
    /// `GroupId` 就是这里的下标。
    pub groups: Vec<GroupSpec>,
    pub lines: Vec<LineSpec>,
}

/// 计划里只管从哪里收流量的那几项。别的都没变时，只换它们就能开、能关，不用整份重来。
#[derive(Debug, Clone, Default)]
pub struct Doors {
    pub listen: Vec<Listen>,
    pub tun: Option<TunSpec>,
}

/// 怎么分流。什么都不写就是按规则走，而规则也没写时一律拒绝。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Send<T> {
    #[default]
    Rules,
    /// 不看规则，全部送到一处。
    All(T),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// 缓冲合计最多用多少 MB，快到时先拒绝新连接。
    pub buffers_mb: usize,
    pub connections: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { buffers_mb: 128, connections: 8192 }
    }
}

/// 地区数据放在哪里。用到却没写的，规则编译时报错。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Geo {
    /// 地址属于哪个国家：MaxMind 的 mmdb。
    pub country: Option<PathBuf>,
    /// 地址属于哪家运营商：MaxMind 的 mmdb。
    pub asn: Option<PathBuf>,
    /// v2ray 格式的 geoip.dat，写了就优先用它查国家。
    pub addresses: Option<PathBuf>,
    /// v2ray 格式的 geosite.dat。
    pub sites: Option<PathBuf>,
}

impl Draft {
    /// 读 TOML 写的计划。
    pub fn read(text: &str) -> Result<Self, PlanError> {
        if text.len() > MAX_BYTES {
            return Err(PlanError::TooBig);
        }
        toml::from_str(text).map_err(|e| {
            // 只报行号：toml 自带的报错会把那一行原文带出来，里面可能有密码。
            let at = e.span().map_or(0, |s| s.start);
            let line = text.bytes().take(at).filter(|b| *b == b'\n').count() + 1;
            PlanError::Syntax { line }
        })
    }
}

impl Plan {
    pub fn parse(text: &str) -> Result<Self, PlanError> {
        Draft::read(text)?.check()
    }
}
