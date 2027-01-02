//! 线路组：一组线路里现在用哪一条。
//!
//! 没有“默认用第一个”。手选的组没选就拒绝；自动挑的组要测过、通了才用，都不通就拒绝。

use serde::{Deserialize, Serialize};

use crate::To;

/// `how` 写成 `"pick"`、`"first"`、`{ fastest = { margin_ms = 50 } }`、`{ spread = "site" }`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group<T> {
    pub name: Box<str>,
    pub how: How,
    /// 手选的组：选中的那个不在成员里时按“选中的线路没了”拒绝，不换别的。
    /// `first`、`fastest`：固定用这一条，它不通或者没了才自动挑。
    #[serde(default = "Option::default", skip_serializing_if = "Option::is_none")]
    pub picked: Option<T>,
    pub members: Vec<T>,
    /// 怎么测通不通。自动挑的组没写就用 `Probe::default`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<Probe>,
}

/// 查过的线路组。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupSpec {
    pub name: Box<str>,
    pub how: How,
    pub picked: Picked,
    pub members: Vec<To>,
    pub probe: Option<Probe>,
}

/// 计划里写的选择。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Picked {
    Nothing,
    /// 写了，但成员里没有它。
    Gone,
    One(To),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum How {
    /// 人来选。
    Pick,
    /// 用最快的。新的要比正在用的快出 `margin_ms` 才换，免得来回跳。
    Fastest {
        #[serde(default)]
        margin_ms: u32,
    },
    /// 用排在最前面的、通的那条。
    First,
    /// 分摊到所有通的线路上。
    Spread(Spread),
}

impl How {
    /// 人能不能指定用哪一条：手选的当然能，自动挑一条的也能固定。分摊的不能，它本来就不只用一条。
    pub fn takes_pick(self) -> bool {
        !matches!(self, Self::Spread(_))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Spread {
    /// 同一个网站固定走同一条，登录状态不会乱。
    Site,
    /// 轮流。
    Turn,
    /// 同一台设备去同一个网站固定走同一条。
    SourceAndSite,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Probe {
    pub url: Box<str>,
    /// 隔多少秒测一次，0 表示只在要用、又没有结果时测。
    pub every_s: u64,
    pub timeout_ms: u32,
    /// 最近没人用这一组时就先不测。
    pub only_when_used: bool,
    /// 回应的状态码在这些范围里才算通，空着表示什么都行。
    pub expect: Vec<super::Ports>,
}

impl Default for Probe {
    fn default() -> Self {
        Self {
            url: "https://www.gstatic.com/generate_204".into(),
            every_s: 300,
            timeout_ms: 5000,
            only_when_used: true,
            expect: Vec::new(),
        }
    }
}
