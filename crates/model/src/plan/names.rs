//! 域名解析的设置。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::When;

/// 一台解析服务器都没写时，由系统来解析；接管全机时不允许这样，启动会报错。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default = "Names::empty")]
pub struct Names<T> {
    /// 要不要用 IPv6 地址。默认不要：查询 IPv6 时一律回答“没有”。
    pub ipv6: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fake: Option<Fake>,
    /// 平时问哪几台。同时问，谁先答用谁的。
    pub ask: Vec<Box<str>>,
    /// 查线路服务器自己的地址时问哪几台，空着就用 `ask`。
    pub for_lines: Vec<Box<str>>,
    /// 目标要直连时问哪几台，空着就用 `ask`。
    pub for_direct: Vec<Box<str>>,
    /// 查解析服务器自己的地址时问哪几台。这几台的地址必须写成 IP。
    pub first: Vec<Box<str>>,
    /// 某些域名只问某几台。排在前面的优先。
    pub only: Vec<Only>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doubt: Option<Doubt>,
    /// 写死的答案：域名（可以用 `*` 和 `+.` 开头）对地址，或者对另一个域名。
    pub fixed: BTreeMap<Box<str>, Vec<Box<str>>>,
    pub server: Vec<NameServer<T>>,
}

impl<T> Names<T> {
    pub fn empty() -> Self {
        Self {
            ipv6: false,
            fake: None,
            ask: Vec::new(),
            for_lines: Vec::new(),
            for_direct: Vec::new(),
            first: Vec::new(),
            only: Vec::new(),
            doubt: None,
            fixed: BTreeMap::new(),
            server: Vec::new(),
        }
    }
}

impl<T> Default for Names<T> {
    fn default() -> Self {
        Self::empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameServer<T> {
    /// 上面几项用它来指。
    pub name: Box<str>,
    /// `udp://1.1.1.1:53`、`tcp://…`、`tls://主机[:853]`、`https://主机/dns-query`、
    /// `h3://主机/dns-query`（HTTP/3）、`quic://主机[:853]`，
    /// 或者 `system`，问系统正在用的那几台。
    pub address: Box<str>,
    /// 走哪条路去问。必须写明，没有默认。
    pub via: T,
}

/// 假地址：先给程序一个假的，等它来连时再换回域名，这样域名可以交给线路那头去解析。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fake {
    pub v4: Box<str>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v6: Option<Box<str>>,
    /// 对得上的域名给真地址。`only_these` 为真时反过来：只有对得上的才给假地址。
    #[serde(default)]
    pub except: Vec<When>,
    #[serde(default)]
    pub only_these: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Only {
    pub when: When,
    pub ask: Vec<Box<str>>,
}

/// 平时那几台的答案不一定可信时：另外几台一起问，答案不像真的就改用它们的。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Doubt {
    /// 可信的那几台。
    pub ask: Vec<Box<str>>,
    /// 答案里的地址对得上其中一条，就信平时那几台的。
    #[serde(default)]
    pub believe: Vec<When>,
    /// 答案里的地址对得上其中一条，就一定不信。
    #[serde(default)]
    pub never: Vec<When>,
    /// 这些域名只听可信的那几台。
    #[serde(default)]
    pub names: Vec<When>,
}
