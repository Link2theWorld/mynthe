//! 去向：只有三种，没有“默认去向”。
//!
//! 这里故意不给 `Way` 做默认值，也不提供“失败就换一个”的函数。
//! 想让一条连接直连，只能在规则里明明白白写出来。

use std::fmt;
use std::sync::Arc;

/// 线路的编号，由去掉名字以后的内容算出来：改名还是同一条，内容变了就是另一条。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LineId(pub [u8; 16]);

impl LineId {
    /// 读 32 个十六进制字符。
    pub fn parse(text: &str) -> Option<Self> {
        let mut id = [0; 16];
        if text.len() != 32 || !text.is_ascii() {
            return None;
        }
        for (to, pair) in id.iter_mut().zip(text.as_bytes().chunks(2)) {
            *to = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        }
        Some(Self(id))
    }

    /// 写全，和 `parse` 对得上。平时显示只写前 12 个字符。
    pub fn full(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl fmt::Display for LineId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().take(6).try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for LineId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// 线路组的编号：它在这份计划里排第几。换了计划就作废，不许留着用。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GroupId(pub u32);

/// 规则写明的去处。线路组要再由 `run` 问它现在用哪条，才变成 `Way`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum To {
    Direct,
    Refuse,
    Line(LineId),
    Group(GroupId),
}

/// 最后的去向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use]
pub enum Way {
    Line(LineId),
    Direct,
    Refuse(Why),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Why {
    #[error("没有选线路")]
    NoPick,
    #[error("选中的线路已经不在了")]
    PickGone,
    #[error("没有规则写明这个去向")]
    NoRule,
    #[error("规则写明要拒绝")]
    Rule,
    #[error("有条规则还看不准（规则集没取到，或者写法认不出来），不能确定该不该直连")]
    SetMissing,
    #[error("查不到这个域名的地址")]
    NoAddress,
    #[error("这一组线路现在都不通")]
    AllDown,
    #[error("这条线路不能传数据报，也没有指定另一条来传")]
    NoDatagram,
    #[error("会绕回核心自己")]
    Loop,
    #[error("外面来的访客不许去服务器自己和它内网的地址")]
    Private,
    #[error("内存或连接数快到上限了")]
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    Tcp,
    Udp,
}

/// 本机是哪个程序在联网。查不到就是查不到，不猜。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Program {
    /// 完整路径。
    pub path: Arc<str>,
    /// 用户编号，Windows 上没有。
    pub user: Option<u32>,
}

impl Program {
    /// 路径最后一段。两种斜杠都认，规则可能是在别的系统上写的。
    pub fn name(&self) -> &str {
        self.path.rsplit(['/', '\\']).next().unwrap_or("")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_ids_round_trip() {
        let id = LineId([0xab; 16]);
        assert_eq!(LineId::parse(&id.full()), Some(id));
        for bad in ["", "ab", &"g".repeat(32), &"é".repeat(16)] {
            assert_eq!(LineId::parse(bad), None);
        }
    }

    #[test]
    fn program_names_work_for_both_slashes() {
        let name = |p: &str| Program { path: p.into(), user: None }.name().to_string();
        assert_eq!(name("/usr/bin/curl"), "curl");
        assert_eq!(name("C:\\Apps\\a.exe"), "a.exe");
    }
}
