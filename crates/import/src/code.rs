//! 每条说明给程序认的代码。
//!
//! 界面照代码换成自己的话、别的语言。说法可以改，代码不能改；意思变了才另起一个。

use crate::own::LAN_NEEDS_LOGIN;
use crate::reason::reason;
use crate::{Level, Note, Place};

pub(crate) const RESOLVER_CERTIFICATE: &str = "解析服务器要求不核对证书，我们照样严格核对";
pub(crate) const RESOLVER_WAY: &str = "解析服务器指定的线路或线路组用不了，问它的查询都会拒绝";
pub(crate) const SET_WAY: &str = "规则集写明的下载线路不存在，先不下载";
pub(crate) const LIST_WAY: &str = "线路名单指定的下载代理不存在，已改为拒绝以免直连泄露";

impl Note {
    /// 为什么，也是固定的代码。
    pub fn reason(&self) -> &'static str {
        reason(&self.why)
    }

    /// 说的是第几条规则（从 1 数）。
    pub fn at(&self) -> Option<usize> {
        let (number, _) = self.why.strip_prefix("第 ")?.split_once(" 条规则")?;
        number.parse().ok().filter(|_| self.place == Place::Rule)
    }

    /// 没有单独代码的都是 `config_changed`。
    pub fn code(&self) -> &'static str {
        match (self.place, self.level, &*self.why) {
            (Place::Names, _, RESOLVER_CERTIFICATE) => "resolver_certificate_checked",
            (Place::Names, _, RESOLVER_WAY) => "resolver_refused",
            (Place::Set, _, SET_WAY) => "rule_set_download_refused",
            (Place::List, _, LIST_WAY) => "proxy_list_download_refused",
            (Place::Set, Level::Dropped, _) => "rule_set_dropped",
            (Place::List, Level::Dropped, _) => "proxy_list_dropped",
            (Place::Line, Level::Dropped, _) => "proxy_quarantined",
            (Place::Group, Level::Dropped, _) => "group_dropped",
            (Place::Rule, Level::Dropped, _) => "rule_dropped",
            (Place::Other, _, LAN_NEEDS_LOGIN) => "lan_needs_login",
            _ => "config_changed",
        }
    }
}
