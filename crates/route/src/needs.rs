//! 规则要用到哪些地区数据。
//!
//! 管：把条件一层层看完，记下要从 geosite、geoip 里取哪些分类。
//! 不管：读数据文件（在 `geo`）、编译条件（在 `compile`）。

use std::collections::HashSet;

use model::When;

use crate::clash::MixedExpr;
use crate::compile::MAX_WHEN_DEPTH;
use crate::geodat::SiteQuery;

#[derive(Default)]
pub(crate) struct GeoNeeds {
    pub(crate) sites: HashSet<SiteQuery>,
    pub(crate) geoip: HashSet<Box<str>>,
}
pub(crate) fn of_when(when: &When, depth: usize, needs: &mut GeoNeeds) -> Result<(), &'static str> {
    if depth >= MAX_WHEN_DEPTH {
        return Err("条件嵌套太深");
    }
    match when {
        When::Site(items) => {
            for raw in items {
                let query = SiteQuery::parse(raw).ok_or("域名分类写法不对")?;
                needs.sites.insert(query);
            }
        }
        When::Country(items) | When::FromCountry(items) => {
            for raw in items {
                let code = raw.trim();
                if code.is_empty() {
                    return Err("国家代号不能为空");
                }
                if !code.eq_ignore_ascii_case("LAN") {
                    needs.geoip.insert(code.to_ascii_lowercase().into());
                }
            }
        }
        When::All(list) | When::Either(list) => {
            for child in list {
                of_when(child, depth + 1, needs)?;
            }
        }
        When::Not(inner) | When::Known(inner) => of_when(inner, depth + 1, needs)?,
        // 一个个列出来：以后新加的条件漏在这里，数据就装不进去。
        When::Always
        | When::Unsure
        | When::Name(_)
        | When::Suffix(_)
        | When::Keyword(_)
        | When::Wildcard(_)
        | When::Pattern(_)
        | When::Address(_)
        | When::AddressTail(_)
        | When::Asn(_)
        | When::From(_)
        | When::FromTail(_)
        | When::FromAsn(_)
        | When::FromPort(_)
        | When::Entry(_)
        | When::EntryPort(_)
        | When::EntryKind(_)
        | When::EntryUser(_)
        | When::Program(_)
        | When::ProgramPath(_)
        | When::ProgramPattern(_)
        | When::ProgramPathPattern(_)
        | When::UserId(_)
        | When::Port(_)
        | When::Transport(_)
        | When::Set(_)
        | When::FromSet(_) => {}
    }
    Ok(())
}

pub(crate) fn of_mixed(expr: &MixedExpr, depth: usize, needs: &mut GeoNeeds) {
    if depth >= MAX_WHEN_DEPTH {
        return;
    }
    match expr {
        MixedExpr::When { when, .. } => {
            let _ = of_when(when, depth, needs);
        }
        MixedExpr::All(list) | MixedExpr::Either(list) => {
            for child in list {
                of_mixed(child, depth + 1, needs);
            }
        }
        MixedExpr::Not(inner) => of_mixed(inner, depth + 1, needs),
    }
}
