//! `own::read` 的测试集：整份配置各项开关、面表与原名、全部样本对齐、防直连安全与 20 万规则性能。

mod doors;
mod faces;
mod gates;
mod safety_perf;
mod strict;

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::own::{Given, Own, read};
use crate::{Level, Note};

pub(super) fn given() -> Given {
    Given {
        folder: PathBuf::from("sets"),
        parts: BTreeMap::new(),
        picks: BTreeMap::new(),
        fits: None,
        breathe: None,
    }
}

/// 规则原来的样子一共指到了几条。
pub(super) fn faced(own: &Own) -> usize {
    own.rules.iter().last().map_or(0, |last| last.at + 1)
}

pub(super) fn read_ok(yaml: &str) -> Own {
    let own = read(yaml.as_bytes(), &given()).expect("整份配置应当读取成功");
    assert_eq!(faced(&own), own.draft.rule.len(), "每条规则都要有原样，也只能指着有的规则");
    assert_eq!(own.groups.len(), own.draft.group.len(), "GroupFace 与 draft.group 必须一一对应");
    own
}

pub(super) fn read_checked(yaml: &str) -> Own {
    let own = read_ok(yaml);
    let toml_text = toml::to_string(&own.draft).expect("Draft 写 TOML 失败");
    let roundtrip: model::Draft = toml::from_str(&toml_text).expect("TOML 读回 Draft 失败");
    roundtrip.check().expect("Draft::check() 失败");
    own
}

pub(super) fn has_note(notes: &[Note], level: Level, substr: &str) -> bool {
    notes.iter().any(|n| n.level == level && n.why.contains(substr))
}

pub(super) fn assert_no_secrets(notes: &[Note], secrets: &[&str]) {
    for note in notes {
        for s in secrets {
            assert!(!note.why.contains(s), "说明里泄露了敏感内容 {s}: {note:?}");
        }
    }
}
