//! `import` 的测试集：22 份不同风格的 Clash 样本、SIP008、7 种分享链接各 5+ 种写法、
//! 1 万线路 + 10 万规则性能基准，以及乱数据变异校验。

mod hide;
mod links;
mod no_leak;
mod perf_fuzz;
mod samples_a;
mod samples_b;
mod schema;

use std::collections::HashMap;
use std::path::PathBuf;

use model::Draft;

use crate::{Imported, Note, Options, subscription};

pub(super) fn opts() -> Options {
    Options { folder: PathBuf::from("sets"), parts: HashMap::new(), fits: None }
}

pub(super) fn import_ok(bytes: &[u8]) -> Imported {
    let imp = subscription(bytes, &opts()).expect("样本应当解析成功");
    assert_valid_and_roundtrip(&imp.draft);
    imp
}

/// 每份样本的计划都要能过 `Draft::check()`、协议设置严格合规范，并且写成 TOML 再读回来完全一致。
pub(super) fn assert_valid_and_roundtrip(draft: &Draft) {
    for line in &draft.line {
        schema::assert_line_settings_schema(line);
    }
    let text1 = toml::to_string(draft).expect("Draft 写 TOML 失败");
    let again: Draft = toml::from_str(&text1).expect("TOML 读回 Draft 失败");
    let text2 = toml::to_string(&again).expect("二次写 TOML 失败");
    assert_eq!(text1, text2, "TOML 来回读写结果不一致");
    again.check().expect("Draft::check() 失败");
}

pub(super) fn has_note(notes: &[Note], level: crate::Level, substr: &str) -> bool {
    notes.iter().any(|n| n.level == level && n.why.contains(substr))
}

pub(super) fn assert_no_secrets_in_notes(notes: &[Note], secrets: &[&str]) {
    for note in notes {
        for s in secrets {
            assert!(!note.why.contains(s), "说明里泄露了敏感内容 {s}: {:?}", note);
        }
    }
}
