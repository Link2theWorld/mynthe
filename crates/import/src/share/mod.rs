//! 换算：分享链接和配置里的写法互相换，给界面检查、预览用。
//!
//! 管：链接换成线路、线路换成链接、一条线路写得对不对、筛选写得对不对、整份配置的概要。
//! 不管：换成我们自己的计划（在上一层和 `own`）。这里出去的都是配置原来的写法。

mod decode;
mod decode_v;
pub(crate) mod encode;
mod encode_v;
mod inspect;
mod plain;
mod ruleset;

#[cfg(test)]
mod tests;

use serde_json::{Map, Value};

pub(crate) use inspect::json_to_val;

use crate::ImportError;

/// 一条线路，配置里的写法。
pub type Raw = Map<String, Value>;

/// 一条分享链接换成线路。一条链接有时带好几条；认不出的是空的。
pub fn decode_link(text: &str) -> Vec<Raw> {
    decode::decode_link(text)
}

/// 一条线路换成分享链接。这种协议没有通用的链接写法时是空的。
pub fn encode_link(line: &Raw) -> Option<String> {
    encode::encode_link(line)
}

/// 一条线路哪里不对，没问题就是空的。一句普通话，不带密码和地址。
pub fn check_line(line: &Raw) -> Option<String> {
    inspect::check_line(line)
}

/// 读 `2simple://` 链接。
pub(crate) fn two_simple(body: &str, notes: &mut Vec<crate::Note>) -> Option<model::LineDraft> {
    to_line(&decode::decode_two_simple(body)?, notes)
}

/// 读普通代理的链接。只是一个网址的，不是线路。
pub(crate) fn plain(
    scheme: &str,
    body: &str,
    notes: &mut Vec<crate::Note>,
) -> Result<model::LineDraft, ImportError> {
    let raw = plain::decode_plain(scheme, body).ok_or(ImportError::Unknown)?;
    to_line(&raw, notes).ok_or(ImportError::Syntax { line: 1 })
}

fn to_line(raw: &Raw, notes: &mut Vec<crate::Note>) -> Option<model::LineDraft> {
    let line = inspect::json_map_to_val(raw, 0)?;
    Some(crate::line::parse_proxy_yaml(&line, notes)?.1)
}

/// 筛选用的写法（`filter`、`exclude-filter`）哪里不对，没问题就是空的。
pub fn check_filter(text: &str) -> Option<String> {
    inspect::check_filter(text)
}

/// 整份订阅（不论哪种格式）里的线路，配置里的写法。
pub fn lines_of(text: &[u8]) -> Result<Vec<Raw>, ImportError> {
    inspect::lines_of(text)
}

/// 整份配置的概要。
pub struct Outline {
    /// 线路：名字和协议。
    pub lines: Vec<(String, String)>,
    /// 组：名字和类型，配置里的写法（`select`、`url-test`……）。
    pub groups: Vec<(String, String)>,
    pub rules: usize,
    /// 所有兜底规则的原文，比如 `MATCH,选择`。
    pub match_rules: Vec<String>,
    /// 补全默认值的设置，不含线路、组、规则。
    pub settings: Value,
    /// 内容的指纹，SHA-256，小写十六进制。
    pub digest: String,
}

pub fn outline(text: &[u8]) -> Result<Outline, ImportError> {
    inspect::outline(text)
}

/// 规则集里有什么，一行一条的文字。`kind` 写 `domain`、`ipcidr`、`classical`；
/// 空着就从内容里认。回的是种类和文字。
pub fn dump_set(data: &[u8], kind: &str) -> Result<(String, String), ImportError> {
    ruleset::dump_set(data, kind)
}

/// 乱数据测试入口：覆盖换算模块的全部公开入口，任何字节都不许崩溃。
pub(crate) fn fuzz(data: &[u8]) {
    let _ = lines_of(data);
    let _ = outline(data);
    let _ = dump_set(data, "");
    let _ = dump_set(data, "domain");
    let _ = dump_set(data, "ipcidr");
    let _ = dump_set(data, "classical");
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = check_filter(text);
        for raw in decode_link(text) {
            let _ = check_line(&raw);
            if let Some(encoded) = encode_link(&raw) {
                let _ = decode_link(&encoded);
            }
        }
    }
}
