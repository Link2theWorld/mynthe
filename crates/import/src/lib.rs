//! 读订阅和分享链接，换成我们自己的计划格式。
//!
//! 管：Clash 订阅、各种分享链接、整份 base64、SIP008 JSON，以及把读不懂、不支持的逐条说明白。
//! 不管：下载、存盘、联网。订阅是别人给的，整份当作不可信内容处理。

mod book;
mod carry;
mod clash;
mod code;
mod condition;
mod dns;
mod dns_policy;
mod group;
mod hide;
mod keys;
mod line;
mod line_other;
mod line_proxy;
mod line_ss;
mod lines;
pub mod own;
mod pattern;
mod provider;
mod reason;
mod rule;
mod set;
pub mod share;
mod text;
mod uri;
mod uri_other;
mod uri_ss;
mod yaml;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use model::{Draft, LineDraft};

use crate::book::LineBook;
use crate::clash::{is_clash_document, parse_clash};
pub use crate::reason::reason;
use crate::text::{decode_base64, strip_bom};
use crate::uri::is_valid_scheme;
use crate::uri_other::{parse_link_list_into, parse_sip008_into, wrap_lines_as_imported};
use crate::yaml::{Val, parse_json, parse_yaml};

/// 整份订阅的最大字节数（32 MB）。
const MAX_SUBSCRIPTION_BYTES: usize = 32 << 20;

/// 单条乱数据测试入口的类型别名，和 `hello::Fuzz` 保持一致。
pub type Fuzz = (&'static str, fn(&[u8]));

/// 组里少了成员时，`Note::why` 写的就是这一句。
pub const MEMBER_LOST: &str = "去掉了不存在或不支持的成员";

/// 乱数据测试入口：收外面内容的两个公开入口都登记在这里。
pub const FUZZ: &[Fuzz] = &[
    ("import-subscription", fuzz_subscription),
    ("import-link", fuzz_link),
    ("import-own", own::fuzz),
    ("import-share", share::fuzz),
];

fn fuzz_subscription(data: &[u8]) {
    let options = Options { folder: PathBuf::from("rules"), parts: HashMap::new(), fits: None };
    let _ = subscription(data, &options);
}

fn fuzz_link(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = link(text);
    }
}

/// 一条线路能不能用，由调用的人说了算。不能用的跳过，并把原因告诉用户。
pub type Fits = Arc<dyn Fn(&LineDraft) -> Result<(), Box<str>> + std::marker::Send + Sync>;

pub struct Options {
    /// 规则集文件打算放在哪个文件夹。这里只拼路径，不读不写。
    pub folder: PathBuf,
    /// 订阅里写着“线路要另外去某个网址拿”的，由调用的人拿来以后放在这里，再读一遍。
    pub parts: HashMap<Box<str>, Vec<u8>>,
    /// 不写就不查。
    pub fits: Option<Fits>,
}

pub struct Imported {
    pub draft: Draft,
    /// 还缺哪几份线路：名字和网址。没拿到时线路组里就少这几条，照样能用。
    pub wanted: Vec<(Box<str>, Box<str>)>,
    /// 订阅里直接写了内容的规则集，要由调用的人写到这些路径。
    pub files: Vec<(PathBuf, Box<[u8]>)>,
    pub notes: Vec<Note>,
}

/// 给人看的一条说明。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub place: Place,
    /// 名字，没有名字就是空的。
    pub name: Box<str>,
    pub level: Level,
    /// 一句大白话，普通话。不带密码和地址。
    pub why: Box<str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Place {
    Line,
    Group,
    Rule,
    Set,
    /// 线路名单。
    List,
    Names,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Level {
    /// 没有影响：这一项我们用不着。
    Ignored,
    /// 收下了，但和订阅里写的不完全一样。
    Changed,
    /// 整条丢掉了。
    Dropped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    #[error("内容太大")]
    TooBig,
    #[error("认不出这是哪种订阅")]
    Unknown,
    #[error("读不懂，出错位置：第 {line} 行")]
    Syntax { line: usize },
    #[error("里面一条能用的线路都没有")]
    Empty,
    #[error("不支持：{0}")]
    Unsupported(&'static str),
}

impl ImportError {
    /// 给程序认的代码。
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooBig => "too_big",
            Self::Unknown => "unknown_format",
            Self::Syntax { .. } => "syntax",
            Self::Empty => "no_proxies",
            Self::Unsupported(_) => "unsupported",
        }
    }

    /// 话里会变的那个数。
    pub fn number(&self) -> Option<(&'static str, usize)> {
        match self {
            Self::Syntax { line } => Some(("line", *line)),
            _ => None,
        }
    }
}

/// 读一份订阅，自己认是哪种格式。
pub fn subscription(text: &[u8], options: &Options) -> Result<Imported, ImportError> {
    if text.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(ImportError::TooBig);
    }
    let raw = std::str::from_utf8(text).map_err(|_| ImportError::Unknown)?;
    parse_subscription_str(raw, options, true)
}

/// 读一条分享链接。
pub fn link(text: &str) -> Result<(LineDraft, Vec<Note>), ImportError> {
    uri::parse_link(text)
}

fn parse_subscription_str(
    raw: &str,
    options: &Options,
    allow_base64: bool,
) -> Result<Imported, ImportError> {
    let trimmed = strip_bom(raw).trim();
    if trimmed.is_empty() {
        return Err(ImportError::Unknown);
    }

    // 1. JSON：优先识别 SIP008；如果是 JSON 写的 Clash 配置也一并收下。
    if trimmed.starts_with('{') {
        let val = parse_json(trimmed)?;
        if val.get("servers").and_then(Val::as_seq).is_some() && !is_clash_document(&val) {
            let mut book = LineBook::default();
            let mut notes = Vec::new();
            parse_sip008_into(&val, &mut book, None, &mut notes);
            return wrap_lines_as_imported(book, options.fits.as_ref(), notes);
        }
        if is_clash_document(&val) {
            return parse_clash(&val, options);
        }
        return Err(ImportError::Unknown);
    }

    // 2. 一行一条分享链接（忽略空行和 `#` 注释行）。
    if looks_like_link_list(trimmed) {
        let mut book = LineBook::default();
        let mut notes = Vec::new();
        parse_link_list_into(trimmed, &mut book, None, &mut notes);
        return wrap_lines_as_imported(book, options.fits.as_ref(), notes);
    }

    // 3. 整份 base64（支持带注释行、两种字母表、有无补位、中间有换行）。
    if allow_base64 && let Some(decoded) = try_decode_whole_base64(trimmed) {
        match parse_subscription_str(&decoded, options, false) {
            Ok(imported) => return Ok(imported),
            Err(ImportError::Empty) => return Err(ImportError::Empty),
            Err(_) => {}
        }
    }

    // 4. Clash YAML。
    let val = parse_yaml(trimmed)?;
    if is_clash_document(&val) {
        return parse_clash(&val, options);
    }
    Err(ImportError::Unknown)
}

/// 判断文本是不是逐行分享链接：至少有一条非空非注释行以合法 `scheme://` 开头，
/// 且没有行像 YAML 的 `key: value`（比如顶层 `proxies:`）。
pub(crate) fn looks_like_link_list(text: &str) -> bool {
    let mut saw_uri = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((scheme, _)) = line.split_once("://")
            && is_valid_scheme(scheme)
        {
            saw_uri = true;
            continue;
        }
        // 第一条非注释行像 YAML 顶层键，就不是纯链接列表。
        if !saw_uri && (line.contains(": ") || line.ends_with(':')) {
            return false;
        }
    }
    saw_uri
}

/// 跳过空行和 `#` 注释行后尝试把整份内容当作 base64 解开。
fn try_decode_whole_base64(text: &str) -> Option<String> {
    let mut body = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        body.push_str(line);
    }
    if body.is_empty() {
        return None;
    }
    let bytes = decode_base64(&body, MAX_SUBSCRIPTION_BYTES)?;
    String::from_utf8(bytes).ok()
}
