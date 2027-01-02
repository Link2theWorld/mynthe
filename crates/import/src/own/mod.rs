//! 读 Myntra 写好的整份配置。
//!
//! 管：和订阅一样的那些（线路、组、规则、域名解析），再加上只有软件自己能写的：
//! 本机口子、虚拟网卡、听域名、网页控制接口。同时留下每条线路、每个组、每条规则原来的样子，
//! 界面要照原样显示。
//! 不管：下载、存盘、换上（在 `myntra`）。
//!
//! 和读订阅分开，是因为订阅是别人给的，里面写的口子和控制接口一概不认；
//! 这里的整份配置是 Myntra 写的，认。

mod doors;
mod faces;
pub(crate) mod raw;
mod source;
mod tun;
mod web;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use model::{Aim, Draft, FORMAT, Listen, Send, WebSpec};
use serde_json::{Map, Value};

use crate::book::LineBook;
use crate::clash::{is_clash_document, note_global_client_fp, parse_mode};
use crate::dns::parse_dns_and_hosts;
use crate::group::parse_proxy_groups_own;
use crate::line::parse_proxy_yaml_opts;
pub use crate::own::doors::{LAN_NEEDS_LOGIN, Logins};
use crate::own::doors::{parse_listens, parse_sniffer};
pub use crate::own::faces::{RuleFace, RuleFaces};
use crate::own::raw::{build_line_faces, val_as_object};
use crate::own::source::{PendingSource, load_own_proxy_providers, resolve_sources};
use crate::own::tun::parse_tun;
use crate::own::web::{note_unsupported_own, parse_web};
use crate::rule::parse_rules_with_faces;
use crate::set::parse_rule_providers_in;
use crate::text::strip_bom;
use crate::yaml::{self, Val};
use crate::{Fits, ImportError, Level, Note, Place};

/// 整份配置最大字节数（与 `model::plan::MAX_BYTES` 对齐，64 MB）。
const MAX_OWN_BYTES: usize = 64 << 20;

/// 除 `clash::is_clash_document` 之外，仅在整份配置里也会单独出现的 Clash 顶层键。
const OWN_EXTRA_KEYS: &[&str] = &[
    "allow-lan",
    "bind-address",
    "authentication",
    "skip-auth-prefixes",
    "listeners",
    "external-ui",
    "external-controller-cors",
    "ipv6",
    "tunnels",
    "mesh",
    "mitm",
];

/// 读的时候要用、配置里没有的。
#[derive(Default)]
pub struct Given {
    /// 订阅直接写了内容的规则集放在哪个文件夹。
    pub folder: PathBuf,
    /// 线路名单的内容：名字对内容。没拿到的不写，那个组里就少这几条。
    pub parts: BTreeMap<Box<str>, Vec<u8>>,
    /// 每个手选的组选了谁，都是配置里原来的名字。没写的组用排第一的。
    pub picks: BTreeMap<Box<str>, Box<str>>,
    /// 不写就不查。
    pub fits: Option<Fits>,
    /// 规则很多时，每理一段叫一声：把已经放掉的内存还给系统。
    pub breathe: Option<fn()>,
}

/// 读好的整份配置。
pub struct Own {
    pub draft: Draft,
    pub lines: Vec<LineFace>,
    pub groups: Vec<GroupFace>,
    pub rules: RuleFaces,
    pub sources: Vec<Source>,
    /// 配置里直接写了内容的规则集，要由调用的人写到这些路径。
    pub files: Vec<(PathBuf, Box<[u8]>)>,
    /// 按国家和网站分类分流的数据从哪里下载（`geox-url`）：种类对网址。
    pub geo: BTreeMap<Box<str>, Box<str>>,
    /// 日志记到哪一级（`log-level`），没写就是空的。
    pub log: Option<Box<str>>,
    pub logins: Logins,
    pub notes: Vec<Note>,
}

/// 一条线路原来的样子。读不懂、被跳过的不在里面，在 `notes` 里。
#[derive(Debug, Clone, PartialEq)]
pub struct LineFace {
    /// 配置里原来的名字。
    pub name: Box<str>,
    /// 在 `draft` 里叫什么。
    pub aim: Aim,
    /// 从哪份线路名单来的，配置里直接写的是空的。
    pub source: Option<Box<str>>,
    /// 配置里的原样。
    pub raw: Map<String, Value>,
}

/// 一个线路组原来的样子。次序和配置里一样。
#[derive(Debug, Clone, PartialEq)]
pub struct GroupFace {
    pub name: Box<str>,
    /// 在 `draft` 里叫什么。
    pub aim: Aim,
    /// 成员原来的名字，次序一样。直连和拒绝写成 `DIRECT`、`REJECT`。
    pub members: Vec<Box<str>>,
    pub hidden: bool,
    pub icon: Box<str>,
    /// 空的就是没写。
    pub test_url: Box<str>,
    pub expected_status: Box<str>,
    /// 组里有没有写 `DIRECT` 而我们按安全的规矩改成了拒绝，等等：给人看的话在 `notes`。
    pub empty_fallback: Box<str>,
}

/// 一份线路名单（`proxy-providers`）。
#[derive(Debug, Clone, PartialEq)]
pub struct Source {
    pub name: Box<str>,
    /// 空的是本机文件，不用下载。
    pub url: Option<Box<str>>,
    /// 存在哪里。
    pub path: PathBuf,
    /// 隔多少秒更新一次，0 是不自己更新。
    pub every_s: u64,
    /// 走哪条路去拿。没写就是 `None`：按规则走。
    pub via: Option<Aim>,
    /// 下载时要带的头（`header`）。
    pub headers: Vec<(Box<str>, Box<str>)>,
}

/// 乱数据测试入口：任何字节序列都不许崩溃。
pub(crate) fn fuzz(data: &[u8]) {
    let given = Given { folder: PathBuf::from("rules"), ..Given::default() };
    let _ = read(data, &given);
}

/// 读一份 Myntra 写的配置。
pub fn read(text: &[u8], given: &Given) -> Result<Own, ImportError> {
    open(text)?.read(given)
}

/// 已经看懂了写法、还没理出内容的一份配置。有了它，原文就可以放掉了。
pub struct Page(yaml::Page);

pub fn open(text: &[u8]) -> Result<Page, ImportError> {
    page(text).map(Page)
}

impl Page {
    /// 要用到哪些线路名单，各存在哪里。先把它们读来放进 `Given::parts`，再叫 `read`。
    pub fn lists(&self, folder: &Path) -> Vec<(Box<str>, PathBuf)> {
        let given = Given { folder: folder.into(), ..Given::default() };
        let (mut book, mut notes) = (LineBook::with_raw(), Vec::new());
        let (_, all) = load_own_proxy_providers(&self.0.root, &given, &mut book, &mut notes);
        all.into_iter().map(|s| (s.source.name, s.source.path)).collect()
    }

    pub fn read(self, given: &Given) -> Result<Own, ImportError> {
        parse_own_clash(self.0, given)
    }
}

fn page(text: &[u8]) -> Result<yaml::Page, ImportError> {
    if text.len() > MAX_OWN_BYTES {
        return Err(ImportError::TooBig);
    }
    let raw = std::str::from_utf8(text).map_err(|_| ImportError::Unknown)?;
    let trimmed = strip_bom(raw).trim();
    if trimmed.is_empty() {
        return Err(ImportError::Unknown);
    }
    let page = yaml::parse_page(trimmed)?;
    if is_own_clash_document(&page.root) { Ok(page) } else { Err(ImportError::Unknown) }
}

/// 一份配置里的本机口子和网页控制接口。
pub struct Doors {
    pub listen: Vec<Listen>,
    pub web: Option<WebSpec>,
    /// 写了网页控制接口的地址。写了却没有 `web`，是没带口令或者写错了。
    pub asked_web: bool,
    pub notes: Vec<Note>,
}

/// 只读口子。命令行转换配置时用：用户自己拿着这份配置来转，里面的口子才认。
/// 面板的网页文件不带过去，那个文件夹在别的地方。
pub fn doors(text: &[u8]) -> Result<Doors, ImportError> {
    let (root, mut notes) = (page(text)?.root, Vec::new());
    let listen = parse_listens(&root, None, &mut notes).listen;
    let web = parse_web(&root, Path::new(""), &mut notes);
    let asked_web = root.get("external-controller").and_then(Val::as_non_empty).is_some();
    Ok(Doors { listen, web: web.map(|w| WebSpec { folder: None, ..w }), asked_web, notes })
}

fn parse_geo_urls(root: &Val) -> BTreeMap<Box<str>, Box<str>> {
    let all = root.get("geox-url").and_then(Val::as_map).unwrap_or_default();
    let web = |url: &str| url.starts_with("https://") || url.starts_with("http://");
    let urls = all.iter().filter_map(|(k, v)| Some((&**k, v.as_str()?.trim().to_owned())));
    urls.filter(|(_, url)| web(url)).map(|(k, url)| (k.into(), url.into())).collect()
}

fn is_own_clash_document(val: &Val) -> bool {
    if is_clash_document(val) {
        return true;
    }
    let Some(entries) = val.as_map() else { return false };
    entries.iter().any(|(k, _)| OWN_EXTRA_KEYS.contains(&&**k))
}

/// 保留原始定义与未清洗原名；没有一条线路也不报错。
fn read_lines(
    root: &Val,
    proxies: Option<Val>,
    given: &Given,
    notes: &mut Vec<Note>,
) -> (LineBook, HashSet<Box<str>>, Vec<PendingSource>) {
    let mut book = LineBook::with_raw();
    for item in proxies.map(Val::into_seq).unwrap_or_default() {
        if let Some((raw_name, line)) = parse_proxy_yaml_opts(&item, true, notes) {
            book.add_with_raw(&raw_name, line, None, val_as_object(&item));
        }
    }
    let (known, pending) = load_own_proxy_providers(root, given, &mut book, notes);
    book.sift(given.fits.as_ref(), notes);
    book.link_naive_udp(notes);
    (book, known, pending)
}

/// 大的几节理完一节放掉一节，不和理出来的同时占着。
fn parse_own_clash(page: yaml::Page, given: &Given) -> Result<Own, ImportError> {
    let yaml::Page { mut root, rules } = page;
    let proxies = root.take_any(&["proxies", "Proxy"]);
    let root = &root;
    let mut notes = Vec::new();
    note_global_client_fp(root, &mut notes);
    note_unsupported_own(root, &mut notes);

    // 1. 读线路和线路名单。
    let (mut book, known_providers, pending_sources) = read_lines(root, proxies, given, &mut notes);

    // 2. 读线路组，并按 `given.picks`（原名）填好手选结果。
    let (group_book, group_faces) =
        parse_proxy_groups_own(root, &book, &known_providers, &given.picks, &mut notes);
    book.settle_vias(&group_book, &mut notes);
    let sources = resolve_sources(pending_sources, &book, &group_book, &mut notes);

    // 3. 读本机口子，再读规则集和规则（同时记录与 `draft.rule` 一一对应的 `RuleFace`）。
    //    口子可以只看自己的那一组规则，所以要先读。
    let doors = parse_listens(root, Some((&book, &group_book)), &mut notes);
    let parsed_sets = parse_rule_providers_in(root, &given.folder, &book, &group_book, &mut notes);
    let parsed_rules = parse_rules_with_faces(
        (root, rules, given.breathe),
        &book,
        &group_book,
        &parsed_sets.kinds,
        &doors.own_rules,
        &mut notes,
    );

    // 4. 分流模式。
    let send = parse_mode(root, &group_book, &mut notes);
    if send == Send::Rules && parsed_rules.match_target.is_none() {
        notes.push(Note {
            place: Place::Rule,
            name: "".into(),
            level: Level::Changed,
            why: "配置里没有兜底规则（MATCH），没写到的流量会被拒绝".into(),
        });
    }

    // 5. 域名解析和 hosts。
    let known_sets: HashSet<Box<str>> = parsed_sets.kinds.keys().cloned().collect();
    let names = parse_dns_and_hosts(
        root,
        &book,
        &group_book,
        &known_sets,
        parsed_rules.match_target.as_ref(),
        &mut notes,
    );

    // 6. 整份配置专属：虚拟网卡、嗅探、网页控制接口。
    let top_v6 = root.get("ipv6").and_then(Val::as_bool) == Some(true);
    let tun = parse_tun(root, top_v6, names.fake.as_ref(), &mut notes);
    let peek = parse_sniffer(root, &mut notes);
    let web = parse_web(root, &given.folder, &mut notes);

    let line_faces = build_line_faces(&mut book);
    let draft = Draft {
        format: FORMAT,
        send,
        limits: Default::default(),
        geo: Default::default(),
        names,
        listen: doors.listen,
        take: Vec::new(),
        serve: Vec::new(),
        mesh: None,
        tun,
        peek,
        web,
        rule: parsed_rules.rules,
        set: parsed_sets.sets,
        group: group_book.groups,
        line: book.into_lines(),
    };
    if draft.line.len() > (1 << 16) || draft.group.len() > (1 << 12) || draft.rule.len() > (1 << 20)
    {
        return Err(ImportError::TooBig);
    }

    Ok(Own {
        draft,
        lines: line_faces,
        groups: group_faces,
        rules: parsed_rules.faces,
        sources,
        files: parsed_sets.files,
        geo: parse_geo_urls(root),
        log: root.get("log-level").and_then(Val::as_non_empty).map(|s| s.to_lowercase().into()),
        logins: doors.logins,
        notes,
    })
}
