//! 换上之前的准备：读文件、读懂、把原来的名字和要说的提醒理出来。都不碰正在跑的东西。

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use import::own::{self, Given, GroupFace, LAN_NEEDS_LOGIN, Logins, Own};
use import::{Fits, Level, MEMBER_LOST, Place};
use model::{Aim, Draft, Send};
use ruzstd::decoding::StreamingDecoder;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::faces::{Faces, REFUSE};
use crate::geo::{self, Wanted};
use crate::rpc::{Bad, Issue};

/// 配置文件最大多少。
const MOST_FILE: u64 = 64 << 20;

/// 配置原文。里面有密码，用完抹掉。
pub type Text = Zeroizing<Vec<u8>>;

/// 准备好了，就差换上。
pub struct Ready {
    pub draft: Draft,
    /// 配置里直接写了内容的规则集，换上之前要存好。
    files: Vec<(PathBuf, Box<[u8]>)>,
    pub faces: Faces,
    pub warnings: Vec<Value>,
    pub digest: String,
    pub text: Packed,
    /// 还缺哪些地区数据。
    pub wanted: Vec<Wanted>,
    /// 日志记到哪一级。
    pub log: Option<Box<str>>,
    /// 谁能从本机口子进来。界面改总的那一份时，不能盖掉口子自己写的。
    pub logins: Logins,
}

impl Ready {
    /// 把要用的文件存好。只是检查的时候不存。
    pub fn save(&mut self, home: &Path) -> Result<(), Bad> {
        for (at, data) in std::mem::take(&mut self.files) {
            run::save(Some(home), &at, &data)
                .map_err(|e| Bad::rejected(("save_failed", format!("规则集存不下来：{e}"))))?;
        }
        Ok(())
    }
}

/// 读懂一份配置。要算一阵子，别放在传数据的线程上。
pub fn prepare(
    home: PathBuf,
    text: Text,
    picks: &BTreeMap<Box<str>, Box<str>>,
    fits: Fits,
) -> Result<Ready, Bad> {
    let mut own = load(home.clone(), &text, picks.clone(), fits)?;
    let faces = Faces::new(&mut own);
    // 缺不缺密码，要等界面的设置盖上来以后再看。
    own.notes.retain(|n| *n.why != *LAN_NEEDS_LOGIN);
    let (lost, other): (Vec<_>, Vec<_>) = own.notes.iter().partition(|n| *n.why == *MEMBER_LOST);
    let lost: BTreeSet<&str> = lost.iter().map(|n| &*n.name).collect();
    let short = |g: &&GroupFace| matches!(&g.aim, Aim::Group(name) if lost.contains(&**name));
    let short = faces.groups.iter().filter(short).map(fewer);
    let warnings = other.into_iter().map(warning).chain(short).collect();
    let digest = digest(&text);
    let (mut draft, text, log, logins) = (own.draft, Packed::new(&text), own.log, own.logins);
    let files = own.files;
    let wanted = match draft.send {
        Send::Rules => geo::place(&mut draft, &home, &own.geo),
        _ => Vec::new(),
    };
    Ok(Ready { draft, files, faces, warnings, digest, text, wanted, log, logins })
}

/// 一份配置的指纹。
pub fn digest(text: &[u8]) -> String {
    Sha256::digest(text).iter().map(|b| format!("{b:02x}")).collect()
}

fn load(
    home: PathBuf,
    text: &[u8],
    picks: BTreeMap<Box<str>, Box<str>>,
    fits: Fits,
) -> Result<Own, Bad> {
    let mut given = Given { folder: home, parts: BTreeMap::new(), picks, fits: Some(fits) };
    let read = |given: &Given| own::read(text, given).map_err(Bad::rejected);
    let mut own = read(&given)?;
    // 名单要先知道放在哪里才读得到，所以有名单的读两遍。
    for source in &own.sources {
        if let Ok(part) = read_file(&source.path) {
            given.parts.insert(source.name.clone(), part.to_vec());
        }
    }
    if !given.parts.is_empty() {
        own = read(&given)?;
    }
    // 一条规则看不懂就整份不要：悄悄丢掉它，流量就会照后面的规则走，去了别的地方。
    let lost = own.notes.iter().filter(|n| n.place == Place::Rule && n.level == Level::Dropped);
    let lost: Vec<_> = lost.map(Issue::new).collect();
    if lost.is_empty() { Ok(own) } else { Err(Bad::Rejected(lost)) }
}

/// 压起来的配置原文。界面改一项设置、名单有了新内容，都要照它重新来一遍。
/// 不能回头去读文件：界面可能已经写进了一份没换成的。
pub struct Packed(Zeroizing<Vec<u8>>);

impl Packed {
    pub fn new(text: &[u8]) -> Self {
        Self(compress_to_vec(text, CompressionLevel::Fastest).into())
    }

    pub fn open(&self) -> io::Result<Text> {
        let mut text = Zeroizing::new(Vec::new());
        StreamingDecoder::new(&self.0[..]).map_err(io::Error::other)?.read_to_end(&mut text)?;
        Ok(text)
    }
}

/// 读文件，太大的不读。内容里有密码，用完抹掉。
pub fn read_file(path: &Path) -> io::Result<Text> {
    run::as_user(|| {
        if std::fs::metadata(path)?.len() > MOST_FILE {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        std::fs::read(path).map(Zeroizing::new)
    })
}

/// 打开了局域网共享却没设密码，别的设备连不上。
pub fn lan_needs_login() -> Value {
    warning(&import::Note {
        place: Place::Other,
        name: "allow-lan".into(),
        level: Level::Changed,
        why: LAN_NEEDS_LOGIN.into(),
    })
}

pub(crate) fn said(note: &import::Note) -> String {
    match note.name.is_empty() {
        true => note.why.to_string(),
        false => format!("{}：{}", note.name, note.why),
    }
}

/// 界面只认四种 `warning`，出现别的会把整份订阅拒绝掉，所以其余一律写 `info`。
fn warning(note: &import::Note) -> Value {
    let code = note.code();
    let level = if code == "proxy_quarantined" { "warning" } else { "info" };
    let (kind, path) = match note.place {
        Place::Line => ("node", "proxies"),
        Place::Group => ("group", "proxy-groups"),
        Place::Rule => ("rule", "rules"),
        Place::Set => ("provider", "rule-providers"),
        Place::List => ("provider", "proxy-providers"),
        Place::Names => ("dns", "dns"),
        Place::Other => ("config", "config"),
    };
    let mut told = json!({
        "level": level, "code": code, "reason": note.reason(),
        "path": format!("{path}.{}", note.name), "message": said(note),
        "subject": { "kind": kind, "name": note.name },
    });
    if let (Some(at), Some(told)) = (note.at(), told.as_object_mut()) {
        told.insert("args".into(), json!({ "at": at }));
    }
    told
}

/// 组里有线路被跳过了。一条都不剩的，走这个组的谁来都拒绝。
fn fewer(group: &GroupFace) -> Value {
    let name = &group.name;
    let (code, why) = match group.members.iter().all(|m| **m == *REFUSE) {
        true => ("group_refused", "里面一条能用的线路都没有，走它的连接都会被拒绝"),
        false => ("group_members_dropped", MEMBER_LOST),
    };
    json!({
        "level": "warning", "code": code, "path": format!("proxy-groups.{name}"),
        "message": format!("{name}：{why}"), "subject": { "kind": "group", "name": name },
    })
}
