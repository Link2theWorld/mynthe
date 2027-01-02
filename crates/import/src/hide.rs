//! 隐藏网站名（TLS 加密客户端问候，配置里叫 `ech-opts`，链接里叫 `ech`）。
//!
//! 管：认出写没写、公钥是直接给的还是要去查，以及和分享链接互转。
//! 不管：真的查和加密（在 `line`、`hello`）。
//!
//! 规矩：写了却用不上、读不懂的线路一律跳过并说明。悄悄丢掉的话，网站名会明着发出去。

use model::LineDraft;
use serde_json::{Map, Value};
use toml::Table;

use crate::keys::{fold, is_written, names_ech};
use crate::share::Raw;
use crate::share::encode::get_non_empty;
use crate::share::json_to_val;
use crate::text::{decode_base64, normalize_host};
use crate::yaml::Val;

/// 公钥名单最长多少。
const MOST: usize = 1 << 16;
/// 分享链接里要写去哪里查。Xray 收得下的写法，自己读回来时不看它。
const ASK_WHERE: &str = "https://1.1.1.1/dns-query";

pub(crate) const UNUSED: &str = "要求隐藏网站名（ech），这种线路还做不到，已跳过";
const BAD: &str = "隐藏网站名用的公钥（ech）读不懂";
const UNREAD: &str = "隐藏网站名（ech-opts）写得读不懂，已跳过";

/// 公钥从哪里来。
pub(crate) enum HideSpec {
    /// 直接给了，base64。
    Config(String),
    /// 去查这个域名公布的。
    Ask(String),
}

impl HideSpec {
    /// 读 `ech-opts`。`sni` 是没写明时去查谁。
    pub(crate) fn from_yaml(val: &Val, sni: &str) -> Result<Option<Self>, &'static str> {
        let Some(opts) = val.get("ech-opts") else { return Ok(None) };
        if !is_on(opts)? {
            return Ok(None);
        }
        match opts.text("config").map_err(|()| BAD)? {
            Some(config) => Self::config(&config).ok_or(BAD).map(Some),
            None => {
                let other = opts.text("query-server-name").map_err(|()| UNREAD)?;
                Self::ask(other.as_deref().unwrap_or(sni)).map(Some)
            }
        }
    }

    /// 读链接里的 `ech`：公钥本身，或者去哪里查（`域名+解析服务器`、`解析服务器`）。
    /// 查的时候用我们自己的解析服务器，链接里写的那台不用。
    pub(crate) fn from_link(text: Option<&str>, sni: &str) -> Result<Option<Self>, &'static str> {
        let Some(text) = text.map(str::trim).filter(|t| !t.is_empty()) else { return Ok(None) };
        if let Some(config) = Self::config(text) {
            return Ok(Some(config));
        }
        if !text.contains("://") {
            return Err(BAD);
        }
        let name = text.split_once('+').map(|(name, _)| name).filter(|n| !n.contains("://"));
        Self::ask(name.unwrap_or(sni)).map(Some)
    }

    fn config(text: &str) -> Option<Self> {
        let list = decode_base64(text, MOST)?;
        let (len, rest) = list.split_first_chunk::<2>()?;
        let whole = usize::from(u16::from_be_bytes(*len)) == rest.len() && rest.len() > 4;
        // 两种字母表和空白都认，写进计划时只留一种。
        whole.then(|| Self::Config(crate::text::encode_base64_std(&list)))
    }

    fn ask(name: &str) -> Result<Self, &'static str> {
        let name = normalize_host(name).filter(|n| n.parse::<std::net::IpAddr>().is_err());
        name.map(Self::Ask).ok_or("要求隐藏网站名（ech），可是没有网站名可查，已跳过")
    }

    /// 写进线路的 TLS 设置。
    pub(crate) fn insert(self, tls: &mut Table) {
        let (key, value) = match self {
            Self::Config(config) => ("config", config),
            Self::Ask(name) => ("ask", name),
        };
        let inner = Table::from_iter([(key.to_owned(), toml::Value::String(value))]);
        tls.insert("ech".into(), toml::Value::Table(inner));
    }
}

/// `ech-opts` 的内容是不是要隐藏。
fn is_on(opts: &Val) -> Result<bool, &'static str> {
    if opts.as_map().is_none() {
        return if is_written(opts) { opts.as_bool().ok_or(UNREAD) } else { Ok(false) };
    }
    let blank = |v: &&Val| !matches!(v, Val::Null) && v.as_str().is_none_or(|s| !s.is_empty());
    if let Some(on) = ["enable", "enabled"].iter().filter_map(|k| opts.get(k)).find(blank) {
        return on.as_bool().ok_or(UNREAD);
    }
    // 没写开没开。写了公钥、去查谁的，就是要开；写了别的，猜不出。
    let has = |key| opts.get(key).is_some_and(is_written);
    match has("config") || has("query-server-name") {
        true => Ok(true),
        false if opts.as_map().unwrap_or_default().iter().any(|(_, v)| is_written(v)) => {
            Err(UNREAD)
        }
        false => Ok(false),
    }
}

/// 这条线路里不管哪一节，写没写要隐藏。
fn is_asked(val: &Val) -> Result<bool, &'static str> {
    let mut asked = false;
    for (key, inner) in val.as_map().unwrap_or_default() {
        asked |= if &**key == "ech-opts" { is_on(inner)? } else { is_asked(inner)? };
    }
    Ok(asked)
}

/// 写了要隐藏，线路的设置里就得真有这一项。没有的不能用。
pub(crate) fn kept(val: &Val, line: LineDraft) -> Result<LineDraft, &'static str> {
    if is_asked(val)? && !is_done(&line) { Err(UNUSED) } else { Ok(line) }
}

/// 这条线路会隐藏网站名。
pub(crate) fn is_done(line: &LineDraft) -> bool {
    let plugin = line.settings.get("plugin").and_then(|p| p.get("v2ray"));
    let layers = [line.settings.get("secure"), plugin];
    layers.iter().flatten().any(|l| l.get("tls").is_some_and(|tls| tls.get("ech").is_some()))
}

/// 链接里的这一项是要隐藏网站名。写法不标准的也算。
pub(crate) fn link_asks(key: &str, value: &str) -> bool {
    names_ech(&fold(key)) && is_written(&Val::Str(value.into()))
}

/// 链接里的 `ech` 换成配置里的写法。读不懂的原样带上，导入时会说明。
pub(crate) fn to_opts(raw: &mut Raw, text: Option<&str>) {
    let Some(text) = text.map(str::trim).filter(|t| !t.is_empty()) else { return };
    let mut opts = Map::new();
    opts.insert("enable".into(), true.into());
    match HideSpec::from_link(Some(text), "") {
        Ok(Some(HideSpec::Ask(name))) => {
            opts.insert("query-server-name".into(), name.into());
        }
        // 没写查谁，就是查它自己的网站名。
        Err(_) if text.contains("://") => {}
        _ => {
            opts.insert("config".into(), text.into());
        }
    }
    raw.insert("ech-opts".into(), Value::Object(opts));
}

/// 这条线路要隐藏网站名，换成别的写法时不能少了它。
pub(crate) fn must_stay(line: &Raw) -> Result<bool, &'static str> {
    let all = line.iter().filter_map(|(key, v)| Some((key.as_str().into(), json_to_val(v, 1)?)));
    is_asked(&Val::Map(all.collect()))
}

/// 配置里的写法换成链接里的 `ech`。
pub(crate) fn to_link(line: &Raw) -> Option<String> {
    let opts = line.get("ech-opts")?;
    if is_on(&json_to_val(opts, 1)?) != Ok(true) {
        return None;
    }
    let plain = Map::new();
    let opts = opts.as_object().unwrap_or(&plain);
    Some(match (get_non_empty(opts, &["config"]), get_non_empty(opts, &["query-server-name"])) {
        (Some(config), _) => config,
        (None, Some(name)) => format!("{name}+{ASK_WHERE}"),
        (None, None) => ASK_WHERE.into(),
    })
}
