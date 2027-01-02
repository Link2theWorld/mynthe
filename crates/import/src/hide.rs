//! 隐藏网站名（TLS 加密客户端问候，配置里叫 `ech-opts`，链接里叫 `ech`）。
//!
//! 管：认出写没写、公钥是直接给的还是要去查，以及和分享链接互转。
//! 不管：真的查和加密（在 `line`、`hello`）。
//!
//! 规矩：写了却用不上的线路一律跳过并说明。悄悄丢掉的话，网站名会明着发出去。

use serde_json::{Map, Value};
use toml::Table;

use crate::share::Raw;
use crate::share::encode::{get_bool, get_non_empty};
use crate::text::{decode_base64, normalize_host};
use crate::yaml::Val;

/// 公钥名单最长多少。
const MOST: usize = 1 << 16;
/// 分享链接里要写去哪里查。Xray 收得下的写法，自己读回来时不看它。
const ASK_WHERE: &str = "https://1.1.1.1/dns-query";

pub(crate) const UNUSED: &str = "要求隐藏网站名（ech），这种线路还做不到，已跳过";
const BAD: &str = "隐藏网站名用的公钥（ech）读不懂";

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
        if !is_asked(val) {
            return Ok(None);
        }
        let opts = val.get("ech-opts");
        let get = |key| opts.and_then(|o| o.get(key)).and_then(Val::as_non_empty);
        match get("config") {
            Some(config) => Self::config(&config).ok_or(BAD).map(Some),
            None => Self::ask(get("query-server-name").as_deref().unwrap_or(sni)).map(Some),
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

/// 写了要隐藏。
pub(crate) fn is_asked(val: &Val) -> bool {
    val.get("ech-opts").and_then(|o| o.get("enable")).and_then(Val::as_bool) == Some(true)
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

/// 配置里的写法换成链接里的 `ech`。
pub(crate) fn to_link(line: &Raw) -> Option<String> {
    let opts = line.get("ech-opts")?.as_object()?;
    if get_bool(opts, "enable") != Some(true) {
        return None;
    }
    Some(match (get_non_empty(opts, &["config"]), get_non_empty(opts, &["query-server-name"])) {
        (Some(config), _) => config,
        (None, Some(name)) => format!("{name}+{ASK_WHERE}"),
        (None, None) => ASK_WHERE.into(),
    })
}
