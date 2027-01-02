//! 每一种请求怎么办。格式由 Myntra 定。

mod config;
mod convert;
pub mod lines;
pub mod lists;
mod probes;

use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};

use crate::host::{Host, Stage};
use crate::prepare::{Text, read_file};
use crate::rpc::{Answer, Bad, read, show};
use crate::{feed, phone, wire};

/// 说的是哪一版格式。
const PROTOCOL: u32 = 1;
/// 都认得哪些请求，打招呼时报给界面。
const METHODS: &[&str] = &[
    "core.hello",
    "core.init",
    "core.capabilities",
    "core.stats",
    "core.releaseMemory",
    "core.lastWarnings",
    "config.validate",
    "config.apply",
    "config.patch",
    "config.general",
    "config.decrypt",
    "engine.start",
    "engine.stop",
    "engine.state",
    "proxy.groups",
    "proxy.states",
    "proxy.select",
    "proxy.definition",
    "proxy.watch",
    "delay.test",
    "provider.list",
    "provider.get",
    "provider.update",
    "provider.sideLoad",
    "rule.list",
    "ruleSet.dump",
    "ruleSet.compile",
    "connection.watch",
    "connection.close",
    "traffic.watch",
    "traffic.reset",
    "usage.take",
    "usage.ack",
    "usage.stop",
    "network.update",
    "card.attach",
    "card.detach",
    "traffic.now",
    "network.reset",
    "dns.clearCache",
    "dns.watch",
    "log.watch",
    "route.watch",
    "events.watch",
    "probe.outboundIp",
    "probe.services",
    "convert.decodeLinks",
    "convert.encodeLinks",
    "convert.subscription",
    "validate.proxies",
    "validate.filters",
    "profile.inspect",
    "profile.preview",
    "profile.clearEffect",
];

/// 要按先后一件一件办的，也不许中途取消：换到一半停下来就不知道是什么样了。
pub fn in_turn(method: &str) -> bool {
    matches!(
        method,
        "core.init"
            | "config.apply"
            | "config.patch"
            | "engine.start"
            | "engine.stop"
            | "proxy.select"
            | "card.attach"
            | "card.detach"
    )
}

/// 指着一份配置的参数：`{"profile":{"path":"…"}}`，或者 `{"profile":{"document":{…}}}`。
#[derive(Deserialize)]
struct AtFile {
    profile: Place,
}

/// 一份配置在哪里：写着文件路径，或者内容就在这里。
#[derive(Deserialize)]
struct Place {
    path: Option<PathBuf>,
    /// 整份配置，写成 JSON；写成一段文字的，照文件的内容读。
    document: Option<Box<RawValue>>,
}

impl Place {
    fn text(self) -> io::Result<Text> {
        match (self.path, self.document) {
            (Some(path), None) => read_file(&path),
            (None, Some(document)) => {
                let raw = document.get();
                let text = raw.starts_with('"').then(|| serde_json::from_str::<String>(raw));
                let text = text.transpose()?.map(String::into_bytes);
                Ok(text.unwrap_or_else(|| raw.as_bytes().to_vec()).into())
            }
            _ => Err(io::Error::other("path 和 document 要写一个，也只能写一个")),
        }
    }
}

/// 只有一个名字的参数。
#[derive(Deserialize)]
struct Named {
    name: Box<str>,
}

/// 办一件事。
pub async fn call(host: &Arc<Host>, method: &str, params: Option<&RawValue>) -> Answer {
    match method {
        "core.hello" => hello(host, params),
        "core.capabilities" => Ok(able()),
        "core.init" => {
            #[derive(Deserialize)]
            struct Init {
                home: PathBuf,
            }
            host.init(read::<Init>(params)?.home);
            Ok(Value::Null)
        }
        "core.stats" => Ok(json!({ "rss": run::memory() })),
        "core.releaseMemory" => {
            control::tidy_soon();
            Ok(Value::Null)
        }
        "card.attach" | "card.detach" | "network.update" | "traffic.now" => {
            phone::call(host, method, params).await
        }
        #[cfg(feature = "drill")]
        "drill.crash" => std::process::abort(),
        #[cfg(feature = "drill")]
        "drill.fail" => {
            host.drill_failure();
            Ok(Value::Null)
        }
        "profile.clearEffect" => Ok(Value::Null),
        "core.lastWarnings" => {
            Ok(json!({ "warnings": host.now().map(|n| n.warnings.clone()).unwrap_or_default() }))
        }
        _ => match method.split_once('.').map(|(group, _)| group) {
            Some("config" | "engine" | "network" | "dns") => {
                config::call(host, method, params).await
            }
            Some("proxy" | "delay") => lines::call(host, method, params).await,
            Some("provider" | "rule" | "ruleSet") => lists::call(host, method, params).await,
            Some("probe" | "usage" | "connection" | "traffic") => {
                probes::call(host, method, params).await
            }
            Some("convert" | "validate" | "profile") => convert::call(method, params).await,
            _ => Err(Bad::Unsupported(method.into())),
        },
    }
}

fn hello(host: &Host, params: Option<&RawValue>) -> Answer {
    #[derive(Deserialize)]
    struct Range {
        min: u32,
        max: u32,
    }
    #[derive(Deserialize)]
    struct Hello {
        protocol: Range,
    }
    let Hello { protocol } = read(params)?;
    if !(protocol.min..=protocol.max).contains(&PROTOCOL) {
        return Err(Bad::failed((
            "protocol_mismatch",
            format!("这个核心说的是第 {PROTOCOL} 版，界面不会"),
        )));
    }
    let version = env!("CARGO_PKG_VERSION");
    Ok(json!({
        "protocol": PROTOCOL,
        "server": { "implementation": "mynthe", "version": version, "build": version },
        "platform": { "os": std::env::consts::OS, "privileged": run::is_admin(), "capabilities": [] },
        "limits": { "maxMessage": wire::MOST_IN, "maxBatchBytes": feed::BATCH },
        "methods": METHODS,
        "features": features(),
        "engine": { "state": show(host.state().state)? },
    }))
}

fn features() -> Value {
    json!({ "mitm": false, "ech": true, "systemStack": false })
}

/// 会什么。界面据此决定显示哪些选项，所以只写真会的。
fn able() -> Value {
    json!({
        "implementation": "mynthe",
        "version": env!("CARGO_PKG_VERSION"),
        "proxyTypes": ["direct", "reject", "ss", "vmess", "vless", "trojan", "hysteria2", "naive",
            "wireguard", "2simple", "http", "socks5"],
        "transports": ["ws", "grpc", "h2", "http", "xhttp", "httpupgrade"],
        "ruleTypes": ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX",
            "DOMAIN-WILDCARD", "GEOSITE", "GEOIP", "SRC-GEOIP", "IP-CIDR", "IP-CIDR6",
            "SRC-IP-CIDR", "IP-SUFFIX", "SRC-IP-SUFFIX", "IP-ASN", "SRC-IP-ASN", "SRC-PORT",
            "DST-PORT", "IN-PORT", "IN-TYPE", "IN-USER", "IN-NAME", "PROCESS-NAME",
            "PROCESS-PATH", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX", "PROCESS-NAME-WILDCARD",
            "PROCESS-PATH-WILDCARD", "NETWORK", "AND", "OR", "NOT", "RULE-SET", "SUB-RULE", "MATCH"],
        "ssPlugins": ["obfs", "v2ray-plugin"],
        "congestionControllers": ["bbr"],
        "features": features(),
    })
}

/// 还没打招呼、没说工作文件夹在哪，别的都不许做。
pub fn allowed(stage: Stage, greeted: bool, method: &str) -> Result<(), Bad> {
    match method {
        "core.hello" | "core.capabilities" => Ok(()),
        _ if !greeted => Err(Bad::Conflict("created")),
        // 现在是什么网络，早点知道才好：交配置时就用得上。
        "core.init" | "network.update" => Ok(()),
        _ if stage == Stage::Created => Err(Bad::Conflict("created")),
        _ => Ok(()),
    }
}
