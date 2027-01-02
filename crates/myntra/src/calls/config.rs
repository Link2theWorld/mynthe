//! 换配置、开、关、换网络、清域名缓存。

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use model::Secret;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};

use super::{AtFile, Place};
use crate::age;
use crate::host::Host;
use crate::patch::Patch;
use crate::rpc::{Answer, Bad, read};

#[derive(Deserialize)]
struct Apply {
    source: From,
}

#[derive(Deserialize)]
struct From {
    whole: Whole,
}

#[derive(Deserialize)]
struct Whole {
    path: Option<PathBuf>,
    document: Option<Box<RawValue>>,
    #[serde(default)]
    selection: BTreeMap<Box<str>, Box<str>>,
}

fn unread(why: std::io::Error) -> Bad {
    Bad::rejected(("config_unreadable", format!("配置读不出来：{why}")))
}

pub async fn call(host: &Arc<Host>, method: &str, params: Option<&RawValue>) -> Answer {
    let engine = host.desk.engine();
    match method {
        "config.validate" => {
            let place = read::<AtFile>(params)?.profile;
            let (issues, warnings) = match place.text().map_err(unread) {
                Ok(text) => host.check(text).await?,
                Err(Bad::Rejected(issues)) => (issues, Vec::new()),
                Err(other) => return Err(other),
            };
            Ok(json!({ "issues": issues, "warnings": warnings }))
        }
        "config.apply" => {
            let Whole { path, document, selection } = read::<Apply>(params)?.source.whole;
            let text = Place { path, document }.text().map_err(unread)?;
            let now = host.apply(text, selection).await?;
            Ok(json!({ "warnings": now.warnings, "digest": now.digest }))
        }
        "config.patch" => {
            let patch: Patch = read(params)?;
            if let Some(level) = &patch.log_level {
                host.set_level(level);
            }
            host.patch(patch).await?;
            let mut told = general(host)?;
            if let Some(told) = told.as_object_mut() {
                told.insert("type".into(), "general".into());
            }
            Ok(json!({ "seq": host.changed(told) }))
        }
        "config.general" => general(host),
        "config.decrypt" => {
            #[derive(Deserialize)]
            struct Sealed {
                profile: Place,
                #[serde(default)]
                key: Secret,
            }
            let Sealed { profile, key } = read(params)?;
            let text = profile
                .text()
                .map_err(|e| Bad::failed(("read_failed", format!("读不出来：{e}"))))?;
            // 口令要算一阵子。
            let open = move || match age::is_sealed(&text) {
                true => age::open(&text, key.reveal()),
                false => Ok(text),
            };
            let text = tokio::task::spawn_blocking(open).await;
            let text = text.map_err(|_| Bad::internal("解密时出了意外"))?;
            let text = text.map_err(Bad::failed)?;
            Ok(json!({ "text": String::from_utf8_lossy(&text) }))
        }
        "engine.start" => host.start().await.map(|()| Value::Null),
        "engine.stop" => host.stop().await.map(|()| Value::Null),
        "network.reset" => {
            engine.reset_network();
            Ok(Value::Null)
        }
        // 假地址的对应表不清：程序手里还拿着旧的假地址，清了它们就连不上了。
        "dns.clearCache" => {
            engine.clear_names();
            Ok(Value::Null)
        }
        _ => Err(Bad::Unsupported(method.into())),
    }
}

fn general(host: &Host) -> Answer {
    let level = host.desk.logs.level();
    let level = match level {
        None => "silent".into(),
        Some(tracing::Level::WARN) => "warning".into(),
        Some(level) => level.as_str().to_ascii_lowercase(),
    };
    let Some(now) = host.now() else {
        // 什么都没装上：谁来都拒绝，界面要知道这不是正常的样子。
        return match host.running() {
            true => Ok(json!({ "seq": host.seq(), "mixedPort": 0, "mode": "rule",
                "selections": {}, "fellBack": true })),
            false => Err(Bad::Conflict("initialized")),
        };
    };
    let look = &now.look;
    let picks = now.picks.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    Ok(json!({
        "seq": host.seq(), "port": 0, "socksPort": 0, "redirPort": 0, "tproxyPort": 0,
        "mixedPort": look.port, "allowLan": look.open, "bindAddress": look.bind,
        "lanNeedsLogin": look.needs_login,
        "mode": "rule", "logLevel": level, "ipv6": look.ipv6, "findProcessMode": "always",
        "tun": { "enable": look.tun.is_some(), "device": look.tun.as_deref().unwrap_or_default() },
        "selections": picks,
    }))
}
