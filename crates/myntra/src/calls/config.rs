//! 换配置、开、关、换网络、清域名缓存。

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};

use super::AtFile;
use crate::host::Host;
use crate::patch::Patch;
use crate::prepare::{check, read_file};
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
    path: PathBuf,
    #[serde(default)]
    selection: BTreeMap<Box<str>, Box<str>>,
}

pub async fn call(host: &Arc<Host>, method: &str, params: Option<&RawValue>) -> Answer {
    let engine = host.desk.engine();
    match method {
        "config.validate" => {
            let at = read::<AtFile>(params)?.profile.path;
            let home = host.home().ok_or(Bad::Conflict("created"))?;
            let fits = host.desk.fits();
            let issues = tokio::task::spawn_blocking(move || check(home, &at, fits)).await;
            let issues = issues.map_err(|_| Bad::failed("读配置时出了意外"))?;
            let issues: Vec<_> = issues.iter().map(|text| json!({ "message": text })).collect();
            Ok(json!({ "issues": issues }))
        }
        "config.apply" => {
            let Whole { path, selection } = read::<Apply>(params)?.source.whole;
            let now = host.apply(path, selection).await?;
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
            let at = read::<AtFile>(params)?.profile.path;
            let text = read_file(&at).map_err(|e| Bad::failed(format!("读不出来：{e}")))?;
            Ok(json!({ "text": String::from_utf8_lossy(&text) }))
        }
        "engine.start" => host.start().await.map(|()| Value::Null),
        "engine.stop" => host.stop().await.map(|()| Value::Null),
        "network.update" => {
            engine.network_changed();
            Ok(Value::Null)
        }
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
        "mode": "rule", "logLevel": level, "ipv6": look.ipv6, "findProcessMode": "always",
        "tun": { "enable": look.tun.is_some(), "device": look.tun.as_deref().unwrap_or_default() },
        "selections": picks,
    }))
}
