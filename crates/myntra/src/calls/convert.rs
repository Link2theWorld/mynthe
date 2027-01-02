//! 检查和换算：不碰正在跑的东西。

use import::share;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};

use super::AtFile;
use crate::rpc::{Answer, Bad, read};

pub async fn call(method: &str, params: Option<&RawValue>) -> Answer {
    // 一份大订阅要算几百毫秒，放到一边去，不耽误正在传的数据。
    let (method, params) = (method.to_owned(), params.map(ToOwned::to_owned));
    tokio::task::spawn_blocking(move || work(&method, params.as_deref()))
        .await
        .map_err(|_| Bad::internal("换算时出了意外"))?
}

fn work(method: &str, params: Option<&RawValue>) -> Answer {
    match method {
        "convert.decodeLinks" => {
            #[derive(Deserialize)]
            struct Lines {
                lines: Vec<String>,
            }
            let results = read::<Lines>(params)?.lines;
            let results: Vec<_> = results.iter().map(|line| share::decode_link(line)).collect();
            Ok(json!({ "results": results }))
        }
        "convert.encodeLinks" => {
            let Proxies { proxies } = read(params)?;
            let links: Vec<_> = proxies.iter().filter_map(share::encode_link).collect();
            Ok(json!({ "links": links }))
        }
        "convert.subscription" => {
            let text = file(params)?;
            Ok(json!({ "proxies": share::lines_of(&text).map_err(Bad::rejected)? }))
        }
        "validate.proxies" => {
            let Proxies { proxies } = read(params)?;
            Ok(issues(proxies.iter().map(share::check_line)))
        }
        "validate.filters" => {
            #[derive(Deserialize)]
            struct Filters {
                filters: Vec<String>,
            }
            let Filters { filters } = read(params)?;
            Ok(issues(filters.iter().map(|f| share::check_filter(f))))
        }
        "profile.inspect" => {
            let told = share::outline(&file(params)?).map_err(Bad::rejected)?;
            Ok(json!({
                "config": told.settings, "proxies": told.lines.len(),
                "proxyGroups": told.groups.len(), "rules": told.rules,
                "matchRules": told.match_rules, "digest": told.digest,
            }))
        }
        "profile.preview" => preview(params),
        _ => Err(Bad::Unsupported(method.into())),
    }
}

#[derive(Deserialize)]
struct Proxies {
    proxies: Vec<share::Raw>,
}

fn file(params: Option<&RawValue>) -> Result<crate::prepare::Text, Bad> {
    let place = read::<AtFile>(params)?.profile;
    place.text().map_err(|e| Bad::failed(("read_failed", format!("读不出来：{e}"))))
}

fn issues(found: impl Iterator<Item = Option<String>>) -> Value {
    let found = found.enumerate();
    let found = found.filter_map(|(at, why)| {
        let why = why?;
        Some(json!({ "index": at, "code": import::reason(&why), "message": why }))
    });
    json!({ "issues": found.collect::<Vec<_>>() })
}

#[derive(Deserialize)]
struct Preview {
    compose: Compose,
    #[serde(default)]
    document: bool,
}

#[derive(Deserialize)]
struct Compose {
    source: super::Place,
}

fn preview(params: Option<&RawValue>) -> Answer {
    let Preview { compose, document } = read(params)?;
    let text = compose
        .source
        .text()
        .map_err(|e| Bad::failed(("read_failed", format!("读不出来：{e}"))))?;
    let told = share::outline(&text).map_err(Bad::rejected)?;
    let named = |list: &[(String, String)]| -> Vec<Value> {
        list.iter().map(|(name, kind)| json!({ "name": name, "type": kind })).collect()
    };
    let mut answer = json!({
        "proxies": named(&told.lines), "proxyGroups": named(&told.groups),
        "rules": told.rules, "matchRules": told.match_rules, "digest": told.digest,
    });
    if let (true, Some(answer)) = (document, answer.as_object_mut()) {
        answer.insert("document".into(), String::from_utf8_lossy(&text).into());
    }
    Ok(answer)
}
