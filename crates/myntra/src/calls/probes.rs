//! 检测出口、流量账、断开连接。

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::{BoxFuture, FutureExt, join_all};
use model::Aim;
use run::{FetchError, Question, Told};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};

use crate::calls::lines::delay;
use crate::flows::now_ms;
use crate::host::Host;
use crate::rpc::{Answer, Bad, read, show};
use crate::services::{self, Ask, Get, GetError, Reply};

/// 网站的回答最多看这么多。
const MOST: usize = services::MAX_BODY_BYTES;

pub async fn call(host: &Arc<Host>, method: &str, params: Option<&RawValue>) -> Answer {
    match method {
        "probe.outboundIp" => outer(host, read(params)?).await,
        "probe.services" => sites(host, read(params)?).await,
        "connection.close" => {
            #[derive(Deserialize)]
            #[serde(default)]
            #[derive(Default)]
            struct Close {
                ids: Vec<u64>,
                all: bool,
            }
            let Close { ids, all } = read(params)?;
            let engine = host.desk.engine();
            if all {
                engine.flows().iter().for_each(|f| f.close());
            } else {
                ids.iter().for_each(|id| _ = engine.close_flow(*id));
            }
            Ok(Value::Null)
        }
        "traffic.reset" => {
            host.reset_traffic();
            Ok(Value::Null)
        }
        "usage.take" => show(host.take_usage()),
        "usage.ack" => {
            #[derive(Deserialize)]
            struct Ack {
                id: u64,
            }
            host.ledger.confirm(read::<Ack>(params)?.id);
            Ok(Value::Null)
        }
        "usage.stop" => {
            host.stop_usage();
            Ok(Value::Null)
        }
        _ => Err(Bad::Unsupported(method.into())),
    }
}

/// 从哪里出去。
enum Via {
    /// 按规则走。
    Rules,
    One(Aim),
    /// 界面说的线路没有。
    Gone,
}

fn via(host: &Host, name: &str) -> Via {
    if name.is_empty() {
        return Via::Rules;
    }
    host.now().and_then(|n| n.faces.aim(name).cloned()).map_or(Via::Gone, Via::One)
}

/// 出口在前，界面上的名字。
pub fn chain(host: &Host, chain: &[Aim]) -> Vec<String> {
    let now = host.now();
    let name = |aim: &Aim| now.as_ref().map_or_else(String::new, |n| n.faces.name(aim).to_owned());
    chain.iter().rev().map(name).collect()
}

async fn ask(host: &Host, via: &Via, ask: Ask<'_>, patience: Duration) -> Result<Told, FetchError> {
    let via = match via {
        Via::Rules => None,
        Via::One(aim) => Some(aim),
        Via::Gone => return Err(model::Why::PickGone.into()),
    };
    let Ask { method, url, headers, body } = ask;
    let ask =
        Question { method, url, headers, body, most: MOST, clip: true, patience, follow: false };
    host.desk.engine().ask(via, ask).await
}

#[derive(Deserialize)]
struct Outer {
    #[serde(default)]
    proxy: Box<str>,
    urls: Vec<Box<str>>,
    #[serde(default = "patience")]
    timeout: u64,
}

/// 界面没说最多等多久时，等这么多毫秒。
fn patience() -> u64 {
    10_000
}

/// 依次问几个网址，用第一个成功的。都不成功不算出错，写在回答里。
async fn outer(host: &Host, Outer { proxy, urls, timeout }: Outer) -> Answer {
    let ways = *host.desk.engine().ways().borrow();
    let via = via(host, &proxy);
    let patience = Duration::from_millis(timeout);
    let mut why = FetchError::Status(0);
    for url in &urls {
        let one = Ask { method: "GET", url, headers: &[], body: Bytes::new() };
        match ask(host, &via, one, patience).await {
            Ok(told) if (200..300).contains(&told.answer.status) => {
                return Ok(json!({
                    "url": url, "body": String::from_utf8_lossy(&told.answer.body),
                    "delay": delay(told.took), "chains": chain(host, &told.chain),
                    "epoch": ways.epoch, "version": ways.version,
                }));
            }
            Ok(told) => why = FetchError::Status(told.answer.status),
            Err(e) => why = e,
        }
    }
    Ok(json!({
        "url": "", "body": "", "delay": 0, "chains": [],
        "error": if matches!(why, FetchError::Timeout) { "timeout" } else { "failed" },
        "code": if urls.is_empty() { "url_invalid" } else { why.code() },
        "epoch": ways.epoch, "version": ways.version,
    }))
}

/// 给检测用的一扇门：只管从选好的路出去，顺便记下最后走了哪条路。
struct Door<'a> {
    host: &'a Host,
    via: Via,
    patience: Duration,
    chain: std::sync::Mutex<Vec<Aim>>,
}

impl Get for Door<'_> {
    fn get<'a>(&'a self, one: Ask<'a>) -> BoxFuture<'a, Result<Reply, GetError>> {
        async move {
            let told = ask(self.host, &self.via, one, self.patience).await.map_err(|e| {
                tracing::debug!("检测网站没有问成：{e}");
                match e {
                    FetchError::Timeout => GetError::Timeout,
                    _ => GetError::Failed,
                }
            })?;
            *self.chain.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = told.chain;
            let web::Answer { status, headers, body, .. } = told.answer;
            Ok(Reply { status, headers, body, took: Some(told.took) })
        }
        .boxed()
    }
}

#[derive(Deserialize)]
struct Sites {
    #[serde(default)]
    proxy: Box<str>,
    #[serde(default)]
    names: Vec<Box<str>>,
    #[serde(default = "patience")]
    timeout: u64,
}

async fn sites(host: &Host, Sites { proxy, names, timeout }: Sites) -> Answer {
    let ways = *host.desk.engine().ways().borrow();
    let patience = Duration::from_millis(timeout);
    let names: Vec<&str> = match names.is_empty() {
        true => services::NAMES.to_vec(),
        false => names.iter().map(|n| &**n).collect(),
    };
    let one = async |name: &str| {
        let door = Door { host, via: via(host, &proxy), patience, chain: Default::default() };
        let found = services::check(name, &door, patience).await?;
        let mut told: Map<String, Value> = match serde_json::to_value(&found).ok()? {
            Value::Object(told) => told,
            _ => return None,
        };
        let went = door.chain.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !went.is_empty() {
            told.insert("chains".into(), chain(host, &went).into());
        }
        told.insert("checkedAt".into(), now_ms().into());
        told.insert("epoch".into(), ways.epoch.into());
        told.insert("version".into(), ways.version.into());
        Some(told)
    };
    let items = join_all(names.into_iter().map(one)).await;
    Ok(json!({ "items": items.into_iter().flatten().collect::<Vec<_>>() }))
}
