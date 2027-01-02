//! 线路和线路组：列出来、选、测。

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use model::{Aim, How, Probe};
use run::{GroupView, Sample};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};

use super::Named;
use crate::faces::{DIRECT, Faces, REFUSE, shown_kind};
use crate::flows::millis;
use crate::host::Host;
use crate::rpc::{Answer, Bad, read};

/// 不通时的延迟。
pub const DOWN: i64 = -1;
/// 一条线路最多给几次测速记录。
const HISTORY: usize = 10;

pub async fn call(host: &Arc<Host>, method: &str, params: Option<&RawValue>) -> Answer {
    match method {
        "proxy.groups" => Ok(groups(host)),
        "proxy.states" => Ok(states(host)),
        "proxy.select" => {
            #[derive(Deserialize)]
            struct Select {
                group: Box<str>,
                proxy: Box<str>,
            }
            let Select { group, proxy } = read(params)?;
            let (changed, seq) = host.pick(&group, &proxy).await?;
            Ok(json!({ "changed": changed, "seq": seq }))
        }
        "proxy.definition" => {
            let Named { name } = read(params)?;
            let now = host.now();
            let line = now.as_ref().and_then(|n| n.faces.lines().iter().find(|l| l.name == name));
            let line = line.ok_or_else(|| Bad::missing("proxy", &*name))?;
            Ok(json!({ "proxy": line.raw }))
        }
        "delay.test" => test(host, read(params)?).await,
        _ => Err(Bad::Unsupported(method.into())),
    }
}

#[derive(Deserialize)]
struct Test {
    proxy: Box<str>,
    #[serde(default)]
    url: Box<str>,
    #[serde(default)]
    timeout: u32,
}

async fn test(host: &Host, Test { proxy, url, timeout }: Test) -> Answer {
    // 没给的用平常测速的那个。
    let usual = Probe::default();
    let url = if url.is_empty() { usual.url } else { url };
    let timeout = if timeout == 0 { usual.timeout_ms } else { timeout };
    let now = host.now();
    let aim = now.as_ref().and_then(|n| n.faces.aim(&proxy));
    let probe = Probe { url: url.clone(), timeout_ms: timeout, ..Probe::default() };
    let took = match aim {
        Some(aim) => host.desk.engine().measure(aim, &probe).await,
        None => None,
    };
    let value = took.map_or(DOWN, delay);
    host.tell(json!({ "type": "delay", "name": proxy, "url": url, "value": value }));
    Ok(json!({ "name": proxy, "url": url, "value": value }))
}

/// 毫秒。不到一毫秒也写成 1，免得界面当成没有。
pub fn delay(took: Duration) -> i64 {
    i64::try_from(took.as_millis()).unwrap_or(i64::MAX).max(1)
}

fn shown_how(how: How) -> &'static str {
    match how {
        How::Pick => "Selector",
        How::Fastest { .. } => "URLTest",
        How::First => "Fallback",
        How::Spread(_) => "LoadBalance",
    }
}

/// 组里的一个成员在这个组里叫什么。直连可能有好几个名字，要说这个组里写的那个。
fn member_name<'a>(faces: &'a Faces, view: &GroupView, aim: &'a Aim) -> &'a str {
    let members = faces.group(&view.name).map_or(&[][..], |f| &f.members);
    if members.iter().any(|m| **m == *faces.name(aim)) {
        return faces.name(aim);
    }
    let named = members.iter().find(|m| faces.aim(m) == Some(aim));
    named.map_or_else(|| faces.name(aim), |m| m)
}

fn group(faces: &Faces, view: &GroupView) -> Value {
    let face = faces.group(&view.name);
    let now = match &view.now {
        Some(aim) => member_name(faces, view, aim),
        // 手选的没选、选中的没了，实际就是拒绝。自动的还没测出来就空着。
        None if view.how == How::Pick => REFUSE,
        None => "",
    };
    let all: Vec<_> = match face {
        Some(face) if !face.members.is_empty() => face.members.iter().map(|m| &**m).collect(),
        // 空的组谁来都拒绝。
        Some(_) => vec![REFUSE],
        None => view.members.iter().map(|m| faces.name(&m.name)).collect(),
    };
    let mut told = json!({
        "name": face.map_or(&*view.name, |f| &f.name),
        "type": shown_how(view.how),
        "now": now,
        "all": all,
        "testUrl": face.map_or("", |f| &f.test_url),
        "hidden": face.is_some_and(|f| f.hidden),
        "icon": face.map_or("", |f| &f.icon),
        "emptyFallback": face.map_or("", |f| &f.empty_fallback),
    });
    if view.how != How::Pick
        && let Some(told) = told.as_object_mut()
    {
        let status = face.map(|f| &*f.expected_status).filter(|s| !s.is_empty());
        told.insert("expectedStatus".into(), status.unwrap_or("*").into());
        let fixed = view.pinned.as_ref().map_or("", |aim| member_name(faces, view, aim));
        told.insert("fixed".into(), fixed.into());
    }
    told
}

/// 所有组和线路，也是 `proxy.watch` 一开始给的样子。
pub fn groups(host: &Host) -> Value {
    let Some(now) = host.now() else { return json!({ "order": [], "groups": [], "nodes": [] }) };
    let faces = &now.faces;
    let groups: Vec<_> = host.desk.engine().groups().iter().map(|g| group(faces, g)).collect();
    let order = groups.iter().filter_map(|g| g.get("name").cloned());
    let order: Vec<_> = [Value::from("GLOBAL")].into_iter().chain(order).collect();
    let fixed = [(DIRECT, "Direct"), (REFUSE, "Reject")];
    let fixed = fixed.map(|(name, kind)| json!({ "name": name, "type": kind }));
    let line = |l: &crate::faces::Line| {
        let kind = l.raw.get("type").and_then(Value::as_str).unwrap_or_default();
        let mut told = json!({ "name": l.name, "type": shown_kind(kind) });
        if let (Some(source), Some(told)) = (&l.source, told.as_object_mut()) {
            told.insert("provider".into(), (**source).into());
        }
        told
    };
    let nodes: Vec<_> = fixed.into_iter().chain(faces.lines().iter().map(line)).collect();
    // 有的界面要有这个组。我们从不用它，选它也没有用，所以藏着。
    let all: Vec<_> = order.iter().skip(1).cloned().collect();
    let global = json!({ "name": "GLOBAL", "type": "Selector", "now": REFUSE, "all": all,
        "testUrl": "", "hidden": true, "icon": "", "emptyFallback": "REJECT" });
    let groups: Vec<_> = groups.into_iter().chain([global]).collect();
    json!({ "order": order, "groups": groups, "nodes": nodes })
}

fn history(samples: &[Sample]) -> Vec<Value> {
    let skip = samples.len().saturating_sub(HISTORY);
    let one = |s: &Sample| json!({ "time": millis(s.when), "delay": s.delay.map_or(0, delay) });
    samples.iter().skip(skip).map(one).collect()
}

/// 最后一次测的通不通。没测过的当成通的。
fn alive(samples: &[Sample]) -> bool {
    samples.last().is_none_or(|s| s.delay.is_some())
}

fn states(host: &Host) -> Value {
    let Some(now) = host.now() else { return json!({ "proxies": [] }) };
    let (faces, engine) = (&now.faces, host.desk.engine());
    let groups = engine.groups();
    // 每个组各用各的网址测，记录也分开给。
    let mut extra: HashMap<&Aim, Vec<Value>> = HashMap::new();
    for view in &groups {
        let url = faces.group(&view.name).map_or("", |f| &*f.test_url);
        for member in view.members.iter().filter(|m| !url.is_empty() && !m.history.is_empty()) {
            let told = extra.entry(&member.name).or_default();
            if told.iter().all(|t| t.get("url").and_then(Value::as_str) != Some(url)) {
                told.push(json!({ "url": url, "alive": alive(&member.history),
                    "history": history(&member.history) }));
            }
        }
    }
    let plain = |name: &str| json!({ "name": name, "udp": true, "alive": true, "history": [], "extra": [] });
    let lines = engine.lines();
    let line = |l: &run::LineView| {
        let aim = Aim::Line(l.name.clone());
        json!({ "name": faces.name(&aim), "udp": l.udp, "alive": alive(&l.history),
            "history": history(&l.history), "extra": extra.get(&aim).cloned().unwrap_or_default() })
    };
    let direct = faces.lines().iter().filter(|l| faces.aim(&l.name) == Some(&Aim::Direct));
    let all: Vec<_> = [DIRECT, REFUSE]
        .into_iter()
        .chain(direct.map(|l| &*l.name))
        .map(plain)
        .chain(lines.iter().map(line))
        .chain(groups.iter().map(|g| plain(faces.group(&g.name).map_or(&g.name, |f| &f.name))))
        .collect();
    json!({ "proxies": all })
}
