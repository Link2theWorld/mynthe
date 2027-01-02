//! 名单：规则集、线路名单、规则。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use import::own::Source;
use import::share;
use model::SetKind;
use run::{FetchError, Question, SetView};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::value::RawValue;
use serde_json::{Value, json};

use super::{AtFile, Named};
use crate::faces::Rules;
use crate::flows::millis;
use crate::geo::Wanted;
use crate::host::Host;
use crate::prepare::read_file;
use crate::quota::Quota;
use crate::rpc::{Answer, Bad, done, read};

/// 下载一份名单最多等多久。
const PATIENCE: Duration = Duration::from_secs(60);
/// 一份名单最大多少。
const MOST: usize = 64 << 20;

/// 全部规则。
pub fn rules(host: &Host, id: u64) -> Vec<u8> {
    struct All<'a>(Option<&'a Rules>);
    impl Serialize for All<'_> {
        fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
            to.collect_seq(self.0.into_iter().flat_map(Rules::iter))
        }
    }
    #[derive(Serialize)]
    struct List<'a> {
        rules: All<'a>,
    }
    let now = host.now();
    done(id, &List { rules: All(now.as_ref().map(|n| &n.faces.rules)) })
}

pub async fn call(host: &Arc<Host>, method: &str, params: Option<&RawValue>) -> Answer {
    match method {
        "provider.list" => Ok(json!({ "providers": all(host) })),
        "provider.get" => {
            let Named { name } = read(params)?;
            let mut all = all(host);
            let at = all.iter().position(|p| p.get("name").and_then(Value::as_str) == Some(&name));
            at.map(|at| all.swap_remove(at)).ok_or_else(|| Bad::missing("provider", name))
        }
        "provider.update" => {
            update(host, &read::<Named>(params)?.name).await?;
            Ok(Value::Null)
        }
        "provider.sideLoad" => {
            #[derive(Deserialize)]
            struct Load {
                name: Box<str>,
                data: String,
            }
            let Load { name, data } = read(params)?;
            side_load(host, &name, data.as_bytes()).await.map(|()| Value::Null)
        }
        "ruleSet.compile" => {
            #[derive(Deserialize)]
            struct Compile {
                name: Box<str>,
                #[serde(default)]
                url: Box<str>,
            }
            let Compile { name, url } = read(params)?;
            compile(host, &name, &url).await
        }
        "ruleSet.dump" => {
            let place = read::<AtFile>(params)?.profile;
            let text = aside(move || {
                let data = place
                    .text()
                    .map_err(|e| Bad::failed(("read_failed", format!("读不出来：{e}"))))?;
                contents(&data)
            });
            Ok(json!({ "text": text.await?.1 }))
        }
        _ => Err(Bad::Unsupported(method.into())),
    }
}

/// 要算一阵子的放到一边去，不耽误正在传的数据。
async fn aside<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Bad> + Send + 'static,
) -> Result<T, Bad> {
    tokio::task::spawn_blocking(f).await.map_err(|_| Bad::internal("处理时出了意外"))?
}

fn all(host: &Host) -> Vec<Value> {
    let Some(now) = host.now() else { return Vec::new() };
    let sets = host.desk.engine().sets();
    let quotas = host.quotas();
    let lines = now.faces.sources.iter().map(|source| {
        let count = now.faces.lines().iter().filter(|l| l.source.as_ref() == Some(&source.name));
        let updated = std::fs::metadata(&source.path).and_then(|m| m.modified()).ok();
        let mut told = json!({
            "name": source.name, "type": "proxy", "path": source.path,
            "vehicleType": if source.url.is_some() { "HTTP" } else { "File" },
            "count": count.count(), "updatedAt": updated.map_or(0, millis),
            "testUrl": "", "expectedStatus": "",
        });
        let quota = source.url.as_ref().and_then(|url| quotas.get(&source.name, url));
        if let (Some(quota), Some(told)) = (quota, told.as_object_mut()) {
            told.insert("subscriptionInfo".into(), json!(quota));
        }
        told
    });
    sets.iter().map(set).chain(lines).collect()
}

fn set(set: &SetView) -> Value {
    let (behavior, format) = match set.kind {
        SetKind::Names => ("domain", "text"),
        SetKind::Addresses => ("ipcidr", "text"),
        SetKind::Mixed => ("classical", "text"),
    };
    let format = if set.path.extension().is_some_and(|e| e == "mrs") { "mrs" } else { format };
    json!({
        "name": set.name, "type": "rule", "behavior": behavior, "format": format,
        "vehicleType": if set.can_update { "HTTP" } else { "File" },
        "count": set.count, "path": set.path, "updatedAt": set.updated.map_or(0, millis),
    })
}

/// 说一声这份名单怎么样了。
pub fn tell(host: &Host, kind: &str, name: &str, phase: &str, error: Option<&Bad>) {
    let mut told = json!({ "type": "resourceUpdate", "kind": kind, "name": name, "phase": phase });
    if let (Some(error), Some(told)) = (error, told.as_object_mut()) {
        told.insert("error".into(), error.to_string().into());
        told.insert("code".into(), error.code().into());
    }
    host.tell(told);
}

/// 更新一份名单，更新完才回。
pub async fn update(host: &Arc<Host>, name: &str) -> Result<(), Bad> {
    let now = host.now().ok_or_else(|| Bad::missing("provider", name))?;
    let source = now.faces.sources.iter().find(|s| *s.name == *name);
    let kind = if source.is_some() { "proxyProvider" } else { "ruleProvider" };
    let before = host.desk.engine().sets().into_iter().find(|s| *s.name == *name);
    if source.is_none() && before.is_none() {
        return Err(Bad::missing("provider", name));
    }
    tell(host, kind, name, "updating", None);
    let done = match source {
        Some(source) => update_lines(host, source).await,
        None => update_set(host, name, before).await,
    };
    match &done {
        Ok(true) => tell(host, kind, name, "updated", None),
        Ok(false) => tell(host, kind, name, "unchanged", None),
        Err(e) => tell(host, kind, name, "failed", Some(e)),
    }
    done.map(drop)
}

async fn update_set(host: &Host, name: &str, before: Option<SetView>) -> Result<bool, Bad> {
    let Some(before) = before else { return Ok(false) };
    host.desk.engine().update_set(name).await.map_err(Bad::failed)?;
    let after = host.desk.engine().sets().into_iter().find(|s| *s.name == *name);
    Ok(after.is_none_or(|s| s.updated != before.updated))
}

/// 线路名单：下载、存好、整份配置重新读一遍换上。新的读不懂就留着旧的。
async fn update_lines(host: &Arc<Host>, source: &Source) -> Result<bool, Bad> {
    let Some(url) = &source.url else { return Ok(false) };
    let headers: Vec<_> = source.headers.iter().map(|(k, v)| (&**k, &**v)).collect();
    let web::Answer { headers, body, .. } =
        download(host, source.via.as_ref(), url, &headers).await?;
    let changed = replace_lines(host, &source.path, body.into()).await?;
    let told = headers.iter().find(|(name, _)| **name == *"subscription-userinfo");
    host.note_quota(&source.name, url, told.and_then(|(_, text)| Quota::read(text)));
    Ok(changed)
}

async fn replace_lines(host: &Arc<Host>, path: &Path, data: Vec<u8>) -> Result<bool, Bad> {
    let old = read_file(path).ok();
    if old.as_ref().is_some_and(|old| ***old == *data) {
        return Ok(false);
    }
    let data = aside(move || {
        let lines = share::lines_of(&data).map_err(Bad::rejected)?;
        if lines.is_empty() {
            return Err(Bad::rejected(import::ImportError::Empty));
        }
        Ok(data)
    });
    let home = host.home();
    keep(home.as_deref(), path, &data.await?)?;
    if let Err(e) = host.reload().await {
        if let Some(old) = old {
            keep(home.as_deref(), path, &old)?;
        }
        return Err(e);
    }
    Ok(true)
}

/// `home` 是工作文件夹，只许写进它里面。
fn keep(home: Option<&Path>, path: &Path, data: &[u8]) -> Result<(), Bad> {
    run::save(home, path, data).map_err(|e| Bad::failed(("save_failed", format!("存不下来：{e}"))))
}

async fn download(
    host: &Host,
    via: Option<&model::Aim>,
    url: &str,
    headers: &[(&str, &str)],
) -> Result<web::Answer, Bad> {
    let ask = Question {
        method: "GET",
        url,
        headers,
        body: bytes::Bytes::new(),
        most: MOST,
        clip: false,
        patience: PATIENCE,
        follow: true,
    };
    let told = host.desk.engine().ask(via, ask).await.map_err(Bad::failed)?;
    if told.answer.status != 200 {
        return Err(Bad::failed(FetchError::Status(told.answer.status)));
    }
    Ok(told.answer)
}

/// 用户自己选的文件，换掉名单现在的内容。
async fn side_load(host: &Arc<Host>, name: &str, data: &[u8]) -> Result<(), Bad> {
    let now = host.now().ok_or_else(|| Bad::missing("provider", name))?;
    if let Some(source) = now.faces.sources.iter().find(|s| *s.name == *name) {
        replace_lines(host, &source.path, data.to_vec()).await?;
        tell(host, "proxyProvider", name, "updated", None);
        return Ok(());
    }
    host.desk.engine().load_set(name, data).await.map_err(|e| match e {
        run::UpdateError::NoSet => Bad::missing("provider", name),
        other => Bad::rejected(other),
    })?;
    tell(host, "ruleProvider", name, "updated", None);
    Ok(())
}

/// 用户自己加的规则集：下载到固定的地方，看内容认出是哪一种，再写一份压紧的。
async fn compile(host: &Host, name: &str, url: &str) -> Answer {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
    if name.is_empty() || name.starts_with('.') || name.contains("..") || !name.chars().all(plain) {
        return Err(Bad::Params {
            path: "name".into(), text: "名字只能是字母、数字和点".into()
        });
    }
    let home = host.home().ok_or(Bad::Conflict("created"))?;
    let at: PathBuf = home.join("providers").join("rules").join(name);
    if !url.is_empty() {
        let data = download(host, None, url, &[]).await?.body;
        keep(Some(&home), &at, &data)?;
    }
    aside(move || {
        let data =
            read_file(&at).map_err(|e| Bad::failed(("read_failed", format!("读不出来：{e}"))))?;
        let (behavior, text) = contents(&data)?;
        let kind = match &*behavior {
            "domain" => SetKind::Names,
            "ipcidr" => SetKind::Addresses,
            _ => SetKind::Mixed,
        };
        if let Some(packed) = route::pack(&text, kind) {
            let mut mrs = at.into_os_string();
            mrs.push(".mrs");
            keep(Some(&home), Path::new(&mrs), &packed)?;
        }
        Ok(json!({ "behavior": behavior, "format": "text" }))
    })
    .await
}

/// 规则集里有什么：种类，和一行一条的文字。
fn contents(data: &[u8]) -> Result<(String, String), Bad> {
    if let Ok((kind, text)) = route::unpack(data) {
        let kind = if kind == SetKind::Names { "domain" } else { "ipcidr" };
        return Ok((kind.into(), text));
    }
    share::dump_set(data, "").map_err(Bad::rejected)
}

/// 把缺的地区数据下载来，整份配置重新读一遍。
async fn fetch_geo(host: &Arc<Host>, wanted: &[Wanted]) -> Result<(), Bad> {
    if wanted.is_empty() {
        return Ok(());
    }
    for Wanted { kind, path, url } in wanted {
        let data = download(host, None, url, &[]).await?.body;
        let (kind, path, home) = (*kind, path.clone(), host.home());
        aside(move || match kind.fits(&data) {
            true => keep(home.as_deref(), &path, &data),
            false => Err(Bad::rejected(("content_invalid", "下载来的不是地区数据"))),
        })
        .await?;
    }
    host.reload().await.map(drop)
}

/// 按时更新线路名单。规则集由引擎自己更新。
pub async fn keep_fresh(host: Arc<Host>) {
    /// 多久看一遍有没有到时间的。
    const LOOK: Duration = Duration::from_secs(30);
    let mut look = tokio::time::interval(LOOK);
    // 手机睡了一觉，错过的不补。
    look.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let (mut state, mut seen) = (host.watch_state(), 0);
    loop {
        let rest = async {
            host.desk.engine().lull(&mut seen).await;
            look.tick().await;
        };
        tokio::select! {
            () = rest => {}
            changed = state.changed() => if changed.is_err() { return },
        }
        if !host.running() {
            continue;
        }
        let Some(now) = host.now() else { continue };
        if let Err(e) = fetch_geo(&host, &now.wanted).await {
            tracing::warn!("地区数据没下载成：{e}");
        }
        let old = |s: &&Source| {
            let wrote = std::fs::metadata(&s.path).and_then(|m| m.modified()).ok();
            let age = wrote.and_then(|at| SystemTime::now().duration_since(at).ok());
            // 一份都没有就马上去拿；有的到时间再拿。
            s.url.is_some() && age.is_none_or(|age| s.every_s > 0 && age.as_secs() >= s.every_s)
        };
        for source in now.faces.sources.iter().filter(old) {
            if let Err(e) = update(&host, &source.name).await {
                tracing::warn!("线路名单没更新成：{e}");
            }
        }
    }
}
