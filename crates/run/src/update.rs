//! 更新规则集：照计划写的网址、写明的路去取，读得懂才换上。

use std::collections::HashMap;
use std::io::{self, Read as _, Write as _};
use std::path::Path;
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use line::Stream;
use model::{Aim, Dest, SetSpec, To, Transport, Update, Way, Why};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};
use web::{Answer, Ask, Session, Url, WebError};

use crate::decide::{Said, Seen};
use crate::hub::{Hub, TRIES, Trouble};
use crate::probe::lull;
use crate::setup::Setup;

/// 隔多久看一次有没有到时间的。换了计划会马上看。
const TICK: Duration = Duration::from_secs(30);
/// 取不到时先隔这么久再试，之后每次加倍，最多隔一小时。
const RETRY: Duration = Duration::from_secs(30);
const MAX_RETRY: Duration = Duration::from_secs(3600);
const PATIENCE: Duration = Duration::from_secs(120);
/// 最大的公开规则集有几十 MB。
const MOST: usize = 64 << 20;
const REDIRECTS: usize = 5;
/// 同时取几份。
const AT_ONCE: usize = 4;

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error(transparent)]
    Way(#[from] Trouble),
    #[error(transparent)]
    Web(#[from] WebError),
    #[error("对方回了 {0}")]
    Status(u16),
    #[error("跳转太多次")]
    Redirects,
    #[error("太久没有取完")]
    Timeout,
    #[error("内容读不懂：{0}")]
    Content(#[from] route::RouteError),
    #[error("存不下来：{0}")]
    Save(#[from] std::io::Error),
    #[error("读不了本机的文件：{0}")]
    Read(#[source] std::io::Error),
}

/// 替界面问一个网址的参数。
pub struct Question<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub body: Bytes,
    pub most: usize,
    /// 太长了不算错，给前面一段。
    pub clip: bool,
    pub patience: Duration,
    /// 对方说搬到别处了，跟着去。不跟的话什么状态码都照回。
    pub follow: bool,
}

/// 问网址的结果：原样回应、实际走过的路、以及从发出到收到回应头用了多久。
pub struct Told {
    pub answer: Answer,
    pub chain: Vec<Aim>,
    pub took: Duration,
}

impl Hub {
    /// 替界面问一个网址：`via` 为空按规则走，不跟着跳转走，什么状态码都原样返回。
    pub(crate) async fn ask(
        self: &Arc<Self>,
        setup: &Arc<Setup>,
        via: Option<To>,
        ask: Question<'_>,
    ) -> Result<Told, FetchError> {
        let patience = ask.patience;
        let work = async {
            let mut url = Url::parse(ask.url)?;
            let first = url.dest.clone();
            for _ in 0..REDIRECTS {
                // 带的头里可能有口令，只给原来那家。
                let headers = if url.dest == first { ask.headers } else { &[] };
                let told = self.ask_once(setup, via, &url, headers, &ask).await?;
                let to = if ask.follow { next(&url, &told.answer)? } else { None };
                match to {
                    Some(to) => url = to,
                    None => return Ok(told),
                }
            }
            Err(FetchError::Redirects)
        };
        timeout(patience, work).await.unwrap_or(Err(FetchError::Timeout))
    }

    async fn ask_once(
        self: &Arc<Self>,
        setup: &Arc<Setup>,
        via: Option<To>,
        url: &Url,
        headers: &[(&str, &str)],
        ask: &Question<'_>,
    ) -> Result<Told, FetchError> {
        let mut seen = Seen::ours(Transport::Tcp, &url.dest);
        let said = match via {
            Some(to) => Said::from(to),
            None => self.consult_ours(setup, &mut seen).await?,
        };
        let (way, stream) = self.open_for_ask(setup, said, &seen, &url.dest).await?;
        let chain = setup.chain(said.to, way);
        let session = Session::open(stream, &self.tools.hello, url).await?;
        let (body, most, clip) = (ask.body.clone(), ask.most, ask.clip);
        let req = Ask { method: ask.method, url, headers, body, most, clip };
        let answer = session.send(&req).await?;
        Ok(Told { took: answer.waited, answer, chain })
    }

    async fn open_for_ask(
        self: &Arc<Self>,
        setup: &Arc<Setup>,
        said: Said,
        seen: &Seen,
        dest: &Dest,
    ) -> Result<(Way, Stream), Trouble> {
        for left in (0..TRIES).rev() {
            let (way, auto) = self.settle(setup, said, seen).await;
            match self.raw(setup, way, dest).await {
                Ok(stream) => return Ok((way, stream)),
                Err(Trouble::Line(e)) if auto && e.blames_line() => {
                    self.blame(setup, said.to, way);
                    if left == 0 {
                        return Err(e.into());
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(Trouble::Refused(Why::AllDown))
    }

    /// 走 `via` 取一个网址，空的就照规则走。只认状态码 200，跟着跳转走，但不许从加密跳到不加密。
    pub(crate) async fn fetch(
        self: &Arc<Self>,
        setup: &Arc<Setup>,
        via: Option<To>,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<Answer, FetchError> {
        let work = async {
            let mut url = Url::parse(url)?;
            for _ in 0..REDIRECTS {
                let mut seen = Seen::ours(Transport::Tcp, &url.dest);
                let said = match via {
                    Some(to) => to.into(),
                    None => self.consult_ours(setup, &mut seen).await?,
                };
                let (way, _) = self.settle(setup, said, &seen).await;
                let stream = self.raw(setup, way, &url.dest).await?;
                let session = Session::open(stream, &self.tools.hello, &url).await?;
                let ask = Ask {
                    method: "GET",
                    url: &url,
                    headers,
                    body: Bytes::new(),
                    most: MOST,
                    clip: false,
                };
                let answer = session.send(&ask).await?;
                match next(&url, &answer)? {
                    Some(to) => url = to,
                    None if answer.status == 200 => return Ok(answer),
                    None => return Err(FetchError::Status(answer.status)),
                }
            }
            Err(FetchError::Redirects)
        };
        timeout(PATIENCE, work).await.unwrap_or(Err(FetchError::Timeout))
    }

    pub(crate) async fn update(
        self: &Arc<Self>,
        setup: &Arc<Setup>,
        set: &SetSpec<To>,
        from: &Update<To>,
    ) -> Result<(), FetchError> {
        let data = self.fetch(setup, from.via, &from.url, &[]).await?.body;
        self.put(setup, set, &data).await
    }

    /// 先读懂、换上，再写到文件里：取回来的是一张登录网页时，旧的还在。
    pub(crate) async fn put(
        self: &Arc<Self>,
        setup: &Arc<Setup>,
        set: &SetSpec<To>,
        data: &[u8],
    ) -> Result<(), FetchError> {
        setup.book.load(&set.name, data)?;
        save(self.inside().as_deref(), &set.path, data)?;
        self.sweep(setup).await;
        Ok(())
    }

    /// 本机文件不用去哪里取，用户改过以后重新读一遍就行。
    pub(crate) async fn reread(
        self: &Arc<Self>,
        setup: &Arc<Setup>,
        set: &SetSpec<To>,
    ) -> Result<(), FetchError> {
        let path = set.path.clone();
        let read = move || {
            system::as_user(|| {
                let mut data = Vec::new();
                std::fs::File::open(path)?.take(MOST as u64 + 1).read_to_end(&mut data)?;
                Ok::<_, std::io::Error>(data)
            })
        };
        let data = tokio::task::spawn_blocking(read).await;
        let data = data.unwrap_or_else(|e| Err(std::io::Error::other(e)));
        let data = data.map_err(FetchError::Read)?;
        if data.len() > MOST {
            return Err(FetchError::Web(WebError::TooBig));
        }
        setup.book.load(&set.name, &data)?;
        self.sweep(setup).await;
        Ok(())
    }
}

/// 回答叫去别处的话是哪里。不许从加密跳到不加密。
fn next(url: &Url, answer: &Answer) -> Result<Option<Url>, WebError> {
    if !matches!(answer.status, 301 | 302 | 303 | 307 | 308) {
        return Ok(None);
    }
    let to = answer.headers.iter().find(|(name, _)| **name == *"location");
    let to = to.and_then(|(_, v)| std::str::from_utf8(v).ok()).ok_or(WebError::Url)?;
    let to = url.join(to)?;
    if url.tls && !to.tls { Err(WebError::Url) } else { Ok(Some(to)) }
}

/// 先写到旁边再改名，写到一半断电也不会留下半份。
///
/// 给了 `inside`，就只许写进这个文件夹：里面哪一层是链接都不写，不然东西会跑到别处去。
/// 它自己是不是链接不管，那是用户把整个文件夹挪了地方。
pub fn save(inside: Option<&Path>, path: &Path, data: &[u8]) -> io::Result<()> {
    system::as_user(|| {
        if let Some(inside) = inside {
            no_links(inside, path)?;
        }
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder)?;
        }
        let beside = path.with_extension("new");
        // 上次没写完的，或者别的程序放在这里的链接：删掉重新来，不往它里面写。
        match std::fs::remove_file(&beside) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        std::fs::File::create_new(&beside)?.write_all(data)?;
        std::fs::rename(beside, path)
    })
}

fn no_links(inside: &Path, path: &Path) -> io::Result<()> {
    let rest = path.strip_prefix(inside).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut at = inside.to_path_buf();
    for part in rest.components() {
        at.push(part);
        match std::fs::symlink_metadata(&at) {
            // Windows 上的“联接”也算。
            Ok(about) if about.is_symlink() => {
                return Err(io::Error::other("要写的地方是一个链接，指着别处"));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn is_due(setup: &Setup, set: &SetSpec<To>, every_s: u64) -> bool {
    if !setup.book.has(&set.name) {
        return true; // 没有文件，或者文件坏了
    }
    let Ok(about) = std::fs::metadata(&set.path) else { return true };
    let age = about.modified().ok().and_then(|at| at.elapsed().ok());
    every_s > 0 && age.is_none_or(|a| a >= Duration::from_secs(every_s))
}

/// 一直看着，到时间就更新。核心没了就停。
pub(crate) async fn keep_updating(hub: Weak<Hub>) {
    // 取不到的：下次什么时候再试，再失败要等多久。按网址记，换了网址就马上试。
    let mut failed: HashMap<Box<str>, (Instant, Duration)> = HashMap::new();
    let mut seen = 0;
    loop {
        let Some(strong) = hub.upgrade() else { return };
        let changed = strong.planned.clone();
        if let Some(setup) = strong.now.get().filter(|_| !strong.exit.is_down()) {
            let mut work = JoinSet::new();
            for set in &setup.sets {
                let Some(from) = &set.update else { continue };
                let wait = failed.get(&from.url).is_some_and(|(at, _)| Instant::now() < *at);
                if wait || !is_due(&setup, set, from.every_s) {
                    continue;
                }
                if work.len() >= AT_ONCE {
                    note(&mut failed, work.join_next().await);
                }
                let (hub, setup) = (strong.clone(), setup.clone());
                let (set, from) = (set.clone(), from.clone());
                work.spawn(async move {
                    let result = hub.update(&setup, &set, &from).await;
                    (from.url, result)
                });
            }
            while let Some(done) = work.join_next().await {
                note(&mut failed, Some(done));
            }
        }
        let rest = async {
            lull(strong, &mut seen).await;
            sleep(TICK).await;
        };
        tokio::select! {
            () = rest => {}
            () = changed.notified() => {}
        }
    }
}

type Done = Result<(Box<str>, Result<(), FetchError>), tokio::task::JoinError>;

fn note(failed: &mut HashMap<Box<str>, (Instant, Duration)>, done: Option<Done>) {
    let Some(Ok((url, result))) = done else { return };
    match result {
        Ok(()) => {
            failed.remove(&url);
        }
        Err(e) => {
            // 走的路不通时很快会好，多试几次；不写网址，里面可能有口令。
            tracing::warn!("有一份规则集没更新成：{e}");
            let wait = failed.get(&url).map_or(RETRY, |(_, last)| (*last * 2).min(MAX_RETRY));
            failed.insert(url, (Instant::now() + wait, wait));
        }
    }
}

impl From<Why> for FetchError {
    fn from(why: Why) -> Self {
        Trouble::Refused(why).into()
    }
}
