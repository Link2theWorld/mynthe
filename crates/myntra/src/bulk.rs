//! 太大的回答写成文件，只回文件在哪里。
//!
//! 手机上界面和核心在一个进程里，一大块内容交过去要抄好几遍，老手机会因此内存不够。
//! 请求里写了 `"toFile":true`，回答又超过一兆的，才这样。界面读完就删，没删的下次启动时清掉。

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use serde::Deserialize;
use serde_json::json;
use serde_json::value::RawValue;

use crate::host::Host;
use crate::rpc::{Bad, done, read, reply};

/// 超过这么多的才写成文件。
const MOST: usize = 1 << 20;
const FOLDER: &str = "answers";

pub(crate) fn wanted(params: Option<&RawValue>) -> bool {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct To {
        #[serde(default)]
        to_file: bool,
    }
    read::<To>(params).is_ok_and(|to| to.to_file)
}

/// 写好的回答。大的存起来，换成 `{"file":"…"}`。
pub(crate) async fn shrink(host: &Host, id: u64, said: Vec<u8>) -> Vec<u8> {
    static COUNT: AtomicU64 = AtomicU64::new(1);
    let (true, Some(home)) = (said.len() > MOST, host.home()) else { return said };
    let at = home.join(FOLDER).join(format!("{}.json", COUNT.fetch_add(1, Relaxed)));
    let work = tokio::task::spawn_blocking(move || put(&home, &at, &said).map(|()| at)).await;
    match work.unwrap_or_else(|e| Err(io::Error::other(e))) {
        Ok(at) => done(id, &json!({ "file": at })),
        Err(e) => reply(id, &Err(Bad::failed(("save_failed", format!("回答存不下来：{e}"))))),
    }
}

fn put(home: &Path, at: &PathBuf, said: &[u8]) -> io::Result<()> {
    #[derive(Deserialize)]
    struct Said<'a> {
        #[serde(borrow)]
        result: &'a RawValue,
    }
    let Said { result } = serde_json::from_slice(said)?;
    run::save(Some(home), at, result.get().as_bytes())
}

/// 上次剩下的。
pub(crate) fn clear(home: &Path) {
    let _ = run::as_user(|| std::fs::remove_dir_all(home.join(FOLDER)));
}
