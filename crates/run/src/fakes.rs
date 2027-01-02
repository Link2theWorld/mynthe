//! 假地址发到哪里了，记在工作文件夹里。重启以后接着往后发，别的软件手里的旧假地址
//! 就不会对到另一个名字上，用它来连会马上被拒绝，软件自己会重新问。
//!
//! 只记两个数，不记名字：去过哪些网站不该留在文件里。
//! 不管：地址怎么分（在 `names`）。

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use names::Marks;

const FILE: &str = "fakes";

pub(crate) struct Fakes(Arc<Mutex<State>>);

struct State {
    folder: Option<PathBuf>,
    /// IPv4 的、IPv6 的。
    at: [u32; 2],
}

fn free(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Default for Fakes {
    /// 没有记过的，随便从哪里开始：撞上旧地址的机会很小。
    fn default() -> Self {
        let any = |seed: u8| RandomState::new().hash_one(seed) as u32;
        Self(Arc::new(Mutex::new(State { folder: None, at: [any(4), any(6)] })))
    }
}

impl Fakes {
    pub fn keep_inside(&self, folder: PathBuf) {
        let read = system::as_user(|| std::fs::read_to_string(folder.join(FILE))).ok();
        let mut state = free(&self.0);
        if let Some(text) = read {
            let mut numbers = text.split_whitespace().map_while(|n| n.parse().ok());
            if let (Some(v4), Some(v6)) = (numbers.next(), numbers.next()) {
                state.at = [v4, v6];
            }
        }
        state.folder = Some(folder);
    }
}

impl Marks for Fakes {
    fn from(&self, v6: bool) -> u32 {
        let [v4, other] = free(&self.0).at;
        if v6 { other } else { v4 }
    }

    fn upto(&self, v6: bool, at: u32) {
        let mut state = free(&self.0);
        let [v4, other] = &mut state.at;
        *(if v6 { other } else { v4 }) = at;
        let (Some(_), Ok(runtime)) = (&state.folder, tokio::runtime::Handle::try_current()) else {
            return;
        };
        let shared = self.0.clone();
        // 写的时候一直拿着锁：两次写挤在一起，后写的也一定是新的。
        runtime.spawn_blocking(move || {
            let state = free(&shared);
            let Some(folder) = &state.folder else { return };
            let [v4, v6] = state.at;
            let text = format!("{v4} {v6}\n");
            if let Err(e) = crate::save(Some(folder), &folder.join(FILE), text.as_bytes()) {
                tracing::debug!("假地址发到哪里记不下来：{e}");
            }
        });
    }
}
