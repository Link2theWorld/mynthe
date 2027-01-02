//! 核心主动说的：订阅和额度。
//!
//! 界面说好还愿意收几条，发一条减一，减到 0 就停，等它补。停着的时候消息攒在各自的来源里，
//! 来源都有上限：可以丢的（日志、域名查询）丢掉旧的并说丢了几条；不能丢的（连接、线路、状态）
//! 就说“要重新订阅”，这个订阅到此为止。

use std::sync::Arc;

use serde_json::value::RawValue;
use tokio::sync::{Semaphore, mpsc};

/// 一条里最多装多少字节。和打招呼时报的 `maxBatchBytes` 一致。
pub const BATCH: usize = 50 << 10;
/// 额度最多攒多少，免得乱补把数加爆。
const MOST_CREDIT: usize = 1 << 16;
/// 界面没写额度时先给多少。
const USUAL_CREDIT: usize = 16;

/// 那头不在了。
#[derive(Debug)]
pub struct Gone;

/// 一个订阅往外说话的口子。
pub struct Feed {
    sub: u64,
    seq: u64,
    credit: Arc<Semaphore>,
    out: mpsc::Sender<Vec<u8>>,
}

/// 补额度用。
#[derive(Clone)]
pub struct Credit(Arc<Semaphore>);

impl Credit {
    pub fn add(&self, n: usize) {
        let room = MOST_CREDIT.saturating_sub(self.0.available_permits());
        self.0.add_permits(n.min(room));
    }
}

impl Feed {
    /// `credit` 没写时先给 `USUAL_CREDIT`：界面忘了写，也不能只说一句就不说了。
    pub fn new(sub: u64, credit: Option<usize>, out: mpsc::Sender<Vec<u8>>) -> (Self, Credit) {
        let credit = credit.unwrap_or(USUAL_CREDIT).min(MOST_CREDIT);
        let credit = Arc::new(Semaphore::new(credit));
        (Self { sub, seq: 0, credit: credit.clone(), out }, Credit(credit))
    }

    /// 等到可以再说一条。先等到，再去来源里拿：等的时候来的新消息就能一起带上。
    pub async fn ready(&self) -> Result<(), Gone> {
        // 只是看一眼，真正发的时候再扣。
        self.credit.acquire().await.map(drop).map_err(|_| Gone)
    }

    /// 说这几件事，长了就分成几条。
    pub async fn say(&mut self, what: &[impl serde::Serialize], dropped: u64) -> Result<(), Gone> {
        let mut batch = String::new();
        let mut dropped = dropped;
        for one in what {
            let Ok(text) = serde_json::to_string(one) else { continue };
            if !batch.is_empty() && batch.len() + text.len() > BATCH {
                self.send(&batch, std::mem::take(&mut dropped)).await?;
                batch.clear();
            }
            if !batch.is_empty() {
                batch.push(',');
            }
            batch.push_str(&text);
        }
        if batch.is_empty() && dropped == 0 {
            return Ok(());
        }
        self.send(&batch, dropped).await
    }

    async fn send(&mut self, batch: &str, dropped: u64) -> Result<(), Gone> {
        let dropped = if dropped > 0 { format!(r#","dropped":{dropped}"#) } else { String::new() };
        self.credit.acquire().await.map_err(|_| Gone)?.forget();
        self.seq += 1;
        self.put(&format!(r#""seq":{}{dropped},"data":[{batch}]"#, self.seq)).await
    }

    /// 漏了补不上：叫界面重新订阅。说完这个订阅就没了，所以不用额度。
    pub async fn resync(mut self) -> Result<(), Gone> {
        self.seq += 1;
        self.put(&format!(r#""seq":{},"data":[],"resync":true"#, self.seq)).await
    }

    async fn put(&self, rest: &str) -> Result<(), Gone> {
        let text = format!(
            r#"{{"jsonrpc":"2.0","method":"$/event","params":{{"sub":{},{rest}}}}}"#,
            self.sub
        );
        debug_assert!(serde_json::from_str::<&RawValue>(&text).is_ok());
        self.out.send(text.into_bytes()).await.map_err(|_| Gone)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn read(text: &[u8]) -> Value {
        serde_json::from_slice::<Value>(text).unwrap()["params"].clone()
    }

    #[tokio::test(start_paused = true)]
    async fn stops_when_the_credit_runs_out() {
        let (out, mut said) = mpsc::channel(16);
        let (mut feed, credit) = Feed::new(3, Some(1), out);
        feed.say(&[json!(1), json!(2)], 0).await.unwrap();
        assert_eq!(
            read(&said.recv().await.unwrap()),
            json!({ "sub": 3, "seq": 1, "data": [1, 2] })
        );
        let more = tokio::spawn(async move { feed.say(&[json!(3)], 5).await.map(|()| feed) });
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        assert!(said.try_recv().is_err() && !more.is_finished());
        credit.add(1);
        let got = read(&said.recv().await.unwrap());
        assert_eq!(got, json!({ "sub": 3, "seq": 2, "dropped": 5, "data": [3] }));
        // 叫人重新订阅不用额度。
        more.await.unwrap().unwrap().resync().await.unwrap();
        assert_eq!(read(&said.recv().await.unwrap())["resync"], true);
    }

    #[tokio::test]
    async fn long_batches_are_split() {
        let (out, mut said) = mpsc::channel(64);
        let (mut feed, credit) = Feed::new(1, Some(0), out);
        credit.add(usize::MAX);
        let many: Vec<_> = (0..5000).map(|i| json!({ "n": i, "x": "很长".repeat(5) })).collect();
        feed.say(&many, 0).await.unwrap();
        drop(feed);
        let mut all = Vec::new();
        while let Some(text) = said.recv().await {
            assert!(text.len() < BATCH + 200);
            all.extend(read(&text)["data"].as_array().unwrap().iter().cloned());
        }
        assert_eq!(all, many);
    }
}
