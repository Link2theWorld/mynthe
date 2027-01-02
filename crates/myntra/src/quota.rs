//! 机场随线路名单给的用量：已用多少、一共多少、什么时候到期。
//!
//! 管：读回应头 `subscription-userinfo`，记在工作文件夹里，下次启动还在。
//! 不管：什么时候去下载。

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::prepare::read_file;

/// 记在工作文件夹里的这个文件。
const FILE: &str = "subscription-info.json";
/// 回应头最长多少。
const MOST: usize = 4096;

/// 字节数；到期时间是 1970 年起的秒。机场没给的那一项不写。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Quota {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expire: Option<u64>,
}

impl Quota {
    /// `upload=1; download=2; total=3; expire=1800000000`。一项都读不出来就是没给。
    pub fn read(header: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(header.get(..header.len().min(MOST))?).ok()?;
        let mut told = Self::default();
        for (name, value) in text.split(';').filter_map(|one| one.split_once('=')) {
            let slot = match name.trim().to_ascii_lowercase().as_str() {
                "upload" => &mut told.upload,
                "download" => &mut told.download,
                "total" => &mut told.total,
                "expire" => &mut told.expire,
                _ => continue,
            };
            *slot = number(value.trim());
        }
        (told != Self::default()).then_some(told)
    }
}

/// 有的机场写成小数。负数、不是数的都不要。
fn number(text: &str) -> Option<u64> {
    text.parse().ok().or_else(|| {
        let whole =
            text.split_once('.').filter(|(_, rest)| rest.bytes().all(|b| b.is_ascii_digit()));
        whole.and_then(|(whole, _)| whole.parse().ok())
    })
}

/// 全部名单的。
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Quotas(BTreeMap<Box<str>, Quota>);

/// 名单的网址换了，原来记的就不是它的了。网址里有口令，只记算过的。
fn key(name: &str, url: &str) -> Box<str> {
    let hash = Sha256::digest(format!("{name}\n{url}"));
    hash.iter().take(16).map(|b| format!("{b:02x}")).collect::<String>().into()
}

impl Quotas {
    pub fn load(home: &Path) -> Self {
        let text = read_file(&home.join(FILE)).ok();
        text.and_then(|t| serde_json::from_slice(&t).ok()).unwrap_or_default()
    }

    pub fn get(&self, name: &str, url: &str) -> Option<&Quota> {
        self.0.get(&key(name, url))
    }

    /// 记下来。`all` 是现在配置里的名单，别的不再留着。变了才回真。
    pub fn put<'a>(
        &mut self,
        name: &str,
        url: &str,
        quota: Option<Quota>,
        all: impl Iterator<Item = (&'a str, &'a str)>,
    ) -> bool {
        let before = self.clone();
        let known: Vec<_> = all.map(|(name, url)| key(name, url)).collect();
        self.0.retain(|k, _| known.contains(k));
        match quota {
            Some(quota) => self.0.insert(key(name, url), quota),
            None => self.0.remove(&key(name, url)),
        };
        *self != before
    }

    pub fn save(&self, home: &Path) {
        let saved = serde_json::to_vec(self).map_err(std::io::Error::other);
        if let Err(e) = saved.and_then(|data| run::save(Some(home), &home.join(FILE), &data)) {
            tracing::warn!("名单的用量记不下来：{e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_the_list_says() {
        let some =
            |upload, download, total, expire| Some(Quota { upload, download, total, expire });
        let read = |text: &str| Quota::read(text.as_bytes());
        assert_eq!(
            read("upload=1; download=2; total=3; expire=1800000000"),
            some(Some(1), Some(2), Some(3), Some(1_800_000_000))
        );
        assert_eq!(read("total=10.0;Download = 7.25;expire="), some(None, Some(7), Some(10), None));
        for junk in ["", "hello", "upload=-1", "upload=x; total=1e9", "a=1; b=2"] {
            assert_eq!(read(junk), None, "{junk}");
        }
    }

    #[test]
    fn belongs_to_one_address_only() {
        let one = Quota { total: Some(5), ..Quota::default() };
        let mut all = Quotas::default();
        let lists = || [("甲", "https://a.example/?token=secret"), ("乙", "https://b.example/")];
        assert!(all.put("甲", lists()[0].1, Some(one), lists().into_iter()));
        assert!(!all.put("甲", lists()[0].1, Some(one), lists().into_iter()));
        assert_eq!(all.get("甲", lists()[0].1), Some(&one));
        assert_eq!(
            (all.get("甲", "https://new.example/"), all.get("乙", lists()[1].1)),
            (None, None)
        );
        let text = serde_json::to_string(&all).unwrap();
        assert!(!text.contains("secret") && !text.contains("example") && !text.contains("甲"));
        // 名单从配置里去掉了，记着的也去掉。
        assert!(all.put("乙", lists()[1].1, None, lists().into_iter().skip(1)));
        assert_eq!(all, Quotas::default());
    }
}
