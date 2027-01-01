//! 从 Chromium 公开的根证书数据做出我们的信任名单。
//!
//! 数据在 Chromium 源码的 `net/data/ssl/chrome_root_store/`（BSD 许可证），要取和 Chrome
//! 版本号相同的那个标签，见 `docs/follow-chrome_zh.md`。

use std::collections::HashMap;
use std::fmt::Write;
use std::path::Path;

use boring::sha::sha256;
use boring::x509::X509;

use crate::Outcome;

pub struct Certs {
    pub packed: Vec<u8>,
    pub listing: String,
}

/// `root_store.textproto` 里的一条。
#[derive(Default)]
struct Entry {
    root: bool,
    sha256: String,
    anchor_id: Option<Vec<u8>>,
    /// 晚于这个时间签发的不认。
    limit: Option<u64>,
}

pub fn collect(source: &Path, wanted: &[Vec<u8>]) -> Outcome<Certs> {
    let read = |name: &str| {
        let path = source.join(name);
        std::fs::read(&path).map_err(|e| format!("读不了 {}：{e}", path.display()))
    };
    let mut pems = HashMap::new();
    for file in ["root_store.certs", "additional.certs"] {
        for cert in X509::stack_from_pem(&read(file)?).map_err(|e| e.to_string())? {
            let der = cert.to_der().map_err(|e| e.to_string())?;
            pems.insert(hex(&sha256(&der)), (cert, der));
        }
    }
    let text = String::from_utf8(read("root_store.textproto")?).map_err(|e| e.to_string())?;
    let entries = parse(&text)?;

    let mut out = Certs { packed: Vec::new(), listing: String::new() };
    let mut found = 0;
    for e in &entries {
        let declared = e.anchor_id.as_ref().is_some_and(|id| wanted.contains(id));
        found += usize::from(declared);
        if !e.root && !declared {
            continue;
        }
        let (cert, der) = pems.get(&e.sha256).ok_or(format!("缺证书 {}", e.sha256))?;
        let limit = e.limit.unwrap_or(u64::MAX);
        out.packed.push(u8::from(!e.root));
        out.packed.extend(limit.to_be_bytes());
        out.packed.extend(u16::try_from(der.len()).map_err(|e| e.to_string())?.to_be_bytes());
        out.packed.extend(der);
        let name = cert.subject_name().entries().last();
        let name = name.map(|n| String::from_utf8_lossy(n.data().as_slice()).into_owned());
        let _ = writeln!(
            out.listing,
            "{}\t到期 {}\t{}\t{}{}",
            if e.root { "根证书" } else { "中间证书" },
            cert.not_after(),
            name.unwrap_or_default(),
            e.sha256,
            e.limit.map_or(String::new(), |t| format!("\t晚于 {t} 签发的不认")),
        );
    }
    if found != wanted.len() {
        return Err(format!(
            "握手里声明了 {} 个信任编号，证书数据里只找到 {found} 个。\
             多半是证书数据和 Chrome 不是同一个版本。",
            wanted.len()
        ));
    }
    Ok(out)
}

fn parse(text: &str) -> Outcome<Vec<Entry>> {
    let mut out: Vec<Entry> = Vec::new();
    let mut pending = None;
    for line in text.lines().map(str::trim) {
        let field = line.split_once(": ").unwrap_or((line, ""));
        if let "trust_anchors {" | "additional_certs {" = line {
            out.push(Entry { root: line.starts_with("trust"), ..Entry::default() });
        }
        let Some(entry) = out.last_mut() else { continue };
        match field {
            ("sha256_hex", v) => entry.sha256 = v.trim_matches('"').into(),
            ("trust_anchor_id", v) => {
                let quoted = v.split('"').nth(1).ok_or("信任编号读不懂")?;
                entry.anchor_id = Some(unescape(quoted).ok_or("信任编号读不懂")?);
            }
            ("sct_not_after_sec", v) => pending = v.parse::<u64>().ok(),
            // 每条限制有两份：新版本用的带期限，旧版本用的不带。我们只跟新版本。
            ("constraints" | "constraints: {", _) => pending = None,
            ("}", _) => {
                if let Some(limit) = pending.take() {
                    entry.limit = Some(limit);
                }
            }
            _ => {}
        }
    }
    if out.is_empty() { Err("证书数据是空的".into()) } else { Ok(out) }
}

/// `\xd6\x79` 这种写法。
fn unescape(text: &str) -> Option<Vec<u8>> {
    text.split("\\x").skip(1).map(|h| u8::from_str_radix(h, 16).ok()).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
