//! 写数据文件，比较两个版本。

use std::fmt::Write;

use hello::normal::Seen;
use hello::shape::{ExtId, Shape};
use hello::wire::Reader;

use crate::Outcome;

pub fn toml(version: &str, shuffle: bool, seen: &Seen) -> String {
    let today = chrono_free_date();
    let mut out = String::new();
    let _ = write!(
        out,
        "# Chrome {version} 的握手，由 hello-check update 从真 Chrome 录出来，不要手改。\n\
         # 十六进制是固定内容；花括号里是每次都变的：随机编号、公钥、域名、随机字节。\n\
         browser = \"Chrome\"\nversion = \"{version}\"\nrecorded = \"{today}\"\n\
         # 扩展的顺序每次随机打乱，头尾两个随机编号的位置不变\nshuffle = {shuffle}\n\n\
         ciphers = \"{}\"\n",
        seen.ciphers
    );
    for (id, body) in &seen.extensions {
        let code = if let ExtId::Known(n) = id { format!(" # {n:#06x}") } else { String::new() };
        let _ = write!(out, "\n[[extension]]\nname = \"{}\"{code}\nbody = \"{body}\"\n", id.name());
    }
    out
}

/// 今天的日期，只用标准库算（儒略日换算公式）。
fn chrono_free_date() -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let days = i64::try_from(now.map_or(0, |d| d.as_secs()) / 86_400).unwrap_or(0);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year}-{month:02}-{day:02}")
}

pub fn changes(old: &Shape, new: &Shape) -> Vec<String> {
    let mut out = Vec::new();
    if old.ciphers != new.ciphers {
        out.push(format!("密码套件：{} → {}", old.ciphers, new.ciphers));
    }
    if old.shuffle != new.shuffle {
        out.push(format!("扩展顺序是否随机：{} → {}", old.shuffle, new.shuffle));
    }
    for e in &new.extensions {
        match old.extensions.iter().find(|o| o.name == e.name) {
            None => out.push(format!("新增扩展 {}：{}", e.name.name(), e.body)),
            Some(o) if o.body != e.body => {
                out.push(format!("扩展 {}：{} → {}", e.name.name(), o.body, e.body));
            }
            Some(_) => {}
        }
    }
    for e in old.extensions.iter().filter(|e| !new.extensions.iter().any(|n| n.name == e.name)) {
        out.push(format!("去掉扩展 {}", e.name.name()));
    }
    out
}

/// 把录像里的随机数、会话编号、公钥、假 ECH 都换成零，留作测试数据。
pub fn scrub(record: &[u8]) -> Outcome<Vec<u8>> {
    let mut out = record.to_vec();
    let mut blank = |part: &[u8]| {
        let at = part.as_ptr() as usize - record.as_ptr() as usize;
        out[at..at + part.len()].fill(0);
    };
    let walk = |blank: &mut dyn FnMut(&[u8])| -> Option<()> {
        let mut r = Reader::new(record);
        r.take(5 + 4 + 2)?;
        blank(r.take(32)?);
        blank(r.vec8()?.rest());
        r.vec16()?;
        r.vec8()?;
        let mut list = r.vec16()?;
        while !list.is_empty() {
            let id = list.u16()?;
            let mut body = list.vec16()?;
            if id == hello::shape::ext::KEY_SHARE {
                body.take(2)?;
                while !body.is_empty() {
                    body.u16()?;
                    blank(body.vec16()?.rest());
                }
            } else if id == hello::shape::ext::ECH {
                body.take(5)?;
                blank(body.take(1)?);
                blank(body.vec16()?.rest());
                blank(body.vec16()?.rest());
            }
        }
        Some(())
    };
    walk(&mut blank).ok_or("录像读不懂")?;
    Ok(out)
}
