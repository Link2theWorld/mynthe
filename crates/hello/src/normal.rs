//! 把录到的 ClientHello 去掉随机数和域名，变成能互相比较的样子。
//!
//! `hello-check` 用它写数据文件，测试用它比“真 Chrome”和“我们发的”。

use std::collections::BTreeSet;

use crate::shape::{ExtId, KNOWN, Shape, ext};
use crate::template::{Part, Slot, Template};
use crate::wire::{Reader, is_grease};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Odd {
    #[error("不是完整的 ClientHello")]
    Broken,
    #[error("出现了不认识的扩展 {0:#06x}，要先在程序里加上它的含义")]
    NewExtension(u16),
    #[error("扩展 {0} 的内容和以前的格式不一样")]
    Body(&'static str),
}

/// 一次握手去掉随机内容后的样子。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub ciphers: Template,
    pub extensions: Vec<(ExtId, Template)>,
}

impl Seen {
    /// `record` 是从连接上收到的头一条 TLS 记录。
    pub fn from_record(record: &[u8]) -> Result<Self, Odd> {
        let mut r = Reader::new(record);
        // 握手记录，记录头写 TLS 1.0，这是 Chrome 的习惯（RFC 8446 第 5.1 节允许）。
        let head = (r.u8(), r.u16());
        let body = r.vec16().filter(|_| head == (Some(22), Some(0x0301))).ok_or(Odd::Broken)?;
        Self::from_message(body.rest())
    }

    pub fn from_message(message: &[u8]) -> Result<Self, Odd> {
        Self::read(message).ok_or(Odd::Broken)?
    }

    fn read(message: &[u8]) -> Option<Result<Self, Odd>> {
        let mut r = Reader::new(message);
        (r.u8()? == 1).then_some(())?;
        let mut r = r.vec24()?;
        (r.u16()? == 0x0303).then_some(())?;
        r.take(32)?;
        (r.vec8()?.rest().len() == 32).then_some(())?;
        let ciphers = greased(r.vec16()?, Slot::Cipher)?;
        (r.vec8()?.rest() == [0]).then_some(())?;
        let mut list = r.vec16()?;
        r.is_empty().then_some(())?;
        let mut extensions = Vec::new();
        while !list.is_empty() {
            let id = list.u16()?;
            let body = list.vec16()?;
            let entry = if is_grease(id) {
                let slot = if extensions.is_empty() { Slot::First } else { Slot::Last };
                let mut t = Template::default();
                t.push_bytes(body.rest());
                Ok((ExtId::Grease(slot), t))
            } else if let Some((_, name)) = KNOWN.iter().find(|(k, _)| *k == id) {
                normal(id, body).map(|t| (ExtId::Known(id), t)).ok_or(Odd::Body(name))
            } else {
                Err(Odd::NewExtension(id))
            };
            match entry {
                Ok(e) => extensions.push(e),
                Err(e) => return Some(Err(e)),
            }
        }
        Some(Ok(Self { ciphers, extensions }))
    }

    pub fn order(&self) -> Vec<ExtId> {
        self.extensions.iter().map(|(id, _)| *id).collect()
    }
}

fn greased(list: Reader<'_>, slot: Slot) -> Option<Template> {
    let mut out = Template::default();
    for code in list.codes()? {
        push_code(&mut out, code, slot);
    }
    Some(out)
}

fn push_code(out: &mut Template, code: u16, slot: Slot) {
    if is_grease(code) {
        out.push(Part::Grease(slot));
    } else {
        out.push_bytes(&code.to_be_bytes());
    }
}

fn normal(id: u16, body: Reader<'_>) -> Option<Template> {
    let mut out = Template::default();
    let mut r = body;
    match id {
        ext::NAMES => {
            let mut list = r.vec16()?;
            (list.u8()? == 0).then_some(())?;
            list.vec16()?;
            (list.is_empty() && r.is_empty()).then_some(())?;
            out.push(Part::Names);
        }
        ext::GROUPS | ext::SIGNATURES => {
            out.push_bytes(r.take(2)?);
            let slot = if id == ext::GROUPS { Slot::Group } else { Slot::Signature };
            out.0.extend(greased(r, slot)?.0);
        }
        ext::VERSIONS => {
            out.push_bytes(r.take(1)?);
            out.0.extend(greased(r, Slot::Version)?.0);
        }
        ext::KEY_SHARE => {
            out.push_bytes(r.take(2)?);
            while !r.is_empty() {
                let group = r.u16()?;
                let key = r.vec16()?.rest();
                push_code(&mut out, group, Slot::Group);
                out.push_bytes(&u16::try_from(key.len()).ok()?.to_be_bytes());
                if is_grease(group) { out.push_bytes(key) } else { out.push(Part::Share(group)) }
            }
        }
        ext::ECH => {
            // 外层、KDF、AEAD 原样留下；配置编号、公钥、密文是随机的（draft-ietf-tls-esni 第 5 节）。
            out.push_bytes(r.take(5)?);
            r.take(1)?;
            out.push(Part::Random(1));
            let key = r.vec16()?.rest().len();
            out.push_bytes(&u16::try_from(key).ok()?.to_be_bytes());
            out.push(Part::Random(u16::try_from(key).ok()?));
            let sealed = r.vec16()?.rest().len();
            r.is_empty().then_some(())?;
            out.push(Part::EchPayload(vec![u16::try_from(sealed).ok()?]));
        }
        _ => out.push_bytes(r.rest()),
    }
    Some(tidy(out))
}

/// 相邻的固定内容并成一段，这样比较时不会因为拼法不同而误报。
fn tidy(t: Template) -> Template {
    let mut out = Template::default();
    for part in t.0 {
        if let Part::Bytes(b) = &part { out.push_bytes(b) } else { out.push(part) }
    }
    out
}

/// 逐项比较一次握手和数据文件，返回看得懂的差别。空的就是一致。
pub fn differences(seen: &Seen, shape: &Shape) -> Vec<String> {
    let mut out = Vec::new();
    if seen.ciphers != shape.ciphers {
        out.push(format!("密码套件：应为 {}，实为 {}", shape.ciphers, seen.ciphers));
    }
    for want in &shape.extensions {
        let name = want.name.name();
        match seen.extensions.iter().find(|(id, _)| *id == want.name) {
            None => out.push(format!("缺少扩展 {name}")),
            Some((_, body)) if !same(body, &want.body) => {
                out.push(format!("扩展 {name}：应为 {}，实为 {body}", want.body));
            }
            Some(_) => {}
        }
    }
    for (id, _) in &seen.extensions {
        if !shape.extensions.iter().any(|e| e.name == *id) {
            out.push(format!("多出扩展 {}", id.name()));
        }
    }
    let want: Vec<ExtId> = shape.extensions.iter().map(|e| e.name).collect();
    if out.is_empty() {
        let got = seen.order();
        let ends = |v: &[ExtId]| (v.first().copied(), v.last().copied());
        let ok = if shape.shuffle { ends(&got) == ends(&want) } else { got == want };
        if !ok {
            out.push("扩展的顺序不对".into());
        }
    }
    out
}

/// 假 ECH 密文的长度每次在几个值里随机挑，落在名单里就算一致。
fn same(seen: &Template, want: &Template) -> bool {
    let part = |(a, b): (&Part, &Part)| match (a, b) {
        (Part::EchPayload(got), Part::EchPayload(all)) => got.iter().all(|n| all.contains(n)),
        _ => a == b,
    };
    seen.0.len() == want.0.len() && seen.0.iter().zip(&want.0).all(part)
}

/// 把同一个浏览器的几次握手合成一份数据文件的内容。
pub fn merge(all: &[Seen]) -> Result<(bool, Seen), String> {
    let first = all.first().ok_or("一次握手也没录到")?;
    let mut base = first.clone();
    let mut shuffled = false;
    let mut sizes = BTreeSet::new();
    for seen in all {
        shuffled |= seen.order() != first.order();
        if seen.ciphers != first.ciphers || seen.extensions.len() != first.extensions.len() {
            return Err("几次握手的密码套件或扩展个数不一样，没法合成一份".into());
        }
        for (id, body) in &seen.extensions {
            for part in &body.0 {
                if let Part::EchPayload(n) = part {
                    sizes.extend(n);
                }
            }
            let other = first.extensions.iter().find(|(k, _)| k == id);
            if !other.is_some_and(|(_, b)| without_ech_size(b) == without_ech_size(body)) {
                return Err(format!("扩展 {} 每次都不一样，没法当成固定内容", id.name()));
            }
        }
    }
    for (_, body) in &mut base.extensions {
        for part in &mut body.0 {
            if let Part::EchPayload(n) = part {
                *n = sizes.iter().copied().collect();
            }
        }
    }
    if shuffled {
        // 顺序本来就是随机的，按编号排好写进文件，两个版本才好对比。
        let rank = |id: ExtId| match id {
            ExtId::Grease(Slot::First) => (0, 0),
            ExtId::Known(n) => (1, n),
            ExtId::Grease(_) => (2, 0),
        };
        base.extensions.sort_by_key(|(id, _)| rank(*id));
    }
    Ok((shuffled, base))
}

fn without_ech_size(t: &Template) -> Template {
    let keep = |p: &Part| match p {
        Part::EchPayload(_) => Part::EchPayload(Vec::new()),
        other => other.clone(),
    };
    Template(t.0.iter().map(keep).collect())
}
