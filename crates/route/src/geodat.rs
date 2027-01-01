//! v2ray 的 `geoip.dat` 与 `geosite.dat` 最小 protobuf 读取器。
//!
//! 管：按需流式读取用到的国家网段与域名分类（支持四种域名类型和 `@属性`），
//! 读完后立刻释放原始文件字节，绝不常驻内存；对截断、越界长度、非法线型全部报错。
//! 不管：MaxMind mmdb（在 `geo`）、规则求值。

use std::collections::HashMap;
use std::path::Path;

use crate::address::{AddressSet, AddressSetBuilder};
use crate::domain::{DomainSet, DomainSetBuilder, MAX_REGEX_LEN};
use crate::geo::{MAX_FILE_BYTES, ReadError, read_bounded_file};

/// 单条 geosite 域名最多保留多少个属性标签，防恶意构造。
const MAX_DOMAIN_ATTRS: usize = 64;

// Protocol Buffers 编码规范（https://protobuf.dev/programming-guides/encoding/）里的线型编号。
const WIRE_VARINT: u64 = 0;
const WIRE_I64: u64 = 1;
const WIRE_LEN: u64 = 2;
const WIRE_I32: u64 = 5;
/// Protobuf 规范允许的最大字段编号：2^29 - 1。
const MAX_PROTO_FIELD: u64 = (1 << 29) - 1;

// 以下枚举值与字段号均出自 v2fly/v2ray-core 的 app/router/routercommon/common.proto（MIT）。
const DOMAIN_TYPE_PLAIN: u64 = 0;
const DOMAIN_TYPE_REGEX: u64 = 1;
const DOMAIN_TYPE_DOMAIN: u64 = 2;
const DOMAIN_TYPE_FULL: u64 = 3;

/// 最小 protobuf 字节游标：先查边界再切片，绝不越界崩溃。
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn read_varint(&mut self) -> Result<u64, &'static str> {
        let mut out = 0u64;
        let mut shift = 0u32;
        for step in 0..10 {
            let Some((&byte, rest)) = self.0.split_first() else {
                return Err("地区数据被截断");
            };
            self.0 = rest;
            // 第 10 字节只能贡献 64 位整数的最高 1 位（Protobuf 编码规范）。
            if step == 9 && byte > 1 {
                return Err("地区数据里的数字溢出");
            }
            out |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err("地区数据里的变长整数太长")
    }

    fn read_tag(&mut self) -> Result<Option<(u32, u64)>, &'static str> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let tag = self.read_varint()?;
        let wire = tag & 7;
        let field = tag >> 3;
        if field == 0 || field > MAX_PROTO_FIELD {
            return Err("地区数据字段编号不对");
        }
        Ok(Some((field as u32, wire)))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], &'static str> {
        let len = self.read_varint()?;
        let len = usize::try_from(len).map_err(|_| "地区数据里的长度超出范围")?;
        let (head, rest) = self.0.split_at_checked(len).ok_or("地区数据里的长度超出文件末尾")?;
        self.0 = rest;
        Ok(head)
    }

    fn read_str(&mut self) -> Result<&'a str, &'static str> {
        std::str::from_utf8(self.read_bytes()?).map_err(|_| "地区数据文字不是合法 UTF-8")
    }

    fn skip(&mut self, wire: u64) -> Result<(), &'static str> {
        match wire {
            WIRE_VARINT => {
                self.read_varint()?;
                Ok(())
            }
            WIRE_I64 => {
                let (_, rest) = self.0.split_at_checked(8).ok_or("地区数据被截断")?;
                self.0 = rest;
                Ok(())
            }
            WIRE_LEN => {
                self.read_bytes()?;
                Ok(())
            }
            WIRE_I32 => {
                let (_, rest) = self.0.split_at_checked(4).ok_or("地区数据被截断")?;
                self.0 = rest;
                Ok(())
            }
            _ => Err("地区数据格式损坏"),
        }
    }
}

/// 扫描单个 `GeoIP` 或 `GeoSite` 条目，先拿到 1 号字段 `country_code`；不用的分类直接跳过。
fn peek_code(entry: &[u8]) -> Result<&str, &'static str> {
    let mut wire = Wire(entry);
    let mut code = "";
    while let Some((field, kind)) = wire.read_tag()? {
        if field == 1 && kind == WIRE_LEN {
            code = wire.read_str()?;
        } else {
            wire.skip(kind)?;
        }
    }
    Ok(code)
}

/// 从 `geoip.dat` 字节流中只解出 `wanted`（已转小写）里指定的类别。
pub(crate) fn load_geoip_bytes(
    data: &[u8],
    wanted: &[Box<str>],
) -> Result<HashMap<Box<str>, AddressSet>, &'static str> {
    let mut builders: HashMap<Box<str>, Option<AddressSetBuilder>> =
        wanted.iter().map(|code| (code.clone(), None)).collect();
    let mut wire = Wire(data);
    while let Some((field, kind)) = wire.read_tag()? {
        if field == 1 && kind == WIRE_LEN {
            let entry = wire.read_bytes()?;
            let code = peek_code(entry)?;
            let key = code.to_ascii_lowercase();
            if let Some(slot) = builders.get_mut(key.as_str()) {
                let builder = slot.get_or_insert_with(AddressSetBuilder::new);
                parse_geoip_entry(entry, builder)?;
            }
        } else {
            wire.skip(kind)?;
        }
    }
    Ok(builders.into_iter().filter_map(|(k, v)| v.map(|builder| (k, builder.build()))).collect())
}

fn parse_geoip_entry(entry: &[u8], builder: &mut AddressSetBuilder) -> Result<(), &'static str> {
    let mut wire = Wire(entry);
    while let Some((field, kind)) = wire.read_tag()? {
        if field == 2 && kind == WIRE_LEN {
            parse_cidr(wire.read_bytes()?, builder)?;
        } else {
            wire.skip(kind)?;
        }
    }
    Ok(())
}

fn parse_cidr(bytes: &[u8], builder: &mut AddressSetBuilder) -> Result<(), &'static str> {
    let mut wire = Wire(bytes);
    let mut ip: &[u8] = &[];
    let mut prefix: u32 = 0;
    while let Some((field, kind)) = wire.read_tag()? {
        match (field, kind) {
            (1, WIRE_LEN) => ip = wire.read_bytes()?,
            (2, WIRE_VARINT) => {
                let raw = wire.read_varint()?;
                prefix = u32::try_from(raw).map_err(|_| "地址地区库前缀长度越界")?;
            }
            _ => wire.skip(kind)?,
        }
    }
    let prefix_u8 = u8::try_from(prefix).map_err(|_| "地址地区库前缀长度越界")?;
    if let Ok(v4) = <[u8; 4]>::try_from(ip) {
        if !builder.add_raw_v4(v4, prefix_u8) {
            return Err("地址地区库 IPv4 前缀长度越界");
        }
    } else if let Ok(v6) = <[u8; 16]>::try_from(ip) {
        if !builder.add_raw_v6(v6, prefix_u8) {
            return Err("地址地区库 IPv6 前缀长度越界");
        }
    } else {
        return Err("地址地区库里的地址长度不对");
    }
    Ok(())
}

/// 一项 geosite 查询：小写分类名加 `@属性`，写了几个就要几个都有。
///
/// 公开的数据里有个属性本身就叫 `!cn`，照字面比，不是“没有 cn”的意思。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct SiteQuery {
    pub(crate) category: Box<str>,
    pub(crate) attrs: Box<[Box<str>]>,
}

impl SiteQuery {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.trim().split('@');
        let category = parts.next()?.trim();
        if category.is_empty() {
            return None;
        }
        let mut attrs = Vec::new();
        for part in parts {
            let part = part.trim();
            if part.is_empty() {
                return None;
            }
            attrs.push(part.to_ascii_lowercase().into());
        }
        Some(Self { category: category.to_ascii_lowercase().into(), attrs: attrs.into() })
    }
}

/// 从 `geosite.dat` 字节流中只解出 `queries` 指定的类别与 `@属性` 组合。
pub(crate) fn load_geosite_bytes(
    data: &[u8],
    queries: &[SiteQuery],
) -> Result<HashMap<SiteQuery, DomainSet>, &'static str> {
    let mut by_cat: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, q) in queries.iter().enumerate() {
        by_cat.entry(&q.category).or_default().push(idx);
    }
    let mut builders: Vec<Option<DomainSetBuilder>> = (0..queries.len()).map(|_| None).collect();
    let mut wire = Wire(data);
    while let Some((field, kind)) = wire.read_tag()? {
        if field == 1 && kind == WIRE_LEN {
            let entry = wire.read_bytes()?;
            let code = peek_code(entry)?.to_ascii_lowercase();
            if let Some(indices) = by_cat.get(code.as_str()) {
                for &idx in indices {
                    if let Some(slot) = builders.get_mut(idx) {
                        slot.get_or_insert_with(DomainSetBuilder::new);
                    }
                }
                parse_geosite_entry(entry, queries, indices, &mut builders)?;
            }
        } else {
            wire.skip(kind)?;
        }
    }
    let mut out = HashMap::new();
    for (query, maybe_builder) in queries.iter().zip(builders) {
        if let Some(builder) = maybe_builder {
            out.insert(query.clone(), builder.build()?);
        }
    }
    Ok(out)
}

fn parse_geosite_entry(
    entry: &[u8],
    queries: &[SiteQuery],
    indices: &[usize],
    builders: &mut [Option<DomainSetBuilder>],
) -> Result<(), &'static str> {
    let mut wire = Wire(entry);
    while let Some((field, kind)) = wire.read_tag()? {
        if field == 2 && kind == WIRE_LEN {
            parse_geosite_domain(wire.read_bytes()?, queries, indices, builders)?;
        } else {
            wire.skip(kind)?;
        }
    }
    Ok(())
}

fn parse_geosite_domain(
    bytes: &[u8],
    queries: &[SiteQuery],
    indices: &[usize],
    builders: &mut [Option<DomainSetBuilder>],
) -> Result<(), &'static str> {
    let mut wire = Wire(bytes);
    let mut kind = DOMAIN_TYPE_PLAIN;
    let mut value = "";
    let mut attrs: Vec<(&str, bool)> = Vec::new();
    while let Some((field, wtype)) = wire.read_tag()? {
        match (field, wtype) {
            (1, WIRE_VARINT) => kind = wire.read_varint()?,
            (2, WIRE_LEN) => value = wire.read_str()?,
            (3, WIRE_LEN) => {
                let attr = parse_domain_attr(wire.read_bytes()?)?;
                if attrs.len() < MAX_DOMAIN_ATTRS {
                    attrs.push(attr);
                }
            }
            _ => wire.skip(wtype)?,
        }
    }
    if !matches!(
        kind,
        DOMAIN_TYPE_PLAIN | DOMAIN_TYPE_REGEX | DOMAIN_TYPE_DOMAIN | DOMAIN_TYPE_FULL
    ) {
        return Err("域名分类库里的条目类型不认识");
    }
    for &idx in indices {
        let Some(query) = queries.get(idx) else { continue };
        if !attrs_match(&attrs, &query.attrs) {
            continue;
        }
        let Some(Some(builder)) = builders.get_mut(idx) else { continue };
        match kind {
            DOMAIN_TYPE_PLAIN => {
                builder.add_keyword(value);
            }
            DOMAIN_TYPE_REGEX => {
                if value.len() > MAX_REGEX_LEN {
                    return Err("正则表达式太长");
                }
                builder.add_pattern(value);
            }
            DOMAIN_TYPE_DOMAIN => {
                builder.add_suffix(value);
            }
            DOMAIN_TYPE_FULL => {
                builder.add_full(value);
            }
            _ => return Err("域名分类库里的条目类型不认识"),
        }
    }
    Ok(())
}

fn parse_domain_attr(bytes: &[u8]) -> Result<(&str, bool), &'static str> {
    let mut wire = Wire(bytes);
    let mut key = "";
    // v2ray 的 BooleanMatcher 只看键是否存在；若显式带 bool_value=false 或 int_value=0 则不算开启。
    let mut truthy = true;
    while let Some((field, kind)) = wire.read_tag()? {
        match (field, kind) {
            (1, WIRE_LEN) => key = wire.read_str()?,
            (2, WIRE_VARINT) => truthy = wire.read_varint()? != 0,
            (3, WIRE_VARINT) => truthy = wire.read_varint()? != 0,
            _ => wire.skip(kind)?,
        }
    }
    Ok((key, truthy))
}

fn attrs_match(actual: &[(&str, bool)], wanted: &[Box<str>]) -> bool {
    wanted.iter().all(|key| actual.iter().any(|(k, on)| *on && k.eq_ignore_ascii_case(key)))
}

/// 读取 `geoip.dat` 文件并立刻释放原始字节。
pub(crate) fn load_geoip_file(
    path: &Path,
    wanted: &[Box<str>],
) -> Result<HashMap<Box<str>, AddressSet>, &'static str> {
    let (bytes, _) = read_bounded_file(path, MAX_FILE_BYTES).map_err(|e| match e {
        ReadError::NotFound => "地址地区库文件不存在",
        ReadError::TooBig => "地址地区库文件太大",
        ReadError::Io => "地址地区库文件读不了",
    })?;
    load_geoip_bytes(&bytes, wanted)
}

/// 读取 `geosite.dat` 文件并立刻释放原始字节。
pub(crate) fn load_geosite_file(
    path: &Path,
    queries: &[SiteQuery],
) -> Result<HashMap<SiteQuery, DomainSet>, &'static str> {
    let (bytes, _) = read_bounded_file(path, MAX_FILE_BYTES).map_err(|e| match e {
        ReadError::NotFound => "域名分类库文件不存在",
        ReadError::TooBig => "域名分类库文件太大",
        ReadError::Io => "域名分类库文件读不了",
    })?;
    load_geosite_bytes(&bytes, queries)
}
