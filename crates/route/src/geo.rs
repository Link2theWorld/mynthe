//! MaxMind mmdb 地区数据读取与文件变更戳记。
//!
//! 管：mmdb（国家与 ASN）的带上限读取、换计划时的无重读复用，以及三种国家记录形状解码。
//! 不管：v2ray 的 geoip.dat/geosite.dat 解析（在 `geodat`）、内网地址表（在 `address`）。

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use maxminddb::Reader;
use model::Geo;
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

/// 规则集与 dat 地区数据文件的大小上限：64 MB。
pub(crate) const MAX_FILE_BYTES: u64 = 64 << 20;
/// MaxMind mmdb 文件大小上限：128 MB（GeoLite2 完整库可能接近 70 MB）。
const MAX_MMDB_BYTES: u64 = 128 << 20;
/// 单条 mmdb 字符串数组记录最多读多少个国家代号，防恶意大数组。
const MAX_MMDB_CODES: usize = 64;

/// 用于判断换计划时磁盘文件有没有变过。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileStamp {
    path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev_ino: (u64, u64),
}

impl FileStamp {
    pub(crate) fn of(path: &Path) -> Result<Option<Self>, io::Error> {
        let meta = match fs::metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        Ok(Some(Self::from_meta(path, &meta)))
    }

    pub(crate) fn from_meta(path: &Path, meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        let dev_ino = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        };
        Self {
            path: path.to_path_buf(),
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            dev_ino,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadError {
    NotFound,
    TooBig,
    Io,
}

/// 哪一种地区数据。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoKind {
    Country,
    Asn,
    Sites,
}

impl GeoKind {
    /// 下载来的像不像：坏的、网页报错的不能拿去换掉好的。
    pub fn fits(self, data: &[u8]) -> bool {
        match self {
            Self::Country | Self::Asn => Reader::from_source(data).is_ok(),
            Self::Sites => !data.is_empty() && crate::geodat::load_geosite_bytes(data, &[]).is_ok(),
        }
    }
}

/// 带大小上限地读入整份文件：先看元信息，再用 `take(limit + 1)` 兜底，防止文件在读的过程中变大。
pub(crate) fn read_bounded_file(
    path: &Path,
    limit: u64,
) -> Result<(Vec<u8>, FileStamp), ReadError> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Err(ReadError::NotFound),
        Err(_) => return Err(ReadError::Io),
    };
    let meta = file.metadata().map_err(|_| ReadError::Io)?;
    if meta.len() > limit {
        return Err(ReadError::TooBig);
    }
    let stamp = FileStamp::from_meta(path, &meta);
    let cap = usize::try_from(meta.len()).unwrap_or(0).min(1 << 20);
    let mut buf = Vec::with_capacity(cap);
    file.take(limit.saturating_add(1)).read_to_end(&mut buf).map_err(|_| ReadError::Io)?;
    if (buf.len() as u64) > limit {
        return Err(ReadError::TooBig);
    }
    Ok((buf, stamp))
}

/// mmdb 文件槽位：用不了（为什么）、已加载共用。
pub(crate) enum MmdbSlot {
    Missing(&'static str),
    Loaded { stamp: FileStamp, reader: Arc<Reader<Vec<u8>>> },
}

/// `Book` 持有的地区数据：mmdb 共用一份常驻内存，dat 只记路径，编译规则时按需读完立刻释放。
pub(crate) struct GeoStore {
    pub(crate) country: MmdbSlot,
    pub(crate) asn: MmdbSlot,
    pub(crate) addresses_path: Option<PathBuf>,
    pub(crate) sites_path: Option<PathBuf>,
    /// 规则里用到、却找不到的分类和数据，给用户看。
    gaps: Mutex<BTreeSet<Box<str>>>,
}

impl GeoStore {
    pub(crate) fn open(geo: &Geo, before: Option<&Self>) -> Self {
        Self {
            country: open_mmdb(geo.country.as_deref(), before.map(|b| &b.country)),
            asn: open_mmdb(geo.asn.as_deref(), before.map(|b| &b.asn)),
            addresses_path: geo.addresses.clone(),
            sites_path: geo.sites.clone(),
            gaps: Mutex::default(),
        }
    }

    /// 记下一样缺的东西。缺了不拦着启动：用到它的条件当作“还不知道”，绝不因此直连。
    pub(crate) fn note_gap(&self, what: String) {
        self.gaps.lock().unwrap_or_else(PoisonError::into_inner).insert(what.into());
    }

    pub(crate) fn gaps(&self) -> Vec<Box<str>> {
        self.gaps.lock().unwrap_or_else(PoisonError::into_inner).iter().cloned().collect()
    }

    pub(crate) fn country_reader(&self) -> Result<&Arc<Reader<Vec<u8>>>, &'static str> {
        match &self.country {
            MmdbSlot::Loaded { reader, .. } => Ok(reader),
            MmdbSlot::Missing(why) => Err(why),
        }
    }

    pub(crate) fn asn_reader(&self) -> Result<&Arc<Reader<Vec<u8>>>, &'static str> {
        match &self.asn {
            MmdbSlot::Loaded { reader, .. } => Ok(reader),
            MmdbSlot::Missing(why) => Err(why),
        }
    }

    /// 查两个大写字母的国家代号。
    pub(crate) fn country_code(&self, ip: IpAddr) -> Option<[u8; 2]> {
        let MmdbSlot::Loaded { reader, .. } = &self.country else {
            return None;
        };
        lookup_country_code(reader, ip)
    }
}

fn open_mmdb(path: Option<&Path>, before: Option<&MmdbSlot>) -> MmdbSlot {
    let Some(path) = path else { return MmdbSlot::Missing("没有写在哪里") };
    let stamp = match FileStamp::of(path) {
        Ok(Some(stamp)) => stamp,
        Ok(None) => return MmdbSlot::Missing("文件不在"),
        Err(_) => return MmdbSlot::Missing("文件打不开"),
    };
    if let Some(MmdbSlot::Loaded { stamp: prev, reader }) = before
        && prev == &stamp
    {
        return MmdbSlot::Loaded { stamp, reader: Arc::clone(reader) };
    }
    let (bytes, stamp) = match read_bounded_file(path, MAX_MMDB_BYTES) {
        Ok(ok) => ok,
        Err(ReadError::NotFound) => return MmdbSlot::Missing("文件不在"),
        Err(ReadError::TooBig) => return MmdbSlot::Missing("文件太大"),
        Err(ReadError::Io) => return MmdbSlot::Missing("文件读不了"),
    };
    match Reader::from_source(bytes) {
        Ok(reader) => MmdbSlot::Loaded { stamp, reader: Arc::new(reader) },
        Err(_) => MmdbSlot::Missing("文件坏了"),
    }
}

pub(crate) fn lookup_country_code(reader: &Reader<Vec<u8>>, ip: IpAddr) -> Option<[u8; 2]> {
    let found = reader.lookup(ip).ok()?;
    let record: CountryRecord<'_> = found.decode().ok()??;
    record.first_iso2()
}

pub(crate) fn matches_country_mmdb(
    reader: &Reader<Vec<u8>>,
    ip: IpAddr,
    wanted: &[Box<str>],
) -> bool {
    let Ok(found) = reader.lookup(ip) else {
        return false;
    };
    let Ok(Some(record)) = found.decode::<CountryRecord<'_>>() else {
        return false;
    };
    record.matches_any(wanted)
}

pub(crate) fn lookup_asn(reader: &Reader<Vec<u8>>, ip: IpAddr) -> Option<u32> {
    let found = reader.lookup(ip).ok()?;
    let record: AsnRecord = found.decode().ok()??;
    record.0
}

/// 国家 mmdb 的三种常见记录形态：
/// 1. 标准 GeoIP2 对象 `{"country": {"iso_code": "CN"}}`（或 `{"country": "CN"}`）；
/// 2. 整条记录就是一个字符串 `"CN"`；
/// 3. 整条记录是一个字符串数组 `["CN", "PRIVATE"]`。
enum CountryRecord<'a> {
    None,
    One(&'a str),
    Many(Vec<&'a str>),
}

impl CountryRecord<'_> {
    fn first_iso2(&self) -> Option<[u8; 2]> {
        let to_iso2 = |s: &str| {
            let bytes = s.as_bytes();
            match bytes {
                [a, b] if a.is_ascii_alphabetic() && b.is_ascii_alphabetic() => {
                    Some([a.to_ascii_uppercase(), b.to_ascii_uppercase()])
                }
                _ => None,
            }
        };
        match self {
            Self::None => None,
            Self::One(s) => to_iso2(s),
            Self::Many(list) => list.iter().find_map(|s| to_iso2(s)),
        }
    }

    fn matches_any(&self, wanted: &[Box<str>]) -> bool {
        let hit = |code: &str| wanted.iter().any(|w| w.eq_ignore_ascii_case(code));
        match self {
            Self::None => false,
            Self::One(s) => hit(s),
            Self::Many(list) => list.iter().any(|s| hit(s)),
        }
    }
}

impl<'de> Deserialize<'de> for CountryRecord<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RecordVisitor;
        impl<'de> Visitor<'de> for RecordVisitor {
            type Value = CountryRecord<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("国家记录对象、字符串或字符串数组")
            }

            fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(CountryRecord::One(v))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(item) = seq.next_element::<MaybeStr<'de>>()? {
                    if let Some(s) = item.0
                        && out.len() < MAX_MMDB_CODES
                    {
                        out.push(s);
                    }
                }
                Ok(if out.is_empty() { CountryRecord::None } else { CountryRecord::Many(out) })
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut code = None;
                while let Some(key) = map.next_key::<&'de str>()? {
                    if key == "country" {
                        let field: CountryField<'de> = map.next_value()?;
                        if field.0.is_some() {
                            code = field.0;
                        }
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                Ok(code.map_or(CountryRecord::None, CountryRecord::One))
            }
        }
        deserializer.deserialize_any(RecordVisitor)
    }
}

struct CountryField<'a>(Option<&'a str>);

impl<'de> Deserialize<'de> for CountryField<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FieldVisitor;
        impl<'de> Visitor<'de> for FieldVisitor {
            type Value = CountryField<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("country 字段")
            }

            fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(CountryField(Some(v)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut code = None;
                while let Some(key) = map.next_key::<&'de str>()? {
                    if key == "iso_code" {
                        code = map.next_value::<MaybeStr<'de>>()?.0;
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                Ok(CountryField(code))
            }
        }
        deserializer.deserialize_any(FieldVisitor)
    }
}

struct MaybeStr<'a>(Option<&'a str>);

impl<'de> Deserialize<'de> for MaybeStr<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MaybeVisitor;
        impl<'de> Visitor<'de> for MaybeVisitor {
            type Value = MaybeStr<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("字符串")
            }

            fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(MaybeStr(Some(v)))
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(MaybeStr(None))
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(MaybeStr(None))
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(MaybeStr(None))
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(MaybeStr(None))
            }

            fn visit_bytes<E: de::Error>(self, _: &[u8]) -> Result<Self::Value, E> {
                Ok(MaybeStr(None))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(MaybeStr(None))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(MaybeStr(None))
            }
        }
        deserializer.deserialize_any(MaybeVisitor)
    }
}

struct AsnRecord(Option<u32>);

impl<'de> Deserialize<'de> for AsnRecord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AsnVisitor;
        impl<'de> Visitor<'de> for AsnVisitor {
            type Value = AsnRecord;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("ASN 记录对象或整数")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(AsnRecord(u32::try_from(v).ok()))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut asn = None;
                while let Some(key) = map.next_key::<&'de str>()? {
                    if key == "autonomous_system_number" {
                        asn = map.next_value::<Option<u32>>()?;
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                Ok(AsnRecord(asn))
            }
        }
        deserializer.deserialize_any(AsnVisitor)
    }
}
