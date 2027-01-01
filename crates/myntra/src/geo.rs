//! 按国家、网站分类、运营商分流时要用的数据文件。
//!
//! 管：看配置用到了哪些，文件夹里有就用；只用到大陆的，用 Myntra 自带的那两份名单，不用下载；
//! 还缺的列出来，等核心开着时去下载。
//! 不管：下载（在 `calls::lists`）、读这些文件（在 `route`）。
//!
//! 缺数据时不猜：可能对上、也可能对不上的连接先拒绝，数据到了再放行。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use model::{Aim, Draft, SetFormat, SetKind, SetSpec, When};
use route::GeoKind;

/// 没写从哪里下载时用的。
const HOME: &str = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest";

/// 缺的一份。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    pub kind: GeoKind,
    /// 放到哪里。
    pub path: PathBuf,
    pub url: Box<str>,
    /// 从哪里去拿：没写到的流量走的那条路。照规则走不行，规则正等着这份数据。
    pub via: Option<Aim>,
}

/// 从文件夹里把数据文件找来，写进计划。回还缺哪些。
pub fn place(draft: &mut Draft, home: &Path, urls: &BTreeMap<Box<str>, Box<str>>) -> Vec<Wanted> {
    let mut needs = Needs::new(home, &draft.set);
    for rule in &mut draft.rule {
        needs.look(&mut rule.when);
    }
    if let Some(spec) = &mut draft.names.fake {
        spec.except.iter_mut().for_each(|w| needs.look(w));
    }
    for part in &mut draft.names.only {
        needs.look(&mut part.when);
    }
    if let Some(doubt) = &mut draft.names.doubt {
        let all = [&mut doubt.believe, &mut doubt.never, &mut doubt.names];
        all.into_iter().flatten().for_each(|w| needs.look(w));
    }
    let Needs { country, asn, sites, names: cn_names, addresses: cn_addresses } = needs;
    draft.set.extend([cn_names, cn_addresses].into_iter().filter(|o| o.used).map(Own::spec));

    let last = draft.rule.iter().rfind(|r| r.when == When::Always);
    let via = last.map(|r| r.to.clone());
    let mut wanted = Vec::new();
    let mut want = |kind, key: &str, file: &str| {
        let url = urls.get(key).cloned().unwrap_or_else(|| format!("{HOME}/{file}").into());
        let path = home.join(file);
        wanted.push(Wanted { kind, path: path.clone(), url, via: via.clone() });
        Some(path)
    };
    let found = |names: &[&str]| names.iter().map(|n| home.join(n)).find(|p| p.is_file());
    let geo = &mut draft.geo;
    if country {
        geo.country = found(&["geoip.metadb", "Country.mmdb", "country.mmdb"]);
        if geo.country.is_none() {
            geo.addresses = found(&["GeoIP.dat", "geoip.dat"]);
        }
        if geo.country.is_none() && geo.addresses.is_none() {
            geo.country = want(GeoKind::Country, "mmdb", "geoip.metadb");
        }
    }
    if asn {
        geo.asn = found(&["ASN.mmdb", "GeoLite2-ASN.mmdb"])
            .or_else(|| want(GeoKind::Asn, "asn", "GeoLite2-ASN.mmdb"));
    }
    if sites {
        geo.sites = found(&["GeoSite.dat", "geosite.dat"])
            .or_else(|| want(GeoKind::Sites, "geosite", "geosite.dat"));
    }
    wanted
}

/// Myntra 自带的一份大陆名单。
struct Own {
    name: Box<str>,
    kind: SetKind,
    path: PathBuf,
    have: bool,
    used: bool,
}

impl Own {
    fn take(&mut self) -> Vec<Box<str>> {
        self.used = true;
        vec![self.name.clone()]
    }

    fn spec(self) -> SetSpec<Aim> {
        let Self { name, kind, path, .. } = self;
        SetSpec { name, kind, format: SetFormat::Mrs, path, update: None }
    }
}

struct Needs {
    country: bool,
    asn: bool,
    sites: bool,
    names: Own,
    addresses: Own,
}

impl Needs {
    fn new(home: &Path, sets: &[SetSpec<Aim>]) -> Self {
        let own = |name: &str, kind, file| {
            let mut name = name.to_owned();
            while sets.iter().any(|s| *s.name == *name) {
                name.push('+');
            }
            let path = home.join("geodata").join(file);
            Own { name: name.into(), kind, have: path.is_file(), path, used: false }
        };
        let names = own("大陆域名", SetKind::Names, "cn_domain.mrs");
        let addresses = own("大陆地址", SetKind::Addresses, "cn_ip.mrs");
        Self { country: false, asn: false, sites: false, names, addresses }
    }

    fn look(&mut self, when: &mut When) {
        let is_cn = |code: &str| code.eq_ignore_ascii_case("cn");
        let is_lan = |code: &str| code.eq_ignore_ascii_case("lan");
        match when {
            When::Country(codes) | When::FromCountry(codes) if codes.iter().all(|c| is_lan(c)) => {}
            When::Country(codes) if self.addresses.have && codes.iter().all(|c| is_cn(c)) => {
                *when = When::Set(self.addresses.take());
            }
            When::FromCountry(codes) if self.addresses.have && codes.iter().all(|c| is_cn(c)) => {
                *when = When::FromSet(self.addresses.take());
            }
            When::Site(sites) if self.names.have && sites.iter().all(|s| is_cn(s)) => {
                *when = When::Set(self.names.take());
            }
            When::Country(_) | When::FromCountry(_) => self.country = true,
            When::Asn(_) | When::FromAsn(_) => self.asn = true,
            When::Site(_) => self.sites = true,
            When::All(all) | When::Either(all) => all.iter_mut().for_each(|w| self.look(w)),
            When::Not(one) | When::Known(one) => self.look(one),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str, home: &Path) -> (Draft, Vec<Wanted>) {
        let given = import::own::Given {
            folder: home.to_path_buf(),
            parts: BTreeMap::new(),
            picks: BTreeMap::new(),
            fits: None,
        };
        let own = import::own::read(text.as_bytes(), &given).unwrap();
        let mut draft = own.draft;
        let wanted = place(&mut draft, home, &own.geo);
        (draft, wanted)
    }

    #[test]
    fn mainland_needs_no_download() {
        let home = std::env::temp_dir().join(format!("myntra-geo-{}", std::process::id()));
        std::fs::create_dir_all(home.join("geodata")).unwrap();
        let text =
            "rules: ['GEOIP,LAN,DIRECT', 'GEOSITE,cn,DIRECT', 'GEOIP,CN,DIRECT', 'MATCH,REJECT']";
        // 没有自带的名单时两份都缺。
        let (draft, wanted) = read(text, &home);
        let kinds: Vec<_> = wanted.iter().map(|w| w.kind).collect();
        assert_eq!(kinds, [GeoKind::Country, GeoKind::Sites]);
        assert!(wanted.iter().all(|w| w.via == Some(Aim::Refuse) && w.url.starts_with(HOME)));
        assert!(draft.set.is_empty() && draft.geo.country.is_some() && draft.geo.sites.is_some());

        for file in ["cn_domain.mrs", "cn_ip.mrs"] {
            std::fs::write(home.join("geodata").join(file), "").unwrap();
        }
        let (draft, wanted) = read(text, &home);
        assert!(wanted.is_empty() && draft.geo == Default::default());
        assert_eq!(draft.set.len(), 2);
        draft.check().unwrap();

        // 还用到别的国家，才要下载；地址照配置里写的。
        let text = "geox-url: {mmdb: 'https://a.example/x'}
rules: ['GEOIP,CN,DIRECT', 'AND,((GEOIP,US),(NETWORK,tcp)),REJECT', 'MATCH,DIRECT']";
        let (draft, wanted) = read(text, &home);
        assert_eq!(wanted.len(), 1);
        assert_eq!((&*wanted[0].url, &wanted[0].via), ("https://a.example/x", &Some(Aim::Direct)));
        assert_eq!(draft.geo.country, Some(home.join("geoip.metadb")));

        std::fs::write(home.join("Country.mmdb"), "").unwrap();
        let (draft, wanted) = read(text, &home);
        assert!(wanted.is_empty());
        assert_eq!(draft.geo.country, Some(home.join("Country.mmdb")));
        std::fs::remove_dir_all(&home).unwrap();
    }
}
