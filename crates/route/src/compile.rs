//! 把计划里的 `When` 条件编译成紧凑的运行时条件树。
//!
//! 管：两阶段编译（先收集用到的 `geosite`/`geoip` 类别，一次读完立刻释放原文），
//! 校验 `Book::names` 与 `Book::addresses` 的条件种类限制，以及编译混合规则集的复杂条目。
//! 不管：运行时求值（在 `eval`）、文件格式解析。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};

use model::{Rule, SetKind, To, When};
use regex::RegexSet;

use crate::address::{AddressSet, AddressSetBuilder, IpTail};
use crate::clash::MixedExpr;
use crate::domain::{DomainSet, DomainSetBuilder, REGEX_SIZE_LIMIT, compile_regex_sets};
use crate::eval::{AsnCheck, CompiledRule, Cond, CountryCheck, MmdbCountry, Verdict};
use crate::geo::GeoStore;
use crate::geodat::{SiteQuery, load_geoip_file, load_geosite_file};
use crate::index::Builder;
use crate::needs::{self, GeoNeeds};
use crate::set::SetSlot;
use crate::{AddressCheck, NameCheck, RouteError, Rules};

type SetMap = HashMap<Box<str>, Arc<SetSlot>>;
type Validator = fn(&When, usize, &SetMap) -> Result<(), &'static str>;

/// `When` 组合条件的最大嵌套层数，防止恶意深层嵌套导致栈溢出。
pub(crate) const MAX_WHEN_DEPTH: usize = 32;

struct LoadedGeo {
    /// 整份读不了就是空的。
    sites: Option<HashMap<SiteQuery, Arc<DomainSet>>>,
    geoip: Option<HashMap<Box<str>, Arc<AddressSet>>>,
    use_geoip: bool,
}

impl LoadedGeo {
    /// 缺文件、缺分类都不算错，记下来就行。
    fn load(needs: &GeoNeeds, geo: &GeoStore) -> Self {
        let wanted: Vec<SiteQuery> = needs.sites.iter().cloned().collect();
        let sites = match geo.sites_path.as_deref() {
            _ if wanted.is_empty() => Ok(HashMap::new()),
            None => Err("没有写在哪里"),
            Some(path) => load_geosite_file(path, &wanted),
        };
        let codes: Vec<Box<str>> = needs.geoip.iter().cloned().collect();
        let geoip = match geo.addresses_path.as_deref() {
            Some(path) if !codes.is_empty() => load_geoip_file(path, &codes),
            _ => Ok(HashMap::new()),
        };
        // 整份都用不了时说一次就够，不用每个分类再说一遍。
        let note = |what: &str, why: &str| geo.note_gap(format!("{what}：{why}"));
        Self {
            sites: sites.inspect_err(|why| note("域名分类库", why)).map(shared).ok(),
            geoip: geoip.inspect_err(|why| note("地址地区库", why)).map(shared).ok(),
            use_geoip: geo.addresses_path.is_some(),
        }
    }
}

fn shared<K: std::hash::Hash + Eq, V>(table: HashMap<K, V>) -> HashMap<K, Arc<V>> {
    table.into_iter().map(|(k, v)| (k, Arc::new(v))).collect()
}

/// 缺了要用的数据，或者条件本身看不懂：这个条件永远是“还不知道”，和没取到的规则集一样对待。
fn unknown() -> Cond {
    static NEVER_LOADED: LazyLock<Arc<SetSlot>> = LazyLock::new(|| Arc::new(SetSlot::never()));
    Cond::Set([NEVER_LOADED.clone()].into())
}

/// 有的找到了、有的没找到：找到的照样算，都对不上时才是“还不知道”。
fn with_unknown(found: Cond, some_missing: bool) -> Cond {
    if some_missing { Cond::Either([found, unknown()].into()) } else { found }
}

/// 编多少条叫一声 `breathe`。
const BREATH: u32 = 1 << 14;

/// 两阶段编译整组规则，并收集可能触发 `Unsure` 的候选规则。
/// `tabled` 为假时一条也不合进表里，只有测试这样用。
pub(crate) fn compile_rules(
    rules: Vec<Rule<To>>,
    geo: &GeoStore,
    sets: &HashMap<Box<str>, Arc<SetSlot>>,
    tabled: bool,
    breathe: fn(),
) -> Result<Rules, RouteError> {
    if u32::try_from(rules.len()).is_err() {
        return Err(RouteError::Rule { at: 1, why: "规则数量超出上限" });
    }
    let mut needs = GeoNeeds::default();
    for (idx, rule) in rules.iter().enumerate() {
        needs::of_when(&rule.when, 0, &mut needs)
            .map_err(|why| RouteError::Rule { at: idx + 1, why })?;
    }
    let loaded = LoadedGeo::load(&needs, geo);
    let mut index = Builder::new();
    let (mut others, mut unsure_candidates) = (Vec::new(), Vec::new());
    let (mut to, mut ways, mut known) =
        (Vec::with_capacity(rules.len()), Vec::new(), HashMap::new());
    for (at, rule) in (0_u32..).zip(rules) {
        let wrong = |why| RouteError::Rule { at: at as usize + 1, why };
        if at % BREATH == BREATH - 1 {
            breathe();
        }
        to.push(*known.entry(rule.to).or_insert_with(|| {
            ways.push(rule.to);
            ways.len() as u32 - 1
        }));
        if tabled && index.add(at, &rule).map_err(wrong)? {
            continue;
        }
        let cond = compile_when(&rule.when, false, 0, geo, &loaded, Some(sets)).map_err(wrong)?;
        if !matches!(rule.to, To::Direct | To::Refuse) && cond.uses_sets() {
            unsure_candidates.push(at);
        }
        others.push((at, CompiledRule { cond, look_up: rule.look_up }));
    }
    Ok(Rules {
        index: index.build(),
        others: others.into_boxed_slice(),
        to: to.into_boxed_slice(),
        ways: ways.into_boxed_slice(),
        unsure_candidates: unsure_candidates.into_boxed_slice(),
    })
}

/// 为 `Book::names` 编译只看域名的条件列表。
pub(crate) fn compile_names(
    when: &[When],
    geo: &GeoStore,
    sets: &HashMap<Box<str>, Arc<SetSlot>>,
) -> Result<NameCheck, RouteError> {
    if when.is_empty() {
        return Ok(Arc::new(|_| false));
    }
    let cond = compile_checked_either(when, geo, sets, validate_name_only)?;
    Ok(Arc::new(move |name: &str| cond.eval_name(name) == Verdict::Hit))
}

/// 为 `Book::addresses` 编译只看地址的条件列表。
pub(crate) fn compile_addresses(
    when: &[When],
    geo: &GeoStore,
    sets: &HashMap<Box<str>, Arc<SetSlot>>,
) -> Result<AddressCheck, RouteError> {
    if when.is_empty() {
        return Ok(Arc::new(|_| false));
    }
    let cond = compile_checked_either(when, geo, sets, validate_addr_only)?;
    Ok(Arc::new(move |ip: IpAddr| cond.eval_addr(ip) == Verdict::Hit))
}

fn compile_checked_either(
    when: &[When],
    geo: &GeoStore,
    sets: &SetMap,
    validate: Validator,
) -> Result<Cond, RouteError> {
    let mut needs = GeoNeeds::default();
    for item in when {
        validate(item, 0, sets).map_err(RouteError::When)?;
        needs::of_when(item, 0, &mut needs).map_err(RouteError::When)?;
    }
    let loaded = LoadedGeo::load(&needs, geo);
    let children: Result<Vec<_>, _> =
        when.iter().map(|w| compile_when(w, false, 0, geo, &loaded, Some(sets))).collect();
    Ok(Cond::Either(children.map_err(RouteError::When)?.into_boxed_slice()))
}

/// 编译混合规则集里的复杂条目；单条编译失败只计入 `bad` 而不让整份规则集失败。
pub(crate) fn compile_mixed_exprs(
    exprs: Vec<MixedExpr>,
    geo: &GeoStore,
) -> (Box<[Cond]>, usize, usize) {
    if exprs.is_empty() {
        return (Box::default(), 0, 0);
    }
    let mut needs = GeoNeeds::default();
    exprs.iter().for_each(|expr| needs::of_mixed(expr, 0, &mut needs));
    let loaded = LoadedGeo::load(&needs, geo);
    let mut out = Vec::with_capacity(exprs.len());
    let (mut ok, mut bad) = (0usize, 0usize);
    for expr in exprs {
        match compile_mixed_one(&expr, 0, geo, &loaded) {
            Ok(cond) => {
                out.push(cond);
                ok += 1;
            }
            Err(_) => bad += 1,
        }
    }
    (out.into_boxed_slice(), ok, bad)
}

fn compile_mixed_one(
    expr: &MixedExpr,
    depth: usize,
    geo: &GeoStore,
    loaded: &LoadedGeo,
) -> Result<Cond, &'static str> {
    if depth >= MAX_WHEN_DEPTH {
        return Err("条件嵌套太深");
    }
    match expr {
        MixedExpr::When { when, no_resolve } => {
            compile_when(when, *no_resolve, depth, geo, loaded, None)
        }
        MixedExpr::All(list) => {
            let out: Result<Vec<_>, _> =
                list.iter().map(|i| compile_mixed_one(i, depth + 1, geo, loaded)).collect();
            Ok(Cond::All(out?.into_boxed_slice()))
        }
        MixedExpr::Either(list) => {
            let out: Result<Vec<_>, _> =
                list.iter().map(|i| compile_mixed_one(i, depth + 1, geo, loaded)).collect();
            Ok(Cond::Either(out?.into_boxed_slice()))
        }
        MixedExpr::Not(inner) => {
            Ok(Cond::Not(Box::new(compile_mixed_one(inner, depth + 1, geo, loaded)?)))
        }
    }
}

fn validate_name_only(
    when: &When,
    depth: usize,
    sets: &HashMap<Box<str>, Arc<SetSlot>>,
) -> Result<(), &'static str> {
    if depth >= MAX_WHEN_DEPTH {
        return Err("条件嵌套太深");
    }
    match when {
        When::Always
        | When::Name(_)
        | When::Suffix(_)
        | When::Keyword(_)
        | When::Wildcard(_)
        | When::Pattern(_)
        | When::Site(_) => Ok(()),
        When::Set(names) => {
            check_set_kind(names, sets, SetKind::Names, "域名条件里只能引用域名类规则集")
        }
        When::All(list) | When::Either(list) => {
            list.iter().try_for_each(|w| validate_name_only(w, depth + 1, sets))
        }
        When::Not(inner) | When::Known(inner) => validate_name_only(inner, depth + 1, sets),
        _ => Err("这里只能写看域名的条件"),
    }
}

fn validate_addr_only(
    when: &When,
    depth: usize,
    sets: &HashMap<Box<str>, Arc<SetSlot>>,
) -> Result<(), &'static str> {
    if depth >= MAX_WHEN_DEPTH {
        return Err("条件嵌套太深");
    }
    match when {
        When::Always
        | When::Address(_)
        | When::AddressTail(_)
        | When::Country(_)
        | When::Asn(_) => Ok(()),
        When::Set(names) => {
            check_set_kind(names, sets, SetKind::Addresses, "地址条件里只能引用地址类规则集")
        }
        When::All(list) | When::Either(list) => {
            list.iter().try_for_each(|w| validate_addr_only(w, depth + 1, sets))
        }
        When::Not(inner) | When::Known(inner) => validate_addr_only(inner, depth + 1, sets),
        _ => Err("这里只能写看地址的条件"),
    }
}

fn check_set_kind(
    names: &[Box<str>],
    sets: &HashMap<Box<str>, Arc<SetSlot>>,
    want: SetKind,
    wrong: &'static str,
) -> Result<(), &'static str> {
    for name in names {
        let slot = sets.get(name.as_ref()).ok_or("引用的规则集不存在")?;
        if slot.kind != want {
            return Err(wrong);
        }
    }
    Ok(())
}

fn compile_when(
    when: &When,
    no_resolve: bool,
    depth: usize,
    geo: &GeoStore,
    loaded: &LoadedGeo,
    sets: Option<&HashMap<Box<str>, Arc<SetSlot>>>,
) -> Result<Cond, &'static str> {
    if depth >= MAX_WHEN_DEPTH {
        return Err("条件嵌套太深");
    }
    match when {
        When::Always => Ok(Cond::Always),
        When::Unsure => Ok(unknown()),
        When::Name(items) => compile_domain_list(items, |b, s| b.add_full(s)),
        When::Suffix(items) => compile_domain_list(items, |b, s| b.add_suffix(s)),
        When::Keyword(items) => compile_domain_list(items, |b, s| b.add_keyword(s)),
        When::Wildcard(items) => compile_domain_list(items, |b, s| b.add_wildcard(s)),
        When::Pattern(items) => compile_domain_list(items, |b, s| b.add_pattern(s)),
        When::Site(items) => compile_site_list(items, geo, loaded),
        When::Address(items) if items.is_empty() => Ok(Cond::Never),
        When::Address(items) => {
            Ok(Cond::TargetAddress { set: compile_addr_list(items)?, no_resolve })
        }
        When::AddressTail(items) if items.is_empty() => Ok(Cond::Never),
        When::AddressTail(items) => {
            Ok(Cond::TargetTail { tails: compile_tail_list(items)?, no_resolve })
        }
        When::Country(items) if items.is_empty() => Ok(Cond::Never),
        When::Country(items) => {
            let (check, missing) = compile_country(items, geo, loaded)?;
            Ok(with_unknown(Cond::TargetCountry { check, no_resolve }, missing))
        }
        When::Asn(items) if items.is_empty() => Ok(Cond::Never),
        When::Asn(items) => Ok(compile_asn(items, geo)
            .map_or_else(unknown, |check| Cond::TargetAsn { check, no_resolve })),
        When::From(items) if items.is_empty() => Ok(Cond::Never),
        When::From(items) => Ok(Cond::FromAddress(compile_addr_list(items)?)),
        When::FromTail(items) if items.is_empty() => Ok(Cond::Never),
        When::FromTail(items) => Ok(Cond::FromTail(compile_tail_list(items)?)),
        When::FromCountry(items) if items.is_empty() => Ok(Cond::Never),
        When::FromCountry(items) => {
            let (check, missing) = compile_country(items, geo, loaded)?;
            Ok(with_unknown(Cond::FromCountry(check), missing))
        }
        When::FromAsn(items) if items.is_empty() => Ok(Cond::Never),
        When::FromAsn(items) => Ok(compile_asn(items, geo).map_or_else(unknown, Cond::FromAsn)),
        When::FromPort(ports) => Ok(Cond::FromPort(ports.clone().into_boxed_slice())),
        When::Entry(items) => Ok(Cond::Entry(items.clone().into_boxed_slice())),
        When::EntryPort(ports) => Ok(Cond::EntryPort(ports.clone().into_boxed_slice())),
        When::EntryKind(items) => Ok(Cond::EntryKind(items.clone().into_boxed_slice())),
        When::EntryUser(items) => Ok(Cond::EntryUser(items.clone().into_boxed_slice())),
        When::Program(items) if items.is_empty() => Ok(Cond::Never),
        When::Program(items) => Ok(Cond::Program(items.clone().into_boxed_slice())),
        When::ProgramPath(items) if items.is_empty() => Ok(Cond::Never),
        When::ProgramPath(items) => Ok(Cond::ProgramPath(items.clone().into_boxed_slice())),
        When::ProgramPattern(items) if items.is_empty() => Ok(Cond::Never),
        When::ProgramPattern(items) => Ok(Cond::ProgramPattern(compile_program_regex(items)?)),
        When::ProgramPathPattern(items) if items.is_empty() => Ok(Cond::Never),
        When::ProgramPathPattern(items) => {
            Ok(Cond::ProgramPathPattern(compile_program_regex(items)?))
        }
        When::UserId(uids) if uids.is_empty() => Ok(Cond::Never),
        When::UserId(uids) => {
            let mut sorted = uids.clone();
            sorted.sort_unstable();
            sorted.dedup();
            Ok(Cond::UserId(sorted.into_boxed_slice()))
        }
        When::Port(ports) => Ok(Cond::Port(ports.clone().into_boxed_slice())),
        When::Transport(t) => Ok(Cond::Transport(*t)),
        When::Set(names) => compile_set_refs(names, sets, false),
        When::FromSet(names) => compile_set_refs(names, sets, true),
        When::All(list) => compile_branch(list, false, no_resolve, depth, geo, loaded, sets),
        When::Either(list) => compile_branch(list, true, no_resolve, depth, geo, loaded, sets),
        When::Not(inner) => {
            let inner = compile_when(inner, no_resolve, depth + 1, geo, loaded, sets)?;
            Ok(Cond::Not(Box::new(inner)))
        }
        When::Known(inner) => {
            let inner = compile_when(inner, true, depth + 1, geo, loaded, sets)?;
            Ok(Cond::Known(Box::new(inner)))
        }
    }
}

fn compile_branch(
    list: &[When],
    is_either: bool,
    no_resolve: bool,
    depth: usize,
    geo: &GeoStore,
    loaded: &LoadedGeo,
    sets: Option<&HashMap<Box<str>, Arc<SetSlot>>>,
) -> Result<Cond, &'static str> {
    let mut out = Vec::with_capacity(list.len());
    for child in list {
        out.push(compile_when(child, no_resolve, depth + 1, geo, loaded, sets)?);
    }
    Ok(if is_either {
        Cond::Either(out.into_boxed_slice())
    } else {
        Cond::All(out.into_boxed_slice())
    })
}

fn compile_domain_list(
    items: &[Box<str>],
    add: fn(&mut DomainSetBuilder, &str) -> bool,
) -> Result<Cond, &'static str> {
    if items.is_empty() {
        return Ok(Cond::Never);
    }
    let mut builder = DomainSetBuilder::new();
    for item in items {
        if !add(&mut builder, item) {
            return Err("域名条件写得不对");
        }
    }
    Ok(Cond::Domain(builder.build()?))
}

fn compile_site_list(
    items: &[Box<str>],
    geo: &GeoStore,
    loaded: &LoadedGeo,
) -> Result<Cond, &'static str> {
    if items.is_empty() {
        return Ok(Cond::Never);
    }
    let mut out = Vec::with_capacity(items.len());
    for raw in items {
        let query = SiteQuery::parse(raw).ok_or("域名分类写法不对")?;
        match loaded.sites.as_ref().map(|all| all.get(&query)) {
            Some(Some(set)) => out.push(Arc::clone(set)),
            Some(None) => geo.note_gap(format!("域名分类：{raw}")),
            None => {}
        }
    }
    let missing = out.len() < items.len();
    Ok(with_unknown(Cond::Site(out.into_boxed_slice()), missing))
}

fn compile_addr_list(items: &[Box<str>]) -> Result<AddressSet, &'static str> {
    let mut builder = AddressSetBuilder::new();
    for item in items {
        if !builder.add_str(item) {
            return Err("地址段写得不对");
        }
    }
    Ok(builder.build())
}

fn compile_tail_list(items: &[Box<str>]) -> Result<Box<[IpTail]>, &'static str> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(IpTail::parse(item).ok_or("地址尾部掩码写得不对")?);
    }
    Ok(out.into_boxed_slice())
}

/// 第二个结果：有没有找不到的。
fn compile_country(
    items: &[Box<str>],
    geo: &GeoStore,
    loaded: &LoadedGeo,
) -> Result<(CountryCheck, bool), &'static str> {
    let (mut lan, mut wanted) = (false, 0);
    let mut dat_sets = Vec::new();
    let mut mmdb_codes: Vec<Box<str>> = Vec::new();
    for raw in items {
        let code = raw.trim();
        if code.is_empty() {
            return Err("国家代号不能为空");
        }
        if code.eq_ignore_ascii_case("LAN") {
            lan = true;
            continue;
        }
        wanted += 1;
        if loaded.use_geoip {
            let key = code.to_ascii_lowercase();
            match loaded.geoip.as_ref().map(|all| all.get(key.as_str())) {
                Some(Some(set)) => dat_sets.push(Arc::clone(set)),
                Some(None) => geo.note_gap(format!("地址分类：{code}")),
                None => {}
            }
        } else {
            mmdb_codes.push(code.to_ascii_uppercase().into());
        }
    }
    let mut found = dat_sets.len();
    let mut mmdb = None;
    if !mmdb_codes.is_empty() {
        match geo.country_reader() {
            Ok(reader) => {
                found += mmdb_codes.len();
                let wanted = mmdb_codes.into_boxed_slice();
                mmdb = Some(MmdbCountry { reader: Arc::clone(reader), wanted });
            }
            Err(why) => geo.note_gap(format!("国家数据：{why}")),
        }
    }
    Ok((CountryCheck { lan, dat_sets: dat_sets.into_boxed_slice(), mmdb }, found < wanted))
}

fn compile_asn(items: &[u32], geo: &GeoStore) -> Option<AsnCheck> {
    let reader = match geo.asn_reader() {
        Ok(reader) => Arc::clone(reader),
        Err(why) => {
            geo.note_gap(format!("运营商数据：{why}"));
            return None;
        }
    };
    let mut asns = items.to_vec();
    asns.sort_unstable();
    asns.dedup();
    Some(AsnCheck { reader, asns: asns.into_boxed_slice() })
}

fn compile_program_regex(items: &[Box<str>]) -> Result<Box<[RegexSet]>, &'static str> {
    let list: Vec<String> = items.iter().map(|s| s.to_string()).collect();
    compile_regex_sets(&list, true, true, REGEX_SIZE_LIMIT)
}

fn compile_set_refs(
    names: &[Box<str>],
    sets: Option<&HashMap<Box<str>, Arc<SetSlot>>>,
    is_from: bool,
) -> Result<Cond, &'static str> {
    if names.is_empty() {
        return Ok(Cond::Never);
    }
    let sets = sets.ok_or("规则集里不允许嵌套引用规则集")?;
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let slot = sets.get(name.as_ref()).ok_or("引用的规则集不存在")?;
        if is_from && slot.kind == SetKind::Names {
            return Err("来源规则集不能引用纯域名类规则集");
        }
        out.push(Arc::clone(slot));
    }
    Ok(if is_from {
        Cond::FromSet(out.into_boxed_slice())
    } else {
        Cond::Set(out.into_boxed_slice())
    })
}
