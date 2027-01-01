//! 域名集合：用带随机钥匙的 64 位散列存大批量域名，用一次扫完的多模式匹配查关键词和正则。
//!
//! 管：精确域名、后缀（含自身与下级）、仅下级、单级下级、关键词、通配符、正则的编译与查找。
//! 不管：规则集文件格式解析、geosite.dat 读取、条件组合逻辑。

use std::borrow::Cow;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

use regex::{RegexBuilder, RegexSet, RegexSetBuilder};

/// 域名总长度上限（RFC 1035 第 2.3.4 节）。
const MAX_DOMAIN_LEN: usize = 253;
/// 单个标签（两个点之间）长度上限（RFC 1035 第 2.3.4 节）。
const MAX_LABEL_LEN: usize = 63;

/// 单条正则字符串的长度上限，防止恶意长模式拖慢编译。
pub(crate) const MAX_REGEX_LEN: usize = 4096;
/// 单个正则编译后占用的内存上限。
pub(crate) const REGEX_SIZE_LIMIT: usize = 2 << 20;
/// 单个正则 DFA 缓存上限。
pub(crate) const REGEX_DFA_LIMIT: usize = 2 << 20;
/// 多关键词/多通配符合并成一个 `RegexSet` 时的编译上限；超出时自动拆分成多组。
const MULTI_SET_SIZE_LIMIT: usize = 8 << 20;

/// 编译好的域名匹配集合。
///
/// 精确、后缀、仅下级、单级下级四类各放进排好序的 `Box<[u64]>`，每条固定占 8 字节；
/// 散列钥匙每次构造时从系统随机取，防止外部构造碰撞。
pub(crate) struct DomainSet {
    hasher: RandomState,
    full: Box<[u64]>,
    suffix: Box<[u64]>,
    sub_only: Box<[u64]>,
    one_level: Box<[u64]>,
    keywords: Box<[RegexSet]>,
    wildcards: Box<[RegexSet]>,
    patterns: Box<[RegexSet]>,
}

impl DomainSet {
    /// 检查一个域名是否对得上集合里的任意一项。大小写不分，末尾带一个点也能认。
    pub(crate) fn matches(&self, raw: &str) -> bool {
        let domain = raw.strip_suffix('.').unwrap_or(raw);
        if domain.is_empty() {
            return false;
        }
        if self.matches_hashes(domain) {
            return true;
        }
        if !self.keywords.is_empty() || !self.wildcards.is_empty() {
            let lower = ascii_lower(domain);
            if self.keywords.iter().any(|set| set.is_match(&lower))
                || self.wildcards.iter().any(|set| set.is_match(&lower))
            {
                return true;
            }
        }
        self.patterns.iter().any(|set| set.is_match(domain))
    }

    fn matches_hashes(&self, domain: &str) -> bool {
        let all = [&self.full, &self.suffix, &self.sub_only, &self.one_level];
        if all.iter().all(|one| one.is_empty()) {
            return false;
        }
        each_hash(&self.hasher, domain, |shape, hash| {
            let one = match shape {
                Shape::Full => &self.full,
                Shape::Suffix => &self.suffix,
                Shape::SubOnly => &self.sub_only,
                Shape::OneLevel => &self.one_level,
            };
            one.binary_search(&hash).is_ok()
        })
    }

    /// 供测试检查散列数组与结构体本身占用的内存字节数。
    #[cfg(test)]
    pub(crate) fn hash_memory_bytes(&self) -> usize {
        let count =
            self.full.len() + self.suffix.len() + self.sub_only.len() + self.one_level.len();
        std::mem::size_of::<Self>() + count * std::mem::size_of::<u64>()
    }
}

/// 能用散列查的四种写法。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shape {
    Full,
    Suffix,
    SubOnly,
    OneLevel,
}

/// 一个域名要在哪几种写法里查哪几个散列。`see` 回真就不再往下看，结果也是真。
pub(crate) fn each_hash(
    hasher: &RandomState,
    domain: &str,
    mut see: impl FnMut(Shape, u64) -> bool,
) -> bool {
    let whole = hash_lower(hasher, &model::plain_name(domain));
    if see(Shape::Full, whole) || see(Shape::Suffix, whole) {
        return true;
    }
    let (mut rest, mut first) = (domain, true);
    while let Some((label, parent)) = rest.split_once('.') {
        if label.is_empty() || parent.is_empty() {
            return false;
        }
        let hash = hash_lower(hasher, parent);
        if first && see(Shape::OneLevel, hash)
            || see(Shape::Suffix, hash)
            || see(Shape::SubOnly, hash)
        {
            return true;
        }
        (rest, first) = (parent, false);
    }
    false
}

/// 收集域名规则并一次性构建成紧凑的 `DomainSet`。
pub(crate) struct DomainSetBuilder {
    hasher: RandomState,
    full: Vec<u64>,
    suffix: Vec<u64>,
    sub_only: Vec<u64>,
    one_level: Vec<u64>,
    keywords: Vec<String>,
    wildcards: Vec<String>,
    patterns: Vec<String>,
}

impl DomainSetBuilder {
    pub(crate) fn new() -> Self {
        Self {
            hasher: RandomState::new(),
            full: Vec::new(),
            suffix: Vec::new(),
            sub_only: Vec::new(),
            one_level: Vec::new(),
            keywords: Vec::new(),
            wildcards: Vec::new(),
            patterns: Vec::new(),
        }
    }

    pub(crate) fn hasher(&self) -> &RandomState {
        &self.hasher
    }

    /// 把收到的散列都拿走，钥匙留着，接着还能收。
    pub(crate) fn take_hashes(&mut self) -> impl Iterator<Item = (Shape, u64)> {
        let all = [
            (Shape::Full, &mut self.full),
            (Shape::Suffix, &mut self.suffix),
            (Shape::SubOnly, &mut self.sub_only),
            (Shape::OneLevel, &mut self.one_level),
        ];
        all.into_iter().flat_map(|(shape, from)| from.drain(..).map(move |hash| (shape, hash)))
    }

    pub(crate) fn add_full(&mut self, raw: &str) -> bool {
        let domain = raw.strip_suffix('.').unwrap_or(raw);
        if domain.is_empty() {
            return false;
        }
        self.full.push(hash_lower(&self.hasher, &model::plain_name(domain)));
        true
    }

    pub(crate) fn add_suffix(&mut self, raw: &str) -> bool {
        let domain = raw.strip_prefix('.').unwrap_or(raw);
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        if domain.is_empty() {
            return false;
        }
        self.suffix.push(hash_lower(&self.hasher, &model::plain_name(domain)));
        true
    }

    pub(crate) fn add_sub_only(&mut self, raw: &str) -> bool {
        let domain = raw.strip_suffix('.').unwrap_or(raw);
        if domain.is_empty() {
            return false;
        }
        self.sub_only.push(hash_lower(&self.hasher, &model::plain_name(domain)));
        true
    }

    pub(crate) fn add_one_level(&mut self, raw: &str) -> bool {
        let domain = raw.strip_suffix('.').unwrap_or(raw);
        if domain.is_empty() {
            return false;
        }
        self.one_level.push(hash_lower(&self.hasher, &model::plain_name(domain)));
        true
    }

    pub(crate) fn add_keyword(&mut self, raw: &str) -> bool {
        if raw.is_empty() {
            return false;
        }
        // 转成小写字面量，编译时关闭大小写折叠与 Unicode 展开，多关键词扫描更快也更省内存。
        self.keywords.push(regex::escape(&raw.to_ascii_lowercase()));
        true
    }

    pub(crate) fn add_wildcard(&mut self, raw: &str) -> bool {
        let pat = raw.strip_suffix('.').unwrap_or(raw);
        if pat.is_empty() || pat.len() > MAX_REGEX_LEN {
            return false;
        }
        self.wildcards.push(wildcard_to_regex(&pat.to_ascii_lowercase()));
        true
    }

    /// 域名规则集里的星号只代表一段，不跨点。和 `DOMAIN-WILDCARD` 不一样。
    fn add_levels(&mut self, item: &str) -> bool {
        let lower = item.to_ascii_lowercase();
        let (before, rest) = match (lower.strip_prefix("+."), lower.strip_prefix('.')) {
            (Some(rest), _) => ("(?:.+[.])?", rest),
            (_, Some(rest)) => (".+[.]", rest),
            _ => ("", &*lower),
        };
        if !is_valid_wildcard_domain(rest) {
            return false;
        }
        let parts: Vec<String> = rest.split('*').map(regex::escape).collect();
        self.wildcards.push(format!("(?s)^{before}{}$", parts.join("[^.]+")));
        true
    }

    pub(crate) fn add_pattern(&mut self, raw: &str) -> bool {
        if raw.is_empty() || raw.len() > MAX_REGEX_LEN {
            return false;
        }
        self.patterns.push(raw.to_owned());
        true
    }

    /// 解析 `SetKind::Names` 规则集里的单条写法：
    /// `a.example`、`+.a.example`、`.a.example`、`*.a.example` 以及中间带 `*` 的。
    pub(crate) fn add_names_entry(&mut self, raw: &str) -> bool {
        let item = &*model::plain_name(raw.trim());
        if item.is_empty() || item.contains('?') {
            return false;
        }
        if item.strip_prefix("*.").unwrap_or(item).contains('*') {
            return self.add_levels(item);
        }
        if let Some(rest) = item.strip_prefix("+.") {
            return is_valid_domain(rest) && self.add_suffix(rest);
        }
        if let Some(rest) = item.strip_prefix("*.") {
            return is_valid_domain(rest) && self.add_one_level(rest);
        }
        if let Some(rest) = item.strip_prefix('.') {
            return is_valid_domain(rest) && self.add_sub_only(rest);
        }
        is_valid_domain(item) && self.add_full(item)
    }

    pub(crate) fn build(mut self) -> Result<DomainSet, &'static str> {
        let full = finalize_hashes(self.full);
        let suffix = finalize_hashes(self.suffix);
        let sub_only = finalize_hashes(self.sub_only);
        let one_level = finalize_hashes(self.one_level);

        self.keywords.sort_unstable();
        self.keywords.dedup();
        self.wildcards.sort_unstable();
        self.wildcards.dedup();
        self.patterns.sort_unstable();
        self.patterns.dedup();

        let keywords = compile_regex_sets(&self.keywords, false, false, MULTI_SET_SIZE_LIMIT)?;
        let wildcards = compile_regex_sets(&self.wildcards, false, true, MULTI_SET_SIZE_LIMIT)?;
        let patterns = compile_regex_sets(&self.patterns, true, true, MULTI_SET_SIZE_LIMIT)?;

        Ok(DomainSet {
            hasher: self.hasher,
            full,
            suffix,
            sub_only,
            one_level,
            keywords,
            wildcards,
            patterns,
        })
    }
}

fn finalize_hashes(mut items: Vec<u64>) -> Box<[u64]> {
    items.sort_unstable();
    items.dedup();
    items.into_boxed_slice()
}

/// 不分配堆内存地按 ASCII 小写计算 64 位带钥匙散列。
fn hash_lower(state: &RandomState, text: &str) -> u64 {
    let bytes = text.as_bytes();
    let mut hasher = state.build_hasher();
    if !bytes.iter().any(u8::is_ascii_uppercase) {
        hasher.write(bytes);
    } else {
        let mut buf = [0u8; 64];
        for chunk in bytes.chunks(buf.len()) {
            let len = chunk.len();
            for (dst, src) in buf.iter_mut().zip(chunk) {
                *dst = src.to_ascii_lowercase();
            }
            if let Some(slice) = buf.get(..len) {
                hasher.write(slice);
            }
        }
    }
    hasher.finish()
}

fn ascii_lower(text: &str) -> Cow<'_, str> {
    if text.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(text.to_ascii_lowercase())
    } else {
        Cow::Borrowed(text)
    }
}

/// 把 `*`（任意多个字符）和 `?`（一个字符）转成整串匹配的正则，并合并连续 `*` 避免状态膨胀。
pub(crate) fn wildcard_to_regex(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 8);
    out.push_str("(?s)^");
    let mut prev_star = false;
    for ch in pattern.chars() {
        match ch {
            '*' => {
                if !prev_star {
                    out.push_str(".*");
                    prev_star = true;
                }
            }
            '?' => {
                out.push('.');
                prev_star = false;
            }
            other => {
                prev_star = false;
                let mut tmp = [0u8; 4];
                out.push_str(&regex::escape(other.encode_utf8(&mut tmp)));
            }
        }
    }
    out.push('$');
    out
}

/// 把一批正则编译成一个或多个带大小限制的 `RegexSet`。
///
/// 先尝试整批编译（一次扫描全部模式）；若因模式太多撞到 `set_limit` 则二分拆批，
/// 但单条正则自身超限或语法错误仍立刻报错，防止恶意模式耗尽内存。
pub(crate) fn compile_regex_sets(
    patterns: &[String],
    case_insensitive: bool,
    unicode: bool,
    set_limit: usize,
) -> Result<Box<[RegexSet]>, &'static str> {
    if patterns.is_empty() {
        return Ok(Box::default());
    }
    for pat in patterns {
        if pat.len() > MAX_REGEX_LEN {
            return Err("正则表达式太长");
        }
    }
    let mut out = Vec::new();
    compile_regex_chunk(patterns, case_insensitive, unicode, set_limit, &mut out)?;
    Ok(out.into_boxed_slice())
}

fn compile_regex_chunk(
    patterns: &[String],
    case_insensitive: bool,
    unicode: bool,
    set_limit: usize,
    out: &mut Vec<RegexSet>,
) -> Result<(), &'static str> {
    let mut builder = RegexSetBuilder::new(patterns);
    builder
        .case_insensitive(case_insensitive)
        .unicode(unicode)
        .size_limit(set_limit)
        .dfa_size_limit(REGEX_DFA_LIMIT);
    match builder.build() {
        Ok(set) => {
            out.push(set);
            Ok(())
        }
        Err(regex::Error::CompiledTooBig(_)) if patterns.len() > 1 => {
            let mid = patterns.len() / 2;
            let (left, right) = patterns.split_at(mid);
            compile_regex_chunk(left, case_insensitive, unicode, set_limit, out)?;
            compile_regex_chunk(right, case_insensitive, unicode, set_limit, out)
        }
        Err(regex::Error::CompiledTooBig(_)) => Err("正则表达式太大"),
        Err(_) => Err("正则表达式写得不对"),
    }
}

/// 单独校验一条正则是否合法且不超过编译大小限制。
pub(crate) fn validate_single_regex(
    pattern: &str,
    case_insensitive: bool,
) -> Result<(), &'static str> {
    if pattern.len() > MAX_REGEX_LEN {
        return Err("正则表达式太长");
    }
    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_LIMIT)
        .build()
        .map(|_| ())
        .map_err(|e| match e {
            regex::Error::CompiledTooBig(_) => "正则表达式太大",
            _ => "正则表达式写得不对",
        })
}

fn is_valid_domain(raw: &str) -> bool {
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.is_empty() || name.len() > MAX_DOMAIN_LEN {
        return false;
    }
    name.split('.').all(|label| {
        (1..=MAX_LABEL_LEN).contains(&label.len())
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}

fn is_valid_wildcard_domain(raw: &str) -> bool {
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.is_empty() || name.len() > MAX_DOMAIN_LEN || name.contains("..") {
        return false;
    }
    if name.starts_with('.') {
        return false;
    }
    name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*' | b'?'))
}
