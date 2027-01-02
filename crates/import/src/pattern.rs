//! 线路组和线路提供者的正则筛选器。
//!
//! 管：把 Clash 订阅里常见的筛选正则编成 Rust 的 `regex`，并改写常见的环视写法
//! （比如 `^(?!.*(a|b))`、`^((?!a|b).)*$`、`^(?=.*a)(?!.*b)`）。
//! 不管：线路组里的其他过滤逻辑。

use regex::{Regex, RegexBuilder};

/// 限制单个正则编译后的状态机大小，防止恶意构造消耗大量内存。
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// 编好的筛选器。支持普通正则，也支持拆解后的多条正/负环视条件。
pub(crate) enum Matcher {
    Plain(Regex),
    Combo {
        must: Vec<Regex>,
        must_not: Vec<Regex>,
    },
    /// 用反引号隔开写了几条的，对上一条就算。
    Any(Vec<Matcher>),
}

impl Matcher {
    pub(crate) fn is_match(&self, text: &str) -> bool {
        match self {
            Self::Plain(re) => re.is_match(text),
            Self::Any(all) => all.iter().any(|one| one.is_match(text)),
            Self::Combo { must, must_not } => {
                must.iter().all(|r| r.is_match(text)) && must_not.iter().all(|r| !r.is_match(text))
            }
        }
    }

    /// 尝试编译；如果 `regex` 读不了（通常是带了环视），尝试改写常见写法。
    /// 改写不了返回 `None`，由调用方说明。
    pub(crate) fn compile(pattern: &str) -> Option<Self> {
        if pattern.contains('`') {
            let all = pattern.split('`').filter(|one| !one.is_empty()).map(Self::compile);
            return all.collect::<Option<_>>().map(Self::Any);
        }
        if let Ok(re) = build_regex(pattern) {
            return Some(Self::Plain(re));
        }
        rewrite_lookaround(pattern)
    }
}

fn build_regex(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern).size_limit(REGEX_SIZE_LIMIT).build()
}

/// 改写订阅里最常见的几种零宽断言写法。
fn rewrite_lookaround(raw: &str) -> Option<Matcher> {
    let (flags, rest) = take_leading_flags(raw);
    let body = rest.strip_prefix('^').unwrap_or(rest);
    let (flags2, body) = take_leading_flags(body);
    let all_flags = format!("{flags}{flags2}");

    // 形式一：`^((?!foo|bar).)*$` 或 `^(?:(?!foo|bar).)*$`
    if let Some(inner) = parse_char_loop_neg(body) {
        let re = build_regex(&format!("{all_flags}{inner}")).ok()?;
        return Some(Matcher::Combo { must: Vec::new(), must_not: vec![re] });
    }

    // 形式二：一串连续的 `(?=...)` / `(?!...)`，后面可选跟着 `.*$` / `.+$` / `.*` / `$`
    parse_leading_lookaheads(&all_flags, body)
}

/// 拆出开头的内联标志，比如 `(?i)`、`(?is)`。
fn take_leading_flags(s: &str) -> (&str, &str) {
    if let Some(after) = s.strip_prefix("(?")
        && let Some(end) = after.find(')')
        && let Some((flag_body, _rest)) = after.split_at_checked(end)
        && !flag_body.is_empty()
        && flag_body.bytes().all(|b| matches!(b, b'i' | b'm' | b's' | b'U' | b'x' | b'-'))
    {
        let consumed = 2 + end + 1;
        if let Some((prefix, tail)) = s.split_at_checked(consumed) {
            return (prefix, tail);
        }
    }
    ("", s)
}

/// 匹配 `((?!X).)*$` 或 `(?:(?!X).)*$`。
fn parse_char_loop_neg(body: &str) -> Option<&str> {
    let trimmed = body.strip_suffix('$').unwrap_or(body);
    let inner = trimmed.strip_suffix(")*").or_else(|| trimmed.strip_suffix(")+"))?;
    let after_open = inner.strip_prefix("(?:").or_else(|| inner.strip_prefix('('))?;
    let after_neg = after_open.strip_prefix("(?!")?;
    let without_dot = after_neg.strip_suffix(").")?;
    // 确认没有未配对的括号，避免误拆复杂表达式。
    let mut depth: i32 = 0;
    let mut escaped = false;
    for ch in without_dot.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            _ => {}
        }
    }
    (depth == 0 && !without_dot.is_empty()).then_some(without_dot)
}

/// 解析一连串 `(?=...)` 和 `(?!...)` 以及结尾的通配部分。
fn parse_leading_lookaheads(flags: &str, mut cur: &str) -> Option<Matcher> {
    let mut must = Vec::new();
    let mut must_not = Vec::new();

    while cur.starts_with("(?=") || cur.starts_with("(?!") {
        let is_pos = cur.starts_with("(?=");
        let rest = cur.strip_prefix("(?=").or_else(|| cur.strip_prefix("(?!"))?;
        let (group, after) = split_balanced_group(rest)?;
        let pattern = lookahead_body_to_regex(flags, group);
        let re = build_regex(&pattern).ok()?;
        if is_pos {
            must.push(re);
        } else {
            must_not.push(re);
        }
        cur = after;
    }

    if must.is_empty() && must_not.is_empty() {
        return None;
    }

    // 环视后面的尾巴只放行常见无约束写法或简单纯正则。
    let tail = cur.strip_suffix('$').unwrap_or(cur);
    match tail {
        "" | ".*" | ".+" => {}
        other => {
            let anchored = if cur.ends_with('$') {
                format!("{flags}^{other}$")
            } else {
                format!("{flags}^{other}")
            };
            must.push(build_regex(&anchored).ok()?);
        }
    }
    Some(Matcher::Combo { must, must_not })
}

/// 把 `(?=...)` / `(?!...)` 里的内容换成独立的正则：
/// 以 `.*` 开头表示“任意位置包含”，否则表示“从开头匹配”。
fn lookahead_body_to_regex(flags: &str, group: &str) -> String {
    if let Some(after) = group.strip_prefix(".*") {
        let cleaned = after.strip_suffix(".*").unwrap_or(after);
        format!("{flags}(?:{cleaned})")
    } else {
        format!("{flags}^(?:{group})")
    }
}

/// 从已经跳过 `(?=` 或 `(?!` 的位置找到配对的 `)`，返回括号内部和后面剩余部分。
fn split_balanced_group(s: &str) -> Option<(&str, &str)> {
    let mut depth: usize = 1;
    let mut escaped = false;
    let mut in_class = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '[' if !in_class => in_class = true,
            ']' if in_class => in_class = false,
            '(' if !in_class => depth += 1,
            ')' if !in_class => {
                depth -= 1;
                if depth == 0 {
                    let (inside, rest_with_paren) = s.split_at_checked(idx)?;
                    let rest = rest_with_paren.strip_prefix(')')?;
                    return Some((inside, rest));
                }
            }
            _ => {}
        }
    }
    None
}
