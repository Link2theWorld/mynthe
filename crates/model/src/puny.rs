//! 普通话、俄语这类域名，在网上传的时候写成 `xn--` 开头的样子（RFC 3492）。
//! 规则和网址里写的是原来的字，要换成一样的写法才对得上。

use std::borrow::Cow;

/// 把不是英文字母的每一段换成网上通用的写法，别的原样。换不了的也原样，让后面的检查去拒绝。
pub fn plain_name(name: &str) -> Cow<'_, str> {
    if name.is_ascii() {
        return Cow::Borrowed(name);
    }
    // 全角句号和普通话句号也算点（RFC 3490 第 3.1 节）。
    let labels = name.split(['.', '。', '．', '｡']).map(|label| {
        if label.is_ascii() {
            return Cow::Borrowed(label);
        }
        let small: Vec<char> = label.chars().flat_map(char::to_lowercase).collect();
        encode(&small).map_or(Cow::Borrowed(label), |text| Cow::Owned(format!("xn--{text}")))
    });
    Cow::Owned(labels.collect::<Vec<_>>().join("."))
}

// RFC 3492 第 5 节的几个数。
const BASE: u32 = 36;
const T_MIN: u32 = 1;
const T_MAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const BIAS: u32 = 72;
const FIRST: u32 = 128;
/// 一段最长 63，再长的换出来也不合规矩，不用白算。
const MAX_LABEL: usize = 63;

/// RFC 3492 第 6.3 节。算着算着装不下的，返回空。
fn encode(label: &[char]) -> Option<String> {
    if label.len() > MAX_LABEL {
        return None;
    }
    let mut out: String = label.iter().filter(|c| c.is_ascii()).collect();
    let basic = u32::try_from(out.len()).ok()?;
    if basic > 0 {
        out.push('-');
    }
    let (mut next, mut delta, mut bias, mut done) = (FIRST, 0u32, BIAS, basic);
    let total = u32::try_from(label.len()).ok()?;
    while done < total {
        let least = label.iter().map(|c| u32::from(*c)).filter(|c| *c >= next).min()?;
        delta = delta.checked_add((least - next).checked_mul(done + 1)?)?;
        next = least;
        for code in label.iter().map(|c| u32::from(*c)) {
            if code < next {
                delta = delta.checked_add(1)?;
            }
            if code == next {
                write_number(delta, bias, &mut out);
                bias = adapt(delta, done + 1, done == basic);
                delta = 0;
                done += 1;
            }
        }
        delta = delta.checked_add(1)?;
        next += 1;
    }
    Some(out)
}

fn write_number(mut left: u32, bias: u32, out: &mut String) {
    let mut k = BASE;
    loop {
        let t = k.saturating_sub(bias).clamp(T_MIN, T_MAX);
        let digit = if left < t { left } else { t + (left - t) % (BASE - t) };
        out.extend(char::from_digit(digit, BASE).map(digit_letter));
        if left < t {
            return;
        }
        left = (left - t) / (BASE - t);
        k += BASE;
    }
}

/// 标准里 0～25 是字母、26～35 是数字，和平常的三十六进制正好反过来。
fn digit_letter(c: char) -> char {
    let value = c.to_digit(BASE).and_then(|v| u8::try_from(v).ok()).unwrap_or(0);
    char::from(if value < 26 { b'a' + value } else { b'0' + value - 26 })
}

/// RFC 3492 第 6.1 节。
fn adapt(delta: u32, points: u32, first: bool) -> u32 {
    let mut delta = if first { delta / DAMP } else { delta / 2 };
    delta += delta / points;
    let mut k = 0;
    while delta > (BASE - T_MIN) * T_MAX / 2 {
        delta /= BASE - T_MIN;
        k += BASE;
    }
    k + (BASE - T_MIN + 1) * delta / (delta + SKEW)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_known_names() {
        for (text, want) in [
            ("中文.test", "xn--fiq228c.test"),
            ("中国", "xn--fiqs8s"),
            ("www.bücher.example", "www.xn--bcher-kva.example"),
            ("*.Пример。test", "*.xn--e1afmkfd.test"),
            ("plain.test", "plain.test"),
            // RFC 3492 第 7.1 节的例子。
            ("他们为什么不说中文", "xn--ihqwcrb4cv8a8dqg056pqjye"),
            ("3年b組金八先生", "xn--3b-ww4c5e180e575a65lsy2b"),
        ] {
            assert_eq!(plain_name(text), want);
        }
        let long = "中".repeat(64);
        assert_eq!(plain_name(&long), long);
    }
}
