//! `CONNECT` 的请求头，和从回应头里看出服务器支不支持填充。
//!
//! 头的名字和取值照 NaiveProxy（BSD-3-Clause）的说明和它的 `naive_protocol.h`、`padding_utils.cc`。

use http::header::{HeaderName, HeaderValue, PROXY_AUTHORIZATION, USER_AGENT};
use http::{HeaderMap, Method, Request, Uri, Version};
use model::{Dest, Secret};

use super::padding::Mode;
use crate::h2pool::{base64, user_agent};
use crate::{BuildError, LineError};

const PADDING: HeaderName = HeaderName::from_static("padding");
const WANTED: HeaderName = HeaderName::from_static("padding-type-request");
const CHOSEN: HeaderName = HeaderName::from_static("padding-type-reply");

/// 请求头里的填充用这些字：头压缩对它们不起作用，所以填多长就是多长。
/// 前十六个装随机数，最后一个用来凑长度。
const LETTERS: &[u8; 17] = b"!\"#$&'()*+,;<>?@X";

/// 每条线路只算一次的几样。
pub struct Card {
    pub authorization: HeaderValue,
    pub user_agent: HeaderValue,
}

impl Card {
    pub fn new(username: &Secret, password: &Secret, chrome: &str) -> Result<Self, BuildError> {
        let user = username.reveal();
        // 冒号是用户名和密码的分界（RFC 7617）。
        if user.is_empty() || user.contains(':') {
            return Err(BuildError::Field("username"));
        }
        let pair = Secret::new(format!("{user}:{}", password.reveal()));
        let text = Secret::new(format!("Basic {}", base64(pair.reveal().as_bytes())));
        Ok(Self {
            authorization: HeaderValue::from_str(text.reveal())
                .map_err(|_| BuildError::Field("password"))?,
            user_agent: user_agent(chrome).ok_or(BuildError::Settings)?,
        })
    }

    pub fn connect(&self, dest: &Dest) -> Result<Request<()>, LineError> {
        const BAD: LineError = LineError::Protocol("目标写不进请求头");
        let uri = Uri::builder().authority(dest.to_string()).build().map_err(|_| BAD)?;
        let mut request = Request::new(());
        *request.method_mut() = Method::CONNECT;
        *request.version_mut() = Version::HTTP_2;
        *request.uri_mut() = uri;
        let headers = request.headers_mut();
        headers.insert(PROXY_AUTHORIZATION, self.authorization.clone());
        headers.insert(USER_AGENT, self.user_agent.clone());
        headers.insert(PADDING, padding()?);
        headers.insert(WANTED, HeaderValue::from_static("1, 0"));
        Ok(request)
    }
}

/// 十六到三十二个字，每次都不一样。
fn padding() -> Result<HeaderValue, LineError> {
    let mut random = [0; 9];
    hello::random(&mut random)?;
    let [length, bits @ ..] = random;
    // 256 除以 17 余 1，长度会有一点点偏，看不出来。
    let length = 16 + usize::from(length % 17);
    let letters = bits.iter().flat_map(|b| [b & 15, b >> 4]).chain(std::iter::repeat(16));
    let text: Vec<u8> =
        letters.take(length).filter_map(|n| LETTERS.get(usize::from(n)).copied()).collect();
    let mut value =
        HeaderValue::from_bytes(&text).map_err(|_| LineError::Protocol("填充写不进请求头"))?;
    value.set_sensitive(true); // 每次都不同，不要存进头压缩的表里
    Ok(value)
}

/// 新的服务器会明说用哪一种；旧的只要带了 `padding` 就是支持。
pub fn padding_mode<'a>(
    headers: impl Iterator<Item = (&'a [u8], &'a [u8])>,
) -> Result<Mode, LineError> {
    let (mut chosen, mut padded) = ([None; 2], false);
    for (name, value) in headers {
        if name == CHOSEN.as_str().as_bytes() {
            chosen = [chosen[0].or(Some(value)), chosen[0].map(|_| value)];
        }
        padded |= name == PADDING.as_str().as_bytes();
    }
    match chosen {
        [Some(b"1"), None] => Ok(Mode::On),
        [Some(b"0"), None] => Ok(Mode::Off),
        [None, _] => Ok(if padded { Mode::On } else { Mode::Off }),
        _ => Err(LineError::Protocol("不认识的填充方式")),
    }
}

pub fn pairs_of(headers: &HeaderMap) -> impl Iterator<Item = (&[u8], &[u8])> {
    headers.iter().map(|(name, value)| (name.as_str().as_bytes(), value.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_as_in_the_rfc() {
        let cases =
            [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg==")];
        for (text, expected) in cases {
            assert_eq!(base64(text.as_bytes()), expected);
        }
        assert_eq!(base64(b"\xfb\xff\xfe"), "+//+");
    }

    #[test]
    fn a_request_has_what_the_server_needs() {
        let secret = |s: &str| Secret::new(s.into());
        let card = Card::new(&secret("user"), &secret("pass"), "201.0.9999.1").unwrap();
        for dest in ["example.com:443", "127.0.0.1:8080", "[::1]:8443"] {
            let request = card.connect(&Dest::parse(dest).unwrap()).unwrap();
            assert_eq!(request.method(), Method::CONNECT);
            assert_eq!(request.uri().to_string(), dest);
            assert_eq!(request.headers()[PROXY_AUTHORIZATION], "Basic dXNlcjpwYXNz");
            assert!(request.headers()[USER_AGENT].to_str().unwrap().contains("/201.0.0.0 "));
            assert_eq!(request.headers()[WANTED], "1, 0");
        }
        for bad in ["", "a:b"] {
            assert!(Card::new(&secret(bad), &secret("p"), "201.0").is_err());
        }
        assert!(Card::new(&secret("u"), &secret("p"), "bad").is_err());
    }

    #[test]
    fn padding_is_never_the_same_twice() {
        let all: Vec<_> = (0..500).map(|_| padding().unwrap()).collect();
        let lengths: std::collections::BTreeSet<_> = all.iter().map(HeaderValue::len).collect();
        assert_eq!(lengths, (16..=32).collect());
        assert!(
            all.iter().all(|v| v.is_sensitive() && v.as_bytes()[16..].iter().all(|b| *b == b'X'))
        );
        assert_eq!(all.iter().collect::<std::collections::HashSet<_>>().len(), all.len());
    }

    #[test]
    fn what_the_server_says_about_padding() {
        let mode = |pairs: &[(HeaderName, &'static str)]| {
            let mut headers = HeaderMap::new();
            for (name, value) in pairs {
                headers.append(name.clone(), HeaderValue::from_static(value));
            }
            padding_mode(pairs_of(&headers)).ok()
        };
        assert_eq!(mode(&[]), Some(Mode::Off));
        assert_eq!(mode(&[(PADDING, "xx")]), Some(Mode::On));
        assert_eq!(mode(&[(PADDING, "xx"), (CHOSEN, "0")]), Some(Mode::Off));
        assert_eq!(mode(&[(CHOSEN, "1")]), Some(Mode::On));
        for bad in ["", "2", "1, 0"] {
            assert_eq!(mode(&[(CHOSEN, bad)]), None);
        }
        assert_eq!(mode(&[(CHOSEN, "1"), (CHOSEN, "0")]), None);
    }
}
