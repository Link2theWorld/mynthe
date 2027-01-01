//! 网址怎么读、怎么拼。

use crate::{Url, WebError};

#[test]
fn url_parse_valid_and_invalid() {
    let u = Url::parse("http://example.com").unwrap();
    assert!(!u.tls && u.dest.to_string() == "example.com:80" && &*u.path == "/");

    let u = Url::parse("HTTPS://Example.COM/a/b?x=1#frag").unwrap();
    assert!(u.tls && u.dest.to_string() == "example.com:443" && &*u.path == "/a/b?x=1");

    assert_eq!(&*Url::parse("https://example.com?q=1#top").unwrap().path, "/?q=1");
    assert_eq!(&*Url::parse("https://example.com#onlyfrag").unwrap().path, "/");

    let u = Url::parse("http://[::1]:8080/p").unwrap();
    assert_eq!((u.dest.to_string().as_str(), &*u.path), ("[::1]:8080", "/p"));

    let u = Url::parse("https://1.1.1.1/dns-query").unwrap();
    assert_eq!((u.dest.to_string().as_str(), format!("{u:?}").as_str()), ("1.1.1.1:443", "<网址>"));

    for bad in [
        "",
        "ftp://example.com/",
        "example.com/a",
        "http://user:pass@example.com/",
        "http://user@example.com/",
        "http://example.com/a b",
        "http://example.com/a\r\nb",
        "http://example.com/a\tb",
        "http://example.com/a\0b",
        "http://example.com/a\x7fb",
        "http://example.com:0/",
        "http://example.com:+80/",
        "http://example.com:70000/",
        "http://[example.com]/",
        "http://[1.2.3.4]/",
        "http://::1/",
        "http:///a",
    ] {
        assert!(matches!(Url::parse(bad), Err(WebError::Url)), "应当拒绝：{bad:?}");
    }
}

/// 前面几条是 RFC 3986 第 5.4 节的例子。
#[test]
fn redirects_are_joined() {
    let base = Url::parse("http://a/b/c/d;p?q").unwrap();
    for (to, path) in [
        ("g", "/b/c/g"),
        ("./g", "/b/c/g"),
        ("g/", "/b/c/g/"),
        ("/g", "/g"),
        ("?y", "/b/c/d;p?y"),
        ("g?y", "/b/c/g?y"),
        ("", "/b/c/d;p?q"),
        (".", "/b/c/"),
        ("..", "/b/"),
        ("../g", "/b/g"),
        ("../../../g", "/g"),
        ("g?y/../x", "/b/c/g?y/../x"),
        ("g#s", "/b/c/g"),
    ] {
        let got = base.join(to).unwrap();
        assert_eq!((&*got.path, got.dest == base.dest), (path, true), "{to}");
    }
    let other = base.join("//h:8/x").unwrap();
    assert_eq!((other.tls, other.dest.to_string(), &*other.path), (false, "h:8".into(), "/x"));
    assert!(base.join("https://h/x").unwrap().tls);
    for bad in ["ftp://h/", "javascript:alert(1)", "/a b", "//"] {
        assert!(base.join(bad).is_err(), "{bad}");
    }
}
