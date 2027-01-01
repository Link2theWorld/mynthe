//! TLS 与 HTTP/1 的单元测试：覆盖真浏览器录像、分条记录、ECH、各种合法/非法 HTTP/1 及前缀单调性。
//!
//! 管：`stream` 对 TLS、HTTP/1、HTTP/2 明文及其他协议的行为验证。
//! 不管：QUIC（见 `quic_rfc` 和 `quic_cases`）。

use hello::Hello;
use hello::wire::Put;

use super::{
    assert_prefix_monotonic, host, make_client_hello, recorded_browser_record, sni_ext,
    split_tls_records,
};
use crate::{ENOUGH, Peek, stream};

#[test]
fn tls_real_browser_recording_and_sample() {
    let recorded = recorded_browser_record();
    // 带抗量子密钥的真浏览器样本应超过 1800 字节且自带 ECH 扩展。
    assert!(recorded.len() > 1800, "真浏览器样本应大于 1800 字节");
    assert_prefix_monotonic(&recorded, Peek::Name(host("hello.example")));

    // 后面跟着额外数据时结果不变。
    let mut with_tail = recorded.clone();
    with_tail.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5]);
    assert_eq!(stream(&with_tail), Peek::Name(host("hello.example")));

    // 用 hello::Hello 现拼一份带自定义域名的浏览器握手。
    let hello = Hello::load(None).unwrap();
    let msg = hello.sample("PQ.Browser.Example").unwrap();
    assert!(msg.len() > 1800);
    let record = split_tls_records(&msg, msg.len());
    assert_prefix_monotonic(&record, Peek::Name(host("pq.browser.example")));
}

#[test]
fn tls_fragmented_across_many_records() {
    let recorded = recorded_browser_record();
    let msg = &recorded[5..];
    for chunk in [512, 128, 64] {
        let multi = split_tls_records(msg, chunk);
        assert_prefix_monotonic(&multi, Peek::Name(host("hello.example")));
    }

    // 极端情况：每条 TLS 记录只有 1 字节，且输入逐字节送入。
    let short_msg = make_client_hello(&sni_ext(&[(0, b"split.example.com")]));
    let one_byte_records = split_tls_records(&short_msg, 1);
    assert_prefix_monotonic(&one_byte_records, Peek::Name(host("split.example.com")));
}

#[test]
fn tls_ech_returns_outer_public_name() {
    let mut exts = sni_ext(&[(0, b"public-ech.example.com")]);
    // 添加 ECH（0xfe0d，draft-ietf-tls-esni 第 5 节）外层扩展，内容随机。
    exts.u16(0xfe0d);
    exts.sized(2, |body| {
        body.u8(0); // outer
        body.u16(0x0001); // KDF
        body.u16(0x0001); // AEAD
        body.u8(0x2a); // config_id
        body.sized(2, |v| v.bytes(&[0x11; 32]));
        body.sized(2, |v| v.bytes(&[0x22; 144]));
    });
    let record = split_tls_records(&make_client_hello(&exts), 1024);
    assert_prefix_monotonic(&record, Peek::Name(host("public-ech.example.com")));
}

#[test]
fn tls_rejects_ip_missing_sni_duplicate_and_malformed() {
    // 字面量 IPv4 / IPv6 在 SNI 里当 Nothing。
    for bad_name in [&b"1.2.3.4"[..], b"[::1]", b"::1", b"bad host", b"127.1"] {
        let record = split_tls_records(&make_client_hello(&sni_ext(&[(0, bad_name)])), 1024);
        assert_prefix_monotonic(&record, Peek::Nothing);
    }

    // 没带 SNI 或没有任何扩展。
    let no_ext = split_tls_records(&make_client_hello(&[]), 1024);
    assert_prefix_monotonic(&no_ext, Peek::Nothing);

    let mut other_ext = Vec::new();
    other_ext.u16(0x0010);
    other_ext.sized(2, |b| b.bytes(&[0, 3, 2, b'h', b'2']));
    let no_sni = split_tls_records(&make_client_hello(&other_ext), 1024);
    assert_prefix_monotonic(&no_sni, Peek::Nothing);

    // 两个 SNI 扩展或同一 SNI 里两个 host_name 都拒绝。
    let mut two_exts = sni_ext(&[(0, b"a.example")]);
    two_exts.extend_from_slice(&sni_ext(&[(0, b"b.example")]));
    assert_prefix_monotonic(&split_tls_records(&make_client_hello(&two_exts), 1024), Peek::Nothing);

    let two_hosts = sni_ext(&[(0, b"a.example"), (0, b"b.example")]);
    assert_prefix_monotonic(
        &split_tls_records(&make_client_hello(&two_hosts), 1024),
        Peek::Nothing,
    );

    // 只有非 0 的未知 NameType。
    let unknown_type = sni_ext(&[(1, b"a.example")]);
    assert_prefix_monotonic(
        &split_tls_records(&make_client_hello(&unknown_type), 1024),
        Peek::Nothing,
    );
}

#[test]
fn tls_early_reject_non_tls_and_oversized() {
    // 开头不像 TLS：头几个字节就要给出 Nothing。
    assert_eq!(stream(&[0x16, 0x04]), Peek::Nothing);
    assert_eq!(stream(&[0x16, 0x03, 0x04]), Peek::Nothing);
    assert_eq!(stream(&[0x16, 0x03, 0x01, 0x41]), Peek::Nothing);
    assert_eq!(stream(&[0x16, 0x03, 0x01, 0x00, 0x00]), Peek::Nothing);
    assert_eq!(stream(&[0x16, 0x03, 0x01, 0x00, 0x50, 0x02]), Peek::Nothing);
    // 非 TLS 协议第 1 个字节就拒绝。
    assert_eq!(stream(b"S"), Peek::Nothing);
    assert_eq!(stream(b"\x05"), Peek::Nothing);
    assert_eq!(stream(b"\x17"), Peek::Nothing);

    // 超过 ENOUGH 还没说完返回 Nothing，并且保持前缀单调。
    let mut huge = vec![0x16, 0x03, 0x01, 0x40, 0x00, 0x01, 0x00, 0x3f, 0xf0, 0x03, 0x03];
    huge.resize(ENOUGH + 100, 0xaa);
    assert_eq!(stream(&huge[..100]), Peek::More);
    assert_eq!(stream(&huge[..ENOUGH]), Peek::Nothing);
    assert_eq!(stream(&huge), Peek::Nothing);
}

#[test]
fn http1_host_and_absolute_url_and_connect() {
    let cases: &[(&[u8], &str)] = &[
        (b"GET / HTTP/1.1\r\nHost: Example.COM\r\n\r\n", "example.com"),
        (b"GET /index.html HTTP/1.1\r\nHost: example.com:8080\r\n\r\n", "example.com"),
        (
            b"POST /api HTTP/1.1\r\nUser-Agent: test\r\nhost: api.example.org. \r\n\r\n",
            "api.example.org",
        ),
        (b"HEAD / HTTP/1.0\r\nHost: h10.example\r\n\r\n", "h10.example"),
        (b"PUT /a HTTP/1.1\r\nHost: put.example:80\r\n\r\n", "put.example"),
        (b"DELETE /a HTTP/1.1\r\nHost: del.example\r\n\r\n", "del.example"),
        (b"PATCH /a HTTP/1.1\r\nHost: patch.example\r\n\r\n", "patch.example"),
        (b"TRACE / HTTP/1.1\r\nHost: trace.example\r\n\r\n", "trace.example"),
        (b"OPTIONS * HTTP/1.1\r\nHost: opt.example\r\n\r\n", "opt.example"),
        (b"GET http://proxy.example:8080/a?x=1 HTTP/1.1\r\n\r\n", "proxy.example"),
        (b"GET HTTP://UPPER.EXAMPLE/path HTTP/1.0\r\n\r\n", "upper.example"),
        (
            b"GET https://match.example:443/p HTTP/1.1\r\nHost: match.example\r\n\r\n",
            "match.example",
        ),
        (
            b"CONNECT tunnel.example:443 HTTP/1.1\r\nHost: tunnel.example:443\r\n\r\n",
            "tunnel.example",
        ),
        (b"CONNECT solo.example:443 HTTP/1.1\r\n\r\n", "solo.example"),
    ];
    for &(req, want) in cases {
        assert_prefix_monotonic(req, Peek::Name(host(want)));
        // 带请求体时结果不变。
        let mut with_body = req.to_vec();
        with_body.extend_from_slice(b"body payload");
        assert_eq!(stream(&with_body), Peek::Name(host(want)));
    }
}

#[test]
fn http1_rejects_bad_hosts_h2_and_unknown_methods() {
    // HTTP/2 明文前导在 "PR" 处就拒绝。
    let h2 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    assert_eq!(stream(&h2[..1]), Peek::More);
    assert_eq!(stream(&h2[..2]), Peek::Nothing);
    assert_prefix_monotonic(h2, Peek::Nothing);

    // 开头不是常见方法名马上 Nothing。
    assert_eq!(stream(b"B"), Peek::Nothing);
    assert_eq!(stream(b"FOO"), Peek::Nothing);
    assert_eq!(stream(b"get "), Peek::Nothing);
    assert_eq!(stream(b"GETX"), Peek::Nothing);

    let bad_requests: &[&[u8]] = &[
        b"GET / HTTP/2.0\r\nHost: example.com\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: a.example\r\n\r\n",
        b"GET http://a.example/ HTTP/1.1\r\nHost: b.example\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: 1.2.3.4\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: 1.2.3.4:80\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: [::1]\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: ::1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: 127.1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: \r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: bad host\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com:\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com:0\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com:70000\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com:abc\r\n\r\n",
        b"GET http://user@example.com/ HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.1\r\n\r\n",
        b"CONNECT example.com HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost : example.com\r\n\r\n",
    ];
    for &req in bad_requests {
        assert_prefix_monotonic(req, Peek::Nothing);
    }

    // 超过 ENOUGH 仍未结束请求头返回 Nothing。
    let mut long_http = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
    long_http.resize(ENOUGH + 64, b'a');
    assert_eq!(stream(&long_http[..100]), Peek::More);
    assert_eq!(stream(&long_http[..ENOUGH]), Peek::Nothing);
    assert_eq!(stream(&long_http), Peek::Nothing);
}

#[test]
fn stream_prefix_monotonicity_on_arbitrary_inputs() {
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut next_byte = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state & 0xff) as u8
    };
    let prefixes: &[&[u8]] = &[
        b"",
        b"\x16\x03\x01",
        b"\x16\x03\x03\x00\x40\x01\x00\x00\x3c\x03\x03",
        b"GET / HTTP/1.1\r\nHost: ",
        b"POST http://",
        b"PRI * HTTP/2.0",
    ];
    for &prefix in prefixes {
        for _ in 0..20 {
            let mut data = prefix.to_vec();
            let extra = usize::from(next_byte()) % 120;
            data.extend((0..extra).map(|_| next_byte()));
            let final_res = stream(&data);
            assert_prefix_monotonic(&data, final_res);
        }
    }
}
