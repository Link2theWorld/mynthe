//! 全协议来回换算（decode -> encode -> decode）与特殊名字、IPv6、无名、端口跳跃测试。

use crate::share::{check_line, decode_link, encode_link};
use crate::text::{encode_base64_std, encode_base64url_nopad};

fn assert_roundtrip_link(uri: &str) -> crate::share::Raw {
    let first = decode_link(uri);
    assert_eq!(first.len(), 1, "解码失败或条数不为 1: {uri}");
    let encoded = encode_link(&first[0]).unwrap_or_else(|| panic!("编码失败: {uri}"));
    let second = decode_link(&encoded);
    assert_eq!(second.len(), 1, "二次解码失败: {encoded}");
    assert_eq!(second[0], first[0], "来回换算不一致:\n原链接: {uri}\n新链接: {encoded}");
    first.into_iter().next().unwrap()
}

#[test]
fn roundtrip_all_protocols_and_transports() {
    let vmess_ws = format!(
        "vmess://{}",
        encode_base64_std(
            br#"{"v":"2","ps":"VM-WS","add":"vm.example","port":"443","id":"11111111-2222-3333-4444-555555555551","aid":"0","scy":"aes-128-gcm","net":"ws","type":"none","host":"cdn.vm.example","path":"/ws?ed=2048","tls":"tls","sni":"vm.example","alpn":"h2,http/1.1","fp":"firefox","skip-cert-verify":true}"#
        )
    );
    let vmess_grpc = format!(
        "vmess://{}",
        encode_base64_std(
            br#"{"v":"2","ps":"VM-gRPC","add":"2001:db8::4","port":443,"id":"11111111-2222-3333-4444-555555555552","aid":0,"scy":"auto","net":"grpc","path":"svcName","tls":"tls","sni":"grpc.example"}"#
        )
    );
    let vmess_http = format!(
        "vmess://{}",
        encode_base64_std(
            br#"{"v":"2","ps":"VM-HTTP","add":"v4.example","port":80,"id":"11111111-2222-3333-4444-555555555553","aid":0,"scy":"auto","net":"tcp","type":"http","host":"a.example,b.example","path":"/,/ok","tls":""}"#
        )
    );
    let vmess_h2 = format!(
        "vmess://{}",
        encode_base64url_nopad(
            br#"{"v":"2","ps":"VM-H2","add":"v5.example","port":443,"id":"11111111-2222-3333-4444-555555555554","aid":0,"scy":"chacha20-poly1305","net":"h2","host":"h2.example","path":"/h2","tls":"tls"}"#
        )
    );
    let ss_legacy_v6 = format!(
        "ss://{}#SS-Legacy-V6",
        encode_base64_std(b"aes-256-gcm:pw@123@[2001:db8::1]:8388")
    );
    let pk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D";
    let pubk = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB%3D";
    let psk = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC%3D";
    let wg_full = format!(
        "wg://{pk}@[2001:db8::7]:2408?pubkey={pubk}&psk={psk}&address=10.0.0.2/32,fd00::2/128&mtu=1280&reserved=1,2,3&allowed=0.0.0.0/0,::/0&keepalive=25#WG-Full"
    );

    let uris = [
        // HY2 各种写法（含 mport、端口段、hop-interval、IPv6、pin）
        "hy2://pw@a.example:443/?obfs=salamander&obfs-password=o#c",
        "hy2://secret3@hy3.example/?mport=10000-10010&up=100Mbps&down=500Mbps&hop-interval=20#HY2-Mport",
        "hysteria2://user:pass@hy2.example:20000-20100,30000/?obfs=salamander&obfs-password=obfs1&sni=hy2.example#HY2-Hop",
        "hy2://secret5@[2001:db8::9]:8443/?sni=v6.hy.example&insecure=1&pinSHA256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef#HY2-V6",
        // Naive HTTPS 与 QUIC
        "naive+https://user2:p%40ss2@nv2.example?sni=nv2.example&insecure=1#Naive-2",
        "naive+quic://u:p@[2001:db8::5]:443?servername=nv5.example#Naive-QUIC",
        // SS（SIP002 / 2022 / legacy / obfs / v2ray-plugin）
        "ss://2022-blake3-aes-128-gcm:YWJjZGVmZ2hpamtsbW5vcA%3D%3D@ss3.example:8388#SS-2022",
        "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNz@ss2.example:443/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dcdn.example#SS-Obfs",
        "ss://bm9uZTo=@ss5.example:443/?plugin=v2ray-plugin%3Btls%3Bhost%3Dws.ss5.example%3Bpath%3D%2Fws%3Bskip-cert-verify%3Dtrue%3Bmux%3Dfalse#SS-V2Ray",
        ss_legacy_v6.as_str(),
        // Trojan / Trojan-Go
        "trojan://pass%40123@tr1.example:443?sni=sni.tr1.example&allowInsecure=1#Trojan-1",
        "trojan://pass2@tr2.example?peer=peer.tr2.example&alpn=h2,http/1.1#Trojan-NoPort",
        "trojan://pass5@tr5.example:443?security=reality&sni=r.tr5.example&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0102#Trojan-Reality",
        "trojan-go://pass3@tr3.example:443/?sni=tr3.example&type=ws&host=ws.tr3.example&path=%2Fws#Trojan-WS",
        // VLESS 全部传输
        "vless://11111111-2222-3333-4444-555555555551@vl1.example:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=sni.vl1.example&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd#VL-Reality",
        "vless://11111111-2222-3333-4444-555555555552@vl2.example:443?security=tls&type=ws&host=cdn.vl2.example&path=%2Fws%3Fed%3D2048&alpn=http%2F1.1#VL-WS",
        "vless://11111111-2222-3333-4444-555555555553@vl3.example:443?security=tls&type=grpc&serviceName=svc1&fp=safari#VL-gRPC",
        "vless://11111111-2222-3333-4444-555555555554@vl4.example:443?security=tls&type=xhttp&host=x.vl4.example&path=%2Fx&mode=auto&allowInsecure=1#VL-XHTTP",
        "vless://11111111-2222-3333-4444-555555555555@[2001:db8::2]:80?security=none&type=httpupgrade&host=hu.example&path=%2Fhu#VL-HU",
        "vless://11111111-2222-3333-4444-555555555556@vl6.example:443?security=tls&type=h2&host=a.example,b.example&path=%2Fh2#VL-H2",
        "vless://11111111-2222-3333-4444-555555555557@vl7.example:80?security=none&type=tcp&headerType=http&host=h1.example&path=%2Fp1#VL-HTTP",
        // VMess
        vmess_ws.as_str(),
        vmess_grpc.as_str(),
        vmess_http.as_str(),
        vmess_h2.as_str(),
        // WireGuard
        wg_full.as_str(),
        // 2Simple
        "2simple://secret-password-16@ts1.example:8445?sni=tls.ts1.example#TwoSimple-1",
        "2simple://p%40ssword-16-chars@[2001:db8::8]#TwoSimple-V6",
    ];

    for uri in uris {
        assert_roundtrip_link(uri);
    }
}

#[test]
fn special_names_ipv6_unnamed_and_port_hopping() {
    // 1. 名字里带空格、表情、`#`、`%`
    let tricky_name = "香港 🚀 100% #1 专线";
    let mut raw = decode_link("hy2://pw@a.example:443?sni=a.example#init").pop().unwrap();
    raw.insert("name".into(), tricky_name.into());
    let encoded = encode_link(&raw).unwrap();
    assert!(encoded.contains("%20") && encoded.contains("%25") && encoded.contains("%23"));
    let back = decode_link(&encoded);
    assert_eq!(back.len(), 1);
    assert_eq!(back[0]["name"], tricky_name);

    // 原始链接里带未编码的 `#` 和 `%` 也能保住并无损来回
    let raw_hash =
        assert_roundtrip_link("ss://YWVzLTEyOC1nY206cGFzcw==@a.example:8388#node #1 50% 🚀");
    assert_eq!(raw_hash["name"], "node #1 50% 🚀");

    // 2. 没有名字（无 `#` 和空 `#`）
    let unnamed1 = assert_roundtrip_link("ss://YWVzLTEyOC1nY206cGFzcw==@a.example:8388");
    assert_eq!(unnamed1["name"], "a.example:8388");
    let unnamed2 = assert_roundtrip_link("hy2://pw@[2001:db8::1]:8443#");
    assert_eq!(unnamed2["name"], "2001:db8::1:8443");
    let unnamed3 = assert_roundtrip_link("trojan://pw@tr.example");
    assert_eq!(unnamed3["name"], "tr.example");
    assert_eq!(unnamed3["port"], "");

    // 3. IPv6 各种协议
    let v6_ts = assert_roundtrip_link(
        "2simple://my-long-password-16@[2001:db8::a]:8445?name=ts.example#V6-2Simple",
    );
    assert_eq!(v6_ts["server"], "2001:db8::a");
    assert_eq!(v6_ts["sni"], "ts.example");
    let v6_tr = assert_roundtrip_link("trojan://pw@[2001:db8::b]:443?sni=tr.example#V6-Trojan");
    assert_eq!(v6_tr["server"], "2001:db8::b");

    // 4. 端口跳跃：主端口与 mport 不同时，编码后带 mport 且两边都不丢
    let hop = assert_roundtrip_link(
        "hy2://pw@hop.example:443/?mport=10000-10010,20000&hop-interval=15#Hop-Mport",
    );
    assert_eq!(hop["port"], "443");
    assert_eq!(hop["ports"], "10000-10010,20000");
    assert_eq!(hop["hop-interval"], 15);
    let enc_hop = encode_link(&hop).unwrap();
    assert!(enc_hop.contains("mport=10000-10010%2C20000"), "应保留 mport: {enc_hop}");
    assert!(enc_hop.contains("hop-interval=15"), "应保留 hop-interval: {enc_hop}");

    // 权威段带斜杠端口段也能归整成逗号并无损来回
    let hop_slash =
        decode_link("hysteria2://pw@hop.example:20000-20010/30000#Slash").pop().unwrap();
    assert_eq!(hop_slash["port"], "20000");
    assert_eq!(hop_slash["ports"], "20000-20010,30000");
    let enc_slash = encode_link(&hop_slash).unwrap();
    assert_eq!(decode_link(&enc_slash)[0], hop_slash);

    // 5. base64 打包的多条链接也能一次解出多条
    let multi = "hy2://pw@a.example:443#A\n2simple://secret-16-characters@b.example:8445#B\n";
    let b64 = encode_base64_std(multi.as_bytes());
    let list = decode_link(&b64);
    assert_eq!(list.len(), 2);
    assert_eq!(list[0]["type"], "hysteria2");
    assert_eq!(list[1]["type"], "2simple");

    // 6. 不支持编码的协议返回 None
    let mut unsupported = crate::share::Raw::new();
    unsupported.insert("name".into(), "x".into());
    unsupported.insert("type".into(), "snell".into());
    assert!(encode_link(&unsupported).is_none());

    // 7. 从 Clash YAML 样本提取的线路（含斜杠端口段、WS max-early-data、多 peer WireGuard）均能编码再解码
    let yaml_samples: &[&[u8]] = &[
        include_bytes!("../../samples/01_basic_ss_select.yaml"),
        include_bytes!("../../samples/02_vless_reality_vision.yaml"),
        include_bytes!("../../samples/03_vmess_transports.yaml"),
        include_bytes!("../../samples/04_trojan_and_cert_policy.yaml"),
        include_bytes!("../../samples/05_hy2_and_naive_udp.yaml"),
        include_bytes!("../../samples/06_wireguard_multi_peer.yaml"),
    ];
    for bytes in yaml_samples {
        for raw in crate::share::lines_of(bytes).unwrap() {
            let link = encode_link(&raw).unwrap_or_else(|| panic!("YAML 线路编码失败: {raw:?}"));
            let again = decode_link(&link);
            assert_eq!(again.len(), 1, "YAML 线路编码后解码失败: {link}");
            assert_eq!(again[0]["name"], raw["name"]);
            let link2 = encode_link(&again[0]).unwrap();
            assert_eq!(decode_link(&link2), again, "二次来回换算应稳定: {link2}");
        }
    }
}

/// 2Simple 的链接能直接变成线路；不许跳过证书核对。
#[test]
fn two_simple_becomes_a_line() {
    let (line, _) =
        crate::link("2simple://pass-word-16-long@a.example:8445?sni=b.example#甲").unwrap();
    assert_eq!(
        (&*line.name, &*line.kind, &*line.server, line.port),
        ("甲", "2simple", "a.example", 8445)
    );
    assert_eq!(line.settings["name"].as_str(), Some("b.example"));
    assert!(crate::link("2simple://pass-word-16-long@192.0.2.1:8445#乙").is_err());
    let mut raw = decode_link("2simple://pass-word-16-long@a.example#丙").remove(0);
    assert_eq!(check_line(&raw), None);
    raw.insert("skip-cert-verify".into(), true.into());
    assert!(check_line(&raw).is_some_and(|why| why.contains("正式证书")));
}

/// 普通代理的链接：几种常见写法都认，转回去再读还是一样。
#[test]
fn plain_proxies_have_links_too() {
    let text = |raw: &crate::share::Raw, key: &str| {
        raw.get(key).map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
    };
    let some = |s: &str| Some(s.to_owned());
    let first = assert_roundtrip_link("socks5://a:p%40b@s.example:1080#%E7%94%B2");
    assert_eq!((text(&first, "type"), text(&first, "name")), (some("socks5"), some("甲")));
    assert_eq!((text(&first, "username"), text(&first, "password")), (some("a"), some("p@b")));
    // 名字和密码合起来做了 base64，和整段都做了的。
    for link in ["socks://YTpw@s.example:1080#x", "socks://YTpwQHMuZXhhbXBsZToxMDgw#x"] {
        let raw = assert_roundtrip_link(link);
        assert_eq!((text(&raw, "username"), text(&raw, "password")), (some("a"), some("p")));
        assert_eq!((text(&raw, "server"), text(&raw, "port")), (some("s.example"), some("1080")));
    }
    let open = assert_roundtrip_link("http://[2001:db8::1]:8080");
    assert_eq!((text(&open, "type"), text(&open, "tls")), (some("http"), None));
    assert_eq!(text(&open, "username"), None);
    let tls = assert_roundtrip_link("https://a:b@s.example:443?sni=n.example&insecure=1#y");
    assert_eq!((text(&tls, "type"), text(&tls, "tls")), (some("http"), some("true")));
    assert_eq!(text(&tls, "sni"), some("n.example"));

    // 订阅里夹着的网址不是线路。
    for page in [
        "https://example.com",
        "https://example.com/help",
        "https://example.com:443/help",
        "http://example.com/a@b:1",
        "socks5://:1",
    ] {
        assert!(decode_link(page).is_empty(), "{page}");
        assert!(crate::link(page).is_err(), "{page}");
    }
    // 换成计划也一样认。
    for (link, kind) in [
        ("socks5://a:b@s.example:1080#x", "socks5"),
        ("http://s.example:8080#x", "http"),
        ("https://a:b@s.example:443#x", "http"),
    ] {
        let (line, _) = crate::link(link).unwrap();
        assert_eq!((&*line.kind, &*line.name), (kind, "x"));
        assert_eq!(line.settings.contains_key("secure"), link.starts_with("https"));
    }
}
