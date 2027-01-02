//! 7 种分享链接（每种至少 5 种写法）、整份 base64、链接列表和坏链接测试。

use model::{Aim, How, When};

use super::schema::assert_line_settings_schema;
use super::{assert_no_secrets_in_notes, has_note, import_ok};
use crate::text::{encode_base64_std, encode_base64url_nopad};
use crate::{ImportError, Level, link};

#[test]
fn ss_links_five_plus_variants() {
    let cases = [
        // 1. SIP002 标准 base64
        "ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@ss1.example:8388#SS%E9%A6%99%E6%B8%AF",
        // 2. SIP002 无补位 URL-safe base64 + obfs 插件
        "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNz@ss2.example:443/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dcdn.example#SS-Obfs",
        // 3. SIP002 AEAD-2022 明文 userinfo
        "ss://2022-blake3-aes-128-gcm:YWJjZGVmZ2hpamtsbW5vcA%3D%3D@ss3.example:8388#SS-2022",
        // 4. 旧版整段 base64（含 IPv6）
        &format!(
            "ss://{}#SS-Legacy-V6",
            encode_base64_std(b"aes-256-gcm:pw@123@[2001:db8::1]:8388")
        ),
        // 5. SIP002 + v2ray-plugin TLS + skip-cert-verify + 域名（按严格核对收下）
        "ss://bm9uZTo=@ss5.example:443/?plugin=v2ray-plugin%3Btls%3Bhost%3Dws.ss5.example%3Bpath%3D%2Fws%3Bskip-cert-verify%3Dtrue#SS-V2Ray",
    ];
    for (i, uri) in cases.iter().enumerate() {
        let (line, notes) = link(uri).unwrap_or_else(|e| panic!("ss 用例 {i} 失败: {e}"));
        assert_line_settings_schema(&line);
        assert_eq!(&*line.kind, "ss");
        if i == 0 {
            assert_eq!(&*line.name, "SS香港");
        }
        if i == 4 {
            let v2 = &line.settings["plugin"]["v2ray"];
            assert_eq!(v2["tls"]["sni"].as_str(), Some("ws.ss5.example"));
            assert_eq!(v2["host"].as_str(), Some("ws.ss5.example"));
            assert_eq!(v2["path"].as_str(), Some("/ws"));
            assert_eq!(v2["mux"].as_bool(), Some(true));
            assert!(!has_note(&notes, Level::Changed, "核对"));
        }
    }
    // 坏加密方式拒绝
    assert!(matches!(
        link("ss://cmM0LW1kNTpwYXNz@bad.example:8388#bad"),
        Err(ImportError::Unsupported(_))
    ));
}

#[test]
fn ss_v2ray_plugin_yaml_and_links() {
    let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let yaml = format!(
        "proxies:\n\
         - name: 默认mux加头\n  type: ss\n  server: s1.example\n  port: 80\n  cipher: aes-128-gcm\n  password: p1\n  plugin: v2ray-plugin\n  plugin-opts:\n    mode: websocket\n    path: /p1\n    headers:\n      Host: hdr.s1.example\n      X-Custom: ok\n\
         - name: TLS加指纹\n  type: ss\n  server: 198.51.100.1\n  port: 443\n  cipher: none\n  password: ''\n  plugin: v2ray-plugin\n  plugin-opts:\n    tls: true\n    host: tls.s2.example\n    skip-cert-verify: true\n    fingerprint: {pin}\n    mux: 4\n    v2ray-http-upgrade: true\n\
         - name: 升级快速打开\n  type: ss\n  server: s3.example\n  port: 80\n  cipher: aes-256-gcm\n  password: p3\n  plugin: v2ray-plugin\n  plugin-opts:\n    v2ray-http-upgrade-fast-open: true\n    mux: false\n\
         - name: 域名跳过核对改严格\n  type: ss\n  server: s4.example\n  port: 443\n  cipher: aes-128-gcm\n  password: p4\n  plugin: v2ray-plugin\n  plugin-opts:\n    tls: true\n    skip-cert-verify: true\n\
         - name: 裸IP跳过核对丢弃\n  type: ss\n  server: 198.51.100.2\n  port: 443\n  cipher: aes-128-gcm\n  password: p5\n  plugin: v2ray-plugin\n  plugin-opts:\n    tls: true\n    skip-cert-verify: true\n\
         - name: QUIC模式丢弃\n  type: ss\n  server: s6.example\n  port: 443\n  cipher: aes-128-gcm\n  password: p6\n  plugin: v2ray-plugin\n  plugin-opts:\n    mode: quic\n\
         - name: 坏路径丢弃\n  type: ss\n  server: s7.example\n  port: 80\n  cipher: aes-128-gcm\n  password: p7\n  plugin: v2ray-plugin\n  plugin-opts:\n    path: no-slash\n\
         - name: 坏头丢弃\n  type: ss\n  server: s8.example\n  port: 80\n  cipher: aes-128-gcm\n  password: p8\n  plugin: v2ray-plugin\n  plugin-opts:\n    headers:\n      'Bad Header': v\n\
         - name: 坏mux丢弃\n  type: ss\n  server: s9.example\n  port: 80\n  cipher: aes-128-gcm\n  password: p9\n  plugin: v2ray-plugin\n  plugin-opts:\n    mux: maybe\n\
         - name: 无TLS配none丢弃\n  type: ss\n  server: s10.example\n  port: 80\n  cipher: none\n  password: ''\n  plugin: v2ray-plugin\n  plugin-opts:\n    path: /x\n\
         proxy-groups:\n  - {{ name: G, type: select, include-all: true }}\n\
         rules:\n  - MATCH,G\n"
    );
    let imp = import_ok(yaml.as_bytes());
    assert_eq!(imp.draft.line.len(), 4);

    let l0 = &imp.draft.line[0].settings["plugin"]["v2ray"];
    assert_eq!(l0["host"].as_str(), Some("hdr.s1.example"));
    assert_eq!(l0["path"].as_str(), Some("/p1"));
    assert_eq!(l0["headers"]["X-Custom"].as_str(), Some("ok"));
    assert_eq!(l0["mux"].as_bool(), Some(true));
    assert!(l0.get("tls").is_none() && l0.get("upgrade").is_none());

    let l1 = &imp.draft.line[1].settings["plugin"]["v2ray"];
    assert_eq!(l1["tls"]["sni"].as_str(), Some("tls.s2.example"));
    assert_eq!(l1["tls"]["pin_sha256"].as_str(), Some(pin));
    assert_eq!(l1["mux"].as_bool(), Some(true));
    assert_eq!(l1["upgrade"].as_bool(), Some(true));

    let l2 = &imp.draft.line[2].settings["plugin"]["v2ray"];
    assert_eq!(l2["mux"].as_bool(), Some(false));
    assert_eq!(l2["upgrade"].as_bool(), Some(true));

    assert!(!has_note(&imp.notes, Level::Changed, "核对"));
    assert!(has_note(&imp.notes, Level::Dropped, "没有提供可核对的域名或证书指纹"));
    assert!(has_note(&imp.notes, Level::Dropped, "websocket"));
    assert!(has_note(&imp.notes, Level::Dropped, "path"));
    assert!(has_note(&imp.notes, Level::Dropped, "headers"));
    assert!(has_note(&imp.notes, Level::Dropped, "mux"));
    assert!(has_note(&imp.notes, Level::Dropped, "关闭加密"));
    assert_no_secrets_in_notes(&imp.notes, &["p5", "p6", "p7", "198.51.100.2", "s6.example"]);

    // 分享链接各种写法与报错
    let up_link = "ss://YWVzLTEyOC1nY206cGFzcw==@u1.example:443/?plugin=v2ray-plugin%3Btls%3Bhost%3Du1.example%3Bpath%3D%2Fup%3Bmux%3D4%3Bv2ray-http-upgrade-fast-open%3Dtrue#Up";
    let (u_line, _) = link(up_link).unwrap();
    assert_line_settings_schema(&u_line);
    let uv = &u_line.settings["plugin"]["v2ray"];
    assert_eq!(uv["tls"]["sni"].as_str(), Some("u1.example"));
    assert_eq!(uv["mux"].as_bool(), Some(true));
    assert_eq!(uv["upgrade"].as_bool(), Some(true));

    let pin_link = format!(
        "ss://YWVzLTEyOC1nY206cGFzcw==@198.51.100.9:443/?plugin=v2ray-plugin%3Btls%3Bhost%3Dp.example%3Bskip-cert-verify%3D1%3Bfingerprint%3D{pin}%3Bmux%3D0#Pin"
    );
    let (p_line, p_notes) = link(&pin_link).unwrap();
    assert_line_settings_schema(&p_line);
    assert!(p_notes.is_empty());
    assert_eq!(p_line.settings["plugin"]["v2ray"]["tls"]["pin_sha256"].as_str(), Some(pin));
    assert_eq!(p_line.settings["plugin"]["v2ray"]["mux"].as_bool(), Some(false));

    for bad in [
        "ss://YWVzLTEyOC1nY206cGFzcw==@b.example:443/?plugin=v2ray-plugin%3Bmode%3Dquic#q",
        "ss://YWVzLTEyOC1nY206cGFzcw==@198.51.100.9:443/?plugin=v2ray-plugin%3Btls%3Bskip-cert-verify%3Dtrue#ip",
        "ss://YWVzLTEyOC1nY206cGFzcw==@b.example:80/?plugin=v2ray-plugin%3Bpath%3Dbad#p",
        "ss://YWVzLTEyOC1nY206cGFzcw==@b.example:80/?plugin=v2ray-plugin%3Bmux%3Dabc#m",
        "ss://YWVzLTEyOC1nY206cGFzcw==@b.example:80/?plugin=v2ray-plugin%3Btls%3Dabc#t",
    ] {
        assert!(matches!(link(bad), Err(ImportError::Unsupported(_))), "{bad}");
    }
}

#[test]
fn vmess_links_five_plus_variants() {
    let make = |json: &str| format!("vmess://{}", encode_base64_std(json.as_bytes()));
    let cases = [
        // 1. 基本 TCP + TLS
        make(r#"{"v":"2","ps":"VM-1","add":"v1.example","port":"443","id":"11111111-2222-3333-4444-555555555551","aid":"0","scy":"auto","net":"tcp","type":"none","tls":"tls","sni":"v1.example"}"#),
        // 2. WS + 早发数据 ?ed=2048 + 数值 port/aid
        make(r#"{"v":2,"ps":"VM-WS","add":"v2.example","port":443,"id":"11111111-2222-3333-4444-555555555552","aid":0,"net":"ws","host":"cdn.v2.example","path":"/vm?ed=2048","tls":"tls","fp":"firefox"}"#),
        // 3. gRPC + ALPN
        make(r#"{"v":"2","ps":"VM-gRPC","add":"v3.example","port":443,"id":"11111111-2222-3333-4444-555555555553","aid":0,"net":"grpc","path":"myGrpc","tls":"tls","alpn":"h2"}"#),
        // 4. TCP HTTP 伪装头
        make(r#"{"v":"2","ps":"VM-HTTP","add":"v4.example","port":80,"id":"11111111-2222-3333-4444-555555555554","aid":0,"net":"tcp","type":"http","host":"a.example,b.example","path":"/,/ok","tls":""}"#),
        // 5. H2 + URL-safe 无补位 base64
        format!(
            "vmess://{}",
            encode_base64url_nopad(
                br#"{"v":"2","ps":"VM-H2","add":"v5.example","port":443,"id":"11111111-2222-3333-4444-555555555555","aid":0,"scy":"aes-128-gcm","net":"h2","host":"h2.example","path":"/h2","tls":"tls"}"#
            )
        ),
    ];
    for (i, uri) in cases.iter().enumerate() {
        let (line, notes) = link(uri).unwrap_or_else(|e| panic!("vmess 用例 {i} 失败: {e}"));
        assert_line_settings_schema(&line);
        assert_eq!(&*line.kind, "vmess");
        if i == 1 {
            assert_eq!(line.settings["carry"]["ws"]["early"].as_integer(), Some(2048));
            assert!(has_note(&notes, Level::Ignored, "Chrome"));
        }
    }
    let bad_aid = make(
        r#"{"v":"2","ps":"Old","add":"old.example","port":443,"id":"11111111-2222-3333-4444-555555555555","aid":64}"#,
    );
    assert!(matches!(link(&bad_aid), Err(ImportError::Unsupported(_))));
}

#[test]
fn vless_links_five_plus_variants() {
    let cases = [
        // 1. REALITY + Vision
        "vless://11111111-2222-3333-4444-555555555551@vl1.example:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=sni.vl1.example&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd#VL-Reality",
        // 2. TLS + WS + ed
        "vless://11111111-2222-3333-4444-555555555552@vl2.example:443?security=tls&type=ws&host=cdn.vl2.example&path=%2Fws%3Fed%3D2048&alpn=http%2F1.1#VL-WS",
        // 3. TLS + gRPC + 非 Chrome 指纹
        "vless://11111111-2222-3333-4444-555555555553@vl3.example:443?security=tls&type=grpc&serviceName=svc1&fp=safari#VL-gRPC",
        // 4. XHTTP + allowInsecure（域名严格核对）
        "vless://11111111-2222-3333-4444-555555555554@vl4.example:443?security=tls&type=xhttp&host=x.vl4.example&path=%2Fx&mode=auto&allowInsecure=1#VL-XHTTP",
        // 5. HTTPUpgrade + 明文无加密
        "vless://11111111-2222-3333-4444-555555555555@[2001:db8::2]:80?security=none&type=httpupgrade&host=hu.example&path=%2Fhu#VL-HU",
    ];
    for (i, uri) in cases.iter().enumerate() {
        let (line, notes) = link(uri).unwrap_or_else(|e| panic!("vless 用例 {i} 失败: {e}"));
        assert_line_settings_schema(&line);
        assert_eq!(&*line.kind, "vless");
        if i == 2 {
            assert!(has_note(&notes, Level::Ignored, "Chrome"));
        }
        if i == 3 {
            assert!(!has_note(&notes, Level::Changed, "核对"));
        }
    }
}

#[test]
fn trojan_links_five_plus_variants() {
    let cases = [
        // 1. 基本 TCP + TLS
        "trojan://pass%40123@tr1.example:443?sni=sni.tr1.example#Trojan-1",
        // 2. 省略端口默认 443 + peer 别名
        "trojan://pass2@tr2.example?peer=peer.tr2.example&alpn=h2,http/1.1#Trojan-2",
        // 3. trojan-go WS
        "trojan-go://pass3@tr3.example:443/?sni=tr3.example&type=ws&host=ws.tr3.example&path=%2Fws#Trojan-WS",
        // 4. gRPC + pinSHA256
        "trojan://pass4@198.51.100.20:443?security=tls&type=grpc&serviceName=trGrpc&allowInsecure=1&pinSHA256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef#Trojan-Pin",
        // 5. REALITY
        "trojan://pass5@tr5.example:443?security=reality&sni=r.tr5.example&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0102#Trojan-Reality",
    ];
    for (i, uri) in cases.iter().enumerate() {
        let (line, _notes) = link(uri).unwrap_or_else(|e| panic!("trojan 用例 {i} 失败: {e}"));
        assert_line_settings_schema(&line);
        assert_eq!(&*line.kind, "trojan");
        if i == 0 {
            assert_eq!(line.settings["password"].as_str(), Some("pass@123"));
        }
        if i == 1 {
            assert_eq!(line.port, 443);
        }
    }
    assert!(matches!(
        link("trojan-go://pw@tr.example:443?encryption=ss%3Baes-256-gcm%3Binner#bad"),
        Err(ImportError::Unsupported(_))
    ));
}

#[test]
fn hy2_links_five_plus_variants() {
    let cases = [
        // 1. 标准 hy2://
        "hy2://secret1@hy1.example:443/?sni=hy1.example#HY2-1",
        // 2. hysteria2:// + 跳端口段 + salamander
        "hysteria2://user:pass@hy2.example:20000-20100,30000/?obfs=salamander&obfs-password=obfs1&sni=hy2.example#HY2-Hop",
        // 3. 省略端口默认 443 + mport 查询参数
        "hy2://secret3@hy3.example/?mport=10000-10010&up=100Mbps&down=500Mbps&hop-interval=20#HY2-Mport",
        // 4. 裸 IP + insecure=1 + pinSHA256
        "hy2://secret4@198.51.100.30:443/?insecure=1&pinSHA256=sha256/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef#HY2-Pin",
        // 5. IPv6 + insecure=1 + 域名 SNI（严格核对并提示）
        "hy2://secret5@[2001:db8::9]:8443/?sni=v6.hy.example&insecure=1#HY2-V6",
    ];
    for (i, uri) in cases.iter().enumerate() {
        let (line, notes) = link(uri).unwrap_or_else(|e| panic!("hy2 用例 {i} 失败: {e}"));
        assert_line_settings_schema(&line);
        assert_eq!(&*line.kind, "hy2");
        if i == 1 {
            assert_eq!(line.port, 20000);
            assert_eq!(line.settings["ports"].as_str(), Some("20000-20100,30000"));
        }
        if i == 4 {
            assert!(!has_note(&notes, Level::Changed, "核对"));
        }
    }
}

#[test]
fn naive_and_wireguard_links_five_plus_variants() {
    let naive_cases = [
        "naive+https://user1:pass1@nv1.example:443#Naive-1",
        "naive+https://user2:p%40ss2@nv2.example?padding=true#Naive-2",
        "naive+https://user3:pass3@198.51.100.40:8443?sni=nv3.example#Naive-IP",
        "naive+https://user4:pass4@nv4.example:443?insecure=1#Naive-Strict",
        "naive+https://user5:pass5@[2001:db8::5]:443?servername=nv5.example#Naive-V6",
    ];
    for (i, uri) in naive_cases.iter().enumerate() {
        let (line, notes) = link(uri).unwrap_or_else(|e| panic!("naive 用例 {i} 失败: {e}"));
        assert_line_settings_schema(&line);
        assert_eq!(&*line.kind, "naive");
        if i == 3 {
            assert!(!has_note(&notes, Level::Changed, "核对"));
        }
    }
    let (line, _) = link("naive+quic://u:p@nv.example:443#q").unwrap();
    assert_line_settings_schema(&line);
    assert_eq!(line.settings["quic"].as_bool(), Some(true));
    // 自己签的证书：写了指纹，没有域名、说不核对都行。
    let pin = "ab".repeat(32);
    let (line, notes) =
        link(&format!("naive+https://u:p@198.51.100.40?insecure=1&pinSHA256={pin}#钉")).unwrap();
    assert_line_settings_schema(&line);
    assert_eq!(line.settings["pin_sha256"].as_str(), Some(&*pin));
    assert!(notes.is_empty());

    let pk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D";
    let pubk = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB%3D";
    let psk = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC%3D";
    let wg_cases = [
        format!("wireguard://{pk}@wg1.example:51820?publickey={pubk}&address=10.0.0.2/32#WG-1"),
        format!(
            "wg://{pk}@wg2.example:2408?pubkey={pubk}&address=10.0.0.2,fd00::2&mtu=1280&reserved=1,2,3#WG-2"
        ),
        format!(
            "wireguard://{pk}@198.51.100.50:51820?public_key={pubk}&ip=10.1.0.2/32&psk={psk}&keepalive=25#WG-3"
        ),
        format!(
            "wg://{pk}@[2001:db8::7]:51820?public-key={pubk}&addresses=fd00::3/128&reserved=AQID#WG-4"
        ),
        format!(
            "wireguard://wg5.example:51820?privatekey={pk}&publickey={pubk}&address=10.2.0.2/32&allowed=0.0.0.0/0#WG-5"
        ),
    ];
    for (i, uri) in wg_cases.iter().enumerate() {
        let (line, _) = link(uri).unwrap_or_else(|e| panic!("wg 用例 {i} 失败: {e}"));
        assert_line_settings_schema(&line);
        assert_eq!(&*line.kind, "wireguard");
    }
}

#[test]
fn link_list_and_base64_subscriptions() {
    let raw_list = "\u{FEFF}# 注释行\n\n\
        hy2://hy-pw@shared.example:443/?sni=shared.example#HY2节点\n\
        naive+https://u:p@shared.example:443#Naive节点\n\
        ssr://not-supported#旧协议\n\
        ss://broken-link#坏链接\n";
    let imp = import_ok(raw_list.as_bytes());
    assert_eq!(imp.draft.line.len(), 2);
    assert_eq!(imp.draft.line[1].udp_via.as_deref(), Some("HY2节点"));
    assert_eq!(imp.draft.group.len(), 1);
    assert_eq!(&*imp.draft.group[0].name, "线路");
    assert_eq!(imp.draft.group[0].how, How::Pick);
    assert_eq!(imp.draft.group[0].picked, Some(Aim::Line("HY2节点".into())));
    assert_eq!(imp.draft.rule.len(), 1);
    assert_eq!(imp.draft.rule[0].when, When::Always);
    assert_eq!(imp.draft.rule[0].to, Aim::Group("线路".into()));
    assert!(has_note(&imp.notes, Level::Dropped, "ssr"));
    assert!(has_note(&imp.notes, Level::Dropped, "格式不对"));
    assert_no_secrets_in_notes(&imp.notes, &["hy-pw", "shared.example"]);

    // 整份 base64（无补位 URL-safe + 中间换行 + 开头注释）
    let b64 = encode_base64url_nopad(raw_list.as_bytes());
    let (b1, b2) = b64.split_at(b64.len() / 2);
    let wrapped = format!("# 订阅头注释\n{b1}\n{b2}\n");
    let imp_b64 = import_ok(wrapped.as_bytes());
    assert_eq!(imp_b64.draft.line.len(), 2);
    assert_eq!(imp_b64.draft.group.len(), 1);
}
