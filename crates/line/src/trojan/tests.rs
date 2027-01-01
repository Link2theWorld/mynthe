//! Trojan 对官方服务端（Xray）的集成测试：覆盖全部传输和加密组合、UDP 来回、错误密码与证书校验。

use bytes::Bytes;
use hello::{CertError, HelloError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::testing::{
    self, Server, exercise, free_port, open, target, try_line, udp_target, wait_tcp, within,
};
use crate::{BuildError, LineError};

const PASS: &str = "my-trojan-secret-pass";

async fn setup_tls(cert_name: &str, net_json: &str, alpn_json: &str) -> (Server, u16) {
    let port = free_port();
    let pem = testing::cert(&format!("{cert_name}.pem"));
    let key = testing::cert(&format!("{cert_name}.key"));
    let config = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"trojan",
          "settings":{{"clients":[{{"password":"{PASS}"}}]}},
          "streamSettings":{{{net_json},"security":"tls","tlsSettings":{{
            {alpn_json}"certificates":[{{"certificateFile":"{pem}","keyFile":"{key}"}}]}}}}}}],
        "outbounds":[{{"sendThrough":"127.0.0.1","protocol":"freedom","settings":{{"finalRules":[{{"action":"allow"}}]}}}}]}}"#
    );
    let xray = Server::start("xray", &config, "json", &["run", "-c", "{}"]);
    wait_tcp(port).await;
    (xray, port)
}

async fn setup_reality(net_json: &str) -> (Server, Server, u16, String) {
    let (site, port) = (free_port(), free_port());
    let caddy = format!(
        "{{\n admin off\n auto_https off\n persist_config off\n servers {{\n  protocols h1 h2\n }}\n}}\nhttps://{}:{site} {{\n bind 127.0.0.1\n tls {} {}\n \
         respond \"hi\"\n}}\n",
        testing::NAME,
        testing::cert("good.pem"),
        testing::cert("good.key"),
    );
    let site_srv = Server::start(
        "caddy",
        &caddy,
        "caddyfile",
        &["run", "--config", "{}", "--adapter", "caddyfile"],
    );
    wait_tcp(site).await;
    let out = Command::new(testing::tool("xray")).arg("x25519").output().await.unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let key = |i: usize| text.lines().nth(i).unwrap().rsplit(' ').next().unwrap().to_string();
    let (priv_k, pub_k) = (key(0), key(1));
    let config = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"trojan",
          "settings":{{"clients":[{{"password":"{PASS}"}}]}},
          "streamSettings":{{{net_json},"security":"reality","realitySettings":{{
            "target":"127.0.0.1:{site}","serverNames":["{}"],
            "privateKey":"{priv_k}","shortIds":["1234abcd"]}}}}}}],
        "outbounds":[{{"sendThrough":"127.0.0.1","protocol":"freedom","settings":{{"finalRules":[{{"action":"allow"}}]}}}}]}}"#,
        testing::NAME
    );
    let xray = Server::start("xray", &config, "json", &["run", "-c", "{}"]);
    wait_tcp(port).await;
    (xray, site_srv, port, pub_k)
}

fn cert_pin_hex(name: &str) -> String {
    let pem = std::fs::read(testing::cert(&format!("{name}.pem"))).unwrap();
    let der = boring::x509::X509::from_pem(&pem).unwrap().to_der().unwrap();
    boring::sha::sha256(&der).iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
async fn trojan_all_transports_and_udp_against_xray() {
    let name = testing::NAME;
    // 1. raw + TLS + UDP 来回
    let (_s, port) = setup_tls("good", r#""network":"raw""#, "").await;
    let line = testing::line(
        "trojan",
        port,
        &format!("password = \"{PASS}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n"),
    );
    exercise(&*line).await;

    let (one, two) = (udp_target().await, udp_target().await);
    let d = within(line.datagrams()).await.unwrap();
    for round in 0..15u8 {
        for to in [&one, &two] {
            let data = Bytes::from(vec![round; 1100]);
            d.send(to, data.clone()).await.unwrap();
            let (from, back) = within(d.recv()).await.unwrap();
            assert_eq!((&from, back), (to, data));
        }
    }

    // 2. ws（无 early 与 early=2048）
    let (_s, port) = setup_tls("good", r#""network":"ws","wsSettings":{"path":"/tws"}"#, "").await;
    for early in [0, 2048] {
        let cfg = format!(
            "password = \"{PASS}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n\
             carry = {{ ws = {{ path = \"/tws\", early = {early} }} }}\n"
        );
        exercise(&*testing::line("trojan", port, &cfg)).await;
    }

    // 3. http_upgrade
    let (_s, port) =
        setup_tls("good", r#""network":"httpupgrade","httpupgradeSettings":{"path":"/tup"}"#, "")
            .await;
    let cfg = format!(
        "password = \"{PASS}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n\
         carry = {{ http_upgrade = {{ path = \"/tup\" }} }}\n"
    );
    exercise(&*testing::line("trojan", port, &cfg)).await;

    // 4. grpc
    let (_s, port) =
        setup_tls("good", r#""network":"grpc","grpcSettings":{"serviceName":"trpc"}"#, "").await;
    let cfg = format!(
        "password = \"{PASS}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n\
         carry = {{ grpc = {{ service = \"trpc\" }} }}\n"
    );
    let line = testing::line("trojan", port, &cfg);
    exercise(&*line).await;
    line.close();

    // 5. http 头部伪装 + TLS
    let (_s, port) = setup_tls(
        "good",
        r#""network":"raw","rawSettings":{"header":{"type":"http","response":{"version":"1.1","status":"200","reason":"OK"}}}"#,
        "",
    )
    .await;
    let cfg = format!(
        "password = \"{PASS}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n\
         carry = {{ http = {{ path = [\"/\"] }} }}\n"
    );
    exercise(&*testing::line("trojan", port, &cfg)).await;
}

#[tokio::test]
async fn trojan_xhttp_and_reality_against_xray() {
    let name = testing::NAME;
    let (_s, port) =
        setup_tls("good", r#""network":"xhttp","xhttpSettings":{"path":"/txh"}"#, "").await;
    for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
        let cfg = format!(
            "password = \"{PASS}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n\
             carry = {{ xhttp = {{ path = \"/txh\", mode = \"{mode}\" }} }}\n"
        );
        let line = testing::line("trojan", port, &cfg);
        exercise(&*line).await;
        line.close();
    }

    // REALITY + raw 和 REALITY + xhttp auto
    let (_x, _c, port, pub_k) = setup_reality(r#""network":"raw""#).await;
    let cfg = format!(
        "password = \"{PASS}\"\n\
         secure = {{ reality = {{ sni = \"{name}\", public_key = \"{pub_k}\", short_id = \"1234abcd\" }} }}\n"
    );
    exercise(&*testing::line("trojan", port, &cfg)).await;

    let (_x, _c, port, pub_k) =
        setup_reality(r#""network":"xhttp","xhttpSettings":{"path":"/txr"}"#).await;
    let cfg = format!(
        "password = \"{PASS}\"\n\
         secure = {{ reality = {{ sni = \"{name}\", public_key = \"{pub_k}\", short_id = \"1234abcd\" }} }}\n\
         carry = {{ xhttp = {{ path = \"/txr\", mode = \"auto\" }} }}\n"
    );
    let line = testing::line("trojan", port, &cfg);
    exercise(&*line).await;
    line.close();
}

#[tokio::test]
async fn trojan_rejects_wrong_password_and_bad_certs_and_accepts_pin() {
    let name = testing::NAME;
    let dest = target().await;

    // 密码错不能通。
    let (_s, port) = setup_tls("good", r#""network":"raw""#, "").await;
    let bad = testing::line(
        "trojan",
        port,
        &format!("password = \"wrong\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n"),
    );
    let mut c = open(&*bad, &dest).await;
    let _ = c.write_all(b"Ehi").await;
    let _ = c.flush().await;
    let mut out = Vec::new();
    let _ = within(c.read_to_end(&mut out)).await;
    assert!(out.is_empty());

    // 证书过期、域名不符、自签没指纹都拒绝。
    for (cert_name, want) in [
        ("expired", CertError::Expired),
        ("other", CertError::WrongName),
        ("self", CertError::Untrusted),
    ] {
        let (_s, port) = setup_tls(cert_name, r#""network":"raw""#, "").await;
        let line = testing::line(
            "trojan",
            port,
            &format!("password = \"{PASS}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n"),
        );
        let err = within(line.open(&dest)).await.err().expect("不该连上");
        assert!(matches!(err, LineError::Hello(HelloError::Cert(c)) if c == want), "{err}");
    }

    // 服务器只有地址时，照证书上的地址核对。
    let (_s, port) = setup_tls("address", r#""network":"raw""#, "").await;
    let by = |address: &str| {
        let secure = format!("secure = {{ tls = {{ sni = \"{address}\" }} }}");
        testing::line("trojan", port, &format!("password = \"{PASS}\"\n{secure}\n"))
    };
    exercise(&*by("192.0.2.7")).await;
    let err = within(by("192.0.2.8").open(&dest)).await.err().expect("不该连上");
    assert!(matches!(err, LineError::Hello(HelloError::Cert(CertError::WrongName))), "{err}");

    // 自签写对指纹能通。
    let (_s, port) = setup_tls("self", r#""network":"raw""#, "").await;
    let pin = cert_pin_hex("self");
    let line = testing::line(
        "trojan",
        port,
        &format!(
            "password = \"{PASS}\"\n\
             secure = {{ tls = {{ sni = \"{name}\", pin_sha256 = \"{pin}\" }} }}\n"
        ),
    );
    exercise(&*line).await;

    // 没写 secure、空密码必须拒绝。
    assert!(matches!(
        try_line("trojan", 443, "password = \"p\"\n"),
        Err(BuildError::Field("secure"))
    ));
    assert!(matches!(
        try_line(
            "trojan",
            443,
            &format!("password = \"\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n")
        ),
        Err(BuildError::Field("password"))
    ));
}
