//! 和官方服务端（Xray）真的连：覆盖 REALITY、TLS、全部传输方式、TLS+Vision 脱壳和证书校验。

use std::sync::Arc;

use bytes::Bytes;
use hello::{CertError, HelloError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::testing::{
    self, Server, exercise, free_port, open, target, try_line, udp_target, wait_tcp, within,
};
use crate::{BuildError, Line, LineError};

const USER: &str = "0d6c1a52-3b9e-4a57-8f2c-5b1f1d0c9a77";

struct Setup {
    xray: Server,
    _site: Option<Server>,
    port: u16,
    public_key: String,
    flow: &'static str,
}

async fn start_caddy(site: u16) -> Server {
    let caddy = format!(
        "{{\n admin off\n auto_https off\n persist_config off\n servers {{\n  protocols h1 h2\n }}\n}}\nhttps://{}:{site} {{\n bind 127.0.0.1\n tls {} {}\n \
         respond \"hi\"\n}}\n",
        testing::NAME,
        testing::cert("good.pem"),
        testing::cert("good.key"),
    );
    let server = Server::start(
        "caddy",
        &caddy,
        "caddyfile",
        &["run", "--config", "{}", "--adapter", "caddyfile"],
    );
    wait_tcp(site).await;
    server
}

async fn setup_reality(flow: &'static str, net_json: &str) -> Setup {
    let (site, port) = (free_port(), free_port());
    let site_server = start_caddy(site).await;
    let (private_key, public_key) = keys().await;
    let config = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"vless",
          "settings":{{"clients":[{{"id":"{USER}","flow":"{flow}"}}],"decryption":"none"}},
          "streamSettings":{{{net_json},"security":"reality","realitySettings":{{
            "target":"127.0.0.1:{site}","serverNames":["{}"],
            "privateKey":"{private_key}","shortIds":["a1b2c3d4"]}}}}}}],
        "outbounds":[{{"sendThrough":"127.0.0.1","protocol":"freedom","settings":{{"finalRules":[{{"action":"allow"}}]}}}}]}}"#,
        testing::NAME
    );
    let xray = Server::start("xray", &config, "json", &["run", "-c", "{}"]);
    wait_tcp(port).await;
    Setup { xray, _site: Some(site_server), port, public_key, flow }
}

async fn setup_tls(cert_name: &str, flow: &'static str, net_json: &str, alpn_json: &str) -> Setup {
    let port = free_port();
    let pem = testing::cert(&format!("{cert_name}.pem"));
    let key = testing::cert(&format!("{cert_name}.key"));
    let config = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"vless",
          "settings":{{"clients":[{{"id":"{USER}","flow":"{flow}"}}],"decryption":"none"}},
          "streamSettings":{{{net_json},"security":"tls","tlsSettings":{{
            {alpn_json}"certificates":[{{"certificateFile":"{pem}","keyFile":"{key}"}}]}}}}}}],
        "outbounds":[{{"sendThrough":"127.0.0.1","protocol":"freedom","settings":{{"finalRules":[{{"action":"allow"}}]}}}}]}}"#
    );
    let xray = Server::start("xray", &config, "json", &["run", "-c", "{}"]);
    wait_tcp(port).await;
    Setup { xray, _site: None, port, public_key: String::new(), flow }
}

async fn setup_plain(net_json: &str) -> Setup {
    let port = free_port();
    let config = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"vless",
          "settings":{{"clients":[{{"id":"{USER}"}}],"decryption":"none"}},
          "streamSettings":{{{net_json},"security":"none"}}}}],
        "outbounds":[{{"sendThrough":"127.0.0.1","protocol":"freedom","settings":{{"finalRules":[{{"action":"allow"}}]}}}}]}}"#
    );
    let xray = Server::start("xray", &config, "json", &["run", "-c", "{}"]);
    wait_tcp(port).await;
    Setup { xray, _site: None, port, public_key: String::new(), flow: "" }
}

async fn keys() -> (String, String) {
    let out = Command::new(testing::tool("xray")).arg("x25519").output().await.unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let value = |at: usize| text.lines().nth(at).unwrap().rsplit(' ').next().unwrap().to_string();
    (value(0), value(1))
}

fn cert_pin_hex(name: &str) -> String {
    let pem = std::fs::read(testing::cert(&format!("{name}.pem"))).unwrap();
    let cert = boring::x509::X509::from_pem(&pem).unwrap();
    let der = cert.to_der().unwrap();
    let hash = boring::sha::sha256(&der);
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

impl Setup {
    fn reality_settings(&self) -> String {
        format!(
            "uuid = \"{USER}\"\nflow = \"{}\"\n\
             secure = {{ reality = {{ sni = \"{}\", public_key = \"{}\", short_id = \"a1b2c3d4\" }} }}\n",
            self.flow,
            testing::NAME,
            self.public_key
        )
    }

    fn reality_line(&self, change: impl Fn(String) -> String) -> Arc<dyn Line> {
        testing::line("vless", self.port, &change(self.reality_settings()))
    }
}

#[tokio::test]
async fn vision_works_against_xray() {
    let s = setup_reality("xtls-rprx-vision", r#""network":"raw""#).await;
    exercise(&*s.reality_line(|t| t)).await;
}

#[tokio::test]
async fn plain_flow_works_against_xray() {
    let s = setup_reality("", r#""network":"raw""#).await;
    exercise(&*s.reality_line(|t| t)).await;
}

#[tokio::test]
async fn datagrams_work() {
    let s = setup_reality("xtls-rprx-vision", r#""network":"raw""#).await;
    let line = s.reality_line(|t| t);
    let (one, two) = (udp_target().await, udp_target().await);
    let d = within(line.datagrams()).await.unwrap();
    for round in 0..20u8 {
        for to in [&one, &two] {
            let data = Bytes::from(vec![round; 1200]);
            d.send(to, data.clone()).await.unwrap();
            let (from, back) = within(d.recv()).await.unwrap();
            assert_eq!((&from, back), (to, data));
        }
    }
}

#[tokio::test]
async fn wrong_servers_are_refused() {
    let s = setup_reality("xtls-rprx-vision", r#""network":"raw""#).await;
    let dest = target().await;
    let other = keys().await.1;
    let wrong_key = s.reality_line(|t| t.replace(&s.public_key, &other));
    let wrong_id = s.reality_line(|t| t.replace("a1b2c3d4", "ffff"));
    for line in [wrong_key, wrong_id] {
        let e = within(line.open(&dest)).await.err().expect("不该连上");
        assert!(matches!(e, LineError::Hello(HelloError::NotReality)), "{e}");
    }
}

#[tokio::test]
async fn dead_server_is_reported() {
    let mut s = setup_reality("xtls-rprx-vision", r#""network":"raw""#).await;
    let (line, dest) = (s.reality_line(|t| t), target().await);
    let mut c = open(&*line, &dest).await;
    c.write_all(b"Ehi").await.unwrap();
    c.flush().await.unwrap();
    c.read_exact(&mut [0; 2]).await.unwrap();
    s.xray.kill();
    assert!(!matches!(within(c.read(&mut [0; 9])).await, Ok(n) if n > 0));
    let e = within(line.open(&dest)).await.err().expect("不该连上");
    assert!(matches!(e, LineError::Dial(_)), "{e}");
}

#[tokio::test]
async fn wrong_user_gets_nothing() {
    let s = setup_reality("xtls-rprx-vision", r#""network":"raw""#).await;
    let line = s.reality_line(|t| t.replace("0d6c1a52", "ffffffff"));
    let mut c = open(&*line, &target().await).await;
    let _ = c.write_all(b"Ehi").await;
    let _ = c.flush().await;
    let mut out = Vec::new();
    let _ = within(c.read_to_end(&mut out)).await;
    assert!(out.is_empty());
}

/// 内层是真的 TLS 1.3 时，REALITY 和 TLS 两种外层都要能脱壳并准确传完 30 MB。
async fn verify_inner_tls_direct(line: Arc<dyn Line>) {
    let site = free_port();
    let big = 30 << 20;
    let folder = std::env::temp_dir().join(format!("mynthe-www-{site}"));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("big"), vec![7u8; big]).unwrap();
    let caddy = format!(
        "{{\n admin off\n auto_https off\n}}\nhttps://{}:{site} {{\n bind 127.0.0.1\n tls {} {}\n \
         root * {}\n file_server\n}}\n",
        testing::NAME,
        testing::cert("good.pem"),
        testing::cert("good.key"),
        folder.display(),
    );
    let _web = Server::start(
        "caddy",
        &caddy,
        "caddyfile",
        &["run", "--config", "{}", "--adapter", "caddyfile"],
    );
    wait_tcp(site).await;

    let root = std::fs::read(testing::cert("root.pem")).unwrap();
    let hello = hello::Hello::load(Some(root)).unwrap();
    for _ in 0..3 {
        let dest = model::Dest::parse(&format!("127.0.0.1:{site}")).unwrap();
        let outer = open(&*line, &dest).await;
        let mut tls =
            within(hello.browser().unwrap().connect_http1(testing::NAME, outer)).await.unwrap();
        let ask =
            format!("GET /big HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", testing::NAME);
        tls.write_all(ask.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        let mut got = Vec::new();
        within(tls.read_to_end(&mut got)).await.unwrap();
        let at = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(got.len() - at, big);
        assert!(got[at..].iter().all(|b| *b == 7));
    }
    let _ = std::fs::remove_dir_all(folder);
}

#[tokio::test]
async fn inner_tls_goes_direct() {
    let s = setup_reality("xtls-rprx-vision", r#""network":"raw""#).await;
    verify_inner_tls_direct(s.reality_line(|t| t)).await;
}

/// TLS + `xtls-rprx-vision`：BoringSSL 脱壳直读写底层 TCP，过普通流量和内层 30 MB TLS 1.3。
#[tokio::test]
async fn tls_vision_works_and_goes_direct() {
    let s = setup_tls("good", "xtls-rprx-vision", r#""network":"raw""#, "").await;
    let cfg = format!(
        "uuid = \"{USER}\"\nflow = \"xtls-rprx-vision\"\nsecure = {{ tls = {{ sni = \"{}\" }} }}\n",
        testing::NAME
    );
    let line = testing::line("vless", s.port, &cfg);
    exercise(&*line).await;
    verify_inner_tls_direct(line).await;
}

/// VLESS + TLS 配全部传输方式（直连、ws、ws+early、http_upgrade、grpc、http、xhttp 四种模式）。
#[tokio::test]
async fn vless_all_transports_against_xray() {
    let name = testing::NAME;
    // 1. raw + TLS
    let s = setup_tls("good", "", r#""network":"raw""#, "").await;
    let line = testing::line(
        "vless",
        s.port,
        &format!("uuid = \"{USER}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n"),
    );
    exercise(&*line).await;

    // 2. ws（无 early 与 early=2048）
    let s = setup_tls("good", "", r#""network":"ws","wsSettings":{"path":"/ws"}"#, "").await;
    for early in [0, 2048] {
        let cfg = format!(
            "uuid = \"{USER}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n\
             carry = {{ ws = {{ path = \"/ws\", early = {early} }} }}\n"
        );
        exercise(&*testing::line("vless", s.port, &cfg)).await;
    }

    // 3. http_upgrade
    let s = setup_tls(
        "good",
        "",
        r#""network":"httpupgrade","httpupgradeSettings":{"path":"/up"}"#,
        "",
    )
    .await;
    let cfg = format!(
        "uuid = \"{USER}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n\
         carry = {{ http_upgrade = {{ path = \"/up\" }} }}\n"
    );
    exercise(&*testing::line("vless", s.port, &cfg)).await;

    // 4. grpc
    let s =
        setup_tls("good", "", r#""network":"grpc","grpcSettings":{"serviceName":"tun"}"#, "").await;
    let cfg = format!(
        "uuid = \"{USER}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n\
         carry = {{ grpc = {{ service = \"tun\" }} }}\n"
    );
    let line = testing::line("vless", s.port, &cfg);
    exercise(&*line).await;
    line.close();

    // 5. http 头部伪装（不加密 TCP）
    let s = setup_plain(
        r#""network":"raw","rawSettings":{"header":{"type":"http","response":{"version":"1.1","status":"200","reason":"OK"}}}"#,
    )
    .await;
    let cfg = format!("uuid = \"{USER}\"\ncarry = {{ http = {{ path = [\"/\"] }} }}\n");
    exercise(&*testing::line("vless", s.port, &cfg)).await;
}

/// XHTTP 的全部模式：auto、packet-up、stream-up、stream-one、HTTP/1.1 退路、REALITY+auto。
#[tokio::test]
async fn vless_xhttp_all_modes_against_xray() {
    let name = testing::NAME;
    let s = setup_tls("good", "", r#""network":"xhttp","xhttpSettings":{"path":"/xh"}"#, "").await;
    for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
        let cfg = format!(
            "uuid = \"{USER}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n\
             carry = {{ xhttp = {{ path = \"/xh\", mode = \"{mode}\" }} }}\n"
        );
        let line = testing::line("vless", s.port, &cfg);
        exercise(&*line).await;
        line.close();
    }

    // HTTP/1.1 only (`alpn = ["http/1.1"]`) 走 xhttp packet-up
    let s_h1 = setup_tls(
        "good",
        "",
        r#""network":"xhttp","xhttpSettings":{"path":"/xh"}"#,
        r#""alpn":["http/1.1"],"#,
    )
    .await;
    let cfg = format!(
        "uuid = \"{USER}\"\nsecure = {{ tls = {{ sni = \"{name}\", alpn = [\"http/1.1\"] }} }}\n\
         carry = {{ xhttp = {{ path = \"/xh\", mode = \"packet-up\" }} }}\n"
    );
    exercise(&*testing::line("vless", s_h1.port, &cfg)).await;

    // REALITY + xhttp auto（自动选 stream-one）
    let sr = setup_reality("", r#""network":"xhttp","xhttpSettings":{"path":"/xr"}"#).await;
    let cfg = format!(
        "uuid = \"{USER}\"\n\
         secure = {{ reality = {{ sni = \"{name}\", public_key = \"{}\", short_id = \"a1b2c3d4\" }} }}\n\
         carry = {{ xhttp = {{ path = \"/xr\", mode = \"auto\" }} }}\n",
        sr.public_key
    );
    let line = testing::line("vless", sr.port, &cfg);
    exercise(&*line).await;
    line.close();
}

/// 证书过期、域名不符、自签没写指纹都必须拒绝；自签写对指纹能通；flow 组合非法报 Field("flow")。
#[tokio::test]
async fn vless_tls_certs_and_flow_checks() {
    let name = testing::NAME;
    let dest = target().await;
    for (cert_name, want) in [
        ("expired", CertError::Expired),
        ("other", CertError::WrongName),
        ("self", CertError::Untrusted),
    ] {
        let s = setup_tls(cert_name, "", r#""network":"raw""#, "").await;
        let cfg = format!("uuid = \"{USER}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n");
        let line = testing::line("vless", s.port, &cfg);
        let err = within(line.open(&dest)).await.err().expect("不该连上");
        assert!(matches!(err, LineError::Hello(HelloError::Cert(c)) if c == want), "{err}");
    }

    let s = setup_tls("self", "", r#""network":"raw""#, "").await;
    let pin = cert_pin_hex("self");
    let cfg = format!(
        "uuid = \"{USER}\"\nsecure = {{ tls = {{ sni = \"{name}\", pin_sha256 = \"{pin}\" }} }}\n"
    );
    exercise(&*testing::line("vless", s.port, &cfg)).await;

    // `flow` 配 carry 或不加密必须报错。
    let bad_flow_carry = format!(
        "uuid = \"{USER}\"\nflow = \"xtls-rprx-vision\"\n\
         secure = {{ tls = {{ sni = \"{name}\" }} }}\ncarry = {{ ws = {{ path = \"/\" }} }}\n"
    );
    assert!(matches!(try_line("vless", 443, &bad_flow_carry), Err(BuildError::Field("flow"))));
    let bad_flow_plain = format!("uuid = \"{USER}\"\nflow = \"xtls-rprx-vision\"\n");
    assert!(matches!(try_line("vless", 443, &bad_flow_plain), Err(BuildError::Field("flow"))));
}

/// 先走另一条线路再到服务器：两种外层加密都行，脱壳也照样对。
#[tokio::test]
async fn works_through_another_line() {
    let (_server, front) = testing::front().await;
    let s = setup_reality("xtls-rprx-vision", r#""network":"raw""#).await;
    let line = testing::line_over(&front, "vless", s.port, &s.reality_settings());
    exercise(&*line).await;
    verify_inner_tls_direct(line).await;

    let s = setup_tls("good", "xtls-rprx-vision", r#""network":"raw""#, "").await;
    let cfg = format!(
        "uuid = \"{USER}\"\nflow = \"xtls-rprx-vision\"\nsecure = {{ tls = {{ sni = \"{}\" }} }}\n",
        testing::NAME
    );
    let line = testing::line_over(&front, "vless", s.port, &cfg);
    exercise(&*line).await;
    verify_inner_tls_direct(line).await;
}
