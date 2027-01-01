//! VMess 对官方服务端（Xray）的集成测试：全套件、全传输、UDP、证书与错误 UUID、单线程吞吐量。

use std::time::Instant;

use bytes::Bytes;
use hello::{CertError, HelloError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::testing::{
    self, Server, exercise, free_port, open, target, try_line, udp_target, wait_tcp, within,
};
use crate::{BuildError, LineError};

const USER: &str = "0d6c1a52-3b9e-4a57-8f2c-5b1f1d0c9a77";

async fn setup_plain(net_json: &str) -> (Server, u16) {
    let port = free_port();
    let config = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"vmess",
          "settings":{{"clients":[{{"id":"{USER}"}}]}},
          "streamSettings":{{{net_json},"security":"none"}}}}],
        "outbounds":[{{"sendThrough":"127.0.0.1","protocol":"freedom","settings":{{"finalRules":[{{"action":"allow"}}]}}}}]}}"#
    );
    let xray = Server::start("xray", &config, "json", &["run", "-c", "{}"]);
    wait_tcp(port).await;
    (xray, port)
}

async fn setup_tls(cert_name: &str, net_json: &str) -> (Server, u16) {
    let port = free_port();
    let pem = testing::cert(&format!("{cert_name}.pem"));
    let key = testing::cert(&format!("{cert_name}.key"));
    let config = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"vmess",
          "settings":{{"clients":[{{"id":"{USER}"}}]}},
          "streamSettings":{{{net_json},"security":"tls","tlsSettings":{{
            "certificates":[{{"certificateFile":"{pem}","keyFile":"{key}"}}]}}}}}}],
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
        "inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"vmess",
          "settings":{{"clients":[{{"id":"{USER}"}}]}},
          "streamSettings":{{{net_json},"security":"reality","realitySettings":{{
            "target":"127.0.0.1:{site}","serverNames":["{}"],
            "privateKey":"{priv_k}","shortIds":["aabbccdd"]}}}}}}],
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

/// 全部加密套件和选项：auto、aes-128-gcm、chacha20-poly1305、padding、authenticated_length、none+tls、zero+tls、UDP。
#[tokio::test]
async fn vmess_ciphers_options_and_udp_against_xray() {
    let name = testing::NAME;
    let (_s, port) = setup_plain(r#""network":"raw""#).await;
    let cases = [
        ("auto", false, false),
        ("aes-128-gcm", false, false),
        ("aes-128-gcm", true, false),
        ("aes-128-gcm", false, true),
        ("chacha20-poly1305", false, false),
        ("chacha20-poly1305", true, false),
        ("chacha20-poly1305", false, true),
    ];
    for (cipher, padding, auth_len) in cases {
        let cfg = format!(
            "uuid = \"{USER}\"\ncipher = \"{cipher}\"\npadding = {padding}\n\
             authenticated_length = {auth_len}\n"
        );
        exercise(&*testing::line("vmess", port, &cfg)).await;
    }

    // UDP：两个目标交替发收。
    let line = testing::line("vmess", port, &format!("uuid = \"{USER}\"\n"));
    let (one, two) = (udp_target().await, udp_target().await);
    let d = within(line.datagrams()).await.unwrap();
    for round in 0..10u8 {
        for to in [&one, &two] {
            let data = Bytes::from(vec![round; 900]);
            d.send(to, data.clone()).await.unwrap();
            let (from, back) = within(d.recv()).await.unwrap();
            assert_eq!((&from, back), (to, data));
        }
    }

    // `none`、`zero` 不带 `secure` 时建线路就报错，带上 `secure` 才允许建；
    // 注：本机 Xray 26.12.31 服务端已移除 VMess 的 none/zero 套件，其收发与线格式在 `vmess::units` 里用本地服务端验证。
    for cipher in ["none", "zero"] {
        assert!(matches!(
            try_line("vmess", port, &format!("uuid = \"{USER}\"\ncipher = \"{cipher}\"\n")),
            Err(BuildError::Field("cipher"))
        ));
        let cfg = format!(
            "uuid = \"{USER}\"\ncipher = \"{cipher}\"\n\
             secure = {{ tls = {{ sni = \"{name}\" }} }}\n"
        );
        assert!(try_line("vmess", port, &cfg).is_ok());
    }
}

/// VMess 配全部传输方式和加密组合（ws、ws+early、http_upgrade、grpc、http、xhttp、REALITY）。
#[tokio::test]
async fn vmess_all_transports_against_xray() {
    let name = testing::NAME;
    // ws（无 early 和 early=2048）
    let (_s, port) = setup_tls("good", r#""network":"ws","wsSettings":{"path":"/vws"}"#).await;
    for early in [0, 2048] {
        let cfg = format!(
            "uuid = \"{USER}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n\
             carry = {{ ws = {{ path = \"/vws\", early = {early} }} }}\n"
        );
        exercise(&*testing::line("vmess", port, &cfg)).await;
    }

    // http_upgrade
    let (_s, port) =
        setup_tls("good", r#""network":"httpupgrade","httpupgradeSettings":{"path":"/vup"}"#).await;
    let cfg = format!(
        "uuid = \"{USER}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n\
         carry = {{ http_upgrade = {{ path = \"/vup\" }} }}\n"
    );
    exercise(&*testing::line("vmess", port, &cfg)).await;

    // grpc
    let (_s, port) =
        setup_tls("good", r#""network":"grpc","grpcSettings":{"serviceName":"vrpc"}"#).await;
    let cfg = format!(
        "uuid = \"{USER}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n\
         carry = {{ grpc = {{ service = \"vrpc\" }} }}\n"
    );
    let line = testing::line("vmess", port, &cfg);
    exercise(&*line).await;
    line.close();

    // http 头部伪装
    let (_s, port) = setup_plain(
        r#""network":"raw","rawSettings":{"header":{"type":"http","response":{"version":"1.1","status":"200","reason":"OK"}}}"#,
    )
    .await;
    let cfg = format!("uuid = \"{USER}\"\ncarry = {{ http = {{ path = [\"/\"] }} }}\n");
    exercise(&*testing::line("vmess", port, &cfg)).await;

    // xhttp 全模式 + REALITY
    let (_s, port) =
        setup_tls("good", r#""network":"xhttp","xhttpSettings":{"path":"/vxh"}"#).await;
    for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
        let cfg = format!(
            "uuid = \"{USER}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n\
             carry = {{ xhttp = {{ path = \"/vxh\", mode = \"{mode}\" }} }}\n"
        );
        let line = testing::line("vmess", port, &cfg);
        exercise(&*line).await;
        line.close();
    }

    let (_x, _c, port, pub_k) =
        setup_reality(r#""network":"xhttp","xhttpSettings":{"path":"/vxr"}"#).await;
    let cfg = format!(
        "uuid = \"{USER}\"\n\
         secure = {{ reality = {{ sni = \"{name}\", public_key = \"{pub_k}\", short_id = \"aabbccdd\" }} }}\n\
         carry = {{ xhttp = {{ path = \"/vxr\", mode = \"auto\" }} }}\n"
    );
    let line = testing::line("vmess", port, &cfg);
    exercise(&*line).await;
    line.close();
}

/// 错 UUID、证书过期、域名不符、自签没指纹都拒绝，自签写对指纹能通。
#[tokio::test]
async fn vmess_rejects_wrong_uuid_and_bad_certs_and_accepts_pin() {
    let name = testing::NAME;
    let dest = target().await;

    let (_s, port) = setup_plain(r#""network":"raw""#).await;
    let bad_user =
        testing::line("vmess", port, "uuid = \"ffffffff-3b9e-4a57-8f2c-5b1f1d0c9a77\"\n");
    let mut c = open(&*bad_user, &dest).await;
    let _ = c.write_all(b"Ehi").await;
    let _ = c.flush().await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), c.read_to_end(&mut out)).await;
    assert!(out.is_empty());

    for (cert_name, want) in [
        ("expired", CertError::Expired),
        ("other", CertError::WrongName),
        ("self", CertError::Untrusted),
    ] {
        let (_s, port) = setup_tls(cert_name, r#""network":"raw""#).await;
        let line = testing::line(
            "vmess",
            port,
            &format!("uuid = \"{USER}\"\nsecure = {{ tls = {{ sni = \"{name}\" }} }}\n"),
        );
        let err = within(line.open(&dest)).await.err().expect("不该连上");
        assert!(matches!(err, LineError::Hello(HelloError::Cert(c)) if c == want), "{err}");
    }

    let (_s, port) = setup_tls("self", r#""network":"raw""#).await;
    let pin = cert_pin_hex("self");
    let line = testing::line(
        "vmess",
        port,
        &format!(
            "uuid = \"{USER}\"\n\
             secure = {{ tls = {{ sni = \"{name}\", pin_sha256 = \"{pin}\" }} }}\n"
        ),
    );
    exercise(&*line).await;
}

/// 在本机单线程测 vmess 与 trojan 每秒吞吐量（MB/s）。
#[tokio::test(flavor = "current_thread")]
async fn bench_vmess_and_trojan_single_thread() {
    let dest = bench_sink().await;
    let total: usize = 64 << 20;

    // 1. VMess (auto / AES-128-GCM, raw TCP)
    let (_sv, vport) = setup_plain(r#""network":"raw""#).await;
    let vline = testing::line("vmess", vport, &format!("uuid = \"{USER}\"\n"));
    let (v_down, v_up) = measure_mbps(&*vline, &dest, total).await;

    // 2. Trojan (TLS, raw TCP)
    let tport = free_port();
    let pem = testing::cert("good.pem");
    let key = testing::cert("good.key");
    let tcfg = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{tport},"protocol":"trojan",
          "settings":{{"clients":[{{"password":"bench-pass"}}]}},
          "streamSettings":{{"network":"raw","security":"tls","tlsSettings":{{
            "certificates":[{{"certificateFile":"{pem}","keyFile":"{key}"}}]}}}}}}],
        "outbounds":[{{"sendThrough":"127.0.0.1","protocol":"freedom","settings":{{"finalRules":[{{"action":"allow"}}]}}}}]}}"#
    );
    let _st = Server::start("xray", &tcfg, "json", &["run", "-c", "{}"]);
    wait_tcp(tport).await;
    let tline = testing::line(
        "trojan",
        tport,
        &format!(
            "password = \"bench-pass\"\nsecure = {{ tls = {{ sni = \"{}\" }} }}\n",
            testing::NAME
        ),
    );
    let (t_down, t_up) = measure_mbps(&*tline, &dest, total).await;
    println!(
        "单线程吞吐（64 MiB）：vmess 下载 {v_down:.1} MB/s / 上传 {v_up:.1} MB/s；trojan 下载 {t_down:.1} MB/s / 上传 {t_up:.1} MB/s"
    );
}

/// 专供吞吐测量的极简收发靶子，避免把调试模式下的校验开销算进协议速度。
async fn bench_sink() -> model::Dest {
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let block = vec![0x5au8; 64 * 1024];
        while let Ok((mut conn, _)) = ln.accept().await {
            let block = block.clone();
            tokio::spawn(async move {
                let Ok(mode) = conn.read_u8().await else { return };
                let Ok(total) = conn.read_u64().await else { return };
                let total = usize::try_from(total).unwrap_or(0);
                if mode == b'D' {
                    let mut sent = 0;
                    while sent < total {
                        let n = (total - sent).min(block.len());
                        if conn.write_all(&block[..n]).await.is_err() {
                            return;
                        }
                        sent += n;
                    }
                    let _ = conn.shutdown().await;
                } else if mode == b'U' {
                    let mut got = 0;
                    let mut buf = vec![0u8; 64 * 1024];
                    while got < total {
                        let Ok(n) = conn.read(&mut buf).await else { return };
                        if n == 0 {
                            return;
                        }
                        got += n;
                    }
                    let _ = conn.write_all(b"!").await;
                }
            });
        }
    });
    addr.into()
}

async fn measure_mbps(line: &dyn crate::Line, dest: &model::Dest, total: usize) -> (f64, f64) {
    let mb = (total as f64) / (1024.0 * 1024.0);
    let mut s = open(line, dest).await;
    let t0 = Instant::now();
    s.write_all(b"D").await.unwrap();
    s.write_u64(total as u64).await.unwrap();
    s.flush().await.unwrap();
    let mut got = 0usize;
    let mut buf = vec![0u8; 64 * 1024];
    while got < total {
        let n = within(s.read(&mut buf)).await.unwrap();
        assert!(n > 0);
        got += n;
    }
    let down = mb / t0.elapsed().as_secs_f64();

    let mut s = open(line, dest).await;
    let block = vec![0x5au8; 64 * 1024];
    let t1 = Instant::now();
    s.write_all(b"U").await.unwrap();
    s.write_u64(total as u64).await.unwrap();
    let mut sent = 0usize;
    while sent < total {
        let n = (total - sent).min(block.len());
        within(s.write_all(&block[..n])).await.unwrap();
        sent += n;
    }
    s.flush().await.unwrap();
    assert_eq!(within(s.read_u8()).await.unwrap(), b'!');
    let up = mb / t1.elapsed().as_secs_f64();
    (down, up)
}
