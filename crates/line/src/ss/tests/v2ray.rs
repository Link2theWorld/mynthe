//! Shadowsocks + v2ray-plugin 对官方服务端（Xray `tunnel` + `shadowsocks`）的集成测试。
//!
//! 覆盖：WebSocket、WebSocket + TLS、HTTPUpgrade、HTTPUpgrade + TLS、`none` + TLS、证书指纹核对、
//! UDP 绕过插件直走、带 mux 与不带 mux 下的小请求、8 MB 来回逐字节核对、100 条并发、
//! 一边不读、半关闭、以及对端突然断开。

use std::sync::Arc;

use bytes::Bytes;
use hello::{CertError, HelloError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::LineError;
use crate::testing::{
    self, Server, free_port, open, pattern, talker, target, udp_target, wait_tcp, within,
};

const K16: &str = "AAAAAAAAAAAAAAAAAAAAAA==";
const EIGHT_MIB: usize = 8 << 20;

const MUX_USER: &str = "00000000-0000-4000-8000-000000000001";

/// 官方程序只在带用户的入口上拆多路复用，插件却是什么头都不带。
/// 这里替它补上头（版本、用户、没有附加内容、“多路复用”），再把回来的两个字节去掉。
async fn mux_bridge(to: u16) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap().port();
    let mut head = vec![0_u8; 17];
    head[7] = 0x40;
    head[9] = 0x80;
    head[16] = 1;
    head.extend([0, 3]);
    tokio::spawn(async move {
        while let Ok((mut near, _)) = listener.accept().await {
            let head = head.clone();
            tokio::spawn(async move {
                let mut far = TcpStream::connect(("127.0.0.1", to)).await?;
                far.write_all(&head).await?;
                let (mut from_far, mut to_far) = far.split();
                let (mut from_near, mut to_near) = near.split();
                let up = tokio::io::copy(&mut from_near, &mut to_far);
                let down = async {
                    from_far.read_exact(&mut [0; 2]).await?;
                    tokio::io::copy(&mut from_far, &mut to_near).await
                };
                // 哪边先断，整条就断，和插件一样。
                tokio::select! { one = up => one, one = down => one }
            });
        }
    });
    at
}

struct V2rayServer {
    xray: Server,
    port: u16,
}

impl V2rayServer {
    async fn start(
        upgrade: bool,
        tls_cert: Option<&str>,
        mux: bool,
        method: &str,
        password: &str,
        path: &str,
        with_udp: bool,
    ) -> Self {
        let plugin_port = free_port();
        let ss_port = free_port();
        let net_json = if upgrade {
            format!(
                r#""network":"httpupgrade","httpupgradeSettings":{{"path":"{path}","host":"{}"}}"#,
                testing::NAME
            )
        } else {
            format!(r#""network":"ws","wsSettings":{{"path":"{path}","host":"{}"}}"#, testing::NAME)
        };
        let sec_json = match tls_cert {
            Some(cert_name) => {
                let pem = testing::cert(&format!("{cert_name}.pem"));
                let key = testing::cert(&format!("{cert_name}.key"));
                format!(
                    r#","security":"tls","tlsSettings":{{"certificates":[{{"certificateFile":"{pem}","keyFile":"{key}"}}]}}"#
                )
            }
            None => String::new(),
        };
        let mux_port = free_port();
        let inner = if mux { mux_bridge(mux_port).await } else { ss_port };
        let udp_inbound = if with_udp {
            format!(
                r#",{{"tag":"ss-udp","listen":"127.0.0.1","port":{plugin_port},"protocol":"shadowsocks","settings":{{"method":"{method}","password":"{password}","network":"udp"}}}}"#
            )
        } else {
            String::new()
        };
        let config = format!(
            r#"{{"log":{{"loglevel":"warning"}},
            "inbounds":[
              {{"tag":"plugin-in","listen":"127.0.0.1","port":{plugin_port},"protocol":"tunnel",
                "settings":{{"address":"127.0.0.1","port":{inner},"network":"tcp"}},
                "streamSettings":{{{net_json}{sec_json}}}}},
              {{"tag":"ss-in","listen":"127.0.0.1","port":{ss_port},"protocol":"shadowsocks",
                "settings":{{"method":"{method}","password":"{password}","network":"tcp"}}}},
              {{"tag":"mux-in","listen":"127.0.0.1","port":{mux_port},"protocol":"vless",
                "settings":{{"decryption":"none","clients":[{{"id":"{MUX_USER}"}}]}}}}
              {udp_inbound}
            ],
            "outbounds":[
              {{"tag":"to-ss","sendThrough":"127.0.0.1","protocol":"freedom","settings":{{"redirect":"127.0.0.1:{ss_port}","finalRules":[{{"action":"allow"}}]}}}},
              {{"tag":"direct","sendThrough":"127.0.0.1","protocol":"freedom","settings":{{"finalRules":[{{"action":"allow"}}]}}}}
            ],
            "routing":{{"rules":[
              {{"type":"field","inboundTag":["mux-in"],"outboundTag":"to-ss"}},
              {{"type":"field","inboundTag":["plugin-in","ss-in","ss-udp"],"outboundTag":"direct"}}
            ]}}}}"#
        );
        let xray = Server::start("xray", &config, "json", &["run", "-c", "{}"]);
        wait_tcp(ss_port).await;
        wait_tcp(mux_port).await;
        wait_tcp(plugin_port).await;
        Self { xray, port: plugin_port }
    }
}

fn v2ray_settings(
    method: &str,
    password: &str,
    path: &str,
    tls: Option<&str>,
    mux: bool,
    upgrade: bool,
) -> String {
    let tls_part = match tls {
        Some(extra) => format!("tls = {{ sni = \"{}\"{extra} }}, ", testing::NAME),
        None => String::new(),
    };
    format!(
        "method = \"{method}\"\n\
         password = \"{password}\"\n\
         plugin = {{ v2ray = {{ host = \"{}\", path = \"{path}\", {tls_part}\
         headers = {{ X-Test = \"v2ray\" }}, mux = {mux}, upgrade = {upgrade} }} }}\n",
        testing::NAME
    )
}

fn cert_pin_hex(name: &str) -> String {
    let pem = std::fs::read(testing::cert(&format!("{name}.pem"))).unwrap();
    let der = boring::x509::X509::from_pem(&pem).unwrap().to_der().unwrap();
    boring::sha::sha256(&der).iter().map(|b| format!("{b:02x}")).collect()
}

async fn check_small_and_8mb(line: &dyn crate::Line) {
    let dest = target().await;

    // 1. 小请求 + 服务器先开口
    let mut s = open(line, &dest).await;
    s.write_all(b"Esmall-req-ok").await.unwrap();
    s.flush().await.unwrap();
    let mut small = [0u8; 12];
    within(s.read_exact(&mut small)).await.unwrap();
    assert_eq!(&small, b"small-req-ok");

    let mut t = open(line, &talker().await).await;
    t.flush().await.unwrap();
    let mut hi = [0u8; 5];
    within(t.read_exact(&mut hi)).await.unwrap();
    assert_eq!(&hi, b"hello");

    // 2. 8 MB 下载逐字节核对
    let mut dl = open(line, &dest).await;
    dl.write_all(b"D").await.unwrap();
    dl.write_u64(EIGHT_MIB as u64).await.unwrap();
    dl.flush().await.unwrap();
    let mut down = Vec::with_capacity(EIGHT_MIB);
    within(dl.read_to_end(&mut down)).await.unwrap();
    assert_eq!(down.len(), EIGHT_MIB);
    assert!(down.iter().enumerate().all(|(i, b)| *b == pattern(i)), "8 MB 下载内容不对");

    // 3. 8 MB 上传逐字节核对
    let mut ul = open(line, &dest).await;
    ul.write_all(b"U").await.unwrap();
    ul.write_u64(EIGHT_MIB as u64).await.unwrap();
    let up: Vec<u8> = (0..EIGHT_MIB).map(pattern).collect();
    within(ul.write_all(&up)).await.unwrap();
    ul.flush().await.unwrap();
    assert_eq!(within(ul.read_u8()).await.unwrap(), b'!', "8 MB 上传内容不对");
}

#[tokio::test]
async fn xray_v2ray_ws_tls_and_http_upgrade_matrix() {
    let cases = [
        (false, None, false, "/ws-plain"),
        (false, None, true, "/ws-plain-mux"),
        (false, Some("good"), false, "/ws-tls"),
        (false, Some("good"), true, "/ws-tls-mux"),
        (true, None, false, "/up-plain"),
        (true, None, true, "/up-plain-mux"),
        (true, Some("good"), false, "/up-tls"),
        (true, Some("good"), true, "/up-tls-mux"),
    ];
    for (upgrade, cert, mux, path) in cases {
        let srv = V2rayServer::start(
            upgrade,
            cert,
            mux,
            "2022-blake3-aes-128-gcm",
            K16,
            path,
            cert.is_some() && mux && !upgrade,
        )
        .await;
        let cfg =
            v2ray_settings("2022-blake3-aes-128-gcm", K16, path, cert.map(|_| ""), mux, upgrade);
        let line = testing::line("ss", srv.port, &cfg);
        check_small_and_8mb(&*line).await;

        // WS + TLS + mux 顺手测 UDP 不走插件直连 Shadowsocks UDP
        if cert.is_some() && mux && !upgrade {
            let udp_to = udp_target().await;
            let d = within(line.datagrams()).await.unwrap();
            let msg = Bytes::from_static(b"udp-bypasses-v2ray-plugin");
            d.send(&udp_to, msg.clone()).await.unwrap();
            let (from, back) = within(d.recv()).await.unwrap();
            assert_eq!((from, back), (udp_to, msg));
        }
        line.close();
    }
}

#[tokio::test]
async fn xray_v2ray_tls_cert_pinning_and_bad_certs() {
    let dest = target().await;

    // 1. 过期、域名不符、自签无指纹证书都必须拒绝
    for (cert_name, want) in [
        ("expired", CertError::Expired),
        ("other", CertError::WrongName),
        ("self", CertError::Untrusted),
    ] {
        let srv = V2rayServer::start(
            false,
            Some(cert_name),
            true,
            "aes-256-gcm",
            "pin-pass",
            "/pin",
            false,
        )
        .await;
        let line = testing::line(
            "ss",
            srv.port,
            &v2ray_settings("aes-256-gcm", "pin-pass", "/pin", Some(""), true, false),
        );
        let err = within(line.open(&dest)).await.err().expect("坏证书必须拒绝");
        assert!(matches!(err, LineError::Hello(HelloError::Cert(c)) if c == want), "{err}");
    }

    // 2. 自签证书写对 pin_sha256 放行
    let srv =
        V2rayServer::start(false, Some("self"), true, "aes-256-gcm", "pin-pass", "/pin", false)
            .await;
    let pin = cert_pin_hex("self");
    let extra = format!(", pin_sha256 = \"{pin}\"");
    let with_pin = testing::line(
        "ss",
        srv.port,
        &v2ray_settings("aes-256-gcm", "pin-pass", "/pin", Some(&extra), true, false),
    );
    let mut ok = open(&*with_pin, &dest).await;
    ok.write_all(b"Epin-ok").await.unwrap();
    ok.flush().await.unwrap();
    let mut buf = [0u8; 6];
    within(ok.read_exact(&mut buf)).await.unwrap();
    assert_eq!(&buf, b"pin-ok");
    with_pin.close();
}

#[tokio::test]
async fn xray_v2ray_100_concurrent_mux_and_non_mux() {
    let dest = target().await;
    for mux in [true, false] {
        let srv = V2rayServer::start(
            false,
            Some("good"),
            mux,
            "2022-blake3-aes-128-gcm",
            K16,
            "/c100",
            false,
        )
        .await;
        let line = testing::line(
            "ss",
            srv.port,
            &v2ray_settings("2022-blake3-aes-128-gcm", K16, "/c100", Some(""), mux, false),
        );
        let mut tasks = Vec::with_capacity(100);
        for i in 0..100usize {
            let line = Arc::clone(&line);
            let dest = dest.clone();
            tasks.push(tokio::spawn(async move {
                let mut s = open(&*line, &dest).await;
                let payload: Vec<u8> = (0..4096).map(|j| pattern(i * 4096 + j)).collect();
                s.write_all(b"E").await.unwrap();
                s.write_all(&payload).await.unwrap();
                s.flush().await.unwrap();
                let mut back = vec![0u8; payload.len()];
                within(s.read_exact(&mut back)).await.unwrap();
                assert_eq!(back, payload, "并发流 {i}（mux={mux}）数据不符");
            }));
        }
        for t in tasks {
            within(t).await.unwrap();
        }
        line.close();
    }
}

#[tokio::test]
async fn xray_v2ray_one_side_not_reading_half_close_and_abrupt_drop() {
    let dest = target().await;

    for mux in [true, false] {
        let mut srv = V2rayServer::start(
            false,
            Some("good"),
            mux,
            "2022-blake3-aes-128-gcm",
            K16,
            "/edge",
            false,
        )
        .await;
        let line = testing::line(
            "ss",
            srv.port,
            &v2ray_settings("2022-blake3-aes-128-gcm", K16, "/edge", Some(""), mux, false),
        );

        // 1. 一边不读：slow 请求 1 MiB 但先不读，同线上的 4 条 fast 流必须畅通，之后 slow 读完仍一字不差
        let slow_total = 1usize << 20;
        let mut slow = open(&*line, &dest).await;
        slow.write_all(b"D").await.unwrap();
        slow.write_u64(slow_total as u64).await.unwrap();
        slow.flush().await.unwrap();

        for i in 0..4usize {
            let mut fast = open(&*line, &dest).await;
            let body: Vec<u8> = (0..65_536).map(|j| pattern(i * 1000 + j)).collect();
            fast.write_all(b"E").await.unwrap();
            fast.write_all(&body).await.unwrap();
            fast.flush().await.unwrap();
            let mut back = vec![0u8; body.len()];
            within(fast.read_exact(&mut back)).await.unwrap();
            assert_eq!(back, body, "fast {i} 不能被不读的 slow 卡住 (mux={mux})");
        }

        let mut slow_got = Vec::with_capacity(slow_total);
        within(slow.read_to_end(&mut slow_got)).await.unwrap();
        assert_eq!(slow_got.len(), slow_total);
        assert!(slow_got.iter().enumerate().all(|(i, b)| *b == pattern(i)));

        // 2. 我方先说完：对方还没说完的照样收得到
        let mut early = open(&*line, &dest).await;
        early.write_all(b"D").await.unwrap();
        early.write_u64(slow_total as u64).await.unwrap();
        early.shutdown().await.unwrap();
        let mut back = Vec::new();
        within(early.read_to_end(&mut back)).await.unwrap();
        assert_eq!(back.len(), slow_total, "我方先说完以后收到的不全 (mux={mux})");

        // 3. 对端突然断开：建立活跃流后直接杀掉 Xray，流必须迅速报错返回而不是卡死
        let mut live1 = open(&*line, &dest).await;
        let mut live2 = open(&*line, &dest).await;
        for s in [&mut live1, &mut live2] {
            s.write_all(b"Eping").await.unwrap();
            s.flush().await.unwrap();
            let mut p = [0u8; 4];
            within(s.read_exact(&mut p)).await.unwrap();
            assert_eq!(&p, b"ping");
        }
        srv.xray.kill();
        for s in [&mut live1, &mut live2] {
            let mut buf = [0u8; 4];
            let res = within(s.read_exact(&mut buf)).await;
            assert!(res.is_err(), "对端突然断开后读端必须报错 (mux={mux})");
        }
        // 杀掉后新开流也应迅速报错
        let again = within(line.open(&dest)).await;
        assert!(again.is_err(), "服务端已死，新开连接应报错 (mux={mux})");
        line.close();
    }
}
