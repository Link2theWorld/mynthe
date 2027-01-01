//! HY2 服务端测试：登录（口令与“用户名:口令”）、混淆、限速、TCP 传输、先说完、防放大与释放。

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use bytes::Bytes;
use line::LineError;
use model::Dest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

use super::{
    CertBundle, TEST_NAME, build_client_line, build_door, pattern, spawn_inbox, tcp_target,
    udp_target, within,
};

async fn start_hy2(
    certs: &CertBundle,
    users: Vec<(&str, &str)>,
    connections: usize,
    extra: &str,
) -> (u16, tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>) {
    let settings = format!(
        "name = \"{TEST_NAME}\"\ncert = \"{}\"\nkey = \"{}\"\n{extra}",
        certs.cert_path, certs.key_path
    );
    let door = build_door("hy2", users, connections, &settings).unwrap();
    assert_eq!(door.needs(), crate::Needs { tcp: false, udp: true });
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    let (inbox, inbox_task) = spawn_inbox();
    let door_task = tokio::spawn(async move {
        door.udp(sock, inbox).await;
    });
    (port, door_task, inbox_task)
}

#[tokio::test(flavor = "multi_thread")]
async fn hy2_login_tcp_obfs_pacing_and_early_goodbye() {
    let certs = CertBundle::generate();
    let target = tcp_target().await;

    // 1. 普通密码、官方“用户名:口令”写法、salamander 混淆、上下行限速全部测通。
    for (server_extra, client_pw, client_extra) in [
        ("", "口令", ""),
        ("", "小明:口令", ""),
        ("gate = \"obfs-key\"\n", "口令", "obfs_password = \"obfs-key\"\n"),
        ("up_mbps = 500\ndown_mbps = 500\n", "小明:口令", "up_mbps = 1000\ndown_mbps = 1000\n"),
    ] {
        let (port, door_task, inbox_task) =
            start_hy2(&certs, vec![("小明", "口令"), ("小红", "other")], 64, server_extra).await;
        let client_cfg =
            format!("password = \"{client_pw}\"\nsni = \"{TEST_NAME}\"\n{client_extra}");
        let line = build_client_line("hy2", port, &client_cfg, &certs.root_pem);

        // 小往返 + 多长度回显
        let mut s = within(line.open(&target)).await.unwrap();
        s.write_all(b"E").await.unwrap();
        for size in [1usize, 100, 70_000] {
            let data: Vec<u8> = (0..size).map(pattern).collect();
            s.write_all(&data).await.unwrap();
            s.flush().await.unwrap();
            let mut back = vec![0u8; size];
            within(s.read_exact(&mut back)).await.unwrap();
            assert_eq!(back, data);
        }

        // 客户端先说完，目标还没说完的照样收得全。
        let mut early = within(line.open(&target)).await.unwrap();
        early.write_all(b"D").await.unwrap();
        early.write_u64(1 << 20).await.unwrap();
        early.shutdown().await.unwrap();
        let mut back = Vec::new();
        within(early.read_to_end(&mut back)).await.unwrap();
        assert_eq!(back.len(), 1 << 20);

        // 目标不可达：必须返回目标错误（TCPResponse status = 1）。
        let mut bad = within(line.open(&Dest::parse("127.0.0.1:1").unwrap())).await.unwrap();
        bad.flush().await.unwrap();
        let err = within(bad.read_u8()).await.unwrap_err();
        assert!(err.to_string().contains("目标"), "实际错误: {err}");

        line.close();
        door_task.abort();
        inbox_task.abort();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn hy2_large_transfer_and_many_streams() {
    let certs = CertBundle::generate();
    let target = tcp_target().await;
    let (port, door_task, inbox_task) = start_hy2(&certs, vec![("小明", "口令")], 256, "").await;
    let client_cfg = format!("password = \"口令\"\nsni = \"{TEST_NAME}\"\n");
    let line = build_client_line("hy2", port, &client_cfg, &certs.root_pem);

    // 20 MiB 下载
    let total = 20 << 20;
    let mut dl = within(line.open(&target)).await.unwrap();
    dl.write_all(b"D").await.unwrap();
    dl.write_u64(total as u64).await.unwrap();
    dl.flush().await.unwrap();
    let mut got = Vec::new();
    within(dl.read_to_end(&mut got)).await.unwrap();
    assert_eq!(got.len(), total);
    assert!(got.iter().enumerate().all(|(i, b)| *b == pattern(i)));

    // 20 MiB 上传
    let mut ul = within(line.open(&target)).await.unwrap();
    ul.write_all(b"U").await.unwrap();
    ul.write_u64(total as u64).await.unwrap();
    let send_data: Vec<u8> = (0..total).map(pattern).collect();
    within(ul.write_all(&send_data)).await.unwrap();
    ul.flush().await.unwrap();
    assert_eq!(within(ul.read_u8()).await.unwrap(), b'!');

    // 50 条并发流同时往返
    let mut tasks = Vec::new();
    for i in 0..50usize {
        let (line, target) = (line.clone(), target.clone());
        tasks.push(tokio::spawn(async move {
            let mut s = within(line.open(&target)).await.unwrap();
            let msg = format!("stream-{i}-").repeat(20);
            s.write_all(b"E").await.unwrap();
            s.write_all(msg.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
            let mut back = vec![0u8; msg.len()];
            within(s.read_exact(&mut back)).await.unwrap();
            assert_eq!(back, msg.as_bytes());
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    line.close();
    door_task.abort();
    inbox_task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn hy2_rejects_wrong_password_and_unknown_settings() {
    let certs = CertBundle::generate();
    // 未知字段必须报 ServeError::Field
    let bad_cfg = format!(
        "name = \"{TEST_NAME}\"\ncert = \"{}\"\nkey = \"{}\"\nunknown = 1\n",
        certs.cert_path, certs.key_path
    );
    assert!(matches!(
        build_door("hy2", vec![("小明", "口令")], 8, &bad_cfg),
        Err(crate::ServeError::Field(_))
    ));

    // 密码不对必须被当成普通网站，客户端报 Auth 错误
    let (port, door_task, inbox_task) = start_hy2(&certs, vec![("小明", "口令")], 8, "").await;
    let client_cfg = format!("password = \"wrong\"\nsni = \"{TEST_NAME}\"\n");
    let line = build_client_line("hy2", port, &client_cfg, &certs.root_pem);
    let target = tcp_target().await;
    assert!(matches!(within(line.open(&target)).await, Err(LineError::Auth)));

    door_task.abort();
    inbox_task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn hy2_anti_amplification_caps_unvalidated_replies() {
    let certs = CertBundle::generate();
    for (extra, obfs) in [("", None), ("gate = \"amp-key\"\n", Some(b"amp-key".as_slice()))] {
        let (port, door_task, inbox_task) =
            start_hy2(&certs, vec![("小明", "口令")], 16, extra).await;

        // 构造一个未验证地址的 1200 字节伪造 QUIC Initial 包（不回 ACK、不完成握手），
        // 验证服务端发回的所有字节总数不超过收到的三倍（RFC 9000 第 8.1 节）。
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut initial = vec![0u8; 1200];
        initial[0] = 0xc0; // Long header, Initial
        initial[1..5].copy_from_slice(&0x0000_0001u32.to_be_bytes()); // QUIC v1
        initial[5] = 8; // DCID len = 8
        initial[6..14].copy_from_slice(b"12345678");
        initial[14] = 8; // SCID len = 8
        initial[15..23].copy_from_slice(b"abcdefgh");
        let sent = if let Some(pw) = obfs {
            let mut covered = Vec::new();
            line::parts::hy2::cover::cover(pw, [1, 2, 3, 4, 5, 6, 7, 8], &initial, &mut covered);
            covered
        } else {
            initial
        };
        probe.send_to(&sent, (IpAddr::V4(Ipv4Addr::LOCALHOST), port)).await.unwrap();

        let mut received = 0usize;
        let mut buf = [0u8; 4096];
        while let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(200), probe.recv_from(&mut buf)).await
        {
            received += n;
        }
        assert!(received <= sent.len() * 3, "未验证地址回包 {received} 超过 3 倍上限");

        door_task.abort();
        inbox_task.abort();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn hy2_seat_limit_rejects_excess_streams() {
    let certs = CertBundle::generate();
    let target = tcp_target().await;
    // 该访客同时最多 1 条流
    let (port, door_task, inbox_task) = start_hy2(&certs, vec![("小明", "口令")], 1, "").await;
    let client_cfg = format!("password = \"口令\"\nsni = \"{TEST_NAME}\"\n");
    let line = build_client_line("hy2", port, &client_cfg, &certs.root_pem);

    let mut first = within(line.open(&target)).await.unwrap();
    first.write_all(b"Ehi").await.unwrap();
    first.flush().await.unwrap();
    let mut got = [0u8; 2];
    within(first.read_exact(&mut got)).await.unwrap();
    assert_eq!(&got, b"hi");

    // 第二条流因名额已满应被拒绝
    let mut second = within(line.open(&target)).await.unwrap();
    second.flush().await.unwrap();
    assert!(within(second.read_u8()).await.is_err());

    drop(first);
    // 稍后旧位置回收，再开应成功（轮询等待直到位置归还，不碰运气硬等）
    within(async {
        loop {
            if let Ok(mut third) = line.open(&target).await
                && third.write_all(b"Eok").await.is_ok()
                && third.flush().await.is_ok()
            {
                let mut ok = [0u8; 2];
                if third.read_exact(&mut ok).await.is_ok() && &ok == b"ok" {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    line.close();
    door_task.abort();
    inbox_task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn hy2_udp_datagrams_fragmentation_and_door_drop() {
    let certs = CertBundle::generate();
    let udp_echo = udp_target().await;

    for (server_extra, client_extra) in
        [("", ""), ("gate = \"udp-salt\"\n", "obfs_password = \"udp-salt\"\n")]
    {
        let (port, door_task, inbox_task) =
            start_hy2(&certs, vec![("小明", "口令")], 32, server_extra).await;
        let client_cfg = format!("password = \"口令\"\nsni = \"{TEST_NAME}\"\n{client_extra}");
        let line = build_client_line("hy2", port, &client_cfg, &certs.root_pem);

        let a = within(line.datagrams()).await.unwrap();
        let b = within(line.datagrams()).await.unwrap();
        // 包含单包和跨多个 QUIC 数据报分片的大包（最大 4000 字节，双向拆包拼包）。
        for size in [1usize, 500, 1500, 4000] {
            for (ch, offset) in [(&a, 0usize), (&b, 17usize)] {
                let data: Bytes = (offset..offset + size).map(pattern).collect();
                within(ch.send(&udp_echo, data.clone())).await.unwrap();
                let (from, back) = within(ch.recv()).await.unwrap();
                assert_eq!(from, udp_echo);
                assert_eq!(back, data, "UDP 载荷大小 {size}");
            }
        }

        // 丢掉 Door 的 future 后，客户端与通道应立刻感知断开。
        door_task.abort();
        let _ = door_task.await;
        assert!(matches!(within(a.recv()).await, Err(LineError::Closed)));
        line.close();
        inbox_task.abort();
    }
}

#[test]
fn hy2_udp_reassembly_bounds_pending_fragments() {
    // 喂入大量只发第 0 片、永远凑不齐的分片包，确认拼包表有上限且不会崩溃或撑爆内存。
    let mut blob = vec![64u8];
    for id in 0..500u16 {
        let pkt = line::parts::hy2::wire::Packet {
            session: 1,
            id,
            part: 0,
            parts: 4,
            address: b"127.0.0.1:53",
            data: &[0x42; 32],
        };
        let mut raw = pkt.write();
        raw.resize(64, 0);
        blob.extend_from_slice(&raw);
    }
    let (_, fuzz_udp) = crate::hy2::KIND.fuzz.iter().find(|(n, _)| *n == "serve-hy2-udp").unwrap();
    fuzz_udp(&blob);
}
