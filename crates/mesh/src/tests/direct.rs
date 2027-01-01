//! 基础直连、共享网段、配置校验、离线超时、`moved()` 换口保活以及探路选路单元测试。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use line::{Ask, Line, LineError};
use model::{Dest, Net};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use super::{
    echo_bytes, free_port, keypair, make_peer, make_spec, parts_local, spawn_tcp_echo, within,
};
use crate::config::{MeshConfig, decode_base64_32};
use crate::probe::{ProbePacket, ProbePeer};
use crate::probe_wire::{ProbeKey, ProbeMsg};
use crate::socket::Reach;
use crate::{Arrival, Mesh, MeshError, Path};

async fn start_ab_pair()
-> (Arc<Mesh>, Arc<Mesh>, u16, tokio::task::AbortHandle, tokio::task::AbortHandle) {
    let (a_priv, a_pub, _, _) = keypair(1);
    let (b_priv, b_pub, _, _) = keypair(2);
    let port_a = free_port();
    let port_b = free_port();
    let spec_a = make_spec(
        "a",
        &a_priv,
        &["10.10.0.1"],
        port_a,
        false,
        vec![make_peer(
            "b",
            &b_pub,
            &["10.10.0.2/32", "192.168.50.0/24"],
            Some(format!("127.0.0.1:{port_b}")),
            false,
        )],
    );
    let mut spec_b = make_spec(
        "b",
        &b_priv,
        &["10.10.0.2"],
        port_b,
        false,
        vec![make_peer("a", &a_pub, &["10.10.0.1/32"], Some(format!("127.0.0.1:{port_a}")), false)],
    );
    spec_b.share = vec![Net::parse("192.168.50.0/24").unwrap()];

    let (mesh_a, arr_a) = Mesh::start(parts_local(spec_a, vec![])).await.unwrap();
    let (mesh_b, mut arr_b) = Mesh::start(parts_local(spec_b, vec![])).await.unwrap();
    let echo_a = spawn_tcp_echo(arr_a);
    let mesh_b_c = mesh_b.clone();
    let echo_b = tokio::spawn(async move {
        let udp_b = mesh_b_c.datagrams().await.unwrap();
        while let Some(arrival) = arr_b.next().await {
            match arrival {
                Arrival::Tcp(knock) => {
                    assert_eq!(knock.from.ip(), Ipv4Addr::new(10, 10, 0, 1));
                    tokio::spawn(async move {
                        if let Ok(mut s) = knock.accept().await {
                            let mut buf = vec![0u8; 32 * 1024];
                            while let Ok(n) = s.read(&mut buf).await {
                                if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                            let _ = s.shutdown().await;
                        }
                    });
                }
                Arrival::Udp { from, data, .. } => {
                    let _ = udp_b.send(&Dest::from(from), data).await;
                }
                Arrival::Ping(ping) => ping.answer_as_self(),
            }
        }
    })
    .abort_handle();
    (mesh_a, mesh_b, port_a, echo_a, echo_b)
}

#[tokio::test]
async fn direct_static_peer_tcp_udp_share_and_moved() {
    let (mesh_a, mesh_b, port_a, _ea, eb) = start_ab_pair().await;

    echo_bytes(&mesh_a, "10.10.0.2:8080", 256 * 1024).await;

    let mut s2 = within(mesh_a.open(&Dest::parse("192.168.50.7:9000").unwrap())).await.unwrap();
    s2.write_all(b"share-ok").await.unwrap();
    let mut back = [0u8; 8];
    within(s2.read_exact(&mut back)).await.unwrap();
    assert_eq!(&back, b"share-ok");

    let udp_a = within(mesh_a.datagrams()).await.unwrap();
    let u_dest = Dest::parse("10.10.0.2:7777").unwrap();
    within(udp_a.send(&u_dest, Bytes::from_static(b"mesh-udp"))).await.unwrap();
    let (from, back_udp) = within(udp_a.recv()).await.unwrap();
    assert_eq!((from.host, &back_udp[..]), (u_dest.host, &b"mesh-udp"[..]));

    // ping 真的送到那台设备去问。
    let ask = Ask { hops: 64, seq: 7, data: Bytes::from_static(b"are you there") };
    for there in ["10.10.0.2", "192.168.50.7"] {
        let pong = within(mesh_a.ping(there.parse().unwrap(), &ask)).await.unwrap();
        assert_eq!((pong.hops, &pong.data), (Some(64), &ask.data));
    }
    assert!(matches!(mesh_a.ping([1, 1, 1, 1].into(), &ask).await, Err(LineError::Target)));

    assert!(matches!(
        mesh_a.open(&Dest::parse("1.1.1.1:80").unwrap()).await,
        Err(LineError::Target)
    ));
    assert!(matches!(
        mesh_a.open(&Dest::parse("example.com:80").unwrap()).await,
        Err(LineError::Target)
    ));
    assert!(matches!(
        udp_a.send(&Dest::parse("8.8.8.8:53").unwrap(), Bytes::from_static(b"x")).await,
        Err(LineError::Target)
    ));

    let views = mesh_a.peers();
    assert_eq!(views[0].path, Path::Direct);
    assert!(views[0].heard.is_some() && views[0].sent > 0 && views[0].received > 0);

    // moved() 重开同端口套接字，正在用的 TCP 连接不断。
    assert!(mesh_a.moved());
    for i in 0..8u8 {
        let msg = [b'm', i, b'o', b'v'];
        s2.write_all(&msg).await.unwrap();
        let mut r = [0u8; 4];
        within(s2.read_exact(&mut r)).await.unwrap();
        assert_eq!(r, msg);
    }
    assert_eq!(mesh_a.local_addr().unwrap().port(), port_a);

    eb.abort();
    mesh_a.close();
    mesh_b.close();
}

#[tokio::test]
async fn config_validation_debug_redaction_and_offline_timeout() {
    let (a_priv, _, _, _) = keypair(10);
    let (_, b_pub, _, _) = keypair(11);
    let (psk, _, _, _) = keypair(12);

    assert!(decode_base64_32("bad").is_none());
    let bad_key = make_spec("a", "bad", &["10.10.0.1"], 0, false, vec![]);
    assert!(matches!(
        Mesh::start(parts_local(bad_key, vec![])).await,
        Err(MeshError::Field("key"))
    ));

    let bad_zero = make_spec(
        "a",
        &a_priv,
        &["10.10.0.1"],
        0,
        false,
        vec![make_peer("b", &b_pub, &["0.0.0.0/0"], None, false)],
    );
    assert!(matches!(MeshConfig::parse(bad_zero), Err(MeshError::Field("address"))));

    let mut peer = make_peer("b", &b_pub, &["10.10.0.2/32"], None, false);
    peer.shared = Some(model::Secret::new(psk.clone()));
    let cfg =
        MeshConfig::parse(make_spec("a", &a_priv, &["10.10.0.1"], 0, false, vec![peer])).unwrap();
    let dbg = format!("{cfg:?} {:?}", cfg.peers);
    assert!(!dbg.contains(&a_priv) && !dbg.contains(&psk));

    // 对端离线时，open 在 10 秒内报错不卡住。
    tokio::time::pause();
    let spec = make_spec(
        "a",
        &a_priv,
        &["10.10.0.1"],
        0,
        false,
        vec![make_peer("b", &b_pub, &["10.10.0.2/32"], None, false)],
    );
    let (mesh, _arr) = Mesh::start(parts_local(spec, vec![])).await.unwrap();
    let start = Instant::now();
    let res = mesh.open(&Dest::parse("10.10.0.2:80").unwrap()).await;
    assert!(matches!(res, Err(LineError::Timeout)));
    assert!(start.elapsed() <= Duration::from_secs(11));
    mesh.close();
}

#[tokio::test]
async fn probe_hysteresis_lan_preference_and_no_amplification() {
    let (_, _, a_priv, a_pub) = keypair(15);
    let (_, _, b_priv, b_pub) = keypair(16);
    let mut key_a = ProbeKey::derive(&a_priv, &a_pub, &b_pub, None).unwrap();
    let mut key_b = ProbeKey::derive(&b_priv, &b_pub, &a_pub, None).unwrap();
    let both = Reach { v4: true, v6: true };

    // 校验防放大：任何答（Pong）都严格短于问（Ping）。
    let ping = key_a.seal_ping([1; 8], 1).unwrap();
    let pong4 = key_b.seal_pong([1; 8], "1.2.3.4:5000".parse().unwrap()).unwrap();
    let pong6 = key_b.seal_pong([1; 8], "[2001:db8::1]:5000".parse().unwrap()).unwrap();
    assert!(pong4.len() < ping.len() && pong6.len() < ping.len());

    // 校验 20% 滞回与局域网优先：用暂停时钟精确构造不同 RTT。
    tokio::time::pause();
    let wan1: SocketAddr = "198.51.100.1:4000".parse().unwrap();
    let wan2: SocketAddr = "198.51.100.2:4000".parse().unwrap();
    let lan: SocketAddr = "192.168.1.9:4000".parse().unwrap();
    let mut probe = ProbePeer::new();
    probe.add_static(wan1);
    probe.add_static(wan2);
    let mut cur = None;
    probe.apply_roster(None, 4000, &[IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9))], &mut cur);

    let t0 = Instant::now();
    let pings = probe.probe_all(both, &mut key_a, t0);
    assert_eq!(pings.len(), 3);
    let mut tokens = Vec::new();
    for (addr, raw) in pings {
        let (_, ProbeMsg::Ping { token, .. }) = key_b.open(&raw).unwrap() else { panic!() };
        tokens.push((addr, token));
    }
    let feed = |probe: &mut ProbePeer,
                key_a: &mut ProbeKey,
                key_b: &mut ProbeKey,
                addr,
                tok,
                cur: &mut Option<_>,
                now| {
        let pong = key_b.seal_pong(tok, addr).unwrap();
        let (nonce, msg) = key_a.open(&pong).unwrap();
        probe.on_incoming(ProbePacket { from: addr, nonce, msg }, key_a, cur, now);
    };

    // wan1 到达耗时 100ms -> 选中 wan1。
    tokio::time::advance(Duration::from_millis(100)).await;
    let t_w1 = tokens.iter().find(|(a, _)| *a == wan1).unwrap().1;
    feed(&mut probe, &mut key_a, &mut key_b, wan1, t_w1, &mut cur, Instant::now());
    assert_eq!(cur.unwrap().addr, wan1);

    // wan2 仅快 10%（90ms，不到 20%）-> 不切换，仍留在 wan1。
    let t1 = Instant::now();
    let p2 = probe.probe_all(both, &mut key_a, t1);
    let tok_w2 = p2
        .iter()
        .find(|(a, _)| *a == wan2)
        .map(|(_, r)| match key_b.open(r).unwrap().1 {
            ProbeMsg::Ping { token, .. } => token,
            _ => panic!(),
        })
        .unwrap();
    tokio::time::advance(Duration::from_millis(90)).await;
    feed(&mut probe, &mut key_a, &mut key_b, wan2, tok_w2, &mut cur, Instant::now());
    assert_eq!(cur.unwrap().addr, wan1, "差不到 20% 不应抖动切换");

    // 局域网地址即使延迟 120ms 也优先于公网地址。
    let tok_lan = p2
        .iter()
        .find(|(a, _)| *a == lan)
        .map(|(_, r)| match key_b.open(r).unwrap().1 {
            ProbeMsg::Ping { token, .. } => token,
            _ => panic!(),
        })
        .unwrap();
    tokio::time::advance(Duration::from_millis(30)).await;
    feed(&mut probe, &mut key_a, &mut key_b, lan, tok_lan, &mut cur, Instant::now());
    assert_eq!(cur.unwrap().addr, lan, "局域网地址必须优先");
}

/// 对方还在那个地址、端口变了：马上不再用旧的。它重启之前发的、晚到的包不能又把我们带回去。
#[test]
fn a_new_port_replaces_the_old_one_at_once() {
    let (_, _, a_priv, a_pub) = keypair(17);
    let (_, _, b_priv, b_pub) = keypair(18);
    let mut ours = ProbeKey::derive(&a_priv, &a_pub, &b_pub, None).unwrap();
    let mut theirs = ProbeKey::derive(&b_priv, &b_pub, &a_pub, None).unwrap();
    let (mut probe, mut current) = (ProbePeer::new(), None);
    let now = Instant::now();
    let mut from = |port: u16, at: u64, now: Instant, answers: bool| {
        let from = SocketAddr::from(([192, 168, 1, 9], port));
        let ping = theirs.seal_ping([port as u8; 8], at).unwrap();
        let (nonce, msg) = ours.open(&ping).unwrap();
        let out = probe.on_incoming(ProbePacket { from, nonce, msg }, &mut ours, &mut current, now);
        // 我们反过来问它，它还在的话就答。
        for (to, packet) in out.sends.into_iter().filter(|_| answers) {
            if let Some((_, ProbeMsg::Ping { token, .. })) = theirs.open(&packet) {
                let (nonce, msg) = ours.open(&theirs.seal_pong(token, from).unwrap()).unwrap();
                let pong = ProbePacket { from: to, nonce, msg };
                // 新的这条慢一些，照样要换。
                let later = now + Duration::from_millis(u64::from(port / 100));
                probe.on_incoming(pong, &mut ours, &mut current, later);
            }
        }
        current.map(|c| c.addr.port())
    };
    assert_eq!(from(1000, 10_000, now, true), Some(1000));
    assert_eq!(from(9000, 11_000, now + Duration::from_secs(1), true), Some(9000));
    assert_eq!(from(1000, 10_500, now + Duration::from_secs(2), false), Some(9000), "晚到的");
}
