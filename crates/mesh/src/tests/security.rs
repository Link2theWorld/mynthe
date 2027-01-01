//! 安全对抗测试、全乱数据入口验证以及十分钟空闲发包计数（使用暂停时钟）。

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use line::Line;
use tokio::net::UdpSocket;
use tokio::time::Instant;

use super::sim_net::{NatKind, SimNet};
use super::{
    echo_bytes, free_port, keypair, make_peer, make_spec, start_echo_node, wait_peer_path, within,
};
use crate::probe::{ProbePacket, ProbePeer};
use crate::probe_wire::ProbeKey;
use crate::socket::Reach;
use crate::{FUZZ, Path};

async fn run_rogue_attacks(host_addr: SocketAddr, h_pub_raw: [u8; 32], rogue_priv_raw: [u8; 32]) {
    let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut rogue_tunn = Tunn::new(
        StaticSecret::from(rogue_priv_raw),
        PublicKey::from(h_pub_raw),
        None,
        None,
        1,
        None,
    );
    let mut init_buf = [0u8; 256];
    let first_init = match rogue_tunn.format_handshake_initiation(&mut init_buf, true) {
        TunnResult::WriteToNetwork(p) => p.to_vec(),
        _ => panic!(),
    };
    attacker.send_to(&first_init, host_addr).await.unwrap();
    let mut recv = [0u8; 256];
    assert!(
        tokio::time::timeout(Duration::from_millis(80), attacker.recv(&mut recv)).await.is_err(),
        "未登记公钥单个握手绝不许回包"
    );

    // 伪造来源发 `0x40`、乱改编号、假 `0x41` 探路包：全部静默丢弃（0 字节回复）。
    let mut bad1 = vec![0x40, 0, 0, 1, 4];
    bad1.resize(40, 0);
    let mut bad2 = vec![0x40, 0, 0, 0, 4];
    bad2.resize(40, 0);
    let mut bad3 = vec![0x40, 0xff, 0xff, 0xff, 4];
    bad3.resize(40, 0);
    for bad in [bad1, bad2, bad3, vec![0x41; 67]] {
        attacker.send_to(&bad, host_addr).await.unwrap();
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(80), attacker.recv(&mut recv)).await.is_err(),
        "伪造中转、乱改编号、解不开的探路包一律不回"
    );

    // 握手洪水触发 WireGuard Cookie 限速（64 字节 < 148 字节，无放大）。
    for _ in 0..120 {
        let _ = attacker.send_to(&first_init, host_addr).await;
    }
    let mut saw_cookie = false;
    while let Ok(Ok(n)) =
        tokio::time::timeout(Duration::from_millis(50), attacker.recv(&mut recv)).await
    {
        assert_eq!(n, 64, "限速时只能回 64 字节 CookieReply");
        assert_eq!(recv[0], 3);
        saw_cookie = true;
    }
    assert!(saw_cookie, "握手洪水必须触发 WireGuard Cookie 限速");
}

#[tokio::test]
async fn attacks_unknown_key_replay_spoof_tamper_and_handshake_flood() {
    let (h_priv, h_pub, _, h_pub_raw) = keypair(100);
    let (a_priv, a_pub, _, _) = keypair(101);
    let (b_priv, b_pub, _, _) = keypair(102);
    let (_, _, rogue_priv_raw, _) = keypair(103);
    let host_port = free_port();
    let hep = format!("127.0.0.1:{host_port}");

    let host_spec = make_spec(
        "host",
        &h_priv,
        &["10.50.0.1"],
        host_port,
        true,
        vec![
            make_peer("a", &a_pub, &["10.50.0.2/32"], None, false),
            make_peer("b", &b_pub, &["10.50.0.3/32"], None, false),
        ],
    );
    let (host, _he) = start_echo_node(host_spec, vec![]).await;
    let spec_a = make_spec(
        "a",
        &a_priv,
        &["10.50.0.2"],
        0,
        false,
        vec![
            make_peer("host", &h_pub, &["10.50.0.1/32"], Some(hep.clone()), true),
            make_peer("b", &b_pub, &["10.50.0.3/32"], None, false),
        ],
    );
    let spec_b = make_spec(
        "b",
        &b_priv,
        &["10.50.0.3"],
        0,
        false,
        vec![
            make_peer("host", &h_pub, &["10.50.0.1/32"], Some(hep.clone()), true),
            make_peer("a", &a_pub, &["10.50.0.2/32"], None, false),
        ],
    );
    let (ma, _ea) = start_echo_node(spec_a, vec![]).await;
    let (mb, _eb) = start_echo_node(spec_b, vec![]).await;
    wait_peer_path(&ma, "host", Path::Direct).await;
    wait_peer_path(&mb, "host", Path::Direct).await;

    run_rogue_attacks(hep.parse().unwrap(), h_pub_raw, rogue_priv_raw).await;
    echo_bytes(&ma, "10.50.0.3:8080", 32 * 1024).await;

    ma.close();
    mb.close();
    host.close();
}

/// 时间是假的，路上是真的：等在路上的包都到了再拨钟，不然机器一忙就像是丢了包。
/// 连着几回都没有新动静，才算都到了。
async fn settle(sim: &SimNet) {
    let count =
        || sim.to_host_pkts.load(Ordering::Relaxed) + sim.direct_pkts.load(Ordering::Relaxed);
    let (mut seen, mut quiet) = (count(), 0);
    while quiet < 4 {
        // 运行时每转六十一下才去看一次套接字。
        for _ in 0..70 {
            tokio::task::yield_now().await;
        }
        std::thread::sleep(Duration::from_micros(200));
        let now = count();
        quiet = if now == seen { quiet + 1 } else { 0 };
        seen = now;
    }
}

async fn advance_ten_minutes_idle(sim: &SimNet) -> (usize, usize) {
    tokio::time::pause();
    sim.reset_counts();
    for _ in 0..(600 * 4) {
        tokio::time::advance(Duration::from_millis(250)).await;
        settle(sim).await;
    }
    let to_host = sim.to_host_pkts.load(Ordering::Relaxed);
    let between_peers = sim.direct_pkts.load(Ordering::Relaxed);
    tokio::time::resume();
    (to_host, between_peers)
}

async fn wait_roster_settled(host: &crate::Mesh, ma: &crate::Mesh, mb: &crate::Mesh) {
    within(async {
        loop {
            let a_got = !ma.core.peers[1].lock_state().relays.is_empty();
            let b_got = !mb.core.peers[1].lock_state().relays.is_empty();
            let host_acked = host.core.meet_host.as_ref().is_some_and(|mh| {
                let g = crate::engine::lock(mh);
                let relay = crate::engine::lock(host.core.relay_host.as_ref().unwrap());
                relay.online_addr(0, Instant::now()).is_some()
                    && relay.online_addr(1, Instant::now()).is_some()
                    && g.all_acked()
            });
            if a_got && b_got && host_acked {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn idle_ten_minutes_packet_count_with_paused_clock() {
    let (h_priv, h_pub, _, _) = keypair(110);
    let (a_priv, a_pub, _, _) = keypair(111);
    let (b_priv, b_pub, _, _) = keypair(112);
    let host_port = free_port();

    let host_spec = make_spec(
        "host",
        &h_priv,
        &["10.55.0.1"],
        host_port,
        true,
        vec![
            make_peer("a", &a_pub, &["10.55.0.2/32"], None, false),
            make_peer("b", &b_pub, &["10.55.0.3/32"], None, false),
        ],
    );
    let (host, _he) = start_echo_node(host_spec, vec![]).await;
    let sim = SimNet::new(host.local_addr().unwrap()).await;
    let hep = sim.host_pub().to_string();

    let (ma, _ea) = start_echo_node(
        make_spec(
            "a",
            &a_priv,
            &["10.55.0.2"],
            0,
            false,
            vec![
                make_peer("host", &h_pub, &["10.55.0.1/32"], Some(hep.clone()), true),
                make_peer("b", &b_pub, &["10.55.0.3/32"], None, false),
            ],
        ),
        vec![],
    )
    .await;
    let (mb, _eb) = start_echo_node(
        make_spec(
            "b",
            &b_priv,
            &["10.55.0.3"],
            0,
            false,
            vec![
                make_peer("host", &h_pub, &["10.55.0.1/32"], Some(hep), true),
                make_peer("a", &a_pub, &["10.55.0.2/32"], None, false),
            ],
        ),
        vec![],
    )
    .await;
    sim.add_node(ma.local_addr().unwrap(), NatKind::PortRestricted);
    sim.add_node(mb.local_addr().unwrap(), NatKind::PortRestricted);

    wait_peer_path(&ma, "host", Path::Direct).await;
    wait_peer_path(&mb, "host", Path::Direct).await;
    wait_roster_settled(&host, &ma, &mb).await;

    let (to_host, between_peers) = advance_ten_minutes_idle(&sim).await;

    // 两台设备各自每 25 秒向会合点报到一次（600/25 = 24 次，合计约 48 包），相互之间严格 0 包！
    assert_eq!(between_peers, 0, "空闲的两台设备之间不许发任何探路或握手包");
    assert!(
        (44..=56).contains(&to_host),
        "两台设备空闲 10 分钟发往会合点总包数应约 48（单台约 24），实际 {to_host}"
    );
    eprintln!(
        "[MESH-IDLE-10MIN] two_devices_to_host={to_host} per_device_avg={} between_idle_peers={between_peers}",
        to_host / 2
    );

    ma.close();
    mb.close();
    host.close();
}

#[test]
fn replay_probe_and_wireguard_packets_rejected() {
    let (_, _, a_priv, a_pub) = keypair(115);
    let (_, _, b_priv, b_pub) = keypair(116);
    let mut key_a = ProbeKey::derive(&a_priv, &a_pub, &b_pub, None).unwrap();
    let mut key_b = ProbeKey::derive(&b_priv, &b_pub, &a_pub, None).unwrap();
    let from: SocketAddr = "127.0.0.1:4444".parse().unwrap();
    let now = Instant::now();

    // 1. 探路 Ping 重放：第二次携带同一 nonce 的 Ping 被拒绝，不回包。
    let ping = key_a.seal_ping([9; 8], 100_000).unwrap();
    let (nonce, msg) = key_b.open(&ping).unwrap();
    let mut peer_b = ProbePeer::new();
    let mut cur_b = None;
    let first = peer_b.on_incoming(ProbePacket { from, nonce, msg }, &mut key_b, &mut cur_b, now);
    assert!(!first.sends.is_empty());
    let replay = peer_b.on_incoming(ProbePacket { from, nonce, msg }, &mut key_b, &mut cur_b, now);
    assert!(replay.sends.is_empty() && !replay.fresh, "重放的探路 Ping 必须被拒绝");
    // 晚到几秒的照收；比最新的早太多的，是有人录下来以后再放的，换了随机数也不收。
    let mut send = |at: u64, from: &str| {
        let (nonce, msg) = key_b.open(&key_a.seal_ping([8; 8], at).unwrap()).unwrap();
        let from = from.parse().unwrap();
        let pkt = ProbePacket { from, nonce, msg };
        peer_b.on_incoming(pkt, &mut key_b, &mut cur_b, now).fresh
    };
    assert!(send(97_000, "127.0.0.1:4445"));
    assert!(!send(95_000, "127.0.0.1:4446"));
    assert!(send(200_000, "127.0.0.1:4447"));
    assert!(!send(99_000, "127.0.0.1:4448"));
    assert!(!peer_b.knows("127.0.0.1:4446".parse().unwrap()), "重放的不能混进候选地址");

    // 2. 探路 Pong 必须随机号和来源地址都对得上，且一次性消费防重放。
    let mut peer_a = ProbePeer::new();
    peer_a.add_static(from);
    let sent_pings = peer_a.probe_all(Reach { v4: true, v6: false }, &mut key_a, now);
    let (_, crate::probe_wire::ProbeMsg::Ping { token, .. }) =
        key_b.open(&sent_pings[0].1).unwrap()
    else {
        panic!()
    };
    let pong = key_b.seal_pong(token, from).unwrap();
    let (pn, pm) = key_a.open(&pong).unwrap();
    let mut cur_a = None;
    let wrong_src: SocketAddr = "127.0.0.1:5555".parse().unwrap();
    peer_a.on_incoming(
        ProbePacket { from: wrong_src, nonce: pn, msg: pm },
        &mut key_a,
        &mut cur_a,
        now,
    );
    assert!(cur_a.is_none(), "来源地址不匹配的 Pong 不能算通");
    // 换一个新 nonce 从正确来源送入 -> 通过；再重放 -> 拒绝。
    let pong2 = key_b.seal_pong(token, from).unwrap();
    let (pn2, pm2) = key_a.open(&pong2).unwrap();
    let ok =
        peer_a.on_incoming(ProbePacket { from, nonce: pn2, msg: pm2 }, &mut key_a, &mut cur_a, now);
    assert!(ok.verified_alive && cur_a.is_some());
    let pong3 = key_b.seal_pong(token, from).unwrap();
    let (pn3, pm3) = key_a.open(&pong3).unwrap();
    let dup =
        peer_a.on_incoming(ProbePacket { from, nonce: pn3, msg: pm3 }, &mut key_a, &mut cur_a, now);
    assert!(!dup.verified_alive, "同一个随机号的 Pong 不能被重放二次确认");
}

#[test]
fn all_fuzz_entrypoints_never_panic() {
    assert_eq!(FUZZ.len(), 5);
    let mut seed = 0xfeed_face_cafe_beefu64;
    let mut next_u8 = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        (seed >> 56) as u8
    };
    let fixed = [
        vec![],
        vec![0x01],
        vec![0x40],
        vec![0x41],
        vec![0x40, 0, 0, 1, 4],
        vec![0x41; 67],
        vec![0x45; 40],
        vec![0x60; 48],
    ];
    for (_, f) in FUZZ {
        for case in &fixed {
            f(case);
        }
        for len in [0, 1, 4, 20, 32, 48, 64, 67, 92, 148, 512, 1500] {
            for _ in 0..24 {
                let buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
                f(&buf);
            }
        }
    }
}
