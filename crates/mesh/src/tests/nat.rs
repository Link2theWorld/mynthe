//! NAT 穿透矩阵（三种路由器两两组合）、无缝切路（中转->直连->中转不断流）、
//! 会合点关机后已直连设备继续互通，以及设备换地址恢复测试。

use std::sync::Arc;
use std::time::Duration;

use line::{Line, LineError};
use model::Dest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::sim_net::{NatKind, SimNet};
use super::{
    echo_bytes, free_port, keypair, make_peer, make_spec, pattern, start_echo_node, wait_peer_path,
    within,
};
use crate::{Mesh, Path};

struct NatPair {
    host: Arc<Mesh>,
    _h_echo: tokio::task::AbortHandle,
    sim: SimNet,
    a: Arc<Mesh>,
    _a_echo: tokio::task::AbortHandle,
    b: Arc<Mesh>,
    _b_echo: tokio::task::AbortHandle,
    id_a: usize,
    _id_b: usize,
}

async fn setup_nat_pair(seed: u8, nat_a: NatKind, nat_b: NatKind, staggered: bool) -> NatPair {
    let (h_priv, h_pub, _, _) = keypair(seed);
    let (a_priv, a_pub, _, _) = keypair(seed + 1);
    let (b_priv, b_pub, _, _) = keypair(seed + 2);
    let host_port = free_port();

    let host_spec = make_spec(
        "host",
        &h_priv,
        &["10.40.0.1"],
        host_port,
        true,
        vec![
            make_peer("a", &a_pub, &["10.40.0.2/32"], None, false),
            make_peer("b", &b_pub, &["10.40.0.3/32"], None, false),
        ],
    );
    let (host, h_echo) = start_echo_node(host_spec, vec![]).await;
    let sim = SimNet::new(host.local_addr().unwrap()).await;
    let host_ep = sim.host_pub().to_string();

    let spec_a = make_spec(
        "a",
        &a_priv,
        &["10.40.0.2"],
        0,
        false,
        vec![
            make_peer("host", &h_pub, &["10.40.0.1/32"], Some(host_ep.clone()), true),
            make_peer("b", &b_pub, &["10.40.0.3/32"], None, false),
        ],
    );
    let spec_b = make_spec(
        "b",
        &b_priv,
        &["10.40.0.3"],
        0,
        false,
        vec![
            make_peer("host", &h_pub, &["10.40.0.1/32"], Some(host_ep), true),
            make_peer("a", &a_pub, &["10.40.0.2/32"], None, false),
        ],
    );

    let (a, a_echo) = start_echo_node(spec_a, vec![]).await;
    let id_a = sim.add_node(a.local_addr().unwrap(), nat_a);
    if staggered {
        wait_peer_path(&a, "host", Path::Direct).await;
    }
    let (b, b_echo) = start_echo_node(spec_b, vec![]).await;
    let id_b = sim.add_node(b.local_addr().unwrap(), nat_b);
    wait_peer_path(&a, "host", Path::Direct).await;
    wait_peer_path(&b, "host", Path::Direct).await;

    NatPair {
        host,
        _h_echo: h_echo,
        sim,
        a,
        _a_echo: a_echo,
        b,
        _b_echo: b_echo,
        id_a,
        _id_b: id_b,
    }
}

async fn check_nat_combo(seed: u8, nat_a: NatKind, nat_b: NatKind, expect_direct: bool) {
    let pair = setup_nat_pair(seed, nat_a, nat_b, false).await;
    echo_bytes(&pair.a, "10.40.0.3:8080", 32 * 1024).await;
    if expect_direct {
        wait_peer_path(&pair.a, "b", Path::Direct).await;
        wait_peer_path(&pair.b, "a", Path::Direct).await;
        echo_bytes(&pair.a, "10.40.0.3:8081", 32 * 1024).await;
    } else {
        // 给直连探路留出时间确认确实打不通，然后验证仍稳定停在 Relayed 且畅通。
        tokio::time::sleep(Duration::from_millis(600)).await;
        let path = pair.a.peers().into_iter().find(|p| &*p.name == "b").unwrap().path;
        assert_eq!(path, Path::Relayed, "{nat_a:?} + {nat_b:?} 应走中转");
        echo_bytes(&pair.a, "10.40.0.3:8081", 32 * 1024).await;
    }
    pair.a.close();
    pair.b.close();
    pair.host.close();
}

#[tokio::test]
async fn all_six_nat_router_combinations() {
    use NatKind::*;
    let matrix = [
        (40, FullCone, FullCone, true),
        (44, FullCone, PortRestricted, true),
        (48, FullCone, Symmetric, true),
        (52, PortRestricted, PortRestricted, true),
        (56, PortRestricted, Symmetric, false),
        (60, Symmetric, Symmetric, false),
    ];
    for (seed, na, nb, direct) in matrix {
        check_nat_combo(seed, na, nb, direct).await;
    }
}

#[tokio::test]
async fn seamless_switch_relay_to_direct_to_relay_during_file_transfer() {
    let pair = setup_nat_pair(70, NatKind::PortRestricted, NatKind::PortRestricted, true).await;
    // 1. 先堵住直连，强制从会合点中转起步。
    pair.sim.block_direct.store(true, std::sync::atomic::Ordering::Release);
    let stream = within(pair.a.open(&Dest::parse("10.40.0.3:9000").unwrap())).await.unwrap();
    wait_peer_path(&pair.a, "b", Path::Relayed).await;

    let (mut rd, mut wr) = tokio::io::split(stream);
    let chunk_size = 32 * 1024usize;
    let mut sent_all = Vec::new();
    let mut recv_all = Vec::new();

    // 阶段 A（中转传前段）
    send_and_verify_chunk(&mut wr, &mut rd, 0, chunk_size, &mut sent_all, &mut recv_all).await;

    // 阶段 B（放开直连 -> 传着大文件无缝升到直连）
    pair.sim.block_direct.store(false, std::sync::atomic::Ordering::Release);
    let mut offset = chunk_size;
    within(async {
        loop {
            send_and_verify_chunk(
                &mut wr,
                &mut rd,
                offset,
                chunk_size,
                &mut sent_all,
                &mut recv_all,
            )
            .await;
            offset += chunk_size;
            if pair.a.peers().iter().any(|p| &*p.name == "b" && p.path == Path::Direct) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    // 阶段 C（直连传中段）
    for _ in 0..4 {
        send_and_verify_chunk(&mut wr, &mut rd, offset, chunk_size, &mut sent_all, &mut recv_all)
            .await;
        offset += chunk_size;
    }

    // 阶段 D（切断直连 -> 3 秒内自动退回中转，同一条流不断且零差错）
    pair.sim.block_direct.store(true, std::sync::atomic::Ordering::Release);
    within(async {
        send_and_verify_chunk(&mut wr, &mut rd, offset, chunk_size, &mut sent_all, &mut recv_all)
            .await;
        offset += chunk_size;
        while !pair.a.peers().iter().any(|p| &*p.name == "b" && p.path == Path::Relayed) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    send_and_verify_chunk(&mut wr, &mut rd, offset, chunk_size, &mut sent_all, &mut recv_all).await;
    assert_eq!(recv_all, sent_all, "两次切路全程一个字节不许差");

    pair.a.close();
    pair.b.close();
    pair.host.close();
}

async fn send_and_verify_chunk<W, R>(
    wr: &mut W,
    rd: &mut R,
    offset: usize,
    len: usize,
    sent_all: &mut Vec<u8>,
    recv_all: &mut Vec<u8>,
) where
    W: AsyncWriteExt + Unpin,
    R: AsyncReadExt + Unpin,
{
    let chunk: Vec<u8> = (offset..offset + len).map(pattern).collect();
    sent_all.extend_from_slice(&chunk);
    let mut got = vec![0u8; len];
    let (w_res, r_res) = tokio::join!(wr.write_all(&chunk), rd.read_exact(&mut got));
    w_res.unwrap();
    r_res.unwrap();
    assert_eq!(got, chunk);
    recv_all.extend_from_slice(&got);
}

#[tokio::test]
async fn direct_survives_host_shutdown_and_new_peer_fails_cleanly() {
    let (h_priv, h_pub, _, _) = keypair(80);
    let (a_priv, a_pub, _, _) = keypair(81);
    let (b_priv, b_pub, _, _) = keypair(82);
    let (c_priv, c_pub, _, _) = keypair(83);
    let host_port = free_port();

    let host_spec = make_spec(
        "host",
        &h_priv,
        &["10.45.0.1"],
        host_port,
        true,
        vec![
            make_peer("a", &a_pub, &["10.45.0.2/32"], None, false),
            make_peer("b", &b_pub, &["10.45.0.3/32"], None, false),
            make_peer("c", &c_pub, &["10.45.0.4/32"], None, false),
        ],
    );
    let (host, _he) = start_echo_node(host_spec, vec![]).await;
    let sim = SimNet::new(host.local_addr().unwrap()).await;
    let hep = sim.host_pub().to_string();

    let mk = |name, pk, ip, other: (&str, &str, &str)| {
        make_spec(
            name,
            pk,
            &[ip],
            0,
            false,
            vec![
                make_peer("host", &h_pub, &["10.45.0.1/32"], Some(hep.clone()), true),
                make_peer(other.0, other.1, &[other.2], None, false),
            ],
        )
    };
    let (a, _ea) =
        start_echo_node(mk("a", &a_priv, "10.45.0.2", ("b", &b_pub, "10.45.0.3/32")), vec![]).await;
    let (b, _eb) =
        start_echo_node(mk("b", &b_priv, "10.45.0.3", ("a", &a_pub, "10.45.0.2/32")), vec![]).await;
    sim.add_node(a.local_addr().unwrap(), NatKind::FullCone);
    sim.add_node(b.local_addr().unwrap(), NatKind::FullCone);
    wait_peer_path(&a, "host", Path::Direct).await;
    wait_peer_path(&b, "host", Path::Direct).await;

    // A <-> B 建好直连。
    echo_bytes(&a, "10.45.0.3:8080", 16 * 1024).await;
    wait_peer_path(&a, "b", Path::Direct).await;
    wait_peer_path(&b, "a", Path::Direct).await;

    // 关掉会合点！A <-> B 照样直连互通。
    host.close();
    drop(host);
    echo_bytes(&a, "10.45.0.3:8081", 64 * 1024).await;
    echo_bytes(&b, "10.45.0.2:8082", 64 * 1024).await;

    // 新来的 C 连不上 B（10 秒内报错），且丝毫不影响 A <-> B。
    let (c, _ec) =
        start_echo_node(mk("c", &c_priv, "10.45.0.4", ("b", &b_pub, "10.45.0.3/32")), vec![]).await;
    sim.add_node(c.local_addr().unwrap(), NatKind::FullCone);
    tokio::time::pause();
    let res = c.open(&Dest::parse("10.45.0.3:8080").unwrap()).await;
    assert!(matches!(res, Err(LineError::Timeout)));
    tokio::time::resume();
    echo_bytes(&a, "10.45.0.3:8083", 16 * 1024).await;

    a.close();
    b.close();
    c.close();
}

#[tokio::test]
async fn device_address_change_recovers_with_moved() {
    let pair = setup_nat_pair(90, NatKind::FullCone, NatKind::PortRestricted, false).await;
    let mut s = within(pair.a.open(&Dest::parse("10.40.0.3:8080").unwrap())).await.unwrap();
    wait_peer_path(&pair.a, "b", Path::Direct).await;

    s.write_all(b"before-move").await.unwrap();
    let mut buf = [0u8; 11];
    within(s.read_exact(&mut buf)).await.unwrap();
    assert_eq!(&buf, b"before-move");

    // 模拟 A 换网络：A 重开套接字，还用原来的端口；外面看到的地址变了，旧的没人收了。
    let old_addr = pair.a.local_addr().unwrap();
    let old = Arc::downgrade(&pair.a.core.socket.current().unwrap());
    assert!(pair.a.moved());
    within(async {
        while old.strong_count() > 0 || pair.a.local_addr().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(pair.a.local_addr(), Some(old_addr));
    pair.sim.move_node(pair.id_a, old_addr);

    // 原连接继续收发不中断！
    s.write_all(b"after-move!").await.unwrap();
    within(s.read_exact(&mut buf)).await.unwrap();
    assert_eq!(&buf, b"after-move!");

    pair.a.close();
    pair.b.close();
    pair.host.close();
}
