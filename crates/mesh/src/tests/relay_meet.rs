//! 会合点中转测试：会合点看不到端到端明文、会合点重启自动恢复、三台以上同时互传、
//! 公平中转防饿死以及会合协议版本兼容与分片重传测试。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use line::Line;
use model::Dest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

use super::{
    echo_bytes, free_port, keypair, make_peer, make_spec, start_echo_node, wait_peer_path, within,
};
use crate::Path;
use crate::config::MeshConfig;
use crate::meet::MeetClient;
use crate::meet_wire::{MeetMsg, Roster, RosterEntry, decode_msg, encode_msg};

/// 放在会合点入口前的透传抓包代理（只转发与会合点之间的包），验证抓到的字节中无明文。
struct Tap {
    front_port: u16,
    captured: Arc<Mutex<Vec<Vec<u8>>>>,
    _task: tokio::task::AbortHandle,
}

impl Drop for Tap {
    fn drop(&mut self) {
        self._task.abort();
    }
}

async fn start_tap(host_port: u16) -> Tap {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let front_port = front.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_c = captured.clone();
    let target: SocketAddr = format!("127.0.0.1:{host_port}").parse().unwrap();

    let task = tokio::spawn(async move {
        let mut map: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        let mut buf = vec![0u8; 2048];
        while let Ok((n, client)) = spare::hear(&front, &mut buf).await {
            let pkt = buf[..n].to_vec();
            cap_c.lock().unwrap().push(pkt.clone());
            let back = match map.get(&client) {
                Some(s) => s.clone(),
                None => {
                    let s = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    let s_rx = s.clone();
                    let f_tx = front.clone();
                    let cap_r = cap_c.clone();
                    tokio::spawn(async move {
                        let mut rb = vec![0u8; 2048];
                        while let Ok((m, from_back)) = spare::hear(&s_rx, &mut rb).await {
                            if from_back != target {
                                continue;
                            }
                            cap_r.lock().unwrap().push(rb[..m].to_vec());
                            let _ = f_tx.send_to(&rb[..m], client).await;
                        }
                    });
                    map.insert(client, s.clone());
                    s
                }
            };
            let _ = back.send_to(&pkt, target).await;
        }
    });
    Tap { front_port, captured, _task: task.abort_handle() }
}

async fn wait_recovered_after_restart(mesh: &crate::Mesh, dest: &Dest) -> bool {
    tokio::time::pause();
    let mut ok = false;
    for _ in 0..140 {
        tokio::time::advance(Duration::from_millis(250)).await;
        tokio::task::yield_now().await;
        if let Ok(Ok(mut st)) = tokio::time::timeout(Duration::from_secs(1), mesh.open(dest)).await
            && tokio::time::timeout(Duration::from_secs(1), st.write_all(b"re"))
                .await
                .is_ok_and(|r| r.is_ok())
        {
            let mut b = [0u8; 2];
            if tokio::time::timeout(Duration::from_secs(1), st.read_exact(&mut b))
                .await
                .is_ok_and(|r| r.is_ok())
                && &b == b"re"
            {
                ok = true;
                break;
            }
        }
    }
    tokio::time::resume();
    ok
}

#[tokio::test]
async fn relayed_e2e_no_plaintext_at_host_and_host_restart() {
    let (h_priv, h_pub, _, _) = keypair(20);
    let (a_priv, a_pub, _, _) = keypair(21);
    let (b_priv, b_pub, _, _) = keypair(22);
    let host_port = free_port();

    let host_spec = || {
        make_spec(
            "host",
            &h_priv,
            &["10.20.0.1"],
            host_port,
            true,
            vec![
                make_peer("a", &a_pub, &["10.20.0.2/32"], None, false),
                make_peer("b", &b_pub, &["10.20.0.3/32"], None, false),
            ],
        )
    };
    let (host, _he) = start_echo_node(host_spec(), vec![]).await;
    let tap = start_tap(host_port).await;
    let hep = format!("127.0.0.1:{}", tap.front_port);

    let spec_a = make_spec(
        "a",
        &a_priv,
        &["10.20.0.2"],
        0,
        false,
        vec![
            make_peer("host", &h_pub, &["10.20.0.1/32"], Some(hep.clone()), true),
            make_peer("b", &b_pub, &["10.20.0.3/32"], None, false),
        ],
    );
    let spec_b = make_spec(
        "b",
        &b_priv,
        &["10.20.0.3"],
        0,
        false,
        vec![
            make_peer("host", &h_pub, &["10.20.0.1/32"], Some(hep), true),
            make_peer("a", &a_pub, &["10.20.0.2/32"], None, false),
        ],
    );
    let (ma, _ea) = start_echo_node(spec_a, vec![]).await;
    wait_peer_path(&ma, "host", Path::Direct).await;
    let (mb, _eb) = start_echo_node(spec_b, vec![]).await;

    let marker = b"SUPER-SECRET-MESH-PAYLOAD-9876543210-END";
    let dest_b = Dest::parse("10.20.0.3:8080").unwrap();
    let mut s = within(ma.open(&dest_b)).await.unwrap();
    s.write_all(marker).await.unwrap();
    let mut got = vec![0u8; marker.len()];
    within(s.read_exact(&mut got)).await.unwrap();
    assert_eq!(got, marker);
    assert_eq!(ma.peers().into_iter().find(|p| &*p.name == "b").unwrap().path, Path::Relayed);
    for raw in tap.captured.lock().unwrap().iter() {
        assert!(!raw.windows(marker.len()).any(|w| w == marker), "会合点绝不许看到明文");
    }
    drop(s);

    // 杀掉会合点并原端口重启，推进暂停时钟验证空闲对端自动重报到并恢复互通。
    host.close();
    drop(host);
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    let (host2, _h2e) = start_echo_node(host_spec(), vec![]).await;
    assert!(wait_recovered_after_restart(&ma, &dest_b).await, "会合点重启后必须自动恢复互通");

    ma.close();
    mb.close();
    host2.close();
}

#[tokio::test]
async fn three_peers_concurrent_and_fair_under_relay_flood() {
    let (h_priv, h_pub, _, _) = keypair(30);
    let (a_priv, a_pub, _, _) = keypair(31);
    let (b_priv, b_pub, _, _) = keypair(32);
    let (c_priv, c_pub, _, _) = keypair(33);
    let host_port = free_port();
    let hep = format!("127.0.0.1:{host_port}");

    let host_spec = make_spec(
        "host",
        &h_priv,
        &["10.30.0.1"],
        host_port,
        true,
        vec![
            make_peer("a", &a_pub, &["10.30.0.2/32"], None, false),
            make_peer("b", &b_pub, &["10.30.0.3/32"], None, false),
            make_peer("c", &c_pub, &["10.30.0.4/32"], None, false),
        ],
    );
    let (host, _he) = start_echo_node(host_spec, vec![]).await;
    let mk = |n, pk, ip, others: Vec<(&str, &str, &str)>| {
        let mut peers = vec![make_peer("host", &h_pub, &["10.30.0.1/32"], Some(hep.clone()), true)];
        for (on, opk, oip) in others {
            peers.push(make_peer(on, opk, &[oip], None, false));
        }
        make_spec(n, pk, &[ip], 0, false, peers)
    };
    let (ma, _ea) = start_echo_node(
        mk(
            "a",
            &a_priv,
            "10.30.0.2",
            vec![("b", &b_pub, "10.30.0.3/32"), ("c", &c_pub, "10.30.0.4/32")],
        ),
        vec![],
    )
    .await;
    let (mb, _eb) = start_echo_node(
        mk(
            "b",
            &b_priv,
            "10.30.0.3",
            vec![("a", &a_pub, "10.30.0.2/32"), ("c", &c_pub, "10.30.0.4/32")],
        ),
        vec![],
    )
    .await;
    let (mc, _ec) = start_echo_node(
        mk(
            "c",
            &c_priv,
            "10.30.0.4",
            vec![("a", &a_pub, "10.30.0.2/32"), ("b", &b_pub, "10.30.0.3/32")],
        ),
        vec![],
    )
    .await;

    tokio::join!(
        echo_bytes(&ma, "10.30.0.3:9001", 64 * 1024),
        echo_bytes(&mb, "10.30.0.4:9002", 64 * 1024),
        echo_bytes(&mc, "10.30.0.2:9003", 64 * 1024),
    );

    let flooder = tokio::spawn({
        let mc = mc.clone();
        async move {
            if let Ok(mut s) = mc.open(&Dest::parse("10.30.0.2:9099").unwrap()).await {
                let block = vec![0x5au8; 32 * 1024];
                for _ in 0..80 {
                    if s.write_all(&block).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    echo_bytes(&ma, "10.30.0.3:9004", 128 * 1024).await;
    flooder.abort();

    ma.close();
    mb.close();
    mc.close();
    host.close();
}

#[test]
fn meet_version_check_and_unknown_pubkey_ignored() {
    let (a_priv, _, _, _) = keypair(35);
    let (_, b_pub, _, b_pub_raw) = keypair(36);
    let (_, rogue_pub, _, rogue_raw) = keypair(37);
    let _ = rogue_pub;
    let cfg = MeshConfig::parse(make_spec(
        "a",
        &a_priv,
        &["10.35.0.1"],
        0,
        false,
        vec![make_peer("b", &b_pub, &["10.35.0.2/32"], None, false)],
    ))
    .unwrap();

    // 认不得的版本号一律不理。
    let mut raw =
        encode_msg(&MeetMsg::Ack(crate::meet_wire::Ack { epoch: 1, seq: 2, chunk_idx: 0 }));
    raw[0] = 99;
    assert!(decode_msg(&raw).is_none());

    // 会合点塞进未知公钥时，客户端必须忽略，只收本地写了的公钥。
    let mut client = MeetClient::new(&[0]);
    let roster = Roster {
        host_epoch: 7,
        roster_seq: 1,
        chunk_idx: 0,
        chunk_total: 1,
        your_relay_id: 1,
        your_observed: None,
        entries: vec![
            RosterEntry {
                public: rogue_raw,
                relay_id: 99,
                observed: None,
                local_port: 1234,
                locals: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9))],
            },
            RosterEntry {
                public: b_pub_raw,
                relay_id: 2,
                observed: None,
                local_port: 5678,
                locals: vec![],
            },
        ],
    };
    let (_, parsed) = client.on_roster(0, roster, &cfg);
    let list = parsed.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].peer_idx, 0);
    assert_eq!(list[0].relay_id, 2);
}
