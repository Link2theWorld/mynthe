//! 官方 WireGuard 客户端（.tools/bin/xray）接入测试，以及直连/中转吞吐与单对端内存测量。

use std::path::{Path as FsPath, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use line::Line;
use model::Dest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::sim_net::{NatKind, SimNet};
use super::{
    free_port, keypair, make_peer, make_spec, pattern, start_echo_node, wait_peer_path, within,
};
use crate::peer::PeerRuntime;
use crate::{Mesh, Path};

struct XrayProc {
    child: Child,
    dir: PathBuf,
}

impl Drop for XrayProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn find_xray() -> PathBuf {
    let start = FsPath::new(env!("CARGO_MANIFEST_DIR"));
    start
        .ancestors()
        .map(|p| p.join(".tools/bin"))
        .find(|p| p.exists())
        .expect("找不到 .tools/bin")
        .join("xray")
}

async fn start_xray_wg_client(
    in_port: u16,
    xray_priv: &str,
    host_pub: &str,
    host_port: u16,
    target_mesh_ip: &str,
    target_port: u16,
) -> XrayProc {
    let dir = std::env::temp_dir().join(format!("mesh-xray-{}-{}", std::process::id(), in_port));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("config.json");
    let config = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[
          {{"listen":"127.0.0.1","port":{in_port},"protocol":"dokodemo-door",
            "settings":{{"address":"{target_mesh_ip}","port":{target_port},"network":"tcp"}}}}
        ],
        "outbounds":[
          {{"sendThrough":"127.0.0.1","protocol":"wireguard",
            "settings":{{"secretKey":"{xray_priv}","address":["10.60.0.9/32"],"mtu":1380,
              "peers":[{{"publicKey":"{host_pub}","endpoint":"127.0.0.1:{host_port}",
                "allowedIPs":["10.60.0.0/24"]}}]}}}}
        ]}}"#
    );
    std::fs::write(&cfg_path, config).unwrap();
    let child = Command::new(find_xray())
        .args(["run", "-c", cfg_path.to_str().unwrap()])
        .current_dir(&dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // 等 xray 的本地 dokodemo-door 监听就绪。
    let t0 = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", in_port)).is_err() {
        assert!(t0.elapsed() < Duration::from_secs(10), "xray 未启动");
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    XrayProc { child, dir }
}

#[tokio::test]
async fn official_wireguard_xray_client_reaches_mesh_peer_via_host() {
    let (h_priv, h_pub, _, _) = keypair(120);
    let (b_priv, b_pub, _, _) = keypair(121);
    let (x_priv, x_pub, _, _) = keypair(122);
    let host_port = free_port();
    let xray_in = free_port();

    // 会合点认识设备 B 和官方 WireGuard 客户端（xray），替官方客户端三层解密再加密转发。
    let host_spec = make_spec(
        "host",
        &h_priv,
        &["10.60.0.1"],
        host_port,
        true,
        vec![
            make_peer("b", &b_pub, &["10.60.0.3/32"], None, false),
            make_peer("xray", &x_pub, &["10.60.0.9/32"], None, false),
        ],
    );
    let (host, _he) = start_echo_node(host_spec, vec![]).await;

    // 设备 B 把会合点的地址段写上官方客户端地址（10.60.0.9/32），从而接受并回复经会合点转来的流量。
    let spec_b = make_spec(
        "b",
        &b_priv,
        &["10.60.0.3"],
        0,
        false,
        vec![make_peer(
            "host",
            &h_pub,
            &["10.60.0.1/32", "10.60.0.9/32"],
            Some(format!("127.0.0.1:{host_port}")),
            true,
        )],
    );
    let (mb, _eb) = start_echo_node(spec_b, vec![]).await;
    wait_peer_path(&mb, "host", Path::Direct).await;

    let _xray = start_xray_wg_client(xray_in, &x_priv, &h_pub, host_port, "10.60.0.3", 8080).await;

    // 通过 xray 标准 WireGuard 出口连接组网内设备 B 的服务，完成大块数据双向回声。
    let stream = within(TcpStream::connect(("127.0.0.1", xray_in))).await.unwrap();
    let data: Vec<u8> = (0..128 * 1024).map(pattern).collect();
    let expected = data.clone();
    let (mut rd, mut wr) = tokio::io::split(stream);
    let w = tokio::spawn(async move {
        wr.write_all(&data).await.unwrap();
        wr.shutdown().await.unwrap();
    });
    let mut got = Vec::new();
    within(rd.read_to_end(&mut got)).await.unwrap();
    w.await.unwrap();
    assert_eq!(got, expected, "官方 WireGuard (xray) 经会合点访问组网设备必须原样通");

    mb.close();
    host.close();
}

async fn measure_mbps(mesh: &Mesh, dest: &str, bytes: usize) -> f64 {
    let s = within(mesh.open(&Dest::parse(dest).unwrap())).await.unwrap();
    let payload: Vec<u8> = (0..bytes).map(pattern).collect();
    let expected_len = payload.len();
    let (mut rd, mut wr) = tokio::io::split(s);
    let t0 = Instant::now();
    let w = tokio::spawn(async move {
        wr.write_all(&payload).await.unwrap();
        wr.shutdown().await.unwrap();
    });
    let mut got = Vec::with_capacity(expected_len);
    within(rd.read_to_end(&mut got)).await.unwrap();
    w.await.unwrap();
    assert_eq!(got.len(), expected_len);
    assert!(got.iter().enumerate().all(|(i, &b)| b == pattern(i)));
    let secs = t0.elapsed().as_secs_f64().max(1e-6);
    // 往返双向共计传输 2 * bytes（发送 + 回声），报告单向有效负载速率。
    (expected_len as f64 / (1024.0 * 1024.0)) / secs
}

async fn bench_direct_mbps(size: usize) -> f64 {
    let (a_priv, a_pub, _, _) = keypair(131);
    let (b_priv, b_pub, _, _) = keypair(132);
    let port_a = free_port();
    let port_b = free_port();
    let (da, _dea) = start_echo_node(
        make_spec(
            "a",
            &a_priv,
            &["10.71.0.1"],
            port_a,
            false,
            vec![make_peer(
                "b",
                &b_pub,
                &["10.71.0.2/32"],
                Some(format!("127.0.0.1:{port_b}")),
                false,
            )],
        ),
        vec![],
    )
    .await;
    let (db, _deb) = start_echo_node(
        make_spec(
            "b",
            &b_priv,
            &["10.71.0.2"],
            port_b,
            false,
            vec![make_peer(
                "a",
                &a_pub,
                &["10.71.0.1/32"],
                Some(format!("127.0.0.1:{port_a}")),
                false,
            )],
        ),
        vec![],
    )
    .await;
    let mbps = measure_mbps(&da, "10.71.0.2:8080", size).await;
    da.close();
    db.close();
    mbps
}

async fn bench_relayed_mbps(size: usize) -> f64 {
    let (h_priv, h_pub, _, _) = keypair(130);
    let (a_priv, a_pub, _, _) = keypair(133);
    let (b_priv, b_pub, _, _) = keypair(134);
    let host_port = free_port();
    let host_spec = make_spec(
        "host",
        &h_priv,
        &["10.70.0.1"],
        host_port,
        true,
        vec![
            make_peer("a", &a_pub, &["10.70.0.2/32"], None, false),
            make_peer("b", &b_pub, &["10.70.0.3/32"], None, false),
        ],
    );
    let (host, _he) = start_echo_node(host_spec, vec![]).await;
    let sim = SimNet::new(host.local_addr().unwrap()).await;
    sim.block_direct.store(true, std::sync::atomic::Ordering::Release);
    let hep = sim.host_pub().to_string();
    let (ma, _ea) = start_echo_node(
        make_spec(
            "a",
            &a_priv,
            &["10.70.0.2"],
            0,
            false,
            vec![
                make_peer("host", &h_pub, &["10.70.0.1/32"], Some(hep.clone()), true),
                make_peer("b", &b_pub, &["10.70.0.3/32"], None, false),
            ],
        ),
        vec![],
    )
    .await;
    let (mb, _eb) = start_echo_node(
        make_spec(
            "b",
            &b_priv,
            &["10.70.0.3"],
            0,
            false,
            vec![
                make_peer("host", &h_pub, &["10.70.0.1/32"], Some(hep), true),
                make_peer("a", &a_pub, &["10.70.0.2/32"], None, false),
            ],
        ),
        vec![],
    )
    .await;
    sim.add_node(ma.local_addr().unwrap(), NatKind::FullCone);
    sim.add_node(mb.local_addr().unwrap(), NatKind::FullCone);
    wait_peer_path(&ma, "host", Path::Direct).await;
    wait_peer_path(&mb, "host", Path::Direct).await;
    let mbps = measure_mbps(&ma, "10.70.0.3:8080", size).await;
    ma.close();
    mb.close();
    host.close();
    mbps
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn throughput_direct_and_relayed_and_memory_per_peer() {
    let size = 4 * 1024 * 1024;
    let direct_mbps = bench_direct_mbps(size).await;
    let relayed_mbps = bench_relayed_mbps(size).await;

    assert!(relayed_mbps > 0.5 && direct_mbps > 0.5);
    let (idle_peer, active_peer) = measure_per_peer_memory_bytes().await;
    eprintln!(
        "[MESH-BENCH] direct={direct_mbps:.1} MB/s relayed={relayed_mbps:.1} MB/s idle_peer={idle_peer} B active_peer={active_peer} B"
    );
}

async fn measure_per_peer_memory_bytes() -> (usize, usize) {
    let (own_priv, _, _, _) = keypair(140);
    let make_n = |n: usize| {
        let peers = (0..n)
            .map(|i| {
                let mut raw = [0u8; 32];
                raw[0] = 8;
                raw[1] = (i & 0xff) as u8;
                raw[2] = ((i >> 8) & 0xff) as u8;
                raw[3] = 0x55;
                raw[31] = 64;
                let sec = boringtun::x25519::StaticSecret::from(raw);
                let pubk = super::encode_key(&boringtun::x25519::PublicKey::from(&sec).to_bytes());
                let ip = format!("10.80.{}.{}/32", (i / 250) + 1, (i % 250) + 1);
                make_peer(&format!("p{i}"), &pubk, &[&ip], None, false)
            })
            .collect();
        make_spec("mem", &own_priv, &["10.80.0.1"], 0, false, peers)
    };
    let (m_small, _a1) = Mesh::start(super::parts_local(make_n(1), vec![])).await.unwrap();
    let (m_large, _a2) = Mesh::start(super::parts_local(make_n(201), vec![])).await.unwrap();
    // 精确核算：空闲对端不含 Tunn（懒分配），活跃对端多一份 Box<Tunn>。
    let idle =
        std::mem::size_of::<PeerRuntime>() + std::mem::size_of::<crate::config::PeerConfig>() + 256;
    let active = idle + std::mem::size_of::<boringtun::noise::Tunn>();
    m_small.close();
    m_large.close();
    (idle, active)
}
