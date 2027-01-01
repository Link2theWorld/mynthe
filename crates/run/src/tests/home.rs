//! 组网接进总控：出去的走组网不看规则，进来的只到写明的地方。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use line::Line;
use mesh::{Arrival, Arrivals, Mesh, Parts, Path};
use model::{Dest, Plan};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use super::rig::*;
use crate::engine::StartError;

const WAIT: Duration = Duration::from_secs(10);
/// 本机和另一台设备的钥匙，只给测试用。
const HERE: [&str; 2] = [
    "0LXipHTkil3GtP1rEq+PcNXsBdukGXHBqm3oUD0tgUc=",
    "RXE+BEtMcig6R8cfikS6a9e+jdItP6OfwpagyeGxHTI=",
];
const THERE: [&str; 2] = [
    "SMq4XwrIVJw87v0apgcU0Tcqx8hcJzXGkYFdfOG2Q14=",
    "MGcHHZKF0dTyW5l/Ee4Gq0F1Cpc8IRCtUSjc7PBs1iY=",
];

/// 本机的组网设置。另一台叫“手机”，在 127.0.0.1 的 `peer` 端口。
fn here(port: u16, peer: u16, more: &str) -> String {
    format!(
        "[mesh]\nname=\"家\"\nkey=\"{}\"\naddress=[\"10.77.0.1\", \"fd77::1\"]\nport={port}\n{more}\n\
         [[mesh.peer]]\nname=\"手机\"\npublic=\"{}\"\naddress=[\"10.77.0.2/32\", \"fd77::2/128\"]\n\
         endpoint=\"127.0.0.1:{peer}\"\n",
        HERE[0], THERE[1]
    )
}

/// 另一台设备，直接用组网那一块。
async fn phone(port: u16, host: u16) -> (Arc<Mesh>, Arrivals) {
    let text = format!(
        "format=2\n[mesh]\nname=\"家\"\nkey=\"{}\"\naddress=[\"10.77.0.2\", \"fd77::2\"]\nport={port}\n\
         [[mesh.peer]]\nname=\"电脑\"\npublic=\"{}\"\n\
         address=[\"10.77.0.1/32\", \"fd77::1/128\", \"192.168.0.0/16\", \"10.0.0.0/10\", \"172.16.0.0/12\"]\n\
         endpoint=\"127.0.0.1:{host}\"\n",
        THERE[0], HERE[1]
    );
    let dial: Arc<Counting> = Arc::default();
    let parts = Parts {
        spec: Plan::parse(&text).unwrap().mesh.unwrap(),
        dial,
        bind: Arc::new(|port| {
            let socket = std::net::UdpSocket::bind(("127.0.0.1", port))?;
            socket.set_nonblocking(true)?;
            UdpSocket::from_std(socket)
        }),
        locals: Arc::new(Vec::new),
    };
    Mesh::start(parts).await.unwrap()
}

use spare::port as free_port;

/// 从另一台设备连过来，读到的头几个字节。连不上就是 `None`。
async fn reach(phone: &Mesh, to: SocketAddr) -> Option<[u8; 6]> {
    let mut got = [0; 6];
    let mut conn = timeout(WAIT, phone.open(&to.into())).await.expect("没有马上回绝").ok()?;
    timeout(WAIT, conn.read_exact(&mut got)).await.expect("连上了没有回音").ok()?;
    Some(got)
}

#[tokio::test]
async fn others_reach_only_what_is_open() {
    let (target, count) = target().await;
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    let echo = tokio::spawn(async move {
        let mut buf = [0; 99];
        while let Ok((n, from)) = spare::hear(&udp, &mut buf).await {
            let _ = udp.send_to(&buf[..n], from).await;
        }
    });
    let (port, peer) = (free_port(), free_port());
    let open = format!(
        "[[mesh.open]]\nports={}\n[[mesh.open]]\nports=53\nto=\"127.0.0.1:{udp_port}\"\n\
         [[mesh.open]]\nports=80\nto=\"{target}\"",
        target.port()
    );
    let (engine, _) = engine(&here(port, peer, &open)).await;
    let (phone, _arrivals) = phone(peer, port).await;
    let mesh = |port| SocketAddr::new("10.77.0.1".parse().unwrap(), port);
    assert_eq!(reach(&phone, mesh(target.port())).await.as_ref(), Some(b"direct"));
    assert_eq!(reach(&phone, mesh(80)).await.as_ref(), Some(b"direct"));
    assert_eq!(reach(&phone, "[fd77::1]:80".parse().unwrap()).await.as_ref(), Some(b"direct"));
    assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 3);
    // 本机自己的口子，没写明就不给连。
    assert_eq!(reach(&phone, mesh(gate(&engine).port())).await, None);

    let packets = phone.datagrams().await.unwrap();
    for to in ["10.77.0.1:53", "[fd77::1]:53"] {
        let to: Dest = to.parse::<SocketAddr>().unwrap().into();
        packets.send(&to, Bytes::from_static(b"hi")).await.unwrap();
        let back = timeout(WAIT, packets.recv()).await.unwrap().unwrap();
        assert_eq!(back, (to, Bytes::from_static(b"hi")), "回答要像是从它发去的地址来的");
    }
    let shut: Dest = mesh(54).into();
    packets.send(&shut, Bytes::from_static(b"hi")).await.unwrap();
    assert!(timeout(Duration::from_millis(300), packets.recv()).await.is_err());
    echo.abort();
    engine.stop().await;
}

/// 分享了局域网，也不能借本机在局域网里的地址绕过名单。
#[tokio::test]
async fn sharing_the_lan_does_not_open_this_machine() {
    let (port, peer) = (free_port(), free_port());
    let (probe, _) = engine("").await;
    let own = probe.hub.exit.locals().into_iter().find(|ip| match ip {
        IpAddr::V4(ip) => ip.is_private() && ip.octets()[..2] != [10, 77],
        IpAddr::V6(_) => false,
    });
    probe.stop().await;
    let Some(own @ IpAddr::V4(v4)) = own else { return };
    let [a, b, c, _] = v4.octets();
    let (engine, _) = engine(&here(port, peer, &format!("share=[\"{a}.{b}.{c}.0/24\"]"))).await;
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let (phone, _arrivals) = phone(peer, port).await;
    let to = SocketAddr::new(own, listener.local_addr().unwrap().port());
    assert_eq!(reach(&phone, to).await, None);
    assert!(timeout(Duration::from_millis(100), listener.accept()).await.is_err(), "连进来了");
    engine.stop().await;
}

/// 去组网里的地址，规则写什么都走组网；别的地址照规则走，不会进组网。
#[tokio::test]
async fn going_to_the_mesh_ignores_the_rules() {
    let (port, peer) = (free_port(), free_port());
    let text = format!("{}[send]\nall={{line=\"通\"}}\n", here(port, peer, ""));
    let (engine, dial) = engine(&text).await;
    let (phone, mut arrivals) = phone(peer, port).await;
    let inside = tokio::spawn(async move {
        let Some(Arrival::Tcp(knock)) = arrivals.next().await else { panic!("没有连过来") };
        assert_eq!(
            (knock.from.ip().to_string(), knock.to.to_string()),
            ("10.77.0.1".into(), "10.77.0.2:80".into())
        );
        knock.accept().await.unwrap().write_all(b"phone!").await.unwrap();
        arrivals
    });
    let (mut conn, answer) = ask(&engine, 1, "10.77.0.2:80".parse().unwrap()).await;
    assert_eq!(answer[1], 0);
    let mut got = [0; 6];
    conn.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"phone!");
    let mut arrivals = inside.await.unwrap();
    // 走线路的那条，线路把收到的原样送回来。
    let (mut conn, _) = ask(&engine, 1, "10.77.0.9:80".parse().unwrap()).await;
    conn.write_all(b"line").await.unwrap();
    conn.read_exact(&mut got[..4]).await.unwrap();
    assert_eq!(&got[..4], b"line");
    assert!(timeout(Duration::from_millis(100), arrivals.next()).await.is_err());
    assert_eq!(dial.0.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(phone.peers().iter().all(|p| p.path != Path::Down));
    engine.stop().await;
}

/// 换设置：新的开不了就接着用旧的；去掉这一节就断开。
#[tokio::test]
async fn a_bad_change_keeps_the_old_one() {
    let (port, peer) = (free_port(), free_port());
    let (engine, _) = engine(&here(port, peer, "")).await;
    let (phone, _arrivals) = phone(peer, port).await;
    // 没开的口子马上回绝，说明那头在。
    let shut = "10.77.0.1:9".parse().unwrap();
    assert_eq!(reach(&phone, shut).await, None);
    assert_eq!(engine.peers().await[0].path, "direct");
    let busy = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let taken = busy.local_addr().unwrap().port();
    let changed = engine.apply(plan(&here(taken, peer, ""))).await;
    assert!(matches!(changed, Err(StartError::Mesh(_))), "{changed:?}");
    let begun = std::time::Instant::now();
    assert_eq!(reach(&phone, shut).await, None);
    eprintln!("重开后 {:?} 接上", begun.elapsed());
    engine.apply(plan("")).await.unwrap();
    assert!(engine.peers().await.is_empty());
    let to = "10.77.0.2:80".parse().unwrap();
    assert_ne!(ask(&engine, 1, to).await.1[1], 0, "组网关了还能连");
    drop(phone);
    engine.stop().await;
}
