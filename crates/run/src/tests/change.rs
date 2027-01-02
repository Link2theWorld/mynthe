//! 换计划、选线路：该断的断，不该断的一条都不断。

use std::fmt::Display;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use model::{Aim, Doors};
use socket2::{Domain, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::rig::*;
use crate::view::PickError;

const FAR: &str = "192.0.2.1:1";

fn by(line: &str) -> String {
    format!("[send]\nall = {{line=\"{line}\"}}")
}

fn line(name: &str) -> Aim {
    Aim::Line(name.into())
}

/// 开给别的设备、要登录的口子。
fn guarded(at: impl Display) -> String {
    format!("\n[[listen]]\naddress=\"{at}\"\nopen=true\nusers=[{{name=\"甲\", password=\"乙\"}}]")
}

async fn works(conn: &mut TcpStream) -> bool {
    conn.write_all(b"ping").await.is_ok() && conn.read_exact(&mut [0; 4]).await.is_ok()
}

async fn is_cut(conn: &mut TcpStream) -> bool {
    let read = timeout(Duration::from_secs(2), conn.read(&mut [0; 1])).await;
    matches!(read, Ok(Ok(0) | Err(_)))
}

#[tokio::test]
async fn only_what_changed_is_cut() {
    let (engine, _) = engine(&by("通")).await;
    let address = gate(&engine);
    let (mut conn, _) = ask(&engine, 1, FAR.parse().unwrap()).await;
    // 去向没变：接着用。口子也还是那一个。
    engine.apply(plan(&by("通"))).await.unwrap();
    assert!(works(&mut conn).await);
    assert_eq!(gate(&engine), address);
    // 换了一条线路：断开，再连就走新的。
    engine.apply(plan(&by("二"))).await.unwrap();
    assert!(is_cut(&mut conn).await);
    let (mut conn, _) = ask(&engine, 1, FAR.parse().unwrap()).await;
    assert!(works(&mut conn).await);
    // 改成什么都没写：一律拒绝，旧的也断开。
    engine.apply(plan("")).await.unwrap();
    assert!(is_cut(&mut conn).await);
    assert_ne!(ask(&engine, 1, FAR.parse().unwrap()).await.1[1], 0);
    engine.stop().await;
}

#[tokio::test]
async fn a_bad_plan_changes_nothing() {
    let (engine, _) = engine(&by("通")).await;
    let (mut conn, _) = ask(&engine, 1, FAR.parse().unwrap()).await;
    let bad_line = "\n[[line]]\nname=\"坏\"\nkind=\"没有这种\"\nserver=\"a\"\nport=1";
    // 本机没有这个地址，口子开不了。
    let bad_gate = guarded("192.0.2.9:1");
    for bad in [bad_line, &bad_gate] {
        assert!(engine.apply(plan(&(by("二") + bad))).await.is_err());
        assert!(works(&mut conn).await);
        let (mut again, _) = ask(&engine, 1, FAR.parse().unwrap()).await;
        assert!(works(&mut again).await);
        assert_eq!(engine.flows()[0].way, engine.flows()[1].way);
    }
    engine.stop().await;
}

/// 同一个端口只换监听地址，旧口子正占着它，也要换得成。
#[tokio::test]
async fn a_port_can_move_to_another_address() {
    let (engine, _) = engine(&by("通")).await;
    let port = gate(&engine).port();
    for ip in ["0.0.0.0", "127.0.0.1", "[::]", "[::1]", "[::]", "0.0.0.0", "[::]", "127.0.0.1"] {
        let at: SocketAddr = format!("{ip}:{port}").parse().unwrap();
        engine.apply(plan(&(by("通") + &guarded(at)))).await.unwrap();
        assert_eq!(engine.addresses(), [at]);
        // 写 `::` 的，哪个系统上都是两种地址都收。
        let here = [("127.0.0.1", ip != "[::1]"), ("::1", at.is_ipv6())];
        for (here, _) in here.into_iter().filter(|(_, heard)| *heard) {
            let mut conn = TcpStream::connect((here, port)).await.unwrap();
            // 不带密码的，一直都不让进。
            conn.write_all(&[5, 1, 0]).await.unwrap();
            let mut answer = [0; 2];
            conn.read_exact(&mut answer).await.unwrap();
            assert_eq!(answer, [5, 0xff], "{here} → {at}");
        }
    }
    engine.stop().await;
}

/// 旧口子放开了端口，新的还是开不了：旧的照原样接着听，连着的一条都不断。
#[tokio::test]
async fn the_old_address_stays_when_the_new_one_fails() {
    let (engine, _) = engine(&by("通")).await;
    let at = gate(&engine);
    let (mut conn, _) = ask(&engine, 1, FAR.parse().unwrap()).await;
    // 别的程序占着这个端口的 IPv6 那一半。
    let all = SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), at.port());
    let other = Socket::new(Domain::IPV6, Type::STREAM, None).unwrap();
    // Windows 上，只收 IPv6 的和两种都收的能并存，撞不上；两种都收，又不碍着 `127.0.0.1`。
    other.set_only_v6(!cfg!(windows)).unwrap();
    other.bind(&all.into()).unwrap();
    other.listen(1).unwrap();
    let wide = by("二") + &guarded(all);
    for _ in 0..2 {
        assert!(engine.apply(plan(&wide)).await.is_err());
        assert!(works(&mut conn).await);
        assert_eq!(engine.addresses(), [at]);
        let (mut again, _) = ask(&engine, 1, FAR.parse().unwrap()).await;
        assert!(works(&mut again).await);
        assert_eq!(engine.flows()[0].way, engine.flows()[1].way);
    }
    drop(other);
    engine.apply(plan(&wide)).await.unwrap();
    assert_eq!(engine.addresses(), [all]);
    engine.stop().await;
}

#[tokio::test]
async fn picking_another_line_moves_everything() {
    let group = "[send]\nall = {group=\"组\"}\n[[group]]\nname=\"组\"\nhow=\"pick\"\n\
                 picked={line=\"通\"}\nmembers=[{line=\"通\"}, {line=\"二\"}]";
    let (engine, _) = engine(group).await;
    let (mut conn, _) = ask(&engine, 1, FAR.parse().unwrap()).await;
    assert_eq!(engine.groups()[0].now, Some(line("通")));
    // 选同一条不断开，选别的才断开。
    engine.pick("组", &line("通")).await.unwrap();
    assert!(works(&mut conn).await);
    engine.pick("组", &line("二")).await.unwrap();
    assert!(is_cut(&mut conn).await);
    assert_eq!(engine.groups()[0].now, Some(line("二")));
    // 不在组里的、没有的，都不能选。
    assert_eq!(engine.pick("组", &line("断")).await, Err(PickError::NoMember));
    assert_eq!(engine.pick("组", &Aim::Direct).await, Err(PickError::NoMember));
    assert_eq!(engine.pick("别的", &line("二")).await, Err(PickError::NoGroup));
    engine.stop().await;
}

#[tokio::test]
async fn switching_between_rules_and_one_place() {
    use model::Send;
    let (engine, _) = engine("[[rule]]\nwhen=\"always\"\nto={line=\"通\"}").await;
    let (mut conn, _) = ask(&engine, 1, FAR.parse().unwrap()).await;
    assert!(works(&mut conn).await);
    // 换了分法，但还是这条线路：不断开。
    engine.set_send(&Send::All(line("通"))).await.unwrap();
    assert!(works(&mut conn).await);
    engine.set_send(&Send::All(line("二"))).await.unwrap();
    assert!(is_cut(&mut conn).await);
    assert_eq!(engine.send(), Send::All(line("二")));
    assert_eq!(engine.set_send(&Send::All(line("没有"))).await, Err(PickError::NoGroup));
    engine.set_send(&Send::Rules).await.unwrap();
    let flow = ask(&engine, 1, FAR.parse().unwrap()).await;
    assert_eq!((flow.1[1], engine.flows()[0].rule), (0, Some(0)));
    engine.stop().await;
}

#[tokio::test]
async fn one_connection_can_be_closed() {
    let (engine, _) = engine(&by("通")).await;
    let (mut a, _) = ask(&engine, 1, FAR.parse().unwrap()).await;
    let (mut b, _) = ask(&engine, 1, "192.0.2.1:2".parse().unwrap()).await;
    let first = engine.flows().into_iter().find(|f| f.seen().port == 1).unwrap();
    assert!(engine.close_flow(first.id));
    assert!(is_cut(&mut a).await && works(&mut b).await);
    drop(b);
    engine.stop().await;
}

/// 开、关只动口子：计划一个字都不重读，线路还是那几条。
#[tokio::test]
async fn opening_and_closing_leaves_the_plan_alone() {
    let (engine, _) = engine("").await;
    let all = plan(&by("通"));
    let doors = Doors { listen: all.listen.clone(), tun: None };
    engine.lay(all).await.unwrap();
    assert!(engine.addresses().is_empty(), "只是装好，不开口子");
    assert!(!engine.hub.may_call_out(), "也不自己联网");
    let laid = engine.hub.now.get().unwrap();

    for _ in 0..2 {
        engine.open(doors.clone(), false).await.unwrap();
        assert!(engine.hub.may_call_out());
        let (mut conn, _) = ask(&engine, 1, FAR.parse().unwrap()).await;
        assert!(works(&mut conn).await);
        engine.open(Doors::default(), true).await.unwrap();
        assert!(engine.addresses().is_empty() && !engine.hub.may_call_out());
        assert!(is_cut(&mut conn).await, "关掉就断开");
    }
    assert!(Arc::ptr_eq(&laid, &engine.hub.now.get().unwrap()));
}
