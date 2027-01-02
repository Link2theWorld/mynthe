//! 手机上：VPN 起来以前开的套接字都要换掉，起来以后开的不用。

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering::SeqCst};

use hello::Hello;
use line::{BoxFuture, BuildError, Line, LineError, Parts, Stream};
use model::{Dest, Program, Transport, TunSpec};
use stack::Packets;
use system::card::{Card, Handle, pair};

use super::rig::*;
use crate::engine::Engine;
use crate::phone::{Guard, Keeper, Net, Phone};

/// 回答什么，0 是好了，1 是还没有 VPN。
struct Vpn(Arc<AtomicU8>);

impl Keeper for Vpn {
    fn guard(&self, _: i32) -> Guard {
        if self.0.load(SeqCst) == 0 { Guard::Done } else { Guard::Later }
    }
    fn whose(&self, _: Transport, _: SocketAddr, _: SocketAddr) -> Option<Program> {
        None
    }
}

static MOVED: AtomicUsize = AtomicUsize::new(0);

/// 只数一数被叫去换了几次。
struct Still;

impl Line for Still {
    fn open<'a>(&'a self, _: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async { Err(LineError::Closed) })
    }
    fn moved(&self) -> bool {
        MOVED.fetch_add(1, SeqCst);
        true
    }
}

fn card() -> (Arc<dyn Packets>, Handle) {
    let (near, far) = pair().unwrap();
    (Arc::new(Card::new(Handle::take(near, true), false, true).unwrap()), Handle::take(far, true))
}

#[tokio::test]
async fn sockets_from_before_the_vpn_are_replaced_once_it_is_up() {
    let (answer, hello) = (Arc::new(AtomicU8::new(1)), Arc::new(Hello::load(None).unwrap()));
    let phone = Arc::new(Phone::new(Box::new(Vpn(answer.clone()))));
    let build: fn(Parts) -> Result<Arc<dyn Line>, BuildError> = |_| Ok(Arc::new(Still));
    let plan = plan(
        "[send]\nall = {line=\"通\"}\n[names]\nask = [\"a\"]\n\
         server = [{name=\"a\", address=\"udp://192.0.2.1:53\", via=\"direct\"}]\n\
         fake = {v4=\"10.117.0.0/24\"}",
    );
    let engine = Engine::with(plan, hello, Some(phone.clone()), |d| Arc::new(d), build).await;
    let engine = engine.unwrap();
    let address = vec![model::Own { ip: [10, 117, 0, 1].into(), bits: 30 }];
    let spec = TunSpec { address, mtu: 1500, ..TunSpec::default() };
    let open = || engine.hub.tools.dial.udp("127.0.0.1:9".parse().unwrap()).unwrap();

    let _early = open();
    let before = MOVED.load(SeqCst);
    answer.store(0, SeqCst);
    let (first, _far) = card();
    phone.put_card(first);
    engine.take_card(&spec).await.unwrap();
    let after = MOVED.load(SeqCst);
    assert!(after > before, "VPN 起来以前开的要换掉");

    // 网卡自己的那个地址不当假地址发。
    let setup = engine.hub.now.get().unwrap();
    let mut query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00".to_vec();
    query.extend_from_slice(b"\x01a\x07example\x00\x00\x01\x00\x01");
    let answer_to = setup.resolver.as_ref().unwrap().answer(&query).await.unwrap();
    let fake = answer_to.last_chunk::<4>().unwrap();
    assert!(fake.starts_with(&[10, 117, 0]) && fake[3] != 1, "{fake:?}");

    // 都保护过的，再换一张网卡也不折腾线路。
    let _late = open();
    let (second, _far) = card();
    phone.put_card(second);
    engine.take_card(&spec).await.unwrap();
    assert_eq!(MOVED.load(SeqCst), after);

    // 没有网的时候当场失败，不去碰套接字。
    engine.network_told(Net { down: true, ..Net::default() });
    let dial = &engine.hub.tools.dial;
    let error = dial.udp("127.0.0.1:9".parse().unwrap()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NetworkUnreachable);
}

#[tokio::test]
async fn a_phone_short_of_memory_turns_new_ones_away() {
    let hello = Arc::new(Hello::load(None).unwrap());
    let phone = Arc::new(Phone::new(Box::new(Vpn(Arc::default()))));
    let build: fn(Parts) -> Result<Arc<dyn Line>, BuildError> = |_| Ok(Arc::new(Still));
    let plan = plan("[send]\nall = {line=\"通\"}");
    let engine = Engine::with(plan, hello, Some(phone), |d| Arc::new(d), build).await.unwrap();
    let hub = &engine.hub;
    assert!(hub.now.get().unwrap().limits.connections <= 2048);

    let held = hub.enter().expect("平常收得下");
    hub.keep_under(1);
    assert!(hub.enter().is_none(), "满了就不收");
    hub.keep_under(usize::MAX);
    assert!(hub.enter().is_some(), "空出来又收");
    drop(held);
}
