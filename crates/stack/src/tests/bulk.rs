//! 包装得满不满。

use super::*;

/// 大块数据按整包发，不夹碎包；小数据写多少发多少，不等。
#[tokio::test]
async fn bulk_goes_out_in_full_packets_and_small_writes_do_not_wait() {
    const BULK: usize = 12 << 20;
    // 要有延迟，窗口才会填满，碎包才会冒出来。
    let (wa, wb) =
        wire_pair(WireConfig { delay: Duration::from_millis(10), ..WireConfig::default() });
    wa.record.store(true, Ordering::Relaxed);
    let (client, _ca) = Stack::start(shape_client(1400), wa.clone());
    let (_server, mut arrivals) = Stack::start(shape_server(1400), wb);
    let srv = tokio::spawn(async move {
        let Arrival::Tcp(k) = arrivals.next().await.unwrap() else { panic!() };
        let mut s = k.accept().await.unwrap();
        let mut bulk = vec![0u8; BULK];
        s.read_exact(&mut bulk).await.unwrap();
        s.write_u8(1).await.unwrap();
        let mut small = [0u8; 10];
        for _ in 0..50 {
            s.read_exact(&mut small).await.unwrap();
            s.write_u8(1).await.unwrap();
        }
    });
    let mut c = client.connect("10.0.0.1:9101".parse().unwrap()).await.unwrap();
    c.write_all(&vec![7; BULK]).await.unwrap();
    assert_eq!(c.read_u8().await.unwrap(), 1);
    // 带着数据、又没装满的包。窗口刚变大时会有几个，不该跟着数据量涨。
    let scraps = {
        let sent = wa.observed.lock().unwrap();
        sent.iter().filter(|p| (100..1300).contains(&p.len())).count()
    };
    assert!(scraps < 200, "发了 {scraps} 个碎包");
    let begun = Instant::now();
    for _ in 0..50 {
        c.write_all(&[3; 10]).await.unwrap();
        c.read_u8().await.unwrap();
    }
    assert!(begun.elapsed() < Duration::from_secs(3), "小数据被拖住了：{:?}", begun.elapsed());
    srv.await.unwrap();
}
