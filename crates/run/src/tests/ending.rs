//! 一条连接怎么算结束：哪边先说完、要等多久、界面和记账听到的是什么。

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use model::Dest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use super::events::{mem_connect, mem_udp_session, script_engine, script_state};
use crate::{Flow, How, Moved};

/// 程序说完了：能转告对面的，等它慢慢答；没法转告的，没动静十秒就断。
#[tokio::test(start_paused = true)]
async fn lines_that_cannot_tell_the_end_are_let_go_sooner() {
    let rules = "[[rule]]\nwhen={port=[1]}\nto={line=\"不知\"}\n\
                 [[rule]]\nwhen={port=[2]}\nto={line=\"知\"}\n\
                 [[rule]]\nwhen={port=[3]}\nto={line=\"慢慢\"}\n";
    let engine = script_engine(rules).await;
    let (tx, mut ended) = mpsc::unbounded_channel::<u16>();
    engine.on_end(Some(Arc::new(move |f: &Flow| {
        let _ = tx.send(f.seen().port);
    })));
    for (port, seconds) in [(1, 10), (2, 120)] {
        let (mut conn, ok) = mem_connect(&engine, &format!("192.0.2.1:{port}")).await;
        assert!(ok);
        // 开了很久才说完的也一样，从说完的时候数起。
        tokio::time::sleep(Duration::from_secs(300)).await;
        conn.shutdown().await.unwrap();
        let since = tokio::time::Instant::now();
        assert_eq!(ended.recv().await, Some(port));
        assert_eq!(since.elapsed().as_secs(), seconds);
    }
    // 程序说完了，对面还在断断续续地说：再久也不许断。
    let (mut conn, ok) = mem_connect(&engine, "192.0.2.1:3").await;
    assert!(ok);
    conn.shutdown().await.unwrap();
    let mut got = Vec::new();
    conn.read_to_end(&mut got).await.unwrap();
    assert_eq!(got.len(), 30);
    engine.stop().await;
}

#[tokio::test(start_paused = true)]
async fn end_how_covers_finished_local_remote_closed_broken_and_udp() {
    let rules = "[[rule]]\nwhen={port=[1]}\nto={line=\"慢\"}\n\
                 [[rule]]\nwhen={port=[2]}\nto={line=\"留\"}\n\
                 [[rule]]\nwhen={port=[3]}\nto={line=\"关\"}\n\
                 [[rule]]\nwhen={port=[4]}\nto={line=\"坏\"}\n\
                 [[rule]]\nwhen={port=[5]}\nto={line=\"坏包\"}\n";
    let engine = Arc::new(script_engine(rules).await);
    let (tx, mut ended) = mpsc::unbounded_channel::<(u16, How, Moved)>();
    let eng_cb = engine.clone();
    engine.on_end(Some(Arc::new(move |f: &Flow| {
        // 回调里可以安全调用引擎（不拿锁，绝不死锁）。
        let _ = eng_cb.flows();
        let _ = eng_cb.totals();
        let end = f.end().expect("on_end 时 flow.end() 必须已就绪");
        let _ = tx.send((f.seen().port, end.how, f.meter.read()));
    })));

    // 1. Finished：两边都好好说完。
    let (mut c1, ok) = mem_connect(&engine, "192.0.2.1:1").await;
    assert!(ok);
    c1.write_all(b"hello").await.unwrap();
    c1.shutdown().await.unwrap();
    let mut got = Vec::new();
    c1.read_to_end(&mut got).await.unwrap();
    assert_eq!(&got, b"hello");
    let (p, how, moved) = ended.recv().await.unwrap();
    assert_eq!((p, how, moved.up, moved.down), (1, How::Finished, 5, 5));

    // 2. Local：本机程序先关，服务端不关，快进 120s LINGER。
    let (mut c2, ok) = mem_connect(&engine, "192.0.2.1:2").await;
    assert!(ok);
    c2.shutdown().await.unwrap();
    let (p, how, _) = ended.recv().await.unwrap();
    assert_eq!((p, how), (2, How::Local));
    drop(c2);

    // 3. Remote：服务端先关，本机程序不关，快进 120s LINGER。
    let (mut c3, ok) = mem_connect(&engine, "192.0.2.1:3").await;
    assert!(ok);
    let mut bye = [0u8; 3];
    c3.read_exact(&mut bye).await.unwrap();
    assert_eq!(&bye, b"bye");
    let (p, how, _) = ended.recv().await.unwrap();
    assert_eq!((p, how), (3, How::Remote));
    drop(c3);

    // 4. Closed：界面主动断。
    let (_c4, ok) = mem_connect(&engine, "192.0.2.1:2").await;
    assert!(ok);
    let live_id = engine.flows().into_iter().find(|f| f.seen().port == 2).unwrap().id;
    assert!(engine.close_flow(live_id));
    let (p, how, _) = ended.recv().await.unwrap();
    assert_eq!((p, how), (2, How::Closed));

    // 5. Broken：转发中途出错。
    let (mut c5, ok) = mem_connect(&engine, "192.0.2.1:4").await;
    assert!(ok);
    let _ = c5.read(&mut [0u8; 8]).await;
    let (p, how, _) = ended.recv().await.unwrap();
    assert_eq!((p, how), (4, How::Broken));

    // 6. UDP Broken：发包出错（直接走 `Session`，纯内存不碰真套接字）。
    let mut session = mem_udp_session(&engine);
    session.send(&Dest::parse("192.0.2.1:5").unwrap(), Bytes::from_static(b"x")).await;
    let (p, how, _) = ended.recv().await.unwrap();
    assert_eq!((p, how), (5, How::Broken));
    drop(session);

    // 取消 on_end 后不再触发回调。
    engine.on_end(None);
    let (mut c6, _) = mem_connect(&engine, "192.0.2.1:1").await;
    c6.shutdown().await.unwrap();
    let mut tmp = Vec::new();
    let _ = c6.read_to_end(&mut tmp).await;
    assert!(ended.try_recv().is_err());

    script_state().gate.notify_waiters();
    script_state().peers.lock().unwrap().clear();
    engine.stop().await;
}
