//! 话说一半就停住的连接：我们不自己断，交给后备网站，由它决定什么时候断。

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::super::{Outcome, RealityServer, RealitySpec};
use crate::gate::Gate;
use crate::splice::splice;
use crate::testing::{TEST_NAME, local_dial, x25519_pair};

#[tokio::test]
async fn half_spoken_connections_are_left_to_the_cover() {
    let cover = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = RealityServer::build(RealitySpec {
        cover: cover.local_addr().unwrap().to_string().into(),
        names: vec![TEST_NAME.into()],
        key: model::Secret::new(x25519_pair().0),
        ids: vec!["".into()],
        skew_s: 60,
    })
    .unwrap();
    let door = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = door.local_addr().unwrap().port();
    let gate = Gate::with_limits(8, 8, Duration::from_millis(200), 32 * 1024);

    // 半截握手，和一个字都不说，两种都要交出去。
    for said in [&[22, 3, 1, 2, 0, 1, 0][..], &[]] {
        let mut visitor = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        visitor.write_all(said).await.unwrap();
        let (conn, _) = door.accept().await.unwrap();
        let dial = local_dial();
        let serving = async {
            match server.accept(conn, &*dial, &gate).await {
                Outcome::Fallback { client, cover, first } => splice(client, cover, &first).await,
                _ => panic!("应当交给后备网站"),
            }
        };
        let site = async {
            let (mut conn, _) = cover.accept().await.unwrap();
            let mut heard = vec![0; said.len()];
            conn.read_exact(&mut heard).await.unwrap();
            assert_eq!(heard, said);
            conn.write_all(b"bye").await.unwrap();
        };
        let asking = async {
            let mut answer = Vec::new();
            visitor.read_to_end(&mut answer).await.unwrap();
            assert_eq!(answer, b"bye");
            drop(visitor);
        };
        tokio::join!(serving, site, asking);
    }
}
