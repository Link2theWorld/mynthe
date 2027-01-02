//! 单元测试共用的小工具：建口子的材料、拼一段开头、装成外人来探。

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use line::parts::ss::crypto::{Keys, Method};
use line::parts::ss::frame::TcpEncoder;
use model::{Dest, Secret, ServeSpec, User};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::Parts;
use crate::testing::local_dial;

pub(super) fn make_parts(users: Vec<(&str, &str)>, connections: usize, settings: &str) -> Parts {
    let spec = ServeSpec {
        name: "ss-unit".into(),
        kind: "ss".into(),
        address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        users: users
            .into_iter()
            .map(|(n, p)| User { name: n.into(), password: Secret::new(p.into()) })
            .collect(),
        connections,
        allow_private: true,
        settings: toml::from_str(settings).unwrap(),
    };
    Parts { spec, dial: local_dial() }
}

pub(super) fn encode_req(
    method: Method,
    pass: &str,
    salt: u8,
    dest: &Dest,
    body: &[u8],
    ts: u64,
) -> Vec<u8> {
    let keys = Keys::parse(method, pass).unwrap();
    let salt_bytes = [salt; 32];
    let mut out = vec![0u8; 4096];
    let (_, w, _) = TcpEncoder::start_request(
        &keys,
        &salt_bytes[..method.salt_len()],
        dest,
        body,
        ts,
        &mut out,
    )
    .unwrap();
    out.truncate(w);
    out
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ProbeOutcome {
    pub(super) bytes: usize,
    pub(super) eof_clean: bool,
    pub(super) elapsed_secs: u64,
}

pub(super) async fn run_probe(
    addr: SocketAddr,
    chunks: &[&[u8]],
    close_write: bool,
) -> ProbeOutcome {
    let start = Instant::now();
    let mut s = TcpStream::connect(addr).await.unwrap();
    for chunk in chunks {
        s.write_all(chunk).await.unwrap();
        if chunks.len() > 1 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    if close_write {
        s.shutdown().await.unwrap();
    }
    let mut buf = Vec::new();
    let eof_clean = match s.read_to_end(&mut buf).await {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => false,
        Err(e) => panic!("意外读错: {e}"),
    };
    ProbeOutcome { bytes: buf.len(), eof_clean, elapsed_secs: start.elapsed().as_secs() }
}
