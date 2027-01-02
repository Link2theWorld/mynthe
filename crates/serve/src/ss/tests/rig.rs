//! 单元测试共用的小工具：建口子的材料、拼一段开头、装成外人来探。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use line::parts::ss::crypto::{Keys, Method};
use line::parts::ss::frame::TcpEncoder;
use model::{Dest, Secret, ServeSpec, User};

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
