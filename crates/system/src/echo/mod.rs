//! 替程序真的 ping 一次：交给系统发一个 ICMP 回显，把真的回音带回来。
//!
//! 管：发问、等回音、读出回音到的时候还能过几个路由器。
//! 不管：从哪张网卡出去（套接字由 `run` 绑好；Windows 上由它说走哪张），该不该问（也在 `run`）。

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::time::Duration;

#[cfg(unix)]
pub use unix::ask;
#[cfg(windows)]
pub use windows::ask;

/// 最多等这么久。常见的 ping 程序自己等得更短。
const WAIT: Duration = Duration::from_secs(5);

/// 真的问本机自己，不出电脑。
#[cfg(test)]
mod tests {
    use std::io;
    use std::net::IpAddr;
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use stack::{Ask, Pong};

    #[cfg(unix)]
    async fn ping(to: IpAddr, ask: &Ask) -> io::Result<Pong> {
        use socket2::{Domain, Protocol, Socket};
        let open = |kind| {
            let (domain, protocol) = if to.is_ipv4() {
                (Domain::IPV4, Protocol::ICMPV4)
            } else {
                (Domain::IPV6, Protocol::ICMPV6)
            };
            let socket = Socket::new(domain, kind, Some(protocol))?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        };
        super::ask(open, to, ask).await
    }

    #[cfg(windows)]
    async fn ping(to: IpAddr, ask: &Ask) -> io::Result<Pong> {
        super::ask(None, to, ask).await
    }

    #[tokio::test]
    async fn this_computer_answers() {
        for to in ["127.0.0.1", "::1"] {
            let to: IpAddr = to.parse().unwrap();
            for size in [0, 56, 4000] {
                let data: Bytes = (0..size).map(|i| (i * 7 + 3) as u8).collect();
                let ask = Ask { hops: 64, seq: 500 + size as u16, data };
                let start = Instant::now();
                let pong = match ping(to, &ask).await {
                    Ok(pong) => pong,
                    // 有的系统不让普通用户 ping，有的没有 IPv6。
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return,
                    Err(_) if to.is_ipv6() => return,
                    Err(e) => panic!("{to} {size}：{e}"),
                };
                assert!(start.elapsed() < Duration::from_secs(1));
                assert_eq!(pong.data, ask.data, "{to} {size}");
                assert!(pong.hops.is_some_and(|h| h >= 64) || (cfg!(windows) && to.is_ipv6()));
            }
        }
    }
}
