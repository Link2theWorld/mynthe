//! 给测试挑本机端口，几份测试同时跑也不会挑到同一个。只有测试用。
//!
//! 只看“现在没人用”是不够的：挑好以后、官方程序真开起来之前，另一份测试也会看中它，
//! 后来的那份就连到了别人的服务端上，人家一测完关掉，这边就莫名其妙地断了。

use std::fs::File;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, PoisonError};

/// 系统不会自动分配的范围（Mac 从 49152 起，Linux 从 32768 起）。
const FIRST: u16 = 12_000;
const COUNT: u32 = 20_000;

/// 占着的号，一直占到测试进程退出。
static MINE: Mutex<Vec<File>> = Mutex::new(Vec::new());

/// 一个没人用的端口，TCP、UDP 都空着。到处都挑不到时是零，让系统去挑。
pub fn port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let folder = std::env::temp_dir().join("mynthe-端口");
    let _ = std::fs::create_dir_all(&folder);
    for _ in 0..COUNT {
        let n = std::process::id().wrapping_mul(97) + NEXT.fetch_add(1, Ordering::Relaxed);
        let Ok(offset) = u16::try_from(n % COUNT) else { continue };
        let port = FIRST + offset;
        let Ok(mark) = File::create(folder.join(port.to_string())) else { continue };
        if mark.try_lock().is_ok() && is_free(port) {
            MINE.lock().unwrap_or_else(PoisonError::into_inner).push(mark);
            return port;
        }
    }
    0
}

fn is_free(port: u16) -> bool {
    let (here, all) = ((Ipv4Addr::LOCALHOST, port), (Ipv4Addr::UNSPECIFIED, port));
    // 监听所有地址的程序，用“能不能再监听一次”试不出来，要连一下看。
    TcpStream::connect(here).is_err()
        && TcpListener::bind(here).is_ok()
        && UdpSocket::bind(here).is_ok()
        && UdpSocket::bind(all).is_ok()
}

/// 收一个数据报。Windows 上，发给过的地方端口关了会从收的时候报“被重置”，测试里当没事。
pub async fn hear(
    socket: &tokio::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    loop {
        match socket.recv_from(buf).await {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            done => return done,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    #[test]
    fn never_the_same_twice() {
        let got: HashSet<u16> = (0..200).map(|_| super::port()).collect();
        assert_eq!(got.len(), 200);
        assert!(got.iter().all(|p| *p >= super::FIRST));
    }
}
