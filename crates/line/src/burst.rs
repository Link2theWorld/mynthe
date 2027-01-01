//! 一次收一批、一次发一串的 UDP。一秒几万个包的线路用：WireGuard、组网。
//!
//! 管：把同一个目标、一样大的包合成一次系统调用发出去；把系统并成一大块交上来的包拆开。
//! 不管：包里是什么，往哪里发。

use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::ops::Range;

use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use tokio::io::Interest;
use tokio::net::UdpSocket;

/// 系统不会并包时：一次最多收多少个，每个最多多大。
const SINGLES: (usize, usize) = (32, 2048);
/// 系统会并包时（Linux、Windows）：一块最大 64 KB，格子小了，装不下的整块丢掉。
const BLOCKS: (usize, usize) = (8, 65_535);
/// 合成一次发的，加起来最多这么大：系统按一个 UDP 包的上限算。
const ONE_CALL: usize = 65_000;

pub struct Burst {
    socket: UdpSocket,
    state: UdpSocketState,
}

/// 收包用的格子，反复用。空的第一次收的时候才备好。
#[derive(Default)]
pub struct Bag {
    slots: Vec<Vec<u8>>,
    meta: Vec<RecvMeta>,
    got: usize,
}

impl Burst {
    pub fn new(socket: UdpSocket) -> io::Result<Self> {
        let state = UdpSocketState::new((&socket).into())?;
        Ok(Self { socket, state })
    }

    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    fn size(&self) -> (usize, usize) {
        if self.state.gro_segments() > 1 { BLOCKS } else { SINGLES }
    }

    pub fn bag(&self) -> Bag {
        let (count, size) = self.size();
        Bag { slots: vec![vec![0; size]; count], meta: vec![RecvMeta::default(); count], got: 0 }
    }

    /// 收一批。中途丢下不会丢包。
    pub async fn recv(&self, bag: &mut Bag) -> io::Result<()> {
        let (count, size) = self.size();
        if bag.slots.len() < count || bag.slots.iter().any(|s| s.len() < size) {
            *bag = self.bag();
        }
        bag.got = 0;
        loop {
            self.socket.readable().await?;
            let got = self.socket.try_io(Interest::READABLE, || {
                let mut slots: Vec<_> = bag.slots.iter_mut().map(|s| IoSliceMut::new(s)).collect();
                self.state.recv((&self.socket).into(), &mut slots, &mut bag.meta)
            });
            match got {
                // 发给过的地方端口关了，Windows 会从这里报“被重置”，不影响继续收。
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionReset
                    ) => {}
                got => {
                    bag.got = got?;
                    return Ok(());
                }
            }
        }
    }

    /// 依次发给 `to`。系统的缓冲满了就等，别的错当作路上丢了。
    pub async fn send(&self, to: SocketAddr, packets: &[impl AsRef<[u8]>]) {
        let mut joined = Vec::new();
        let mut at = 0;
        while let Some(run) = self.run(packets, at) {
            at = run.end;
            let Some(packets) = packets.get(run) else { return };
            match packets {
                [one] => self.push(to, one.as_ref(), None).await,
                many => {
                    joined.clear();
                    many.iter().for_each(|p| joined.extend_from_slice(p.as_ref()));
                    let each = many.first().map(|p| p.as_ref().len());
                    self.push(to, &joined, each).await;
                }
            }
        }
    }

    /// 从第 `at` 个起，能合成一次发的是哪些：都一样大，只有最后一个可以小一点。
    fn run(&self, packets: &[impl AsRef<[u8]>], at: usize) -> Option<Range<usize>> {
        let size = packets.get(at)?.as_ref().len();
        let most = self.state.max_gso_segments().min(ONE_CALL / size.max(1)).max(1);
        let rest = packets.get(at + 1..)?.iter().take(most - 1).map(|p| p.as_ref().len());
        let mut end = at + 1;
        for next in rest {
            if next > size || next == 0 {
                break;
            }
            end += 1;
            if next < size {
                break;
            }
        }
        Some(at..end)
    }

    async fn push(&self, to: SocketAddr, contents: &[u8], segment_size: Option<usize>) {
        let all = Transmit { destination: to, ecn: None, contents, segment_size, src_ip: None };
        let send = |t: &Transmit<'_>| {
            self.socket.try_io(Interest::WRITABLE, || self.state.try_send((&self.socket).into(), t))
        };
        let mut again = true;
        loop {
            match send(&all) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if self.socket.writable().await.is_err() {
                        return;
                    }
                }
                // Mac 的网卡队列满了会直接报错，让一让再试一次。
                Err(e) if is_full(&e) && again => {
                    again = false;
                    tokio::task::yield_now().await;
                }
                // 这张网卡不会替我们拆包：这一次一个一个发，以后系统那边也不再合了。
                Err(_) if segment_size.is_some() => {
                    for one in contents.chunks(segment_size.unwrap_or(1)) {
                        let _ = send(&Transmit { contents: one, segment_size: None, ..all });
                    }
                    return;
                }
                _ => return,
            }
        }
    }
}

/// 发包的队列满了（ENOBUFS）。
pub fn is_full(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(55 | 105))
}

impl Bag {
    /// 把刚收到的一个一个拿出来：谁发的、内容。
    pub fn each(&mut self, mut see: impl FnMut(SocketAddr, &mut [u8])) {
        for (slot, meta) in self.slots.iter_mut().zip(&self.meta).take(self.got) {
            let from = SocketAddr::new(meta.addr.ip().to_canonical(), meta.addr.port());
            let Some(block) = slot.get_mut(..meta.len) else { continue };
            for packet in block.chunks_mut(meta.stride.max(1)) {
                see(from, packet);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    async fn open() -> (Burst, SocketAddr) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = socket.local_addr().unwrap();
        (Burst::new(socket).unwrap(), at)
    }

    /// 大小不一的一串包：一个不少、一个不乱，不会粘在一起，也不会切开。
    #[tokio::test]
    async fn packets_keep_their_edges() {
        let ((a, _), (b, to)) = (open().await, open().await);
        let mut sizes = vec![1400; 20];
        sizes.extend([900, 1400, 1400, 1, 1, 1, 300, 1500, 1500, 1500, 20, 2000]);
        let sent: Vec<Vec<u8>> = (0u8..).zip(&sizes).map(|(i, n)| vec![i; *n]).collect();
        // 分几次发，免得超过系统默认的收包缓冲。
        let (mut bag, mut got) = (b.bag(), Vec::new());
        for some in sent.chunks(4) {
            a.send(to, some).await;
            let want = got.len() + some.len();
            while got.len() < want {
                let waited = tokio::time::timeout(Duration::from_secs(5), b.recv(&mut bag)).await;
                waited.expect("包没到齐").unwrap();
                bag.each(|_, packet| got.push(packet.to_vec()));
            }
        }
        assert!(got == sent);
    }

    #[tokio::test]
    async fn runs_hold_equal_packets_and_one_short_tail() {
        let (a, _) = open().await;
        let most = a.state.max_gso_segments();
        let sizes = |list: &[usize]| list.iter().map(|n| vec![0; *n]).collect::<Vec<_>>();
        let packets = sizes(&[100, 100, 50, 100, 200]);
        assert_eq!(a.run(&packets, 0), Some(0..3.min(most)));
        assert_eq!(a.run(&packets, 3), Some(3..4));
        assert_eq!(a.run(&packets, 5), None);
        let many = sizes(&[1400; 200]);
        assert_eq!(a.run(&many, 0), Some(0..most.min(ONE_CALL / 1400)));
    }
}
