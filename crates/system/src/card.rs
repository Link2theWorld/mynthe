//! 手机上的虚拟网卡：网卡、地址、路由都由界面通过系统设好，只把描述符交过来。
//!
//! 管：从描述符收发 IP 报文、两种系统不同的开头、描述符归谁关。
//! 不管：报文怎么变成连接（在 `stack`），什么时候收下、什么时候放手（在 `run`）。

use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use bytes::BytesMut;
use pool::BoxFuture;
use stack::Packets;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::Notify;

use crate::tun::refuse_v6;

/// 等有东西来，也等它出错：网卡被删掉时系统只说“出错”，不说“能读了”。
const COMES: Interest = Interest::READABLE.add(Interest::ERROR);
/// 一次最多收几个。
const AT_ONCE: usize = 64;
/// iPhone 上每个报文前面的字数，写着是 IPv4 还是 IPv6。
const MARK: usize = 4;

/// 交过来的描述符。拿到就归这里管：不管后来成没成，该关的关一次，不该关的绝不关。
#[derive(Debug)]
pub struct Handle {
    fd: RawFd,
    ours: bool,
}

impl Handle {
    /// `ours` 为真的由我们关，为假的归系统，我们只是不再读写。
    pub fn take(fd: RawFd, ours: bool) -> Self {
        Self { fd, ours }
    }
}

impl AsRawFd for Handle {
    fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if self.ours && self.fd >= 0 {
            // SAFETY: 说好归我们关，只有这一处关，关完就没人再用它。
            unsafe { libc::close(self.fd) };
        }
    }
}

/// 一张交过来的网卡。丢掉就放手。
pub struct Card {
    io: AsyncFd<Handle>,
    /// 每个报文前面有没有那四个字节。
    marked: bool,
    has_v6: bool,
    /// 问得出来有没有被关停。少数系统刚开好就说不能写，那就不拿这个判断。
    #[cfg(any(target_os = "linux", target_os = "android"))]
    tells: bool,
    closed: AtomicBool,
    closing: Notify,
    slab: Mutex<BytesMut>,
}

impl Card {
    /// 要在异步运行环境里调用。
    pub fn new(handle: Handle, marked: bool, has_v6: bool) -> io::Result<Self> {
        never_wait(handle.as_raw_fd())?;
        // SAFETY: 上面刚问过，是开着的。归我们关的只在 `Handle` 丢掉时关，那时已经不在用了；
        // 归系统的，界面答应在我们放手以前不关。
        let io = unsafe { AsyncFd::register_with_interest(handle, COMES) }?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let tells = !is_shut(io.as_raw_fd());
        let (closed, closing, slab) = (AtomicBool::new(false), Notify::new(), Mutex::default());
        Ok(Self {
            io,
            marked,
            has_v6,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            tells,
            closed,
            closing,
            slab,
        })
    }

    /// 是不是同一个描述符。没放手之前，系统不会把这个号码给别人。
    pub fn is(&self, fd: RawFd) -> bool {
        self.io.as_raw_fd() == fd
    }

    fn write(&self, packet: &[u8]) -> io::Result<()> {
        let v6 = packet.first().is_some_and(|b| b >> 4 == 6);
        let family = if v6 { libc::AF_INET6 } else { libc::AF_INET };
        let mark = family.cast_unsigned().to_be_bytes();
        let part = |data: &[u8]| libc::iovec {
            iov_base: data.as_ptr().cast_mut().cast(),
            iov_len: data.len(),
        };
        let parts = [part(&mark), part(packet)];
        let from = if self.marked { &parts[..] } else { parts.get(1..).unwrap_or_default() };
        let count = i32::try_from(from.len()).unwrap_or(0);
        // SAFETY: `from` 里每一段都指着这次调用期间一直在的内存，系统只读不写。
        match unsafe { libc::writev(self.io.as_raw_fd(), from.as_ptr(), count) } {
            0.. => Ok(()),
            _ => {
                let e = io::Error::last_os_error();
                // 收的那边可能什么都等不到，要叫醒它。
                if is_gone(&e) {
                    self.close();
                }
                Err(e)
            }
        }
    }

    fn read(&self, room: &mut [u8]) -> io::Result<usize> {
        // SAFETY: `room` 有这么多字节可写。
        let n = unsafe { libc::read(self.io.as_raw_fd(), room.as_mut_ptr().cast(), room.len()) };
        usize::try_from(n).map_err(|_| io::Error::last_os_error())
    }

    /// 把已经到了的收进来。没有了就回 `WouldBlock`。
    fn drain(&self, room: &mut [u8], into: &mut Vec<BytesMut>) -> io::Result<()> {
        let mut slab = self.slab.lock().unwrap_or_else(PoisonError::into_inner);
        while into.len() < AT_ONCE {
            let n = match self.read(room) {
                // 读到头了：那头已经关掉。
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                // 手里有的先交出去。坏了的话下次一读还是坏的。
                Err(_) if !into.is_empty() => return Ok(()),
                Err(e) => return Err(e),
            };
            let skip = if self.marked { MARK } else { 0 };
            let Some(packet) = room.get(skip..n).filter(|p| !p.is_empty()) else { continue };
            // 没给 IPv6 地址的，来的 IPv6 马上回绝，软件会立刻改用 IPv4。
            if !self.has_v6 && packet.first().is_some_and(|b| b >> 4 == 6) {
                if let Some(reply) = refuse_v6(packet) {
                    let _ = self.write(&reply);
                }
                continue;
            }
            slab.clear();
            slab.extend_from_slice(packet);
            into.push(slab.split());
        }
        Ok(())
    }
}

impl Packets for Card {
    fn recv<'a>(&'a self, into: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            while into.is_empty() {
                // 先挂上号再看关没关，当中关掉的也叫得醒。
                let closing = self.closing.notified();
                if self.closed.load(Ordering::Acquire) {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                let mut ready = tokio::select! {
                    biased;
                    () = closing => return Err(io::ErrorKind::BrokenPipe.into()),
                    ready = self.io.ready(COMES) => ready?,
                };
                let ended = ready.ready().is_read_closed();
                let mut room = pool::Buf::large();
                // 只有“没有了”才接着等。别的错都是网卡没了，要马上说出来，不能空转。
                match ready.try_io(|_| self.drain(&mut room, into)) {
                    Ok(done) => done?,
                    // 系统说那头断了，又什么都读不到：以后也不会有了。
                    Err(_) if ended && into.is_empty() => {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    Err(_) => {}
                }
            }
            Ok(())
        })
    }

    fn send<'a>(&'a self, from: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let closed = self.closed.load(Ordering::Acquire);
            for packet in from.drain(..) {
                if closed {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                match self.write(&packet) {
                    Err(e) if is_gone(&e) => return Err(e),
                    // 忙不过来就丢，和真网卡一样。
                    _ => {}
                }
            }
            Ok(())
        })
    }

    /// 描述符等最后一个用它的人放手时才关。
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.closing.notify_waiters();
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn check(&self) {
        if self.tells && is_shut(self.io.as_raw_fd()) {
            self.close();
        }
    }
}

/// 网卡已经没用了。
fn is_gone(e: &io::Error) -> bool {
    let Some(code) = e.raw_os_error() else { return false };
    // 安卓上用户关掉 VPN、别的 VPN 抢走时，网卡是被关停（`EIO`），删掉的是 `EBADFD`。
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if matches!(code, libc::EIO | libc::EBADFD) {
        return true;
    }
    matches!(code, libc::EBADF | libc::ENXIO | libc::ENODEV | libc::EPIPE | libc::ENOTCONN)
}

/// 网卡是不是被关停或者删掉了。关停时系统一声不吭：没有东西可读，也不报错，只是不能写了。
/// 这里只问一句，什么都不发，所以不用为了这件事定时醒来。
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn is_shut(fd: RawFd) -> bool {
    // SAFETY: 全是数字，清零就是一份好的。
    let mut kind: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `kind` 可写，描述符不对时报错。
    let known = unsafe { libc::fstat(fd, &raw mut kind) } == 0;
    // 真网卡是字符设备，随时都能写。别的东西写不进去，可能只是那头忙不过来，不能算。
    // 直接写数字：32 位的安卓上，系统库给的那两个和这里宽窄不一样。
    if !known || kind.st_mode & 0o17_0000 != 0o2_0000 {
        return false;
    }
    let mut ask = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
    // SAFETY: 只有这一个，可写；不等，马上回来。
    match unsafe { libc::poll(&raw mut ask, 1, 0) } {
        0 => true,
        1.. => ask.revents & libc::POLLOUT == 0,
        _ => false,
    }
}

/// 没有东西时马上回来，不许卡住。
fn never_wait(fd: RawFd) -> io::Result<()> {
    // SAFETY: 只问标志，描述符不对时报错。
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::O_NONBLOCK != 0 {
        return Ok(());
    }
    // SAFETY: 只在原来的标志上加一个。
    match unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } {
        0.. => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// 一对接在一起的描述符，一个报文一个报文地传，测试时当网卡用。
pub fn pair() -> io::Result<(RawFd, RawFd)> {
    let mut both = [0; 2];
    // SAFETY: `both` 放得下两个描述符。
    match unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, both.as_mut_ptr()) } {
        0 => Ok((both[0], both[1])),
        _ => Err(io::Error::last_os_error()),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::timeout;

    use super::*;

    /// 这个号码现在是哪一个套接字，没开着就是空的。只看开没开不行：
    /// 一关掉，同时跑的别的测试马上可能拿到同一个号码。
    fn which(fd: RawFd) -> Option<u64> {
        // SAFETY: 全是数字，清零就是一份好的。
        let mut now: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `now` 可写，描述符不对时报错。
        (unsafe { libc::fstat(fd, &raw mut now) } == 0).then_some(now.st_ino)
    }

    fn v4(size: usize) -> BytesMut {
        let mut packet = BytesMut::zeroed(size);
        packet[0] = 0x45;
        packet
    }

    async fn next(card: &Card) -> Vec<BytesMut> {
        let mut got = Vec::new();
        timeout(Duration::from_secs(5), card.recv(&mut got)).await.unwrap().unwrap();
        got
    }

    /// 两种开头都对，大包小包、一次好几个都不乱。
    #[tokio::test]
    async fn packets_cross_with_and_without_the_mark() {
        for marked in [false, true] {
            let (a, b) = pair().unwrap();
            let near = Card::new(Handle::take(a, true), marked, true).unwrap();
            let far = Card::new(Handle::take(b, true), false, true).unwrap();
            near.send(&mut vec![v4(20), v4(1400)]).await.unwrap();
            let mut got = next(&far).await;
            while got.len() < 2 {
                got.extend(next(&far).await);
            }
            let extra = if marked { MARK } else { 0 };
            assert_eq!(
                got.iter().map(BytesMut::len).collect::<Vec<_>>(),
                [20 + extra, 1400 + extra]
            );
            if marked {
                assert_eq!(got[0][..MARK], libc::AF_INET.cast_unsigned().to_be_bytes());
                let mut v6 = BytesMut::from(&libc::AF_INET6.cast_unsigned().to_be_bytes()[..]);
                v6.extend_from_slice(&[0x60; 40]);
                far.send(&mut vec![v6]).await.unwrap();
                assert_eq!(next(&near).await, [&[0x60; 40][..]]);
            }
        }
    }

    #[tokio::test]
    async fn descriptors_are_closed_once_or_never() {
        let (a, b) = pair().unwrap();
        let (first, second) = (which(a), which(b));
        assert!(first.is_some() && second.is_some() && first != second);
        drop(Card::new(Handle::take(a, true), false, true).unwrap());
        assert_ne!(which(a), first);
        assert_eq!(which(b), second);
        drop(Card::new(Handle::take(b, false), false, true).unwrap());
        assert_eq!(which(b), second);
        drop(Handle::take(b, true));
        assert_ne!(which(b), second);
        // 号码不对的当场报错，不会去关别人的。
        assert!(Card::new(Handle::take(-1, true), false, true).is_err());
    }

    /// 关掉、那头没了，都马上知道，不空转。
    #[tokio::test]
    async fn the_end_is_noticed_at_once() {
        let (a, b) = pair().unwrap();
        let card = std::sync::Arc::new(Card::new(Handle::take(a, true), false, true).unwrap());
        let waiting = tokio::spawn({
            let card = card.clone();
            async move { card.recv(&mut Vec::new()).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        card.close();
        assert!(timeout(Duration::from_secs(1), waiting).await.unwrap().unwrap().is_err());
        assert!(card.recv(&mut Vec::new()).await.is_err());
        assert!(card.send(&mut vec![v4(20)]).await.is_err());
        drop(Handle::take(b, true));

        let (a, b) = pair().unwrap();
        let card = Card::new(Handle::take(a, true), false, true).unwrap();
        // SAFETY: 只断开，不关描述符。
        unsafe { libc::shutdown(a, libc::SHUT_RDWR) };
        let mut got = Vec::new();
        let end = timeout(Duration::from_secs(1), card.recv(&mut got)).await;
        assert!(end.expect("一直在等，或者在空转").is_err());
        drop(Handle::take(b, true));
    }

    #[tokio::test]
    async fn v6_is_refused_when_there_is_none() {
        let (a, b) = pair().unwrap();
        let near = Card::new(Handle::take(a, true), false, false).unwrap();
        let far = Card::new(Handle::take(b, true), false, true).unwrap();
        let mut v6 = BytesMut::zeroed(60);
        v6[0] = 0x60;
        v6[5] = 20;
        v6[6] = 6;
        far.send(&mut vec![v6, v4(20)]).await.unwrap();
        assert_eq!(next(&near).await, [v4(20)]);
        let back = next(&far).await;
        assert_eq!((back[0][0] >> 4, back[0][6], back[0][53]), (6, 6, 0x14));
    }
}
