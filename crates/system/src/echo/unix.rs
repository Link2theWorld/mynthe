//! Mac、Linux 上用 ICMP 套接字问。
//!
//! Mac 上谁都能开。Linux 上看系统放不放行（`net.ipv4.ping_group_range`，现在的发行版大多放行），
//! 不放行的话，管理员还能开原始套接字。

use std::hash::{BuildHasher, Hasher, RandomState};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};

use bytes::Bytes;
use socket2::{Socket, Type};
use stack::{Ask, Pong};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::time::timeout;

/// IPv4 头最长多少，再加上回显头。
const HEADS: usize = 60 + 8;

/// 问 `to` 一次。`open` 开一个绑好网卡、不会卡住的 ICMP 套接字。
pub async fn ask(
    open: impl Fn(Type) -> io::Result<Socket>,
    to: IpAddr,
    ask: &Ask,
) -> io::Result<Pong> {
    let (socket, plain) = match open(Type::DGRAM) {
        Ok(socket) => (socket, true),
        Err(e) => (open(Type::RAW).map_err(|_| e)?, false),
    };
    if to.is_ipv4() {
        socket.set_ttl_v4(ask.hops.into())?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        tell_hops(socket.as_raw_fd())?;
    } else {
        socket.set_unicast_hops_v6(ask.hops.into())?;
        socket.set_recv_hoplimit_v6(true)?;
    }
    // 定死对方，别处来的系统就不给我们了。
    socket.connect(&SocketAddr::new(to, 0).into())?;
    let id = RandomState::new().build_hasher().finish() as u16;
    socket.send(&stack::message(to.is_ipv6(), id, ask))?;
    // Linux 的普通套接字会把编号换成它自己的，也只把自己的回音给我们。
    let id = (!(plain && cfg!(any(target_os = "linux", target_os = "android")))).then_some(id);
    // SAFETY: 套接字归 `AsyncFd` 独占，丢掉以前一直开着，也不换。
    let socket = unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) }?;
    let mut buf = vec![0; HEADS + ask.data.len()];
    let hear = async {
        loop {
            let mut ready = socket.readable().await?;
            let Ok(got) = ready.try_io(|s| receive(s.as_raw_fd(), &mut buf)) else { continue };
            let (len, hops) = got?;
            let packet = buf.get(..len).unwrap_or_default();
            if let Some(pong) = read(packet, hops, to.is_ipv6(), id, ask.seq) {
                return Ok(pong);
            }
        }
    };
    timeout(super::WAIT, hear).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

/// 是不是对我们这一问的回音。有的系统会把 IPv4 头也给出来。
fn read(packet: &[u8], hops: Option<u8>, v6: bool, id: Option<u16>, seq: u16) -> Option<Pong> {
    let (body, hops) = match *packet.first()? {
        first if !v6 && first >> 4 == 4 => {
            (packet.get(usize::from(first & 15) * 4..)?, packet.get(8).copied())
        }
        _ => (packet, hops),
    };
    let (head, data) = body.split_first_chunk::<8>()?;
    let [kind, 0, _, _, a, b, c, d] = *head else { return None };
    let right = kind == if v6 { 129 } else { 0 }
        && id.is_none_or(|id| id.to_be_bytes() == [a, b])
        && seq.to_be_bytes() == [c, d];
    right.then(|| Pong { hops, data: Bytes::copy_from_slice(data) })
}

/// 让系统收到时也说一声还能过几个路由器。
#[cfg(any(target_os = "linux", target_os = "android"))]
fn tell_hops(fd: RawFd) -> io::Result<()> {
    let (on, size) = (1 as libc::c_int, size_of::<libc::c_int>() as libc::socklen_t);
    // SAFETY: `on` 在调用期间有效，长度就是它的长度。
    let rc = unsafe {
        libc::setsockopt(fd, libc::IPPROTO_IP, libc::IP_RECVTTL, (&raw const on).cast(), size)
    };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// 收一个，和系统说的还能过几个路由器。
fn receive(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, Option<u8>)> {
    // 附带的话要按它的结构对齐，用八字节的数来装。
    let mut notes = [0u64; 16];
    let mut part = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    // SAFETY: 这个结构里只有数字和指针，全零是合法的。
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    (msg.msg_iov, msg.msg_iovlen) = (&raw mut part, 1);
    (msg.msg_control, msg.msg_controllen) = (notes.as_mut_ptr().cast(), size_of_val(&notes) as _);
    // SAFETY: `msg` 里的指针和长度都是上面两块内存的，调用期间一直有效。
    let len = unsafe { libc::recvmsg(fd, &raw mut msg, 0) };
    let len = usize::try_from(len).map_err(|_| io::Error::last_os_error())?;
    let mut hops = None;
    // SAFETY: `msg` 刚由系统填好，`msg_control` 还指着 `notes`。
    let mut at = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    while !at.is_null() {
        // SAFETY: 不是空的就指着 `notes` 里完整的一条。
        let note = unsafe { at.read_unaligned() };
        let v4 = (note.cmsg_level, note.cmsg_type) == (libc::IPPROTO_IP, libc::IP_TTL);
        let v6 = (note.cmsg_level, note.cmsg_type) == (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT);
        if v4 || v6 {
            // SAFETY: 这两种说的都是一个整数，紧跟在头后面。
            let said = unsafe { libc::CMSG_DATA(at).cast::<libc::c_int>().read_unaligned() };
            hops = u8::try_from(said).ok();
        }
        // SAFETY: `msg` 和 `at` 都没变过。
        at = unsafe { libc::CMSG_NXTHDR(&raw const msg, at) };
    }
    Ok((len, hops))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_our_answer() {
        let body = [0, 0, 9, 9, 0x12, 0x34, 0, 7, b'h', b'i'];
        let pong = |hops| Some(Pong { hops, data: Bytes::from_static(b"hi") });
        assert_eq!(read(&body, Some(60), false, Some(0x1234), 7), pong(Some(60)));
        assert_eq!(read(&body, None, false, None, 7), pong(None));
        // 带着 IPv4 头、头里还有选项的。
        let mut whole = vec![0x46, 0, 0, 34, 0, 0, 0, 0, 51, 1];
        whole.resize(24, 0);
        whole.extend(body);
        assert_eq!(read(&whole, None, false, Some(0x1234), 7), pong(Some(51)));
        // 编号、序号、种类不对的，太短的。
        assert_eq!(read(&body, None, false, Some(0x1235), 7), None);
        assert_eq!(read(&body, None, false, Some(0x1234), 8), None);
        assert_eq!(read(&body, None, true, Some(0x1234), 7), None);
        for len in 0..8 {
            assert_eq!(read(&body[..len], None, false, None, 7), None);
            assert_eq!(read(&whole[..24 + len], None, false, None, 7), None);
        }
        let asked = [8, 0, 9, 9, 0x12, 0x34, 0, 7];
        assert_eq!(read(&asked, None, false, None, 7), None, "自己问的不算");
    }
}
