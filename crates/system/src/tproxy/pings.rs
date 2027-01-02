//! 防火墙转来的 ping：收下来，再装成被问的那个地址回过去（只有 Linux）。
//!
//! 防火墙把别的设备的 ping 做上记号，当成是问这台机器的送进来，原始套接字就听得到。
//! 系统自己也会抢着回，那个不算数，由防火墙拦下，只放带着我们记号的。
//! 管：收、发、认出问的是谁。不管：报文里写的什么（在 `stack`），该不该回、什么时候回（在 `run`）。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};

use socket2::{Domain, Protocol, SockAddr, SockFilter, Socket, Type};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use super::{Heard, PING_BACK, PING_IN};

/// 读出这个包的记号（`SKF_AD_OFF + SKF_AD_MARK`，见内核的 `linux/filter.h`）。
const LOAD_MARK: u32 = (-0x1000i32 + 20) as u32;

pub struct Pings {
    socket: AsyncFd<Socket>,
    v6: bool,
}

fn open(v6: bool) -> io::Result<Socket> {
    let (domain, protocol) =
        if v6 { (Domain::IPV6, Protocol::ICMPV6) } else { (Domain::IPV4, Protocol::ICMPV4) };
    let socket = Socket::new(domain, Type::RAW, Some(protocol))?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

impl Pings {
    pub fn listen(v6: bool) -> io::Result<Self> {
        let socket = open(v6)?;
        // 只要有记号的：记号对就整个留下，不对就一个字节也不要。
        socket.attach_filter(&[
            SockFilter::new((libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16, 0, 0, LOAD_MARK),
            SockFilter::new((libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16, 0, 1, PING_IN),
            SockFilter::new((libc::BPF_RET | libc::BPF_K) as u16, 0, 0, u32::MAX),
            SockFilter::new((libc::BPF_RET | libc::BPF_K) as u16, 0, 0, 0),
        ])?;
        if v6 {
            socket.set_recv_hoplimit_v6(true)?;
            tell_target(socket.as_raw_fd())?;
        }
        // SAFETY: 套接字归 `AsyncFd` 独占，丢掉以前一直开着，也不换。
        let socket = unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) }?;
        Ok(Self { socket, v6 })
    }

    /// 收一个，内容放进 `into`。
    pub async fn recv(&self, into: &mut [u8]) -> io::Result<Heard> {
        loop {
            let mut ready = self.socket.readable().await?;
            let Ok(got) = ready.try_io(|s| receive(s.get_ref().as_raw_fd(), into)) else {
                continue;
            };
            let (len, from, notes) = got?;
            let heard = if self.v6 {
                let (Some(to), Some(hops)) = (notes.to, notes.hops) else { continue };
                Some(Heard { from, to: to.into(), hops, body: 0..len })
            } else {
                read_v4(into.get(..len).unwrap_or_default(), from)
            };
            if let Some(heard) = heard {
                return Ok(heard);
            }
        }
    }
}

/// IPv4 的连 IP 头一起给（RFC 791 第 3.1 节）。
fn read_v4(packet: &[u8], from: SocketAddr) -> Option<Heard> {
    let head = packet.first_chunk::<20>()?;
    let [first, _, _, _, _, _, _, _, hops, .., a, b, c, d] = *head;
    let body = usize::from(first & 15) * 4..packet.len();
    (first >> 4 == 4 && body.start >= 20 && body.start <= body.end).then(|| Heard {
        from,
        to: Ipv4Addr::new(a, b, c, d).into(),
        hops,
        body,
    })
}

/// 装成 `from`，把拼好的回音发给 `to`。
pub fn speak(from: IpAddr, to: SocketAddr, hops: u8, body: &[u8]) -> io::Result<()> {
    let socket = open(from.is_ipv6())?;
    socket.set_mark(PING_BACK)?;
    if from.is_ipv6() {
        socket.set_ip_transparent_v6(true)?;
        socket.set_unicast_hops_v6(hops.into())?;
    } else {
        socket.set_ip_transparent_v4(true)?;
        socket.set_ttl_v4(hops.into())?;
    }
    socket.bind(&SocketAddr::new(from, 0).into())?;
    socket.send_to(body, &to.into())?;
    Ok(())
}

/// 让系统收到时说一声原来是发给谁的。
fn tell_target(fd: RawFd) -> io::Result<()> {
    let (on, size) = (1 as libc::c_int, size_of::<libc::c_int>() as libc::socklen_t);
    // SAFETY: `on` 在调用期间有效，长度就是它的长度。
    let rc = unsafe {
        let option = libc::IPV6_RECVPKTINFO;
        libc::setsockopt(fd, libc::IPPROTO_IPV6, option, (&raw const on).cast(), size)
    };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// 系统附带说的。
#[derive(Default)]
struct Notes {
    to: Option<Ipv6Addr>,
    hops: Option<u8>,
}

fn receive(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Notes)> {
    // 附带的话要按它的结构对齐，用八字节的数来装。
    let mut extra = [0u64; 32];
    let mut part = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    // SAFETY: 这个结构里只有数字和指针，全零是合法的。
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    (msg.msg_iov, msg.msg_iovlen) = (&raw mut part, 1);
    (msg.msg_control, msg.msg_controllen) = (extra.as_mut_ptr().cast(), size_of_val(&extra) as _);
    let mut len = 0;
    // SAFETY: `name` 和它的长度由系统填；`msg` 里别的指针都是上面两块内存的，调用期间一直有效。
    let ((), from) = unsafe {
        SockAddr::try_init(|name, size| {
            (msg.msg_name, msg.msg_namelen) = (name.cast(), *size);
            len = usize::try_from(libc::recvmsg(fd, &raw mut msg, 0))
                .map_err(|_| io::Error::last_os_error())?;
            *size = msg.msg_namelen;
            Ok(())
        })
    }?;
    let from = from.as_socket().ok_or(io::ErrorKind::InvalidData)?;
    let mut notes = Notes::default();
    // SAFETY: `msg` 刚由系统填好，`msg_control` 还指着 `extra`。
    let mut at = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    while !at.is_null() {
        // SAFETY: 不是空的就指着 `extra` 里完整的一条。
        let note = unsafe { at.read_unaligned() };
        match (note.cmsg_level, note.cmsg_type) {
            (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT) => {
                // SAFETY: 这一种说的是一个整数，紧跟在头后面。
                let said = unsafe { libc::CMSG_DATA(at).cast::<libc::c_int>().read_unaligned() };
                notes.hops = u8::try_from(said).ok();
            }
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                // SAFETY: 这一种说的是一个 `in6_pktinfo`，紧跟在头后面。
                let said =
                    unsafe { libc::CMSG_DATA(at).cast::<libc::in6_pktinfo>().read_unaligned() };
                notes.to = Some(said.ipi6_addr.s6_addr.into());
            }
            _ => {}
        }
        // SAFETY: `msg` 和 `at` 都没变过。
        at = unsafe { libc::CMSG_NXTHDR(&raw const msg, at) };
    }
    Ok((len, from, notes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_head_of_what_was_asked() {
        let from: SocketAddr = "192.168.77.2:0".parse().unwrap();
        let mut packet = vec![0x46, 0, 0, 26, 0, 0, 0, 0, 63, 1, 0, 0, 192, 168, 77, 2, 1, 1, 1, 1];
        packet.extend([0; 4]);
        packet.extend([8, 0]);
        let heard = read_v4(&packet, from).unwrap();
        assert_eq!((heard.to, heard.hops), ("1.1.1.1".parse().unwrap(), 63));
        assert_eq!(heard.body, 24..26);
        for cut in 0..24 {
            assert!(read_v4(&packet[..cut], from).is_none(), "{cut}");
        }
        for first in [0x44, 0x66, 0x4f] {
            packet[0] = first;
            assert!(read_v4(&packet, from).is_none(), "{first:x}");
        }
    }
}
