//! 给别的语言用的几个动作，样子在 `mynthe.h` 里，两边要一起改。
//!
//! 管：把 C 的指针和长度换成安全的东西，挡住所有意外，不让它传到界面那边。
//! 不管：真的做事（在 `lib.rs`）。

// 理由：和别的语言交接只能用裸指针。每一处都写明了靠什么才安全。
#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_void};
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{null_mut, slice_from_raw_parts};
use std::sync::Once;

use bytes::BytesMut;
use model::{Program, Transport};

use crate::{App, Core, Guard, TellError};

/// 一个 IP 报文。
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Packet {
    pub data: *const u8,
    pub len: usize,
}

/// 界面给的几个函数。除了 `say`，别的可以是空的。
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Calls {
    pub say: Option<unsafe extern "C" fn(me: *mut c_void, text: *const u8, len: usize)>,
    pub guard: Option<unsafe extern "C" fn(me: *mut c_void, socket: i32) -> i32>,
    pub whose: Option<
        unsafe extern "C" fn(
            me: *mut c_void,
            udp: i32,
            from: *const c_char,
            to: *const c_char,
            name: *mut c_char,
            room: usize,
        ) -> i32,
    >,
    pub send: Option<unsafe extern "C" fn(me: *mut c_void, packets: *const Packet, count: usize)>,
}

/// 名字最长多少，安卓的包名最长 255。
const NAME: usize = 512;

struct Far {
    calls: Calls,
    me: *mut c_void,
}

// SAFETY: 头文件里写明：几个函数会被很多线程同时叫，`me` 要经得起这样用。
unsafe impl Send for Far {}
// SAFETY: 同上。
unsafe impl Sync for Far {}

impl App for Far {
    fn say(&self, text: &[u8]) {
        if let Some(say) = self.calls.say {
            // SAFETY: `text` 在这次调用期间一直在；`me` 到收掉核心为止都有效。
            unsafe { say(self.me, text.as_ptr(), text.len()) };
        }
    }

    fn guard(&self, socket: i32) -> Guard {
        let Some(guard) = self.calls.guard else { return Guard::Done };
        // SAFETY: `me` 到收掉核心为止都有效，描述符这时还开着。
        match unsafe { guard(self.me, socket) } {
            0 => Guard::Done,
            1 => Guard::Later,
            _ => Guard::Never,
        }
    }

    fn whose(&self, how: Transport, from: SocketAddr, to: SocketAddr) -> Option<Program> {
        let whose = self.calls.whose?;
        let (from, to) = (CString::new(from.to_string()).ok()?, CString::new(to.to_string()).ok()?);
        let udp = i32::from(how == Transport::Udp);
        let mut name = [0_u8; NAME];
        // SAFETY: 两个地址都以零结尾；`name` 有 `NAME` 个字节可写，最后一个字节不告诉它，
        // 写满了也还是以零结尾。
        let user = unsafe {
            let room = name.as_mut_ptr().cast();
            whose(self.me, udp, from.as_ptr(), to.as_ptr(), room, NAME - 1)
        };
        let user = u32::try_from(user).ok()?;
        let name = CStr::from_bytes_until_nul(&name).ok()?.to_str().ok()?;
        Some(Program { path: name.into(), user: Some(user) })
    }

    fn send(&self, packets: &[BytesMut]) {
        let Some(send) = self.calls.send else { return };
        let each = packets.iter().map(|p| Packet { data: p.as_ptr(), len: p.len() });
        let packets: Vec<_> = each.collect();
        // SAFETY: 每一个指着的内容和这一列本身，在这次调用期间一直在。
        unsafe { send(self.me, packets.as_ptr(), packets.len()) };
    }
}

/// 造一个核心。不成回空的。
///
/// # Safety
/// `calls` 要指着一份 `Calls`，里面的函数和 `me` 到 `mynthe_close` 回来为止都要有效。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mynthe_open(calls: *const Calls, me: *mut c_void) -> *mut Core {
    static QUIET: Once = Once::new();
    // 平时出了意外会往标准错误里写一段，手机上那里可能连着系统日志。
    QUIET.call_once(|| std::panic::set_hook(Box::new(|_| {})));
    // SAFETY: 调用的人保证 `calls` 有效，空的这里会挡住。
    let Some(calls) = (unsafe { calls.as_ref() }).copied() else { return null_mut() };
    let app = AssertUnwindSafe(Far { calls, me });
    let open = || {
        let app = app;
        Core::open(Box::new(app.0), None)
    };
    match catch_unwind(open) {
        Ok(Ok(core)) => Box::into_raw(Box::new(core)),
        _ => null_mut(),
    }
}

/// 交一条消息，马上回来。0 是收下了，1 是排队的太多，2 是太长，3 是核心已经停了。
///
/// # Safety
/// `core` 要是 `mynthe_open` 给的、还没收掉的；`text` 要有 `len` 个字节可读。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mynthe_tell(core: *const Core, text: *const u8, len: usize) -> i32 {
    // SAFETY: 调用的人保证有效，空的这里会挡住。
    let Some(core) = (unsafe { core.as_ref() }) else { return 3 };
    // SAFETY: 调用的人保证有 `len` 个字节可读，空的不去读。
    let text = if text.is_null() { &[] } else { unsafe { &*slice_from_raw_parts(text, len) } };
    match catch_unwind(AssertUnwindSafe(|| core.tell(text))) {
        Ok(Ok(())) => 0,
        Ok(Err(TellError::Full)) => 1,
        Ok(Err(TellError::Long)) => 2,
        Ok(Err(TellError::Gone)) | Err(_) => 3,
    }
}

/// 交一批从网卡读来的报文，马上回来。回收下了几个，装不下的丢掉；负数是没有这种网卡。
///
/// # Safety
/// `core` 要是 `mynthe_open` 给的、还没收掉的；`packets` 要有 `count` 个，每个都读得到。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mynthe_feed(
    core: *const Core,
    packets: *const Packet,
    count: usize,
) -> i32 {
    // SAFETY: 调用的人保证有效，空的这里会挡住。
    let Some(core) = (unsafe { core.as_ref() }) else { return -1 };
    // SAFETY: 调用的人保证有 `count` 个，空的不去读。
    let all =
        if packets.is_null() { &[] } else { unsafe { &*slice_from_raw_parts(packets, count) } };
    let all = all.iter().filter(|p| !p.data.is_null()).map(|p| {
        // SAFETY: 调用的人保证每一个都有这么长。
        unsafe { &*slice_from_raw_parts(p.data, p.len) }
    });
    match catch_unwind(AssertUnwindSafe(|| core.feed(all))) {
        Ok(Some(taken)) => i32::try_from(taken).unwrap_or(i32::MAX),
        _ => -1,
    }
}

/// 收掉。一秒内回来，回来以后不再叫任何函数，描述符也都还了。不能在核心叫的函数里收。
///
/// # Safety
/// `core` 要是 `mynthe_open` 给的，只能收一次，收的时候不能还有别的线程在用它。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mynthe_close(core: *mut Core) {
    if !core.is_null() {
        // SAFETY: 调用的人保证它来自 `mynthe_open`，而且只收一次。
        let core = unsafe { Box::from_raw(core) };
        let _ = catch_unwind(AssertUnwindSafe(|| drop(core)));
    }
}
