//! 照头文件里写的那样，从 C 那一头用。

#![cfg(unix)]
// 理由：测的就是裸指针那一层。
#![allow(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::ffi::{c_char, c_void};
use std::ptr::{null, null_mut};
use std::slice::from_raw_parts;
use std::sync::mpsc::{Sender, channel};
use std::time::Duration;

use mynthe::ffi::{Calls, mynthe_close, mynthe_open, mynthe_tell};

unsafe extern "C" fn say(me: *mut c_void, text: *const u8, len: usize) {
    // SAFETY: `me` 是下面那个 `Sender`，核心收掉以前一直在；`text` 有 `len` 个字节。
    let (to, text) = unsafe { (&*me.cast::<Sender<Vec<u8>>>(), from_raw_parts(text, len)) };
    to.send(text.to_vec()).unwrap();
}

unsafe extern "C" fn guard(_: *mut c_void, _: i32) -> i32 {
    0
}

unsafe extern "C" fn whose(
    _: *mut c_void,
    _: i32,
    _: *const c_char,
    _: *const c_char,
    _: *mut c_char,
    _: usize,
) -> i32 {
    -1
}

#[test]
fn the_c_side_works() {
    let (to, said) = channel::<Vec<u8>>();
    let me = (&raw const to).cast_mut().cast();
    let calls = Calls { say: Some(say), guard: Some(guard), whose: Some(whose), send: None };
    // SAFETY: `calls` 和 `to` 都活过下面的 `mynthe_close`；指针照头文件里说的用。
    unsafe {
        let core = mynthe_open(&raw const calls, me);
        assert!(!core.is_null());
        let hello = br#"{"jsonrpc":"2.0","id":1,"method":"core.hello","params":{"protocol":{"min":1,"max":1}}}"#;
        assert_eq!(mynthe_tell(core, hello.as_ptr(), hello.len()), 0);
        let got = said.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(String::from_utf8(got).unwrap().contains(r#""implementation":"mynthe""#));
        assert_eq!(mynthe_tell(core, null(), 0), 0);
        mynthe_close(core);
        // 空的都挡住，不崩。
        assert!(mynthe_open(null(), me).is_null());
        assert_eq!(mynthe_tell(null(), hello.as_ptr(), hello.len()), 3);
        mynthe_close(null_mut());
    }
}
