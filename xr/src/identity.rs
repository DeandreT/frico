// SPDX-License-Identifier: MIT
//! One-shot Linux client. The supervisor owns the deadline and both children.
#![cfg_attr(feature = "gnu-cli", no_std, no_main)]

use core::ffi::{CStr, c_char, c_int, c_void};

unsafe extern "C" {
    fn getenv(name: *const c_char) -> *const c_char;
    fn access(path: *const c_char, mode: c_int) -> c_int;
    fn usleep(micros: u32) -> c_int;
    fn getpeername(fd: c_int, addr: *mut c_void, len: *mut u32) -> c_int;
    fn getsockopt(
        fd: c_int,
        level: c_int,
        option: c_int,
        data: *mut c_void,
        len: *mut u32,
    ) -> c_int;
    fn geteuid() -> u32;
}

// Linux sockaddr_un and SO_PEERCRED. Bound the search; an inaccessible or
// unusually high descriptor fails closed. Never open a second connection.
fn peer(path: &[u8]) -> Option<i32> {
    let mut found = None;
    for fd in 0..1024 {
        let mut addr = [0u8; 110];
        let mut len = addr.len() as u32;
        if unsafe { getpeername(fd, addr.as_mut_ptr().cast(), &mut len) } != 0
            || addr[..2] != 1u16.to_ne_bytes()
            || addr.get(2..len as usize) != Some(path)
        {
            continue;
        }
        let mut cred = [0u32; 3];
        let mut size = 12;
        if found.is_some()
            || unsafe { getsockopt(fd, 1, 17, cred.as_mut_ptr().cast(), &mut size) } != 0
            || size != 12
            || cred[1] != unsafe { geteuid() }
        {
            return Some(-1);
        }
        found = Some(cred[0] as i32);
    }
    found
}

fn check() -> bool {
    let pid = unsafe { getenv(c"FRICO_SERVICE_PID".as_ptr()) };
    let dir = unsafe { getenv(c"XDG_RUNTIME_DIR".as_ptr()) };
    if pid.is_null() || dir.is_null() {
        return false;
    }
    let Some(pid) = unsafe { CStr::from_ptr(pid) }
        .to_str()
        .ok()
        .and_then(|s| s.parse::<i32>().ok())
    else {
        return false;
    };
    let dir = unsafe { CStr::from_ptr(dir) }.to_bytes();
    let suffix = b"/monado_comp_ipc\0";
    let mut buf = [0u8; 108];
    if pid <= 0 || !dir.starts_with(b"/") || dir.len() + suffix.len() > buf.len() {
        return false;
    }
    let path = &mut buf[..dir.len() + suffix.len()];
    path[..dir.len()].copy_from_slice(dir);
    path[dir.len()..].copy_from_slice(suffix);
    if peer(path).is_some() {
        return false;
    }
    while unsafe { access(path.as_ptr().cast(), 0) } != 0 {
        unsafe { usleep(100_000) };
    }
    xr_capability::standalone_identity(|| peer(path) == Some(pid))
}

#[cfg(feature = "gnu-cli")]
#[unsafe(no_mangle)]
pub extern "C" fn main() -> i32 {
    i32::from(!check())
}

#[cfg(not(feature = "gnu-cli"))]
fn main() {
    std::process::exit(i32::from(!check()))
}
