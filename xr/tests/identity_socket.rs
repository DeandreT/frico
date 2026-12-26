// SPDX-License-Identifier: MIT
//! Connect only for the lifetime of the synthetic OpenXR instance.
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

#[unsafe(no_mangle)]
pub extern "C" fn identity_test_connect() -> i32 {
    let dir = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
    UnixStream::connect(dir.join("monado_comp_ipc"))
        .unwrap()
        .into_raw_fd()
}

#[unsafe(no_mangle)]
pub extern "C" fn identity_test_close(fd: i32) {
    // The mock returns the descriptor handed over at xrCreateInstance.
    drop(unsafe { OwnedFd::from_raw_fd(fd) });
}
