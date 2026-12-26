// SPDX-License-Identifier: MIT
//! Negative GNU/Linux AArch64 ABI fixture. No constructor, runtime or client object.
#![no_std]

#[cfg(not(all(target_arch = "aarch64", target_os = "linux", target_env = "gnu")))]
compile_error!("guest-only GNU/Linux AArch64 fixture");

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    unsafe extern "C" {
        fn abort() -> !;
    }
    // SAFETY: abort has no preconditions and does not unwind across the ABI.
    unsafe { abort() }
}

#[cfg(feature = "factory")]
mod factory {
    use core::ffi::{c_char, c_int, c_void};

    unsafe extern "C" {
        fn write(fd: c_int, data: *const u8, count: usize) -> isize;
        fn getpid() -> c_int;
        fn getuid() -> u32;
        fn geteuid() -> u32;
        fn getgid() -> u32;
    }

    // SAFETY: the only exported symbol has the C ABI in openvr_api_public.cpp.
    // The caller supplies a C string and an optional writable status pointer.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn VRClientCoreFactory(
        name: *const c_char,
        status: *mut c_int,
    ) -> *mut c_void {
        // SAFETY: credential and process queries have no pointer arguments.
        if unsafe { (getuid(), geteuid(), getgid()) } == (12345, 12345, 992) {
            let mut packet = [0u8; 24];
            // SAFETY: getpid has no arguments.
            packet[..4].copy_from_slice(&unsafe { getpid() }.to_le_bytes());
            if !name.is_null() && !status.is_null() {
                // Include the actual NUL and reject overlong requests in the receiver.
                for (i, byte) in packet[4..].iter_mut().enumerate() {
                    // SAFETY: the caller supplies a terminated name, read only through NUL.
                    *byte = unsafe { *name.cast::<u8>().add(i) };
                    if *byte == 0 {
                        break;
                    }
                }
                // SAFETY: the caller passed a non-null status output.
                unsafe { *status = 105 };
            }
            // SAFETY: one sub-PIPE_BUF write from a live buffer. Every call, even
            // malformed, produces a record; no retry, allocation or logging.
            unsafe { write(198, packet.as_ptr(), packet.len()) };
        }
        core::ptr::null_mut()
    }
}
