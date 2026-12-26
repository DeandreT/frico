// SPDX-License-Identifier: MIT
//! Fixed AMD64 console challenge. No CRT, file names, commands or network.
#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::null_mut;

type Handle = *mut c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn ReadFile(h: Handle, buf: *mut u8, n: u32, count: *mut u32, overlap: Handle) -> i32;
    fn WriteFile(h: Handle, buf: *const u8, n: u32, count: *mut u32, overlap: Handle) -> i32;
    fn ExitProcess(code: u32) -> !;
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: immediate termination without touching any caller state.
    unsafe { ExitProcess(99) }
}

#[unsafe(no_mangle)]
pub extern "system" fn probe_entry() -> ! {
    let mut data = [0_u8; 16];
    let mut count = 0;
    // SAFETY: synchronous calls, valid stack buffers and matching byte counts.
    unsafe {
        let input = GetStdHandle(-10i32 as u32);
        let output = GetStdHandle(-11i32 as u32);
        if ReadFile(input, data.as_mut_ptr(), 16, &mut count, null_mut()) == 0 || count != 16 {
            ExitProcess(91);
        }
        let mut state = 0x57494e36_u32;
        for byte in &mut data {
            state = state
                .wrapping_add(u32::from(*byte))
                .rotate_left(7)
                .wrapping_mul(65537);
            *byte ^= (state >> 16) as u8;
        }
        if WriteFile(output, data.as_ptr(), 16, &mut count, null_mut()) == 0 || count != 16 {
            ExitProcess(92);
        }
        // Stay alive while PID 1 measures the translated process and its server.
        let mut ack = 0_u8;
        if ReadFile(input, &mut ack, 1, &mut count, null_mut()) == 0 || count != 1 || ack != 0xa5 {
            ExitProcess(93);
        }
        ExitProcess(160 + (state & 31))
    }
}
