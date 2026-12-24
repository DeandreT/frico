// SPDX-License-Identifier: MIT

use core::{
    alloc::{GlobalAlloc, Layout},
    ffi::{c_int, c_void},
    mem,
    panic::PanicInfo,
    ptr,
};

// The VM initramfs supplies libc and libdl, but not the older glibc
// libpthread DSO pulled in by Rust's hosted startup.
struct LibcAllocator;

#[link(name = "c")]
unsafe extern "C" {
    fn posix_memalign(out: *mut *mut c_void, alignment: usize, size: usize) -> c_int;
    fn abort() -> !;
}

#[global_allocator]
static ALLOCATOR: LibcAllocator = LibcAllocator;

unsafe impl GlobalAlloc for LibcAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let mut pointer = ptr::null_mut();
        let alignment = layout.align().max(mem::size_of::<*mut c_void>());
        if unsafe { posix_memalign(&mut pointer, alignment, layout.size()) } == 0 {
            pointer.cast()
        } else {
            ptr::null_mut()
        }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, _: Layout) {
        unsafe { super::free(pointer.cast()) };
    }
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    unsafe { abort() }
}
