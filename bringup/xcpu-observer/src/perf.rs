// SPDX-License-Identifier: MIT
//! Linux perf_event.h, little-endian 64-bit ABI. One non-overwriting
//! snapshot per event/CPU; never advance the consumer tail.
use crate::Refusal;
use crate::leaf::{Leaf, text};
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};

const PAGE: usize = 4096;
const DATA: usize = 256 * 1024;
pub(super) const RESERVE: usize = 65536; // larger than any record's u16 size

#[repr(C)]
struct Attr {
    kind: u32,
    size: u32,
    config: u64,
    period: u64,
    sample: u64,
    read: u64,
    flags: u64,
    wakeup: u32,
    bp: u32,
    config1: u64,
    config2: u64,
    branch: u64,
    regs: u64,
    stack: u32,
    clock: i32,
}
const _: () = assert!(size_of::<Attr>() == 96);

pub(super) fn clock() -> Option<u64> {
    let mut t = std::mem::MaybeUninit::uninit();
    // SAFETY: initialized by clock_gettime on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, t.as_mut_ptr()) } != 0 {
        return None;
    }
    let t = unsafe { t.assume_init() };
    Some(t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64)
}

pub(super) fn event(delivery: bool) -> Option<u64> {
    let name = if delivery {
        "signal_deliver"
    } else {
        "signal_generate"
    };
    let base = format!("/sys/kernel/tracing/events/signal/{name}");
    let format = text(&format!("{base}/format"))?;
    let fields = [
        ("sig", 8),
        ("code", 16),
        ("pid", 36),
        ("group", 40),
        ("result", 44),
    ];
    for (field, offset) in &fields[..if delivery { 2 } else { 5 }] {
        if !format.lines().any(|line| {
            line.contains(&format!(" {field};"))
                && line.contains(&format!("offset:{offset};"))
                && line.contains("size:4;")
        }) {
            return None;
        }
    }
    text(&format!("{base}/id"))?.trim().parse().ok()
}

pub(super) struct Ring {
    file: File,
    base: *mut libc::c_void,
    pub delivery: bool,
}

impl Ring {
    pub fn new(leaf: &Leaf, cpu: i32, id: u64, delivery: bool) -> Option<Self> {
        // SAFETY: sysconf has no pointer arguments.
        if unsafe { libc::sysconf(libc::_SC_PAGESIZE) } != PAGE as i64 || !(0..8).contains(&cpu) {
            return None;
        }
        // Disabled, sample_id_all, use_clockid. Only one copy of MMAP,
        // COMM, TASK, MMAP2 and COMM_EXEC sideband per CPU.
        let sideband = (1 << 8) | (1 << 9) | (1 << 13) | (1 << 23) | (1 << 24);
        let attr = Attr {
            kind: 2, // PERF_TYPE_TRACEPOINT
            size: size_of::<Attr>() as u32,
            config: id,
            period: 1,
            // TID, TIME, CALLCHAIN, RAW, CGROUP
            sample: (1 << 1) | (1 << 2) | (1 << 5) | (1 << 10) | (1 << 21),
            read: 1 << 4, // PERF_FORMAT_LOST
            flags: 1 | (1 << 18) | (1 << 25) | if delivery { 0 } else { sideband },
            wakeup: 0,
            bp: 0,
            config1: 0,
            config2: 0,
            branch: 0,
            regs: 0,
            stack: 0,
            clock: libc::CLOCK_MONOTONIC,
        };
        // SAFETY: the pinned leaf descriptor stays live; PID_CGROUP and
        // FD_CLOEXEC are unconditional. No pid=-1 or unfiltered fallback.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                &attr,
                leaf.file.as_raw_fd(),
                cpu,
                -1i32,
                4u64 | 8,
            )
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: perf_event_open returned a new owned fd.
        let file = unsafe { File::from_raw_fd(fd as i32) };
        // SAFETY: PERF_EVENT_IOC_SET_FILTER copies a static C string.
        if unsafe { libc::ioctl(file.as_raw_fd(), 0x4008_2406, c"sig == 24".as_ptr()) } != 0 {
            return None;
        }
        // SAFETY: the mapping is owned until Drop, including all error paths.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                PAGE + DATA,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if base == libc::MAP_FAILED || base.is_null() {
            return None;
        }
        Some(Self {
            file,
            base,
            delivery,
        })
    }

    pub fn enable(&self) -> Option<()> {
        // SAFETY: PERF_EVENT_IOC_ENABLE, no group.
        (unsafe { libc::ioctl(self.file.as_raw_fd(), 0x2400, 0) } == 0).then_some(())
    }

    pub fn disable(&self) -> Option<()> {
        // SAFETY: PERF_EVENT_IOC_DISABLE, no group.
        (unsafe { libc::ioctl(self.file.as_raw_fd(), 0x2401, 0) } == 0).then_some(())
    }

    /// Call only after disabling every producer.
    pub fn data(&self) -> Result<&[u8], Refusal> {
        use std::io::Read;
        use std::sync::atomic::{AtomicU64, Ordering};
        let mut counts = [0; 16];
        if (&self.file).read(&mut counts).ok() != Some(16) {
            return Err(Refusal::RingRead);
        }
        if counts[8..] != [0; 8] {
            return Err(Refusal::Loss);
        }
        // SAFETY: data_head is a naturally aligned u64 at offset 1024 in
        // perf_event_mmap_page. Acquire before reading committed records.
        let head =
            unsafe { &*self.base.byte_add(1024).cast::<AtomicU64>() }.load(Ordering::Acquire);
        let len = usize::try_from(head).map_err(|_| Refusal::Capacity)?;
        if len > DATA - RESERVE {
            return Err(Refusal::Capacity);
        }
        // SAFETY: bounded by the mmap, disabled producer, no tail updates.
        Ok(unsafe { std::slice::from_raw_parts(self.base.byte_add(PAGE).cast(), len) })
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        let _ = self.disable();
        // SAFETY: sole owner of this successful mapping. File closes next.
        unsafe { libc::munmap(self.base, PAGE + DATA) };
    }
}
