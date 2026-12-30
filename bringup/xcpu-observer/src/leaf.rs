// SPDX-License-Identifier: MIT
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;

pub(super) struct Leaf {
    pub file: File,
    pub id: u64,
}

impl Leaf {
    pub fn open() -> Option<Self> {
        let root = File::open("/sys/fs/cgroup").ok()?;
        // SAFETY: statfs is an output buffer; the descriptor stays open.
        let mut stat = std::mem::MaybeUninit::uninit();
        if unsafe { libc::fstatfs(root.as_raw_fd(), stat.as_mut_ptr()) } != 0
            || unsafe { stat.assume_init() }.f_type as u32 != libc::CGROUP2_SUPER_MAGIC as u32
        {
            return None;
        }
        let path = std::ffi::CString::new(&super::UNIT[1..]).ok()?;
        // open_how: flags, mode, RESOLVE_BENEATH | NO_SYMLINKS | NO_XDEV.
        let how = [(libc::O_DIRECTORY | libc::O_CLOEXEC) as u64, 0, 0x0d];
        // SAFETY: openat2 reads the NUL-terminated path and three u64s.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                root.as_raw_fd(),
                path.as_ptr(),
                how.as_ptr(),
                size_of_val(&how),
            )
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: unique ownership of the new descriptor.
        let file = unsafe { File::from_raw_fd(fd as i32) };
        let id = file.metadata().ok()?.ino();
        // PERF_FLAG_PID_CGROUP includes descendants. Reject delegated trees.
        let stat = text(&format!("/proc/self/fd/{fd}/cgroup.stat"))?;
        stat.lines()
            .any(|line| line == "nr_descendants 0")
            .then_some(Self { file, id })
    }

    pub fn current(&self) -> bool {
        Self::open().is_some_and(|other| other.id == self.id)
    }
}

pub(super) fn text(path: &str) -> Option<String> {
    let mut s = String::new();
    fs::File::open(path)
        .ok()?
        .take(8193)
        .read_to_string(&mut s)
        .ok()?;
    (s.len() <= 8192).then_some(s)
}

pub(super) fn cpus() -> Option<Vec<i32>> {
    parse(text("/sys/devices/system/cpu/online")?.trim())
}

fn parse(list: &str) -> Option<Vec<i32>> {
    let mut cpus = Vec::new();
    for part in list.split(',') {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let (first, last) = (first.parse::<u8>().ok()?, last.parse::<u8>().ok()?);
        if first > last || last >= 8 || cpus.last().is_some_and(|v| *v >= i32::from(first)) {
            return None;
        }
        cpus.extend(i32::from(first)..=i32::from(last));
    }
    (cpus.len() <= 8).then_some(cpus)
}

#[test]
fn bounded_cpu_list() {
    assert_eq!(parse("0-2,5"), Some(vec![0, 1, 2, 5]));
    for value in ["", "0-8", "1-0", "0,0", "-1"] {
        assert!(parse(value).is_none());
    }
}
