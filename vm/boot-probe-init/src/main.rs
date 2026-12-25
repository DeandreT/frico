// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! PID 1 for the ordinary isolated ARM64 QEMU boot-probe / run guest.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

mod options;
mod probe;

#[cfg(test)]
mod tests;

const RAMFS_MAGIC: u64 = 0x8584_58f6; // Linux UAPI linux/magic.h
const TMPFS_MAGIC: u64 = 0x0102_1994;

fn main() -> ExitCode {
    // Refuse accidental non-PID-1, non-root, or non-ARM64 host invocation with zero side effects.
    // SAFETY: geteuid takes no arguments.
    if !cfg!(target_arch = "aarch64") || std::process::id() != 1 || unsafe { libc::geteuid() } != 0
    {
        return ExitCode::FAILURE;
    }

    probe::mount_ignore_err(c"proc", c"/proc", c"proc");
    probe::mount_ignore_err(c"sysfs", c"/sys", c"sysfs");
    probe::mount_ignore_err(c"devtmpfs", c"/dev", c"devtmpfs");

    if !is_qemu_virt_guest() {
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "FRICO_VM_GUEST_GUARD_ERROR=not_qemu_virt");
        let _ = writeln!(out, "FRICO_VM_RESULT=FAIL");
        let _ = out.flush();
        park_pid1();
    }

    let ctx = probe::ProbeContext {
        root: PathBuf::from("/"),
        is_live_guest: true,
        root_fs_is_initramfs: check_root_is_initramfs(),
        probe_mode_env: env::var("FRICO_VM_PROBE_MODE").ok(),
        uname: probe::UnameInfo::from_kernel(),
        handshake_timeout: Duration::from_secs(10),
        child_timeout: Duration::from_secs(15),
    };

    {
        let mut out = io::stdout().lock();
        let _ = probe::run(&ctx, libc::STDIN_FILENO, &mut out);
    }

    poweroff_guest()
}

fn is_qemu_virt_guest() -> bool {
    let Some(bytes) = probe::read_bounded_bytes(
        std::path::Path::new("/sys/firmware/devicetree/base/compatible"),
        256,
    ) else {
        return false;
    };
    bytes.split(|&b| b == 0).any(|id| id == b"linux,dummy-virt")
}

fn check_root_is_initramfs() -> Option<bool> {
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: path is NUL-terminated and info is writable.
    if unsafe { libc::statfs(c"/".as_ptr(), info.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: statfs succeeded.
    let fs_type = unsafe { info.assume_init() }.f_type as u64;
    Some(fs_type == RAMFS_MAGIC || fs_type == TMPFS_MAGIC)
}

fn poweroff_guest() -> ! {
    // SAFETY: PID 1, root, ARM64, and QEMU virt compatible DT have been verified.
    unsafe {
        libc::sync();
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
    let _ = fs::write("/proc/sysrq-trigger", b"o");
    park_pid1()
}

fn park_pid1() -> ! {
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
