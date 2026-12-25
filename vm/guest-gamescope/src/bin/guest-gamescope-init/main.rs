// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Static ARM64 PID 1 for the offline Gamescope software-frame QEMU guest.

mod net;
// Share the proven waitid/owned process-group handling from vm/guest-xr.
#[path = "../../../../guest-xr/src/process.rs"]
mod process;
mod runtime;

#[cfg(test)]
mod tests;

use std::{
    ffi::{CStr, CString},
    fs::{self, File},
    io::{self, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, process::CommandExt},
    },
    path::Path,
    process::{Command, ExitCode, Stdio},
    ptr, thread,
    time::{Duration, Instant},
};

use net::{AddrCheckError, LinkCheckError};
use runtime::{
    Identity, InitConfig, InitOps, NodePolicy, PROC_FLAGS, UdmabufError, fstat_file,
    open_dir_nofollow, open_regular_nofollow, read_regular_bounded, run_init,
    sanitize_single_line, supervise_child,
};

const RAMFS_MAGIC: u64 = 0x8584_58f6; // Linux UAPI linux/magic.h
const TMPFS_MAGIC: u64 = 0x0102_1994;
const MAX_GROUPS: usize = 16;

fn main() -> ExitCode {
    // Refuse accidental non-PID-1, non-root, or non-ARM64 host invocation with zero side effects.
    // SAFETY: geteuid takes no arguments.
    if !cfg!(target_arch = "aarch64") || std::process::id() != 1 || unsafe { libc::geteuid() } != 0
    {
        return ExitCode::FAILURE;
    }

    // SAFETY: setting PID 1 umask and SIGCHLD disposition before creating dirs or children.
    unsafe {
        libc::umask(0o022);
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
    }

    if !is_initramfs_root() || !is_qemu_virt_guest() {
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "FRICO_INIT_ERROR=guest_guard");
        let _ = writeln!(out, "FRICO_INIT_RESULT=1");
        let _ = writeln!(out, "FRICO_SHUTDOWN=poweroff");
        let _ = out.flush();
        park_pid1();
    }

    let _ = process::handle_signals();
    let config = InitConfig::live();
    let mut ops = LiveOps;
    let mut out = io::stdout().lock();
    let _ = run_init(&config, &mut ops, &mut out);
    park_pid1()
}

fn is_initramfs_root() -> bool {
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: path is NUL-terminated and info is writable.
    if unsafe { libc::statfs(c"/".as_ptr(), info.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: statfs succeeded.
    let fs_type = unsafe { info.assume_init() }.f_type as u64;
    fs_type == RAMFS_MAGIC || fs_type == TMPFS_MAGIC
}

fn is_qemu_virt_guest() -> bool {
    // Temporarily mount read-only sysfs to check the QEMU virt DT compatible string,
    // then immediately unmount /sys so the guest mount table stays clean.
    let mounted = unsafe {
        libc::mount(
            c"sysfs".as_ptr(),
            c"/sys".as_ptr(),
            c"sysfs".as_ptr(),
            PROC_FLAGS | libc::MS_RDONLY,
            ptr::null(),
        )
    } == 0;
    let compatible = read_regular_bounded(Path::new("/sys/firmware/devicetree/base/compatible"), 256)
        .map(|bytes| bytes.split(|&b| b == 0).any(|id| id == b"linux,dummy-virt"))
        .unwrap_or(false);
    if mounted {
        // SAFETY: /sys is NUL-terminated and was mounted by us above.
        unsafe {
            libc::umount2(c"/sys".as_ptr(), 0);
        }
    }
    compatible
}

struct LiveOps;

fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

fn lstat_path(path: &Path) -> io::Result<libc::stat> {
    let raw = c_path(path)?;
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: raw is NUL-terminated and st is writable.
    if unsafe { libc::lstat(raw.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: lstat succeeded.
    Ok(unsafe { st.assume_init() })
}

pub(crate) fn prepare_udmabuf_live(
    path: &Path,
    gid: u32,
    mode: u32,
) -> Result<NodePolicy, UdmabufError> {
    let raw = c_path(path).map_err(|_| UdmabufError::Missing)?;
    // SAFETY: raw is NUL-terminated. O_NOFOLLOW rejects symlinks; O_NONBLOCK prevents FIFO blocking.
    let fd = unsafe {
        libc::open(
            raw.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(UdmabufError::Missing);
    }
    // SAFETY: fd is a freshly opened owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let before = fstat_file(&file).map_err(|_| UdmabufError::Missing)?;
    if (before.st_mode & libc::S_IFMT) != libc::S_IFCHR {
        return Err(UdmabufError::Missing);
    }
    // Leave owner UID unchanged (like chgrp 992) so unexpected owner UID fails policy check.
    // SAFETY: file holds an open char-device descriptor.
    if unsafe { libc::fchown(file.as_raw_fd(), u32::MAX, gid) } != 0
        || unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0
    {
        return Err(UdmabufError::SetPermissions);
    }
    let after = fstat_file(&file).map_err(|_| UdmabufError::BadPolicy)?;
    let linked = lstat_path(path).map_err(|_| UdmabufError::BadPolicy)?;
    if (after.st_mode & libc::S_IFMT) != libc::S_IFCHR
        || (linked.st_mode & libc::S_IFMT) != libc::S_IFCHR
        || (after.st_dev, after.st_ino, after.st_rdev)
            != (before.st_dev, before.st_ino, before.st_rdev)
        || (linked.st_dev, linked.st_ino, linked.st_rdev)
            != (after.st_dev, after.st_ino, after.st_rdev)
    {
        return Err(UdmabufError::BadPolicy);
    }
    Ok(NodePolicy {
        uid: after.st_uid,
        gid: after.st_gid,
        mode: (after.st_mode as u32) & 0o7777,
    })
}

fn verify_guest_run_binary(path: &Path) -> io::Result<()> {
    let file = open_regular_nofollow(path)?;
    let st = fstat_file(&file)?;
    if st.st_uid != 0 || (st.st_mode & 0o111) == 0 || (st.st_mode & 0o6022) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid guest-run mode or owner",
        ));
    }
    Ok(())
}

/// Async-signal-safe privilege drop executed in the forked child before execve.
fn drop_privileges(
    uid: libc::uid_t,
    gid: libc::gid_t,
    groups: &[libc::gid_t; MAX_GROUPS],
    group_count: usize,
) -> io::Result<()> {
    if group_count == 0 || group_count > MAX_GROUPS {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    // SAFETY: all calls below are async-signal-safe Linux syscalls acting only
    // on the freshly forked child before execve.
    unsafe {
        for sig in [
            libc::SIGTERM,
            libc::SIGINT,
            libc::SIGHUP,
            libc::SIGCHLD,
            libc::SIGPIPE,
        ] {
            if libc::signal(sig, libc::SIG_DFL) == libc::SIG_ERR {
                return Err(io::Error::last_os_error());
            }
        }
        if libc::prctl(libc::PR_SET_KEEPCAPS, 0, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::setgroups(group_count as _, groups.as_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::setresgid(gid, gid, gid) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::setresuid(uid, uid, uid) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::getuid() != uid
            || libc::geteuid() != uid
            || libc::getgid() != gid
            || libc::getegid() != gid
        {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        let mut actual = [0 as libc::gid_t; MAX_GROUPS];
        let count = libc::getgroups(actual.len() as libc::c_int, actual.as_mut_ptr());
        if count != group_count as libc::c_int || actual[..group_count] != groups[..group_count] {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
    }
    Ok(())
}

impl InitOps for LiveOps {
    fn mount(
        &mut self,
        source: &str,
        target: &Path,
        fstype: &str,
        flags: libc::c_ulong,
        data: Option<&str>,
    ) -> io::Result<()> {
        let c_source =
            CString::new(source).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let c_target = c_path(target)?;
        let c_fstype =
            CString::new(fstype).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let c_data = data
            .map(|value| {
                CString::new(value).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
            })
            .transpose()?;
        let data_ptr = c_data.as_ref().map_or(ptr::null(), |s| s.as_ptr().cast());
        // SAFETY: all C strings live across the mount syscall.
        if unsafe {
            libc::mount(
                c_source.as_ptr(),
                c_target.as_ptr(),
                c_fstype.as_ptr(),
                flags,
                data_ptr,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn set_hostname(&mut self, name: &str) -> io::Result<()> {
        // SAFETY: name bytes are valid for name.len().
        if unsafe { libc::sethostname(name.as_ptr().cast(), name.len() as _) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn kernel_release(&mut self) -> io::Result<String> {
        let mut uts = MaybeUninit::<libc::utsname>::uninit();
        // SAFETY: uts is writable and initialized by uname on return 0.
        if unsafe { libc::uname(uts.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: uname succeeded; kernel release buffer is NUL-terminated.
        let uts = unsafe { uts.assume_init() };
        let cstr = unsafe { CStr::from_ptr(uts.release.as_ptr()) };
        Ok(sanitize_single_line(&cstr.to_string_lossy()))
    }

    fn inspect_links(&mut self) -> Result<(), LinkCheckError> {
        net::inspect_links()
    }

    fn inspect_addresses(&mut self) -> Result<(), AddrCheckError> {
        net::inspect_addresses()
    }

    fn prepare_udmabuf(
        &mut self,
        path: &Path,
        gid: u32,
        mode: u32,
    ) -> Result<NodePolicy, UdmabufError> {
        prepare_udmabuf_live(path, gid, mode)
    }

    fn set_dir_owner_and_mode(
        &mut self,
        path: &Path,
        uid: u32,
        gid: u32,
        mode: u32,
    ) -> io::Result<()> {
        let dir = open_dir_nofollow(path)?;
        // SAFETY: dir holds an open directory descriptor verified no-follow.
        if unsafe { libc::fchown(dir.as_raw_fd(), uid, gid) } != 0
            || unsafe { libc::fchmod(dir.as_raw_fd(), mode as libc::mode_t) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let st = fstat_file(&dir)?;
        if st.st_uid != uid
            || st.st_gid != gid
            || ((st.st_mode as u32) & 0o7777) != (mode & 0o7777)
        {
            return Err(io::Error::other("runtime directory policy mismatch"));
        }
        Ok(())
    }

    fn run_child(
        &mut self,
        root: &Path,
        identity: &Identity,
        timeout: Duration,
        grace: Duration,
        reap_grace: Duration,
        _out: &mut dyn Write,
    ) -> i32 {
        let program = root.join("guest-run");
        if verify_guest_run_binary(&program).is_err() {
            return 127;
        }
        if identity.groups.is_empty() || identity.groups.len() > MAX_GROUPS {
            return 126;
        }
        let mut group_ids = [0 as libc::gid_t; MAX_GROUPS];
        for (slot, &gid) in group_ids.iter_mut().zip(&identity.groups) {
            *slot = gid as libc::gid_t;
        }
        let group_count = identity.groups.len();
        let uid = identity.uid as libc::uid_t;
        let gid = identity.gid as libc::gid_t;

        let mut cmd = Command::new(&program);
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        // SAFETY: drop_privileges performs only async-signal-safe syscalls on stack data.
        unsafe {
            cmd.pre_exec(move || drop_privileges(uid, gid, &group_ids, group_count));
        }
        supervise_child(&mut cmd, timeout, grace, reap_grace)
    }

    fn poweroff(&mut self) {
        // SAFETY: PID 1, root, ARM64, initramfs, and QEMU virt compatible DT were verified.
        unsafe {
            libc::sync();
            libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
        }
        let _ = fs::write("/proc/sysrq-trigger", b"o");
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            thread::sleep(Duration::from_secs(1));
        }
        park_pid1()
    }
}

fn park_pid1() -> ! {
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
