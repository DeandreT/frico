// SPDX-License-Identifier: MIT

//! Fixed, locked PID 1 bootstrap role for the isolated QEMU virt XR guest.

use std::{
    collections::BTreeSet,
    convert::Infallible,
    ffi::{CStr, CString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, RawFd},
        unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt},
        unix::process::CommandExt,
    },
    path::Path,
    process::{Command, ExitCode},
    thread,
    time::{Duration, Instant},
};

type InitResult<T = ()> = Result<T, &'static str>;

const NVME: &str = "/dev/nvme0n1";
const SYSTEMD: &str = "/usr/lib/systemd/systemd";
const XR_TARGET: &str = "frico-guest-xr.target";
const RAMFS_MAGIC: u64 = 0x8584_58f6; // Linux UAPI linux/magic.h
const RUN_TMPFS_OPTS: &CStr = c"mode=0755,size=32m";
const PAYLOAD_TMPFS_OPTS: &CStr = c"mode=0755,size=224m";
const NOEXEC_VFS_FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
const DEV_FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NOEXEC;
const PAYLOAD_TMPFS_FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV;
const BLKROSET: libc::Ioctl = 0x125d;
const BLKROGET: libc::Ioctl = 0x125e;

const NVME_WAIT: Duration = Duration::from_secs(8);
const NVME_POLL: Duration = Duration::from_millis(100);
const MAX_COMPATIBLE_BYTES: u64 = 256;
const MAX_MOUNTINFO_BYTES: u64 = 64 * 1024;
const MAX_TEXT_BYTES: u64 = 64 * 1024;
const MAX_SUPERVISOR_BYTES: u64 = 512 * 1024;
const MAX_CLIENT_BYTES: u64 = 2 * 1024 * 1024;
const MAX_LIB_BYTES: u64 = 192 * 1024 * 1024;
const MAX_PAYLOAD_TOTAL_BYTES: u64 = 220 * 1024 * 1024;
const MAX_PURGE_DEPTH: usize = 8;
const MAX_PURGE_ENTRIES: usize = 256;

const UNITS: [&str; 3] = [
    XR_TARGET,
    "frico-guest-xr.service",
    "frico-guest-xr-poweroff.service",
];
const PAYLOAD_TEXT: [&str; 2] = ["SHA256SUMS", "lvp_icd.aarch64.json"];
const PAYLOAD_REQUIRED_BINS: [(&str, u64); 2] = [
    ("guest-xr", MAX_SUPERVISOR_BYTES),
    ("frico-xr-stereo-frame", MAX_CLIENT_BYTES),
];
const PAYLOAD_OPTIONAL_BIN: (&str, u64) = ("frico-zink-probe", MAX_CLIENT_BYTES);
const PAYLOAD_LIBS: [&str; 7] = [
    "libvulkan_lvp.so",
    "libLLVM.so.21.1",
    "libedit.so.0",
    "libxml2.so.16",
    "libicudata.so.78",
    "libicuuc.so.78",
    "libxcb-keysyms.so.1",
];

fn is_root() -> bool {
    // SAFETY: getuid and geteuid take no arguments and have no side effects.
    unsafe { libc::getuid() == 0 && libc::geteuid() == 0 }
}

pub fn run_pid1() -> ExitCode {
    if !cfg!(target_arch = "aarch64") || std::process::id() != 1 || !is_root() {
        return ExitCode::FAILURE;
    }
    if let Err(reason) = verify_qemu_virt_initramfs() {
        fail_and_stop(reason, false);
    }
    let Err(reason) = boot();
    fail_and_stop(reason, true)
}

fn fail_and_stop(reason: &str, allow_poweroff: bool) -> ! {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "guest-xr init failed: {reason}");
    let _ = stderr.flush();
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "FRICO_GUEST_XR_BOOT_FAILED");
    let _ = stdout.flush();
    if allow_poweroff {
        // SAFETY: PID 1, root, initramfs, and QEMU virt DT checks all passed.
        unsafe {
            libc::sync();
            libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
        }
    }
    // Never exit PID 1 after a failed bootstrap prerequisite.
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

fn mount(
    source: &CStr,
    target: &CStr,
    fstype: &CStr,
    flags: libc::c_ulong,
    data: &CStr,
) -> io::Result<()> {
    // SAFETY: All C strings remain live and NUL-terminated for the syscall.
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            flags,
            data.as_ptr().cast(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn open_regular(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    Ok(file)
}

fn read_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "input exceeds byte cap",
        ));
    }
    Ok(bytes)
}

fn is_qemu_virt_compatible(bytes: &[u8]) -> bool {
    bytes
        .split(|byte| *byte == 0)
        .any(|entry| entry == b"linux,dummy-virt")
}

fn verify_qemu_virt_initramfs() -> InitResult {
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: "/" is NUL-terminated and statfs initializes info on success.
    if unsafe { libc::statfs(c"/".as_ptr(), info.as_mut_ptr()) } != 0 {
        return Err("not_initramfs");
    }
    // SAFETY: statfs succeeded.
    let root_fs = unsafe { info.assume_init() }.f_type as u64;
    if root_fs != RAMFS_MAGIC && root_fs != libc::TMPFS_MAGIC as u64 {
        return Err("not_initramfs");
    }
    mount(c"", c"/", c"", libc::MS_REC | libc::MS_PRIVATE, c"")
        .map_err(|_| "private_root_failed")?;
    mount(c"sysfs", c"/sys", c"sysfs", NOEXEC_VFS_FLAGS, c"").map_err(|_| "mount_sys_failed")?;
    let compatible = read_bounded(
        Path::new("/sys/firmware/devicetree/base/compatible"),
        MAX_COMPATIBLE_BYTES,
    )
    .map_err(|_| "not_qemu_virt")?;
    if !is_qemu_virt_compatible(&compatible) {
        return Err("not_qemu_virt");
    }
    Ok(())
}

fn wait_for_block_device(path: &Path, budget: Duration, poll: Duration) -> InitResult {
    let deadline = Instant::now() + budget;
    loop {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_block_device() => return Ok(()),
            Ok(_) => return Err("invalid_nvme0n1"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err("inspect_nvme0n1_failed"),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("no_nvme0n1");
        }
        thread::sleep(remaining.min(poll));
    }
}

fn enforce_block_read_only(path: &Path) -> InitResult {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "open_nvme0n1_failed")?;
    if !file
        .metadata()
        .map_err(|_| "inspect_nvme0n1_failed")?
        .file_type()
        .is_block_device()
    {
        return Err("invalid_nvme0n1");
    }
    let fd = file.as_raw_fd();
    let set_ro: libc::c_int = 1;
    let mut got_ro: libc::c_int = 0;
    // SAFETY: BLKROSET takes a pointer to c_int (1 = read-only) and BLKROGET
    // writes the read-only flag into a valid c_int pointer.
    if unsafe { libc::ioctl(fd, BLKROSET, &set_ro) } != 0
        || unsafe { libc::ioctl(fd, BLKROGET, &mut got_ro) } != 0
        || got_ro != 1
    {
        return Err("nvme_read_only_failed");
    }
    Ok(())
}

fn real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

fn verify_sysroot(sysroot: &Path) -> InitResult {
    for rel in [
        "dev",
        "proc",
        "sys",
        "run",
        "usr",
        "usr/lib",
        "usr/lib/systemd",
    ] {
        if !real_dir(&sysroot.join(rel)) {
            return Err("invalid_sysroot_layout");
        }
    }
    let systemd = sysroot.join(SYSTEMD.trim_start_matches('/'));
    if !fs::symlink_metadata(&systemd)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
    {
        return Err("missing_native_systemd");
    }
    Ok(())
}

fn list_entry_names(dir: &Path, limit: usize) -> InitResult<BTreeSet<String>> {
    if !real_dir(dir) {
        return Err("invalid_stage_source_dir");
    }
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(dir).map_err(|_| "read_stage_dir_failed")? {
        let entry = entry.map_err(|_| "read_stage_dir_failed")?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "invalid_stage_entry_name")?;
        if names.len() >= limit || !names.insert(name) {
            return Err("unexpected_stage_entries");
        }
    }
    Ok(names)
}

fn copy_bounded_regular(
    src: &Path,
    dst: &Path,
    mode: u32,
    limit: u64,
    remaining_total: &mut u64,
    failure: &'static str,
) -> InitResult {
    let source = open_regular(src).map_err(|_| failure)?;
    let size = source.metadata().map_err(|_| failure)?.len();
    if size == 0 || size > limit || size > *remaining_total {
        return Err(failure);
    }
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)
        .map_err(|_| failure)?;
    let copied = io::copy(&mut source.take(size + 1), &mut output).map_err(|_| failure)?;
    if copied != size {
        return Err(failure);
    }
    output
        .set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|_| failure)?;
    drop(output);
    *remaining_total -= size;
    // Immediately reclaim initramfs RAM pages once copied into tmpfs.
    fs::remove_file(src).map_err(|_| failure)
}

fn stage_payload_and_units(
    payload_src: &Path,
    units_src: &Path,
    payload_dst: &Path,
    units_dst: &Path,
) -> InitResult {
    let payload_entries = list_entry_names(payload_src, 16)?;
    let expected_payload: BTreeSet<String> = ["bin", "lib"]
        .into_iter()
        .chain(PAYLOAD_TEXT)
        .map(str::to_owned)
        .collect();
    if payload_entries != expected_payload {
        return Err("unexpected_payload_root");
    }

    let bin_src = payload_src.join("bin");
    let lib_src = payload_src.join("lib");
    let bin_entries = list_entry_names(&bin_src, 8)?;
    let lib_entries = list_entry_names(&lib_src, 16)?;
    let unit_entries = list_entry_names(units_src, 8)?;

    let required_bins: BTreeSet<String> = PAYLOAD_REQUIRED_BINS
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .collect();
    let mut allowed_bins = required_bins.clone();
    allowed_bins.insert(PAYLOAD_OPTIONAL_BIN.0.to_owned());
    if !required_bins.is_subset(&bin_entries) || !bin_entries.is_subset(&allowed_bins) {
        return Err("unexpected_payload_bins");
    }

    let expected_libs: BTreeSet<String> = PAYLOAD_LIBS.into_iter().map(str::to_owned).collect();
    if lib_entries != expected_libs {
        return Err("unexpected_payload_libs");
    }

    let expected_units: BTreeSet<String> = UNITS.into_iter().map(str::to_owned).collect();
    if unit_entries != expected_units {
        return Err("unexpected_units");
    }

    let bin_dst = payload_dst.join("bin");
    let lib_dst = payload_dst.join("lib");
    fs::create_dir(&bin_dst).map_err(|_| "create_payload_bin_failed")?;
    fs::create_dir(&lib_dst).map_err(|_| "create_payload_lib_failed")?;

    let mut payload_budget = MAX_PAYLOAD_TOTAL_BYTES;
    for name in PAYLOAD_TEXT {
        copy_bounded_regular(
            &payload_src.join(name),
            &payload_dst.join(name),
            0o644,
            MAX_TEXT_BYTES,
            &mut payload_budget,
            "stage_payload_text_failed",
        )?;
    }
    for (name, cap) in PAYLOAD_REQUIRED_BINS {
        copy_bounded_regular(
            &bin_src.join(name),
            &bin_dst.join(name),
            0o755,
            cap,
            &mut payload_budget,
            "stage_payload_bin_failed",
        )?;
    }
    if bin_entries.contains(PAYLOAD_OPTIONAL_BIN.0) {
        copy_bounded_regular(
            &bin_src.join(PAYLOAD_OPTIONAL_BIN.0),
            &bin_dst.join(PAYLOAD_OPTIONAL_BIN.0),
            0o755,
            PAYLOAD_OPTIONAL_BIN.1,
            &mut payload_budget,
            "stage_payload_bin_failed",
        )?;
    }
    for name in PAYLOAD_LIBS {
        copy_bounded_regular(
            &lib_src.join(name),
            &lib_dst.join(name),
            0o644,
            MAX_LIB_BYTES,
            &mut payload_budget,
            "stage_payload_lib_failed",
        )?;
    }

    let mut unit_budget = MAX_TEXT_BYTES * UNITS.len() as u64;
    for name in UNITS {
        copy_bounded_regular(
            &units_src.join(name),
            &units_dst.join(name),
            0o644,
            MAX_TEXT_BYTES,
            &mut unit_budget,
            "stage_unit_failed",
        )?;
    }
    Ok(())
}

fn verify_pre_switch_mounts(mountinfo: &str) -> InitResult {
    let mut seen = [false; 6];
    for line in mountinfo.lines() {
        let (left, right) = line.split_once(" - ").ok_or("mount_contract")?;
        let mut left_fields = left.split_whitespace().skip(4);
        let path = left_fields.next().ok_or("mount_contract")?;
        let vfs_opts = left_fields.next().ok_or("mount_contract")?;
        let slot = match path {
            "/sys" => 0,
            "/proc" => 1,
            "/dev" => 2,
            "/run" => 3,
            "/run/frico-native-xr" => 4,
            "/sysroot" => 5,
            _ => continue,
        };
        if seen[slot] {
            return Err("mount_contract");
        }
        seen[slot] = true;

        let mut sb_fields = right.split_whitespace();
        let fstype = sb_fields.next().ok_or("mount_contract")?;
        let source = sb_fields.next().ok_or("mount_contract")?;
        let sb_opts = sb_fields.next().ok_or("mount_contract")?;
        let vfs_has = |flag: &str| vfs_opts.split(',').any(|entry| entry == flag);
        let sb_has = |opt: &str| sb_opts.split(',').any(|entry| entry == opt);

        let valid = match slot {
            0 => fstype == "sysfs" && vfs_has("nosuid") && vfs_has("nodev") && vfs_has("noexec"),
            1 => fstype == "proc" && vfs_has("nosuid") && vfs_has("nodev") && vfs_has("noexec"),
            2 => fstype == "devtmpfs" && vfs_has("nosuid") && vfs_has("noexec"),
            3 => {
                fstype == "tmpfs"
                    && vfs_has("rw")
                    && vfs_has("nosuid")
                    && vfs_has("nodev")
                    && vfs_has("noexec")
                    && sb_has("size=32768k")
            }
            4 => {
                fstype == "tmpfs"
                    && vfs_has("rw")
                    && vfs_has("nosuid")
                    && vfs_has("nodev")
                    && !vfs_has("noexec")
                    && sb_has("size=229376k")
            }
            _ => {
                fstype == "ext4"
                    && source == NVME
                    && vfs_has("ro")
                    && !vfs_has("noexec")
                    && sb_has("ro")
            }
        };
        if !valid {
            return Err("mount_contract");
        }
    }
    (seen == [true; 6]).then_some(()).ok_or("mount_contract")
}

fn read_dir_names_fd(dir_fd: RawFd) -> io::Result<Vec<CString>> {
    // SAFETY: dup creates an independent descriptor so closedir never closes
    // the caller's dir_fd.
    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: dup_fd is a valid directory descriptor; fdopendir takes ownership
    // on success, and we close dup_fd explicitly on failure.
    let stream = unsafe { libc::fdopendir(dup_fd) };
    if stream.is_null() {
        let error = io::Error::last_os_error();
        unsafe { libc::close(dup_fd) };
        return Err(error);
    }

    let mut names = Vec::new();
    let result = (|| {
        // SAFETY: rewinddir resets the newly duplicated stream before readdir.
        unsafe { libc::rewinddir(stream) };
        loop {
            let entry = unsafe { libc::readdir(stream) };
            if entry.is_null() {
                break;
            }
            // SAFETY: d_name is a NUL-terminated C string inside dirent.
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let bytes = name.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            if names.len() >= MAX_PURGE_ENTRIES {
                return Err(io::Error::other("too many entries while purging old root"));
            }
            names.push(name.to_owned());
        }
        Ok(names)
    })();
    // SAFETY: stream was returned by fdopendir and is closed exactly once.
    unsafe { libc::closedir(stream) };
    result
}

fn purge_tree_on_dev(dir_fd: RawFd, root_dev: u64, depth: usize) -> io::Result<()> {
    if depth >= MAX_PURGE_DEPTH {
        return Ok(());
    }
    for name in read_dir_names_fd(dir_fd)? {
        if depth == 0 && name.as_bytes() == b"sysroot" {
            continue;
        }
        let mut st = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: dir_fd is an open directory, name is NUL-terminated, and
        // AT_SYMLINK_NOFOLLOW avoids following symlinks.
        if unsafe {
            libc::fstatat(
                dir_fd,
                name.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            continue;
        }
        // SAFETY: fstatat succeeded.
        let st = unsafe { st.assume_init() };
        if st.st_dev != root_dev {
            // Never descend into or unlink a mounted filesystem (e.g. /sysroot).
            continue;
        }
        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            // SAFETY: openat opens only a non-symlink directory child.
            let sub_fd = unsafe {
                libc::openat(
                    dir_fd,
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if sub_fd < 0 {
                continue;
            }
            let mut sub_st = MaybeUninit::<libc::stat>::uninit();
            // SAFETY: sub_fd is a valid open directory descriptor.
            let same_dev = unsafe { libc::fstat(sub_fd, sub_st.as_mut_ptr()) } == 0
                && unsafe { sub_st.assume_init() }.st_dev == root_dev;
            if same_dev {
                let _ = purge_tree_on_dev(sub_fd, root_dev, depth + 1);
            }
            // SAFETY: sub_fd is owned by this scope and closed once.
            unsafe { libc::close(sub_fd) };
            if same_dev {
                // SAFETY: dir_fd is open and name is NUL-terminated.
                let _ = unsafe { libc::unlinkat(dir_fd, name.as_ptr(), libc::AT_REMOVEDIR) };
            }
        } else {
            // SAFETY: dir_fd is open and name is NUL-terminated.
            let _ = unsafe { libc::unlinkat(dir_fd, name.as_ptr(), 0) };
        }
    }
    Ok(())
}

fn purge_old_root() -> InitResult {
    // SAFETY: "/" is NUL-terminated and flags request a directory descriptor.
    let root_fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err("purge_old_root_failed");
    }
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: root_fd is a valid open descriptor.
    let result = if unsafe { libc::fstat(root_fd, st.as_mut_ptr()) } != 0 {
        Err("purge_old_root_failed")
    } else {
        // SAFETY: fstat succeeded.
        let root_dev = unsafe { st.assume_init() }.st_dev;
        purge_tree_on_dev(root_fd, root_dev, 0).map_err(|_| "purge_old_root_failed")
    };
    // SAFETY: root_fd is closed exactly once.
    unsafe { libc::close(root_fd) };
    result
}

fn boot() -> InitResult<Infallible> {
    mount(c"proc", c"/proc", c"proc", NOEXEC_VFS_FLAGS, c"").map_err(|_| "mount_proc_failed")?;
    mount(c"devtmpfs", c"/dev", c"devtmpfs", DEV_FLAGS, c"").map_err(|_| "mount_dev_failed")?;
    mount(c"tmpfs", c"/run", c"tmpfs", NOEXEC_VFS_FLAGS, RUN_TMPFS_OPTS)
        .map_err(|_| "mount_run_failed")?;

    wait_for_block_device(Path::new(NVME), NVME_WAIT, NVME_POLL)?;
    enforce_block_read_only(Path::new(NVME))?;
    mount(c"/dev/nvme0n1", c"/sysroot", c"ext4", libc::MS_RDONLY, c"noload")
        .map_err(|_| "mount_ro_ext4_failed")?;
    verify_sysroot(Path::new("/sysroot"))?;

    fs::create_dir("/run/frico-native-xr").map_err(|_| "create_payload_dir_failed")?;
    fs::create_dir_all("/run/systemd/system").map_err(|_| "create_unit_dir_failed")?;
    mount(
        c"tmpfs",
        c"/run/frico-native-xr",
        c"tmpfs",
        PAYLOAD_TMPFS_FLAGS,
        PAYLOAD_TMPFS_OPTS,
    )
    .map_err(|_| "mount_payload_tmpfs_failed")?;

    stage_payload_and_units(
        Path::new("/payload"),
        Path::new("/units"),
        Path::new("/run/frico-native-xr"),
        Path::new("/run/systemd/system"),
    )?;

    let mountinfo = read_bounded(Path::new("/proc/self/mountinfo"), MAX_MOUNTINFO_BYTES)
        .map_err(|_| "mount_contract")?;
    let mountinfo = std::str::from_utf8(&mountinfo).map_err(|_| "mount_contract")?;
    verify_pre_switch_mounts(mountinfo)?;

    for (src, dst, err) in [
        (c"/dev", c"/sysroot/dev", "move_dev_failed"),
        (c"/proc", c"/sysroot/proc", "move_proc_failed"),
        (c"/sys", c"/sysroot/sys", "move_sys_failed"),
        (c"/run", c"/sysroot/run", "move_run_failed"),
    ] {
        mount(src, dst, c"", libc::MS_MOVE, c"").map_err(|_| err)?;
    }

    // Reclaim any remaining old initramfs entries (including /init and empty
    // mountpoint dirs) without crossing into /sysroot.
    purge_old_root()?;

    std::env::set_current_dir("/sysroot").map_err(|_| "switch_root_chdir_failed")?;
    mount(c".", c"/", c"", libc::MS_MOVE, c"").map_err(|_| "switch_root_move_failed")?;
    // SAFETY: After MS_MOVE, "." is the verified read-only native rootfs.
    if unsafe { libc::chroot(c".".as_ptr()) } != 0 {
        return Err("switch_root_chroot_failed");
    }
    std::env::set_current_dir("/").map_err(|_| "switch_root_root_failed")?;

    // Fixed locked handoff to native systemd PID 1; no caller-supplied args or shell.
    let _error = Command::new(SYSTEMD)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args([
            &format!("systemd.unit={XR_TARGET}"),
            "systemd.log_target=console",
            "systemd.log_level=info",
            "systemd.show_status=true",
            "systemd.crash_reboot=no",
        ])
        .exec();
    Err("exec_systemd_failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{MetadataExt, symlink},
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "frico-guest-xr-init-{tag}-{}-{n}",
                std::process::id()
            ));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn populate_valid_sources(root: &Path, include_zink: bool) -> (PathBuf, PathBuf) {
        let payload = root.join("payload");
        let units = root.join("units");
        fs::create_dir_all(payload.join("bin")).unwrap();
        fs::create_dir_all(payload.join("lib")).unwrap();
        fs::create_dir_all(&units).unwrap();

        for name in PAYLOAD_TEXT {
            fs::write(payload.join(name), format!("{name}\n")).unwrap();
        }
        for (name, _) in PAYLOAD_REQUIRED_BINS {
            fs::write(payload.join("bin").join(name), b"\x7fELFbin").unwrap();
        }
        if include_zink {
            fs::write(payload.join("bin").join(PAYLOAD_OPTIONAL_BIN.0), b"\x7fELFzink").unwrap();
        }
        for name in PAYLOAD_LIBS {
            fs::write(payload.join("lib").join(name), b"\x7fELFlib").unwrap();
        }
        for name in UNITS {
            fs::write(units.join(name), "[Unit]\nDescription=test\n").unwrap();
        }
        (payload, units)
    }

    fn populate_valid_sysroot(sysroot: &Path) {
        for rel in [
            "dev",
            "proc",
            "sys",
            "run",
            "usr/lib/systemd",
        ] {
            fs::create_dir_all(sysroot.join(rel)).unwrap();
        }
        let systemd = sysroot.join("usr/lib/systemd/systemd");
        fs::write(&systemd, b"\x7fELFsystemd").unwrap();
        fs::set_permissions(&systemd, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn non_pid1_refuses_init_role_without_side_effects() {
        assert_ne!(std::process::id(), 1);
        assert_eq!(run_pid1(), ExitCode::FAILURE);
    }

    #[test]
    fn compatible_check_matches_exact_nul_delimited_qemu_virt() {
        assert!(is_qemu_virt_compatible(b"linux,dummy-virt\0"));
        assert!(is_qemu_virt_compatible(b"other,board\0linux,dummy-virt\0"));
        assert!(!is_qemu_virt_compatible(b"linux,dummy-virt-extra\0"));
        assert!(!is_qemu_virt_compatible(b"pico,phoenix\0qcom,kona\0"));
        assert!(!is_qemu_virt_compatible(b""));
    }

    #[test]
    fn wait_for_block_device_rejects_missing_and_non_block_paths() {
        let tmp = TempDir::new("nvme");
        let missing = tmp.path().join("nvme0n1");
        assert_eq!(
            wait_for_block_device(&missing, Duration::from_millis(20), Duration::from_millis(5)),
            Err("no_nvme0n1")
        );
        fs::write(&missing, b"not a block device").unwrap();
        assert_eq!(
            wait_for_block_device(&missing, Duration::from_millis(20), Duration::from_millis(5)),
            Err("invalid_nvme0n1")
        );
        let link = tmp.path().join("nvme_link");
        symlink("/dev/null", &link).unwrap();
        assert_eq!(
            wait_for_block_device(&link, Duration::from_millis(20), Duration::from_millis(5)),
            Err("invalid_nvme0n1")
        );
    }

    #[test]
    fn verify_sysroot_requires_real_dirs_and_executable_regular_systemd() {
        let tmp = TempDir::new("sysroot");
        populate_valid_sysroot(tmp.path());
        assert_eq!(verify_sysroot(tmp.path()), Ok(()));

        // Non-executable systemd is rejected.
        let systemd = tmp.path().join("usr/lib/systemd/systemd");
        fs::set_permissions(&systemd, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(verify_sysroot(tmp.path()), Err("missing_native_systemd"));
        fs::set_permissions(&systemd, fs::Permissions::from_mode(0o755)).unwrap();

        // Symlinked systemd binary is rejected.
        fs::remove_file(&systemd).unwrap();
        let other = tmp.path().join("usr/lib/systemd/other");
        fs::write(&other, b"\x7fELF").unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();
        symlink("other", &systemd).unwrap();
        assert_eq!(verify_sysroot(tmp.path()), Err("missing_native_systemd"));

        // Symlinked /sysroot/run directory is rejected.
        let tmp2 = TempDir::new("sysroot-run-link");
        populate_valid_sysroot(tmp2.path());
        fs::remove_dir(tmp2.path().join("run")).unwrap();
        symlink("dev", tmp2.path().join("run")).unwrap();
        assert_eq!(verify_sysroot(tmp2.path()), Err("invalid_sysroot_layout"));

        // Missing /sysroot/proc mountpoint dir is rejected.
        let tmp3 = TempDir::new("sysroot-no-proc");
        populate_valid_sysroot(tmp3.path());
        fs::remove_dir(tmp3.path().join("proc")).unwrap();
        assert_eq!(verify_sysroot(tmp3.path()), Err("invalid_sysroot_layout"));
    }

    #[test]
    fn stage_payload_and_units_copies_modes_optional_zink_and_reclaims_sources() {
        for include_zink in [false, true] {
            let tmp = TempDir::new(if include_zink { "stage-zink" } else { "stage-def" });
            let (payload_src, units_src) = populate_valid_sources(tmp.path(), include_zink);
            let payload_dst = tmp.path().join("run-payload");
            let units_dst = tmp.path().join("run-units");
            fs::create_dir(&payload_dst).unwrap();
            fs::create_dir(&units_dst).unwrap();

            assert_eq!(
                stage_payload_and_units(&payload_src, &units_src, &payload_dst, &units_dst),
                Ok(())
            );

            // Check permissions and contents on destination.
            for (name, _) in PAYLOAD_REQUIRED_BINS {
                let meta = fs::symlink_metadata(payload_dst.join("bin").join(name)).unwrap();
                assert!(meta.is_file());
                assert_eq!(meta.permissions().mode() & 0o777, 0o755);
                assert!(!payload_src.join("bin").join(name).exists());
            }
            let zink_dst = payload_dst.join("bin").join(PAYLOAD_OPTIONAL_BIN.0);
            assert_eq!(zink_dst.exists(), include_zink);
            if include_zink {
                assert_eq!(
                    fs::symlink_metadata(&zink_dst).unwrap().permissions().mode() & 0o777,
                    0o755
                );
            }
            for name in PAYLOAD_LIBS {
                let meta = fs::symlink_metadata(payload_dst.join("lib").join(name)).unwrap();
                assert!(meta.is_file());
                assert_eq!(meta.permissions().mode() & 0o777, 0o644);
                assert!(!payload_src.join("lib").join(name).exists());
            }
            for name in UNITS {
                let meta = fs::symlink_metadata(units_dst.join(name)).unwrap();
                assert!(meta.is_file());
                assert_eq!(meta.permissions().mode() & 0o777, 0o644);
                assert!(!units_src.join(name).exists());
            }
        }
    }

    #[test]
    fn stage_rejects_unexpected_extra_missing_symlink_empty_and_oversized_inputs() {
        // Unexpected extra binary in payload/bin.
        let tmp = TempDir::new("stage-extra-bin");
        let (p, u) = populate_valid_sources(tmp.path(), false);
        fs::write(p.join("bin/sh"), b"shell").unwrap();
        let (pd, ud) = (tmp.path().join("pd"), tmp.path().join("ud"));
        fs::create_dir(&pd).unwrap();
        fs::create_dir(&ud).unwrap();
        assert_eq!(
            stage_payload_and_units(&p, &u, &pd, &ud),
            Err("unexpected_payload_bins")
        );

        // Missing required library.
        let tmp = TempDir::new("stage-missing-lib");
        let (p, u) = populate_valid_sources(tmp.path(), false);
        fs::remove_file(p.join("lib/libLLVM.so.21.1")).unwrap();
        let (pd, ud) = (tmp.path().join("pd"), tmp.path().join("ud"));
        fs::create_dir(&pd).unwrap();
        fs::create_dir(&ud).unwrap();
        assert_eq!(
            stage_payload_and_units(&p, &u, &pd, &ud),
            Err("unexpected_payload_libs")
        );

        // Unexpected extra systemd unit.
        let tmp = TempDir::new("stage-extra-unit");
        let (p, u) = populate_valid_sources(tmp.path(), false);
        fs::write(u.join("extra.service"), "[Unit]\n").unwrap();
        let (pd, ud) = (tmp.path().join("pd"), tmp.path().join("ud"));
        fs::create_dir(&pd).unwrap();
        fs::create_dir(&ud).unwrap();
        assert_eq!(
            stage_payload_and_units(&p, &u, &pd, &ud),
            Err("unexpected_units")
        );

        // Symlinked payload file is refused via O_NOFOLLOW.
        let tmp = TempDir::new("stage-symlink");
        let (p, u) = populate_valid_sources(tmp.path(), false);
        let secret = tmp.path().join("outside");
        fs::write(&secret, b"secret").unwrap();
        fs::remove_file(p.join("SHA256SUMS")).unwrap();
        symlink(&secret, p.join("SHA256SUMS")).unwrap();
        let (pd, ud) = (tmp.path().join("pd"), tmp.path().join("ud"));
        fs::create_dir(&pd).unwrap();
        fs::create_dir(&ud).unwrap();
        assert_eq!(
            stage_payload_and_units(&p, &u, &pd, &ud),
            Err("stage_payload_text_failed")
        );

        // Empty unit file is rejected.
        let tmp = TempDir::new("stage-empty-unit");
        let (p, u) = populate_valid_sources(tmp.path(), false);
        fs::write(u.join(XR_TARGET), b"").unwrap();
        let (pd, ud) = (tmp.path().join("pd"), tmp.path().join("ud"));
        fs::create_dir(&pd).unwrap();
        fs::create_dir(&ud).unwrap();
        assert_eq!(
            stage_payload_and_units(&p, &u, &pd, &ud),
            Err("stage_unit_failed")
        );

        // Oversized text file exceeds MAX_TEXT_BYTES.
        let tmp = TempDir::new("stage-oversize");
        let (p, u) = populate_valid_sources(tmp.path(), false);
        fs::write(p.join("SHA256SUMS"), vec![b'a'; MAX_TEXT_BYTES as usize + 1]).unwrap();
        let (pd, ud) = (tmp.path().join("pd"), tmp.path().join("ud"));
        fs::create_dir(&pd).unwrap();
        fs::create_dir(&ud).unwrap();
        assert_eq!(
            stage_payload_and_units(&p, &u, &pd, &ud),
            Err("stage_payload_text_failed")
        );
    }

    #[test]
    fn mount_contract_enforces_ro_root_noexec_run_and_exec_payload_tmpfs() {
        let valid = concat!(
            "21 1 0:18 / /sys rw,nosuid,nodev,noexec - sysfs sysfs rw\n",
            "22 1 0:19 / /proc rw,nosuid,nodev,noexec - proc proc rw\n",
            "23 1 0:5 / /dev rw,nosuid,noexec - devtmpfs devtmpfs rw,mode=755\n",
            "24 1 0:20 / /run rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=32768k,mode=755\n",
            "25 24 0:21 / /run/frico-native-xr rw,nosuid,nodev - tmpfs tmpfs rw,size=229376k,mode=755\n",
            "26 1 259:0 / /sysroot ro - ext4 /dev/nvme0n1 ro,noload\n",
        );
        assert_eq!(verify_pre_switch_mounts(valid), Ok(()));

        for (before, after) in [
            ("0:18 / /sys rw,nosuid,nodev,noexec", "0:18 / /sys rw,nosuid,nodev"),
            ("0:19 / /proc rw,nosuid,nodev,noexec", "0:19 / /proc rw,nosuid,nodev"),
            ("0:5 / /dev rw,nosuid,noexec", "0:5 / /dev rw,nosuid"),
            ("0:20 / /run rw,nosuid,nodev,noexec", "0:20 / /run rw,nosuid,nodev"),
            ("size=32768k", "size=65536k"),
            (
                "0:21 / /run/frico-native-xr rw,nosuid,nodev",
                "0:21 / /run/frico-native-xr rw,nosuid,nodev,noexec",
            ),
            ("size=229376k", "size=524288k"),
            ("/sysroot ro - ext4 /dev/nvme0n1 ro", "/sysroot rw - ext4 /dev/nvme0n1 rw"),
            ("ext4 /dev/nvme0n1", "ext4 /dev/vda"),
        ] {
            assert_eq!(
                verify_pre_switch_mounts(&valid.replace(before, after)),
                Err("mount_contract"),
                "mutation {before} -> {after} should fail"
            );
        }

        // Duplicate mountpoint is rejected.
        let duplicated = format!(
            "{valid}27 1 0:22 / /run rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=32768k,mode=755\n"
        );
        assert_eq!(verify_pre_switch_mounts(&duplicated), Err("mount_contract"));
    }

    #[test]
    fn purge_tree_reclaims_same_dev_without_following_symlinks_or_crossing_mounts() {
        let tmp = TempDir::new("purge");
        let outside = tmp.path().join("outside-sentinel");
        fs::write(&outside, b"keep-me").unwrap();

        let tree = tmp.path().join("old-root");
        fs::create_dir_all(tree.join("payload/bin")).unwrap();
        fs::write(tree.join("init"), b"old-init").unwrap();
        fs::write(tree.join("payload/bin/leftover"), b"old-bin").unwrap();
        symlink(&outside, tree.join("link-out")).unwrap();

        let dev = fs::symlink_metadata(&tree).unwrap().dev();
        let file = File::open(&tree).unwrap();

        // Different st_dev (simulated mountpoint boundary) must touch nothing.
        purge_tree_on_dev(file.as_raw_fd(), dev.wrapping_add(1), 0).unwrap();
        assert!(tree.join("init").exists());
        assert!(tree.join("payload/bin/leftover").exists());
        assert!(tree.join("link-out").symlink_metadata().is_ok());

        // Matching st_dev removes every entry inside old-root but preserves outside symlink target.
        purge_tree_on_dev(file.as_raw_fd(), dev, 0).unwrap();
        assert!(fs::read_dir(&tree).unwrap().next().is_none());
        assert_eq!(fs::read(&outside).unwrap(), b"keep-me");
    }
}
