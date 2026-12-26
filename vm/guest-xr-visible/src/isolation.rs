// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! PID 1 filesystem/isolation setup, RTNETLINK network checks, and process identity proofs.

use std::{
    ffi::CStr,
    fs::{self, OpenOptions},
    io,
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    },
    path::Path,
    ptr,
};

use crate::wire::read_proc_bounded;
#[cfg(not(feature = "fex-visible"))]
use std::{
    thread,
    time::{Duration, Instant},
};

pub const GUEST_UID: u32 = 12345;
pub const GUEST_GID: u32 = 992;
pub const EXPECTED_KERNEL_RELEASE: &str = "7.2.0-pico4";
pub const LINGERING_COMMS: &[&str] = &[
    "gamescope",
    "Xwayland",
    "gamescopereaper",
    "monado-service",
    "xr-client",
    #[cfg(feature = "fex-visible")]
    "FEX",
    #[cfg(feature = "fex-visible")]
    "FEXServer",
];

// Fixed Linux RTNETLINK UAPI constants (architecture-independent values).
const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_DUMP: u16 = 0x0300;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const MAX_NETLINK_MESSAGES: usize = 512;

fn mount_fs(
    source: &CStr,
    target: &CStr,
    fstype: Option<&CStr>,
    flags: libc::c_ulong,
    data: Option<&CStr>,
) -> io::Result<()> {
    let fstype_ptr = fstype.map_or(ptr::null(), CStr::as_ptr);
    let data_ptr = data.map_or(ptr::null(), |d| d.as_ptr().cast::<libc::c_void>());
    // SAFETY: all non-null pointers reference NUL-terminated CStr values for
    // the duration of the syscall.
    if unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            fstype_ptr,
            flags,
            data_ptr,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn mkdir_mode(path: &CStr, mode: libc::mode_t) -> io::Result<()> {
    // SAFETY: path is NUL-terminated.
    let rc = unsafe { libc::mkdir(path.as_ptr(), mode) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::AlreadyExists {
            return Err(err);
        }
        let path_str = path
            .to_str()
            .map_err(|_| io::Error::other("non-utf8 path"))?;
        if !fs::symlink_metadata(path_str)?.is_dir() {
            return Err(io::Error::other("existing path is not a directory"));
        }
    }
    // SAFETY: path is NUL-terminated; explicit chmod overrides any umask bits.
    if unsafe { libc::chmod(path.as_ptr(), mode) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn lchown_path(path: &CStr, uid: libc::uid_t, gid: libc::gid_t) -> io::Result<()> {
    // SAFETY: path is NUL-terminated; lchown never follows symlinks.
    if unsafe { libc::lchown(path.as_ptr(), uid, gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn chmod_path(path: &CStr, mode: libc::mode_t) -> io::Result<()> {
    // SAFETY: path is NUL-terminated.
    if unsafe { libc::chmod(path.as_ptr(), mode) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn kernel_release() -> io::Result<String> {
    let mut uts = MaybeUninit::<libc::utsname>::uninit();
    // SAFETY: uname populates uts with NUL-terminated fields on return 0.
    if unsafe { libc::uname(uts.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: uname succeeded and uts.release is NUL-terminated.
    let uts = unsafe { uts.assume_init() };
    let release = unsafe { CStr::from_ptr(uts.release.as_ptr()) };
    Ok(release.to_string_lossy().into_owned())
}

pub fn check_swaps_empty(path: &Path) -> bool {
    let Ok(raw) = read_proc_bounded(path, 64 * 1024) else {
        return false;
    };
    let text = String::from_utf8_lossy(&raw);
    text.lines().count() == 1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetlinkParseOutcome {
    Done(bool),
    Continue(bool),
    Error,
}

fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Inspect a raw RTNETLINK recv buffer for either UP links (`RTM_NEWLINK`) or
/// configured IPv4/IPv6 addresses (`RTM_NEWADDR`).
pub fn inspect_netlink_datagram(
    buf: &[u8],
    expected_seq: u32,
    check_addrs: bool,
) -> NetlinkParseOutcome {
    let mut offset = 0usize;
    let mut found = false;
    while offset < buf.len() {
        if buf.len() - offset < 16 {
            return NetlinkParseOutcome::Error;
        }
        let len = u32::from_ne_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]) as usize;
        let msg_type = u16::from_ne_bytes([buf[offset + 4], buf[offset + 5]]);
        let seq = u32::from_ne_bytes([
            buf[offset + 8],
            buf[offset + 9],
            buf[offset + 10],
            buf[offset + 11],
        ]);
        if len < 16 || offset + len > buf.len() {
            return NetlinkParseOutcome::Error;
        }
        let payload = &buf[offset + 16..offset + len];
        if seq == expected_seq {
            match msg_type {
                NLMSG_NOOP => {}
                NLMSG_DONE => return NetlinkParseOutcome::Done(found),
                NLMSG_ERROR => {
                    if payload.len() < 4 {
                        return NetlinkParseOutcome::Error;
                    }
                    let err = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    if err != 0 {
                        return NetlinkParseOutcome::Error;
                    }
                }
                RTM_NEWLINK if !check_addrs => {
                    if payload.len() < 16 {
                        return NetlinkParseOutcome::Error;
                    }
                    let flags =
                        u32::from_ne_bytes([payload[8], payload[9], payload[10], payload[11]]);
                    if (flags & (libc::IFF_UP as u32)) != 0 {
                        found = true;
                    }
                }
                RTM_NEWADDR if check_addrs => {
                    if payload.len() < 8 {
                        return NetlinkParseOutcome::Error;
                    }
                    let family = payload[0];
                    if family == libc::AF_INET as u8 || family == libc::AF_INET6 as u8 {
                        found = true;
                    }
                }
                _ => {}
            }
        }
        let step = nlmsg_align(len);
        if step == 0 {
            return NetlinkParseOutcome::Error;
        }
        offset = offset.saturating_add(step);
    }
    NetlinkParseOutcome::Continue(found)
}

fn netlink_dump_flag(
    sock: &OwnedFd,
    req_type: u16,
    seq: u32,
    check_addrs: bool,
) -> io::Result<bool> {
    // 16-byte nlmsghdr + 16-byte rtgenmsg/ifinfomsg/ifaddrmsg payload (zeroed AF_UNSPEC).
    let mut req = [0u8; 32];
    req[0..4].copy_from_slice(&32u32.to_ne_bytes());
    req[4..6].copy_from_slice(&req_type.to_ne_bytes());
    req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    req[8..12].copy_from_slice(&seq.to_ne_bytes());
    // SAFETY: valid netlink socket and initialized 32-byte request buffer.
    let sent = unsafe {
        libc::send(
            sock.as_raw_fd(),
            req.as_ptr().cast::<libc::c_void>(),
            req.len(),
            0,
        )
    };
    if sent != req.len() as isize {
        return Err(io::Error::last_os_error());
    }

    let mut found = false;
    let mut buf = [0u8; 16 * 1024];
    for _ in 0..MAX_NETLINK_MESSAGES {
        // SAFETY: valid netlink socket and writable buffer.
        let n = unsafe {
            libc::recv(
                sock.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::other("unexpected netlink EOF"));
        }
        match inspect_netlink_datagram(&buf[..n as usize], seq, check_addrs) {
            NetlinkParseOutcome::Done(hit) => return Ok(found || hit),
            NetlinkParseOutcome::Continue(hit) => found |= hit,
            NetlinkParseOutcome::Error => return Err(io::Error::other("netlink error")),
        }
    }
    Err(io::Error::other("netlink message limit"))
}

pub fn check_network_isolation() -> Result<(), &'static str> {
    // SAFETY: creates a private AF_NETLINK route socket with CLOEXEC.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw_fd < 0 {
        return Err("active_guest_link");
    }
    // SAFETY: raw_fd is an owned open descriptor from socket().
    let sock = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let timeout = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    // SAFETY: valid socket and initialized timeval.
    let _ = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const timeout).cast::<libc::c_void>(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: valid socket and initialized sockaddr_nl.
    if unsafe {
        libc::bind(
            sock.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    } != 0
    {
        return Err("active_guest_link");
    }

    match netlink_dump_flag(&sock, RTM_GETLINK, 1, false) {
        Ok(false) => {}
        Ok(true) | Err(_) => return Err("active_guest_link"),
    }
    match netlink_dump_flag(&sock, RTM_GETADDR, 2, true) {
        Ok(false) => Ok(()),
        Ok(true) | Err(_) => Err("configured_guest_ip"),
    }
}

pub fn parse_unprivileged_status(text: &str, uid: u32, gid: u32) -> bool {
    let field = |key: &str| text.lines().find_map(|line| line.strip_prefix(key));
    let four_equal = |key: &str, expected: u32| {
        field(key).is_some_and(|value| {
            let mut parts = value.split_ascii_whitespace();
            (0..4).all(|_| parts.next().and_then(|p| p.parse::<u32>().ok()) == Some(expected))
                && parts.next().is_none()
        })
    };
    let zero_caps = ["CapEff:", "CapPrm:"].iter().all(|key| {
        field(key).and_then(|value| u64::from_str_radix(value.trim(), 16).ok()) == Some(0)
    });
    four_equal("Uid:", uid) && four_equal("Gid:", gid) && zero_caps
}

pub fn verify_unprivileged_self(uid: u32, gid: u32) -> bool {
    // SAFETY: credential getters take no pointers.
    let creds_ok = unsafe {
        libc::getuid() == uid
            && libc::geteuid() == uid
            && libc::getgid() == gid
            && libc::getegid() == gid
    };
    if !creds_ok {
        return false;
    }
    let Ok(raw) = read_proc_bounded(Path::new("/proc/self/status"), 16 * 1024) else {
        return false;
    };
    parse_unprivileged_status(&String::from_utf8_lossy(&raw), uid, gid)
}

pub fn verify_process_identity(pid: u32, uid: u32, gid: u32, expected_exe: &Path) -> bool {
    let proc_dir = Path::new("/proc").join(pid.to_string());
    let exe_ok = fs::metadata(proc_dir.join("exe"))
        .and_then(|actual| {
            fs::metadata(expected_exe)
                .map(|wanted| (actual.dev(), actual.ino()) == (wanted.dev(), wanted.ino()))
        })
        .unwrap_or(false);
    if !exe_ok {
        return false;
    }
    let Ok(raw) = read_proc_bounded(&proc_dir.join("status"), 16 * 1024) else {
        return false;
    };
    parse_unprivileged_status(&String::from_utf8_lossy(&raw), uid, gid)
}

pub fn maps_text_contains_all(maps: &str, required_paths: &[&str]) -> bool {
    required_paths.iter().all(|target| {
        maps.lines().any(|line| {
            line.split_ascii_whitespace()
                .nth(5)
                .is_some_and(|mapped| mapped == *target)
        })
    })
}

pub fn process_maps_contain_all(pid: u32, required_paths: &[&str]) -> bool {
    let path = Path::new("/proc").join(pid.to_string()).join("maps");
    let Ok(raw) = read_proc_bounded(&path, 2 * 1024 * 1024) else {
        return false;
    };
    maps_text_contains_all(&String::from_utf8_lossy(&raw), required_paths)
}

pub fn check_udmabuf_rw() -> bool {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/dev/udmabuf")
        .is_ok()
}

pub fn path_absent(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(err) if err.kind() == io::ErrorKind::NotFound)
}

pub fn has_lingering_guest_process(proc_root: &Path) -> io::Result<bool> {
    let entries = fs::read_dir(proc_root)?;
    for entry in entries.take(4096) {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let comm_path = entry.path().join("comm");
        let Ok(raw) = read_proc_bounded(&comm_path, 64) else {
            continue;
        };
        let comm = String::from_utf8_lossy(&raw);
        let comm = comm.trim_end_matches(['\n', '\r']);
        if LINGERING_COMMS.contains(&comm) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Set up PID 1 mounts, isolation verification, udmabuf permissions, and the
/// read-only `/xr` overlay chroot environment.
pub fn setup_pid1_environment() -> Result<(), &'static str> {
    // SAFETY: sets predictable umask before creating private directories.
    unsafe {
        libc::umask(0o022);
    }
    let nosuid_nodev = libc::MS_NOSUID | libc::MS_NODEV;
    mount_fs(c"devtmpfs", c"/dev", Some(c"devtmpfs"), 0, None).map_err(|_| "guest_mount")?;
    mount_fs(c"proc", c"/proc", Some(c"proc"), 0, None).map_err(|_| "guest_mount")?;
    mount_fs(c"sysfs", c"/sys", Some(c"sysfs"), 0, None).map_err(|_| "guest_mount")?;
    mount_fs(
        c"tmpfs",
        c"/run",
        Some(c"tmpfs"),
        nosuid_nodev,
        Some(c"mode=0755,size=48m"),
    )
    .map_err(|_| "guest_mount")?;
    mount_fs(
        c"tmpfs",
        c"/tmp",
        Some(c"tmpfs"),
        nosuid_nodev,
        Some(c"mode=1777,size=32m"),
    )
    .map_err(|_| "guest_mount")?;
    mkdir_mode(c"/dev/shm", 0o755).map_err(|_| "guest_mount")?;
    mount_fs(
        c"tmpfs",
        c"/dev/shm",
        Some(c"tmpfs"),
        nosuid_nodev,
        Some(c"mode=1777,size=32m"),
    )
    .map_err(|_| "guest_mount")?;

    let udmabuf_char =
        fs::symlink_metadata("/dev/udmabuf").is_ok_and(|meta| meta.file_type().is_char_device());
    if !path_absent(Path::new("/dev/dri")) || !path_absent(Path::new("/dev/kvm")) || !udmabuf_char {
        return Err("unexpected_device");
    }
    if !check_swaps_empty(Path::new("/proc/swaps")) {
        return Err("guest_swap");
    }
    check_network_isolation()?;
    if kernel_release().ok().as_deref() != Some(EXPECTED_KERNEL_RELEASE) {
        return Err("guest_kernel");
    }

    // Grant group 992 (kvm) 0660 access to the guest's own /dev/udmabuf only.
    lchown_path(c"/dev/udmabuf", u32::MAX, GUEST_GID).map_err(|_| "udmabuf_policy")?;
    chmod_path(c"/dev/udmabuf", 0o660).map_err(|_| "udmabuf_policy")?;
    let udmabuf = fs::symlink_metadata("/dev/udmabuf").map_err(|_| "udmabuf_policy")?;
    if !udmabuf.file_type().is_char_device()
        || udmabuf.uid() != 0
        || udmabuf.gid() != GUEST_GID
        || (udmabuf.mode() & 0o7777) != 0o660
    {
        return Err("udmabuf_policy");
    }

    mkdir_mode(c"/run/gfx", 0o700).map_err(|_| "guest_mount")?;
    mkdir_mode(c"/run/gfx/home", 0o700).map_err(|_| "guest_mount")?;
    mkdir_mode(c"/run/gfx/runtime", 0o700).map_err(|_| "guest_mount")?;
    mkdir_mode(c"/tmp/.X11-unix", 0o1777).map_err(|_| "guest_mount")?;
    mkdir_mode(c"/lower", 0o755).map_err(|_| "guest_mount")?;
    mkdir_mode(c"/xr", 0o755).map_err(|_| "guest_mount")?;
    for dir in [c"/run/gfx", c"/run/gfx/home", c"/run/gfx/runtime"] {
        lchown_path(dir, GUEST_UID, GUEST_GID).map_err(|_| "guest_mount")?;
        chmod_path(dir, 0o700).map_err(|_| "guest_mount")?;
    }

    #[cfg(not(feature = "fex-visible"))]
    mount_disk(nosuid_nodev)?;
    #[cfg(feature = "fex-visible")]
    if !path_absent(Path::new("/dev/nvme0n1")) {
        return Err("guest_nvme");
    }
    mount_fs(
        c"tmpfs",
        c"/xr/run",
        Some(c"tmpfs"),
        nosuid_nodev,
        Some(if cfg!(feature = "wine-visible") {
            c"mode=0755,size=768m"
        } else {
            c"mode=0755,size=32m"
        }),
    )
    .map_err(|_| "guest_mount")?;
    mount_fs(
        c"tmpfs",
        c"/xr/dev",
        Some(c"tmpfs"),
        libc::MS_NOSUID,
        Some(c"mode=0755,size=4m"),
    )
    .map_err(|_| "guest_mount")?;
    mkdir_mode(c"/xr/dev/shm", 0o755).map_err(|_| "guest_mount")?;
    mount_fs(
        c"tmpfs",
        c"/xr/dev/shm",
        Some(c"tmpfs"),
        nosuid_nodev,
        Some(c"mode=1777,size=16m"),
    )
    .map_err(|_| "guest_mount")?;
    mount_fs(c"proc", c"/xr/proc", Some(c"proc"), 0, None).map_err(|_| "guest_mount")?;
    mount_fs(c"/sys", c"/xr/sys", None, libc::MS_BIND, None).map_err(|_| "guest_mount")?;
    #[cfg(feature = "wine-visible")]
    // Wine creates its per-user server socket under /tmp. The nested XR
    // root normally has only a read-only-to-the-user X11 mount point.
    chmod_path(c"/xr/tmp", 0o1777).map_err(|_| "guest_mount")?;
    mount_fs(
        c"/tmp/.X11-unix",
        c"/xr/tmp/.X11-unix",
        None,
        libc::MS_BIND,
        None,
    )
    .map_err(|_| "guest_mount")?;

    for (src, dst) in [
        (c"/dev/null", c"/xr/dev/null"),
        (c"/dev/zero", c"/xr/dev/zero"),
        (c"/dev/random", c"/xr/dev/random"),
        (c"/dev/urandom", c"/xr/dev/urandom"),
        (c"/dev/udmabuf", c"/xr/dev/udmabuf"),
    ] {
        let dst_str = dst.to_str().map_err(|_| "guest_mount")?;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dst_str)
            .map_err(|_| "guest_mount")?;
        mount_fs(src, dst, None, libc::MS_BIND, None).map_err(|_| "guest_mount")?;
    }

    #[cfg(feature = "fex-visible")]
    for dir in [
        c"/xr/run/gfx",
        c"/xr/run/gfx/home",
        c"/xr/run/gfx/runtime",
        c"/xr/run/gfx/xdg-cache",
    ] {
        mkdir_mode(dir, 0o700).map_err(|_| "guest_mount")?;
        lchown_path(dir, GUEST_UID, GUEST_GID).map_err(|_| "guest_mount")?;
    }
    mkdir_mode(c"/xr/run/xr", 0o700).map_err(|_| "guest_mount")?;
    lchown_path(c"/xr/run/xr", GUEST_UID, GUEST_GID).map_err(|_| "guest_mount")?;
    chmod_path(c"/xr/run/xr", 0o700).map_err(|_| "guest_mount")?;
    Ok(())
}

#[cfg(not(feature = "fex-visible"))]
fn mount_disk(nosuid_nodev: libc::c_ulong) -> Result<(), &'static str> {
    // Wait up to 10s for the read-only NVMe clean base disk.
    let nvme_deadline = Instant::now() + Duration::from_secs(10);
    while !fs::symlink_metadata("/dev/nvme0n1").is_ok_and(|meta| meta.file_type().is_block_device())
    {
        if Instant::now() >= nvme_deadline {
            return Err("guest_nvme");
        }
        thread::sleep(Duration::from_millis(100));
    }

    mount_fs(
        c"/dev/nvme0n1",
        c"/lower",
        Some(c"ext4"),
        libc::MS_RDONLY | nosuid_nodev,
        Some(c"noload"),
    )
    .map_err(|_| "guest_mount")?;
    mount_fs(
        c"overlay",
        c"/xr",
        Some(c"overlay"),
        libc::MS_RDONLY | nosuid_nodev,
        Some(c"lowerdir=/target:/lower"),
    )
    .map_err(|_| "guest_mount")?;
    Ok(())
}
