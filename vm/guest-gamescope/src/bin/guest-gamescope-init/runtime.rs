// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Core PID 1 initialization, isolation checks, child supervision, and receipt protocol.

use std::{
    collections::HashSet,
    ffi::CString,
    fs::{self, File},
    io::{self, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
    process::Command,
    ptr,
    time::{Duration, Instant},
};

use crate::{
    net::{AddrCheckError, LinkCheckError},
    process::{Process, TERM_GRACE, pause_until},
};

pub const GUEST_HOSTNAME: &str = "frico-headless";
pub const GUEST_USER: &str = "fricogfx";
pub const GUEST_GROUP: &str = "kvm";
pub const GUEST_UID: u32 = 12345;
pub const GUEST_GID: u32 = 992;
pub const UDMABUF_MODE: u32 = 0o660;
pub const X11_SOCKET_MODE: u32 = 0o1777;
pub const PRIVATE_RUNTIME_MODE: u32 = 0o700;

pub const TMPFS_FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV;
pub const PROC_FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;

pub const MAX_TEXT_FILE_BYTES: usize = 64 * 1024;
const MAX_TREE: usize = 1024;

pub const DEFAULT_CHILD_TIMEOUT: Duration = Duration::from_secs(260);
pub const DEFAULT_CHILD_GRACE: Duration = Duration::from_secs(10);
pub const DEFAULT_REAP_GRACE: Duration = TERM_GRACE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodePolicy {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdmabufError {
    Missing,
    SetPermissions,
    BadPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
}

#[derive(Debug, Clone)]
pub struct InitConfig {
    pub root: PathBuf,
    pub child_timeout: Duration,
    pub child_grace: Duration,
    pub reap_grace: Duration,
}

impl InitConfig {
    pub fn live() -> Self {
        Self {
            root: PathBuf::from("/"),
            child_timeout: if cfg!(feature = "wine-desktop") {
                Duration::from_secs(540)
            } else {
                DEFAULT_CHILD_TIMEOUT
            },
            child_grace: DEFAULT_CHILD_GRACE,
            reap_grace: DEFAULT_REAP_GRACE,
        }
    }
}

pub trait InitOps {
    fn mount(
        &mut self,
        source: &str,
        target: &Path,
        fstype: &str,
        flags: libc::c_ulong,
        data: Option<&str>,
    ) -> io::Result<()>;

    fn set_hostname(&mut self, name: &str) -> io::Result<()>;

    fn kernel_release(&mut self) -> io::Result<String>;

    fn inspect_links(&mut self) -> Result<(), LinkCheckError>;

    fn inspect_addresses(&mut self) -> Result<(), AddrCheckError>;

    fn prepare_udmabuf(
        &mut self,
        path: &Path,
        gid: u32,
        mode: u32,
    ) -> Result<NodePolicy, UdmabufError>;

    fn set_dir_mode(&mut self, path: &Path, mode: u32) -> io::Result<()> {
        chmod_dir_nofollow(path, mode)
    }

    fn set_dir_owner_and_mode(
        &mut self,
        path: &Path,
        uid: u32,
        gid: u32,
        mode: u32,
    ) -> io::Result<()>;

    fn run_child(
        &mut self,
        root: &Path,
        identity: &Identity,
        timeout: Duration,
        grace: Duration,
        reap_grace: Duration,
        out: &mut dyn Write,
    ) -> i32;

    fn poweroff(&mut self);
}

fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

pub fn open_dir_nofollow(path: &Path) -> io::Result<File> {
    let raw = c_path(path)?;
    // SAFETY: raw is NUL-terminated. O_DIRECTORY | O_NOFOLLOW refuses symlinks and non-dirs.
    let fd = unsafe {
        libc::open(
            raw.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a freshly opened owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub fn ensure_dir_nofollow(path: &Path, mode: u32) -> io::Result<File> {
    let raw = c_path(path)?;
    // SAFETY: raw is NUL-terminated.
    let rc = unsafe { libc::mkdir(raw.as_ptr(), mode as libc::mode_t) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::AlreadyExists {
            return Err(err);
        }
    }
    open_dir_nofollow(path)
}

pub fn chmod_dir_nofollow(path: &Path, mode: u32) -> io::Result<()> {
    let dir = open_dir_nofollow(path)?;
    // SAFETY: dir holds an open directory fd.
    if unsafe { libc::fchmod(dir.as_raw_fd(), mode as libc::mode_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let st = fstat_file(&dir)?;
    if ((st.st_mode as u32) & 0o7777) != (mode & 0o7777) {
        return Err(io::Error::other("directory mode mismatch"));
    }
    Ok(())
}

pub fn fstat_file(file: &File) -> io::Result<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: file holds an open fd and st is writable.
    if unsafe { libc::fstat(file.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstat succeeded.
    Ok(unsafe { st.assume_init() })
}

pub fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let raw = c_path(path)?;
    // SAFETY: raw is NUL-terminated. O_NOFOLLOW rejects symlinks; O_NONBLOCK avoids FIFO hangs.
    let fd = unsafe {
        libc::open(
            raw.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a freshly opened owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let st = fstat_file(&file)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    Ok(file)
}

pub fn read_regular_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let file = open_regular_nofollow(path)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other("read limit"));
    }
    Ok(bytes)
}

pub fn sanitize_single_line(text: &str) -> String {
    text.chars()
        .take_while(|&c| c != '\n')
        .filter(|&c| c != '\r' && c != '\0')
        .collect()
}

fn ensure_absent_nofollow(path: &Path) -> Result<(), &'static str> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err("unexpected_gpu_or_kvm"),
    }
}

pub fn check_no_swap(path: &Path) -> Result<(), &'static str> {
    let bytes = read_regular_bounded(path, MAX_TEXT_FILE_BYTES).map_err(|_| "guest_swap")?;
    if !bytes.ends_with(b"\n") {
        return Err("guest_swap");
    }
    let header = &bytes[..bytes.len() - 1];
    if header.is_empty() || header.contains(&b'\n') || !header.starts_with(b"Filename") {
        return Err("guest_swap");
    }
    Ok(())
}

pub fn parse_identity(passwd: &[u8], group: &[u8]) -> Result<Identity, &'static str> {
    if passwd.contains(&0) || group.contains(&0) {
        return Err("wrong_identity");
    }
    let passwd_text = std::str::from_utf8(passwd).map_err(|_| "wrong_identity")?;
    let group_text = std::str::from_utf8(group).map_err(|_| "wrong_identity")?;

    let mut matched_user = false;
    for line in passwd_text.lines() {
        let mut fields = line.split(':');
        let (Some(name), Some(_pw), Some(uid), Some(gid), Some(_gecos), Some(_home), Some(_shell)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err("wrong_identity");
        };
        if fields.next().is_some() {
            return Err("wrong_identity");
        }
        if name == GUEST_USER {
            if matched_user
                || uid.parse::<u32>().ok() != Some(GUEST_UID)
                || gid.parse::<u32>().ok() != Some(GUEST_GID)
            {
                return Err("wrong_identity");
            }
            matched_user = true;
        }
    }
    if !matched_user {
        return Err("wrong_identity");
    }

    let mut matched_group = false;
    for line in group_text.lines() {
        let mut fields = line.split(':');
        let (Some(name), Some(_pw), Some(gid), Some(members)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err("wrong_identity");
        };
        if fields.next().is_some() {
            return Err("wrong_identity");
        }
        let parsed_gid = gid.parse::<u32>().map_err(|_| "wrong_identity")?;
        let has_user = members
            .split(',')
            .any(|member| !member.is_empty() && member == GUEST_USER);
        if parsed_gid == 0 && has_user {
            return Err("wrong_identity");
        }
        if name == GUEST_GROUP {
            if matched_group || parsed_gid != GUEST_GID || !has_user {
                return Err("wrong_identity");
            }
            matched_group = true;
        }
    }
    if !matched_group {
        return Err("wrong_identity");
    }

    Ok(Identity {
        uid: GUEST_UID,
        gid: GUEST_GID,
        groups: vec![GUEST_GID],
    })
}

fn verify_private_runtime_tree(root: &Path) -> Result<(), &'static str> {
    let gfx = root.join("run/gfx");
    let mut seen = HashSet::new();
    for entry in fs::read_dir(&gfx).map_err(|_| "private_runtime_permissions")? {
        let entry = entry.map_err(|_| "private_runtime_permissions")?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err("private_runtime_permissions");
        };
        if !matches!(name, "home" | "runtime" | "xdg-cache") || !seen.insert(name.to_owned()) {
            return Err("private_runtime_permissions");
        }
        let mut sub = fs::read_dir(entry.path()).map_err(|_| "private_runtime_permissions")?;
        if sub.next().is_some() {
            return Err("private_runtime_permissions");
        }
    }
    if seen.len() != 3 {
        return Err("private_runtime_permissions");
    }
    Ok(())
}

fn direct_children(pid: u32) -> io::Result<Vec<u32>> {
    let mut found = Vec::new();
    let task_dir = PathBuf::from(format!("/proc/{pid}/task"));
    for (index, task) in fs::read_dir(&task_dir)?.enumerate() {
        if index >= MAX_TREE {
            return Err(io::Error::other("thread limit"));
        }
        let task = task?;
        let values = match read_regular_bounded(&task.path().join("children"), 16 * 1024) {
            Ok(values) => values,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        for id in String::from_utf8_lossy(&values).split_ascii_whitespace() {
            match id.parse::<u32>() {
                Ok(id) if id > 0 && id <= i32::MAX as u32 => found.push(id),
                _ => return Err(io::Error::other("invalid child id")),
            }
            if found.len() > MAX_TREE {
                return Err(io::Error::other("child limit"));
            }
        }
    }
    Ok(found)
}

/// Drain zombies and terminate any orphaned descendants left after `/guest-run` finishes.
/// Returns `Ok(true)` if any live orphan had to be signalled or killed.
pub fn reap_adopted(grace: Duration) -> io::Result<bool> {
    let term = Instant::now() + grace;
    let deadline = term + grace;
    let mut signalled_any = false;
    let mut signalled = HashSet::new();
    loop {
        // SAFETY: no live Process guards or other waiters remain in this process.
        let waited = unsafe { libc::waitpid(-1, ptr::null_mut(), libc::WNOHANG) };
        if waited < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ECHILD) => return Ok(signalled_any),
                Some(libc::EINTR) => continue,
                _ => return Err(err),
            }
        }
        if waited > 0 {
            signalled.remove(&(waited as u32));
            continue;
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        for child in direct_children(std::process::id())? {
            let signal = if now >= term {
                signalled_any = true;
                libc::SIGKILL
            } else if signalled.insert(child) {
                signalled_any = true;
                libc::SIGTERM
            } else {
                continue;
            };
            // SAFETY: direct child PID stays reserved until waitpid reaps it.
            if unsafe { libc::kill(child as i32, signal) } != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ESRCH) {
                    return Err(err);
                }
            }
        }
        pause_until(deadline);
    }
}

/// Supervise `/guest-run` in its own process group, enforce its deadline,
/// and reap any escaped descendants before returning the final exit code.
pub fn supervise_child(
    cmd: &mut Command,
    timeout: Duration,
    grace: Duration,
    reap_grace: Duration,
) -> i32 {
    let mut child = match Process::spawn(cmd) {
        Ok(child) => child,
        Err(_) => return 127,
    };
    let mut code = match child.wait_bounded(timeout, grace) {
        Ok(code) => code,
        Err(_) => {
            let _ = child.terminate(grace);
            130
        }
    };
    drop(child);
    match reap_adopted(reap_grace) {
        Ok(false) => {}
        Ok(true) | Err(_) => {
            if code == 0 {
                code = 1;
            }
        }
    }
    code
}

fn prepare_guest(
    root: &Path,
    ops: &mut impl InitOps,
    out: &mut impl Write,
) -> Result<Identity, &'static str> {
    ops.mount("devtmpfs", &root.join("dev"), "devtmpfs", 0, None)
        .map_err(|_| "devtmpfs")?;
    ensure_dir_nofollow(&root.join("dev/shm"), 0o755).map_err(|_| "guest_shm_directory")?;
    ops.mount(
        "tmpfs",
        &root.join("dev/shm"),
        "tmpfs",
        TMPFS_FLAGS,
        Some("mode=1777,size=32m"),
    )
    .map_err(|_| "guest_posix_shm")?;
    ops.mount("proc", &root.join("proc"), "proc", PROC_FLAGS, None)
        .map_err(|_| "proc")?;
    ops.mount(
        "tmpfs",
        &root.join("run"),
        "tmpfs",
        TMPFS_FLAGS,
        // Wine populates the per-user prefix under /run/gfx/home on first use.
        Some(if cfg!(feature = "wine-desktop") {
            "mode=0755,size=768m"
        } else {
            "mode=0755,size=32m"
        }),
    )
    .map_err(|_| "runtime_tmpfs")?;
    ops.mount(
        "tmpfs",
        &root.join("tmp"),
        "tmpfs",
        TMPFS_FLAGS,
        Some("mode=1777,size=32m"),
    )
    .map_err(|_| "temp_tmpfs")?;
    ops.set_hostname(GUEST_HOSTNAME).map_err(|_| "hostname")?;

    let release = sanitize_single_line(&ops.kernel_release().map_err(|_| "hostname")?);
    if release.is_empty() {
        return Err("hostname");
    }
    writeln!(out, "FRICO_KERNEL={release}").map_err(|_| "hostname")?;
    out.flush().map_err(|_| "hostname")?;

    ensure_absent_nofollow(&root.join("dev/dri"))?;
    ensure_absent_nofollow(&root.join("dev/kvm"))?;
    check_no_swap(&root.join("proc/swaps"))?;
    ops.inspect_links().map_err(|err| match err {
        LinkCheckError::Inspect => "inspect_guest_links",
        LinkCheckError::ActiveLink => "active_guest_link",
    })?;
    ops.inspect_addresses().map_err(|err| match err {
        AddrCheckError::Inspect => "inspect_guest_addresses",
        AddrCheckError::ConfiguredIp => "configured_guest_ip",
    })?;
    writeln!(out, "FRICO_NO_NETWORK_OR_GPU=yes").map_err(|_| "inspect_guest_addresses")?;
    out.flush().map_err(|_| "inspect_guest_addresses")?;

    let policy = ops
        .prepare_udmabuf(&root.join("dev/udmabuf"), GUEST_GID, UDMABUF_MODE)
        .map_err(|err| match err {
            UdmabufError::Missing => "missing_guest_udmabuf",
            UdmabufError::SetPermissions => "stock_udmabuf_permissions",
            UdmabufError::BadPolicy => "incorrect_guest_node_policy",
        })?;
    if policy
        != (NodePolicy {
            uid: 0,
            gid: GUEST_GID,
            mode: UDMABUF_MODE,
        })
    {
        return Err("incorrect_guest_node_policy");
    }
    writeln!(
        out,
        "FRICO_UDMABUF_NODE={}:{}:{:o}",
        policy.uid, policy.gid, policy.mode
    )
    .map_err(|_| "incorrect_guest_node_policy")?;
    out.flush().map_err(|_| "incorrect_guest_node_policy")?;

    for rel in [
        "run/gfx",
        "run/gfx/home",
        "run/gfx/runtime",
        "run/gfx/xdg-cache",
        "tmp/.X11-unix",
    ] {
        ensure_dir_nofollow(&root.join(rel), 0o755).map_err(|_| "runtime_dirs")?;
    }
    ops.set_dir_mode(&root.join("tmp/.X11-unix"), X11_SOCKET_MODE)
        .map_err(|_| "x11_socket_directory")?;
    for rel in [
        "run/gfx",
        "run/gfx/home",
        "run/gfx/runtime",
        "run/gfx/xdg-cache",
    ] {
        ops.set_dir_owner_and_mode(
            &root.join(rel),
            GUEST_UID,
            GUEST_GID,
            PRIVATE_RUNTIME_MODE,
        )
        .map_err(|_| "private_runtime_permissions")?;
    }
    verify_private_runtime_tree(root)?;

    let passwd = read_regular_bounded(&root.join("etc/passwd"), MAX_TEXT_FILE_BYTES)
        .map_err(|_| "wrong_identity")?;
    let group = read_regular_bounded(&root.join("etc/group"), MAX_TEXT_FILE_BYTES)
        .map_err(|_| "wrong_identity")?;
    parse_identity(&passwd, &group)
}

fn emit_shutdown(out: &mut impl Write, code: i32) {
    let _ = writeln!(out, "FRICO_INIT_RESULT={code}");
    let _ = writeln!(out, "FRICO_SHUTDOWN=poweroff");
    let _ = out.flush();
}

pub fn run_init(config: &InitConfig, ops: &mut impl InitOps, out: &mut impl Write) -> i32 {
    let identity = match prepare_guest(&config.root, ops, out) {
        Ok(identity) => identity,
        Err(reason) => {
            let _ = writeln!(out, "FRICO_INIT_ERROR={reason}");
            emit_shutdown(out, 1);
            ops.poweroff();
            return 1;
        }
    };
    let _ = out.flush();
    let code = ops.run_child(
        &config.root,
        &identity,
        config.child_timeout,
        config.child_grace,
        config.reap_grace,
        out,
    );
    emit_shutdown(out, code);
    ops.poweroff();
    code
}
