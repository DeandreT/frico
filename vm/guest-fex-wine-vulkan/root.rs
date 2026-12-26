// SPDX-License-Identifier: MIT
//! Only the dedicated initramfs PID 1 may transition its pinned root.
use super::check;
use std::{
    fs::{self, File},
    io,
    os::unix::fs::{MetadataExt, PermissionsExt},
};

fn initial(m: &fs::Metadata, owner: (u32, u32)) -> io::Result<u32> {
    check(m.is_dir(), "root type")?;
    check((m.uid(), m.gid()) == owner, "root owner")?;
    let mode = m.mode() & 0o7777;
    check(matches!(mode, 0o1777 | 0o755 | 0o1755), "root initial mode")?;
    Ok(mode)
}

fn protect(
    dir: &File,
    owner: (u32, u32),
    before: &fs::Metadata,
    change: impl FnOnce(&File, fs::Permissions) -> io::Result<()>,
) -> io::Result<()> {
    let mode = initial(before, owner)?;
    let verify = |expected| {
        let m = dir.metadata()?;
        check(
            (m.dev(), m.ino()) == (before.dev(), before.ino()),
            "root identity",
        )?;
        check(initial(&m, owner)? == expected, "root postcondition")
    };
    verify(mode)?;
    if mode == 0o1777 {
        change(dir, fs::Permissions::from_mode(mode & !0o022))
            .map_err(|_| io::Error::other("root fchmod"))?;
    }
    verify(mode & !0o022)
}

fn environment(
    cmd: &[u8],
    dt: &[u8],
    fdinfo: &str,
    mounts: &str,
    dev: u64,
    magic: u64,
) -> io::Result<()> {
    check(
        magic == 0x01021994 && dev != 0 && dev & !0xfffff0ff == 0,
        "root anonymous tmpfs",
    )?;
    check(
        cmd == b"console=ttyAMA0 rdinit=/init loglevel=4 panic=1\n",
        "root cmdline",
    )?;
    check(dt == b"linux,dummy-virt\0", "root virt")?;
    check(
        fdinfo
            .lines()
            .any(|l| l.split_whitespace().eq(["mnt_id:", "2"])),
        "root mount id",
    )?;
    let minor = (dev & 255) | ((dev >> 12) & 0xfff00);
    let prefix = format!("2 1 0:{minor} / / rw");
    check(
        mounts
            .lines()
            .any(|l| l.starts_with(&prefix) && l.contains(" - rootfs rootfs rw")),
        "root mount",
    )
}

#[cfg(all(target_arch = "aarch64", not(test)))]
pub(super) fn establish() -> io::Result<()> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    unsafe extern "C" {
        fn getuid() -> u32;
        fn geteuid() -> u32;
        fn getgid() -> u32;
        fn getegid() -> u32;
        fn fstatfs(fd: i32, buf: *mut [u64; 32]) -> i32;
    }
    check(
        std::process::id() == 1 && std::env::args_os().eq([std::ffi::OsString::from("/init")]),
        "root pid1",
    )?;
    // SAFETY: no-argument Linux identity queries.
    check(
        unsafe { [getuid(), geteuid(), getgid(), getegid()] } == [0; 4],
        "root credentials",
    )?;
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(0x4000 | 0x8000)
        .open("/")?;
    let before = dir.metadata()?;
    initial(&before, (0, 0))?;
    let fd = dir.as_raw_fd();
    let mut buf = [0u64; 32];
    // SAFETY: AArch64 Linux statfs is 120 bytes, aligned to 8, f_type first.
    check(
        unsafe { fstatfs(fd, &mut buf) } == 0
            && buf[0] == 0x01021994
            && before.dev() != 0
            && before.dev() & !0xfffff0ff == 0,
        "root anonymous tmpfs",
    )?;
    for path in ["/proc", "/sys", "/dev"] {
        let m = fs::symlink_metadata(path)?;
        check(
            m.dev() == before.dev() && initial(&m, (0, 0))? == 0o755,
            "root mountpoint",
        )?;
    }
    super::mounts([(c"/proc", c"proc"), (c"/sys", c"sysfs")])?;
    environment(
        &fs::read("/proc/cmdline")?,
        &fs::read("/sys/firmware/devicetree/base/compatible")?,
        &fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))?,
        &fs::read_to_string("/proc/self/mountinfo")?,
        before.dev(),
        buf[0],
    )?;
    let init = fs::symlink_metadata("/init")?;
    let live = fs::metadata("/proc/1/exe")?;
    check(
        init.is_file()
            && init.nlink() == 1
            && init.mode() & 0o7777 == 0o755
            && (init.uid(), init.gid()) == (0, 0)
            && init.dev() == before.dev()
            && (live.dev(), live.ino()) == (init.dev(), init.ino()),
        "root init",
    )?;
    protect(&dir, (0, 0), &before, File::set_permissions)?;
    let after = fs::symlink_metadata("/")?;
    check(
        (after.dev(), after.ino()) == (before.dev(), before.ino())
            && initial(&after, (0, 0))? == (before.mode() & 0o7755),
        "root path postcondition",
    )
}

#[test]
fn synthetic_boot() {
    let cmd = b"console=ttyAMA0 rdinit=/init loglevel=4 panic=1\n";
    let dt = b"linux,dummy-virt\0";
    let fd = "mnt_id:\t2\n";
    let mount = "2 1 0:7 / / rw,relatime - rootfs rootfs rw";
    let magic = 0x01021994;
    environment(cmd, dt, fd, mount, 7, magic).unwrap();
    for i in 0..6 {
        assert!(
            environment(
                if i == 0 { b"" } else { cmd },
                if i == 1 { b"" } else { dt },
                if i == 2 { "" } else { fd },
                if i == 3 { "" } else { mount },
                if i == 4 { 0x107 } else { 7 },
                if i == 5 { 0x858458f6 } else { magic }
            )
            .is_err()
        );
    }
}

#[cfg(any(not(target_arch = "aarch64"), test))]
pub(super) fn establish() -> io::Result<()> {
    Err(io::Error::other("guest only"))
}

#[test]
fn synthetic_root() {
    assert!(establish().is_err());
    let p = std::env::temp_dir().join(format!("owned-root-{}", std::process::id()));
    fs::create_dir(&p).unwrap();
    let f = File::open(&p).unwrap();
    let meta = || f.metadata().unwrap();
    let owner = (meta().uid(), meta().gid());
    let mode = |m| f.set_permissions(fs::Permissions::from_mode(m)).unwrap();
    for m in [0o755, 0o1755, 0o777, 0o775, 0o700, 0o3777, 0o1775] {
        mode(m);
        assert_eq!(
            protect(&f, owner, &meta(), |_, _| panic!()).is_ok(),
            matches!(m, 0o755 | 0o1755)
        );
        assert_eq!(meta().mode() & 0o7777, m);
    }
    mode(0o1777);
    for bad in [(owner.0 + 1, owner.1), (owner.0, owner.1 + 1)] {
        assert!(protect(&f, bad, &meta(), |_, _| panic!()).is_err());
    }
    assert!(
        protect(&f, owner, &meta(), |_, _| Err(
            io::ErrorKind::PermissionDenied.into()
        ))
        .is_err()
    );
    assert!(protect(&f, owner, &meta(), |_, _| Ok(())).is_err());
    assert_eq!(meta().mode() & 0o7777, 0o1777);
    protect(&f, owner, &meta(), File::set_permissions).unwrap();
    assert_eq!(meta().mode() & 0o7777, 0o1755);
    fs::remove_dir(p).unwrap();
}
