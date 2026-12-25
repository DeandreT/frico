// SPDX-License-Identifier: MIT
//! Fixed guest mount topology for explicitly selected Btrfs subvolume or ext4 modes.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::time::Duration;

use crate::{Check, bounded_read};

pub const LOWER: &str = "/work/system";
pub const TARGET: &str = "/work/target";
pub const MERGED: &str = "/work/merged";
const DISK: &str = "/dev/nvme0n1";
const DISK_RO_SYSFS: &str = "/sys/block/nvme0n1/ro";
const RESTRICTED: libc::c_ulong =
    libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
const BLKROSET: libc::Ioctl = 0x125d;
const BLKROGET: libc::Ioctl = 0x125e;
// musl declares the request as a signed int; the Linux UAPI uses these low 32 bits.
const BTRFS_FS_INFO: libc::Ioctl = 0x8400_941f_u32 as libc::Ioctl;
const BTRFS_INO_LOOKUP: libc::Ioctl = 0xd000_9412_u32 as libc::Ioctl;
const BTRFS_GET_SUBVOL_INFO: libc::Ioctl = 0x81f8_943c_u32 as libc::Ioctl;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options<'a> {
    pub nonce: &'a str,
    pub subvolid: u64,
    pub metadata_fixture: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ext4Options<'a> {
    pub nonce: &'a str,
    pub metadata_fixture: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode<'a> {
    Btrfs(Options<'a>),
    Ext4(Ext4Options<'a>),
}

impl<'a> Mode<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
        let (nonce, rest) = text.split_once(' ')?;
        let (selector, fixture) = rest.split_once(' ')?;
        if !crate::is_hex(nonce, 32) {
            return None;
        }
        let metadata_fixture = match fixture {
            "0" => false,
            "1" => true,
            _ => return None,
        };
        if selector == "ext4" {
            return Some(Self::Ext4(Ext4Options {
                nonce,
                metadata_fixture,
            }));
        }
        let subvolid = selector.parse::<u64>().ok()?;
        if selector != subvolid.to_string()
            || !(subvolid == 5 || (256..=u64::MAX - 255).contains(&subvolid))
        {
            return None;
        }
        Some(Self::Btrfs(Options {
            nonce,
            subvolid,
            metadata_fixture,
        }))
    }
}

impl<'a> Options<'a> {
    #[cfg(test)]
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        match Mode::parse(bytes) {
            Some(Mode::Btrfs(options)) => Some(options),
            _ => None,
        }
    }
}

fn mount(source: &str, dest: &str, kind: &str, flags: libc::c_ulong, data: &str) -> Check<()> {
    let c = |value: &str| CString::new(value).map_err(|_| "setup");
    let (source, dest, kind, data) = (c(source)?, c(dest)?, c(kind)?, c(data)?);
    // SAFETY: all pointers name live NUL-terminated strings.
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            dest.as_ptr(),
            kind.as_ptr(),
            flags,
            data.as_ptr().cast(),
        )
    };
    if rc != 0 {
        return Err("mount");
    }
    Ok(())
}

fn block_read_only() -> Check<()> {
    for _ in 0..80 {
        if fs::symlink_metadata(DISK).is_ok_and(|st| st.file_type().is_block_device()) {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(DISK)
                .map_err(|_| "disk")?;
            let mut read_only = 1i32;
            // SAFETY: block RO ioctls take a pointer to an initialized int.
            if unsafe { libc::ioctl(file.as_raw_fd(), BLKROSET, &read_only) } != 0 {
                return Err("guest_block_read_only");
            }
            read_only = 0;
            if unsafe { libc::ioctl(file.as_raw_fd(), BLKROGET, &mut read_only) } != 0
                || read_only != 1
            {
                return Err("guest_block_read_only");
            }
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("disk")
}

fn btrfs_identity(expected_subvolid: u64) -> Check<()> {
    let root = File::open(LOWER).map_err(|_| "btrfs_identity")?;
    let mut fs_info = [0u64; 128];
    // SAFETY: FS_INFO returns 1 KiB; word alignment is sufficient for the UAPI.
    if unsafe { libc::ioctl(root.as_raw_fd(), BTRFS_FS_INFO, fs_info.as_mut_ptr()) } != 0 {
        return Err("btrfs_identity");
    }
    if fs_info[1] != 1 {
        return Err("btrfs_device_count");
    }
    let mut ino_lookup = [0u64; 512];
    ino_lookup[1] = 256; // BTRFS_FIRST_FREE_OBJECTID: lookup the currently mounted tree ID.
    // SAFETY: INO_LOOKUP takes a populated 4 KiB UAPI record and returns the tree ID in word zero.
    if unsafe { libc::ioctl(root.as_raw_fd(), BTRFS_INO_LOOKUP, ino_lookup.as_mut_ptr()) } != 0
        || ino_lookup[0] != expected_subvolid
    {
        return Err("btrfs_subvolume");
    }
    if expected_subvolid != 5 {
        let mut info = [0u64; 63];
        // SAFETY: GET_SUBVOL_INFO returns a 504-byte UAPI record; the buffer is zeroed and aligned.
        if unsafe { libc::ioctl(root.as_raw_fd(), BTRFS_GET_SUBVOL_INFO, info.as_mut_ptr()) } != 0
            || info[0] != expected_subvolid
            // parent_id and dirid follow the 256-byte subvolume name in this UAPI.
            || (info[33], info[34]) != (5, 256)
        {
            return Err("btrfs_subvolume");
        }
    }
    Ok(())
}

fn check_mountinfo(text: &str, subvolid: u64, composed: bool) -> Check<()> {
    let expected_id = format!("subvolid={subvolid}");
    let mut seen = [0u32; 3];
    for line in text.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            return Err("mount_contract");
        };
        let Some(point) = before.split_whitespace().nth(4) else {
            return Err("mount_contract");
        };
        let slot = match point {
            LOWER => 0,
            TARGET => 1,
            MERGED => 2,
            _ => continue,
        };
        let vfs = before.split_whitespace().nth(5).ok_or("mount_contract")?;
        if !["ro", "nosuid", "nodev", "noexec"]
            .iter()
            .all(|flag| vfs.split(',').any(|part| part == *flag))
        {
            return Err("mount_contract");
        }
        let mut superblock = after.split_whitespace();
        let kind = superblock.next().ok_or("mount_contract")?;
        let device = superblock.next().ok_or("mount_contract")?;
        let options = superblock.next().ok_or("mount_contract")?;
        let has = |option: &str| options.split(',').any(|part| part == option);
        if slot == 0
            && (kind != "btrfs"
                || device != DISK
                || !has("ro")
                || !has(&expected_id)
                || !(has("nologreplay") || has("rescue=nologreplay"))
                || has("degraded")
                || options
                    .split(',')
                    .any(|part| part.starts_with("rescue=") && part != "rescue=nologreplay"))
        {
            return Err("mount_contract");
        }
        if slot == 1 && before.split_whitespace().nth(3) != Some("/target") {
            return Err("mount_contract");
        }
        if slot == 2
            && (kind != "overlay"
                || !has("ro")
                || !has("lowerdir=/work/system:/work/target")
                || options
                    .split(',')
                    .any(|part| part.starts_with("upperdir=") || part.starts_with("workdir=")))
        {
            return Err("mount_contract");
        }
        seen[slot] += 1;
    }
    if seen != [1, 1, u32::from(composed)] {
        return Err("mount_contract");
    }
    Ok(())
}

fn check_ext4_mountinfo(text: &str, composed: bool) -> Check<()> {
    let mut seen = [0u32; 3];
    for line in text.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            return Err("mount_contract");
        };
        let Some(point) = before.split_whitespace().nth(4) else {
            return Err("mount_contract");
        };
        let slot = match point {
            LOWER => 0,
            TARGET => 1,
            MERGED => 2,
            _ => continue,
        };
        let vfs = before.split_whitespace().nth(5).ok_or("mount_contract")?;
        if !["ro", "nosuid", "nodev", "noexec"]
            .iter()
            .all(|flag| vfs.split(',').any(|part| part == *flag))
        {
            return Err("mount_contract");
        }
        let mut superblock = after.split_whitespace();
        let kind = superblock.next().ok_or("mount_contract")?;
        let device = superblock.next().ok_or("mount_contract")?;
        let options = superblock.next().ok_or("mount_contract")?;
        let has = |option: &str| options.split(',').any(|part| part == option);
        if slot == 0
            && (before.split_whitespace().nth(3) != Some("/")
                || kind != "ext4"
                || device != DISK
                || !has("ro")
                || !(has("norecovery") || has("noload")))
        {
            return Err("mount_contract");
        }
        if slot == 1 && before.split_whitespace().nth(3) != Some("/target") {
            return Err("mount_contract");
        }
        if slot == 2
            && (kind != "overlay"
                || !has("ro")
                || !has("lowerdir=/work/system:/work/target")
                || options
                    .split(',')
                    .any(|part| part.starts_with("upperdir=") || part.starts_with("workdir=")))
        {
            return Err("mount_contract");
        }
        seen[slot] += 1;
    }
    if seen != [1, 1, u32::from(composed)] {
        return Err("mount_contract");
    }
    Ok(())
}

#[derive(Default)]
pub struct Mounts {
    mounted: Vec<&'static str>,
}

impl Mounts {
    fn setup_base(&self) -> Check<()> {
        for (kind, path) in [("devtmpfs", "/dev"), ("proc", "/proc"), ("sysfs", "/sys")] {
            mount(kind, path, kind, libc::MS_NOSUID | libc::MS_NOEXEC, "").map_err(|_| "setup")?;
        }
        mount(
            "tmpfs",
            "/work",
            "tmpfs",
            RESTRICTED & !libc::MS_RDONLY,
            "size=4m",
        )
        .map_err(|_| "setup")?;
        for path in [LOWER, TARGET, MERGED] {
            fs::create_dir(path).map_err(|_| "setup")?;
        }
        block_read_only()
    }

    fn bind_target(&mut self) -> Check<()> {
        mount("/target", TARGET, "", libc::MS_BIND, "").map_err(|_| "setup")?;
        self.mounted.push(TARGET);
        mount(
            "",
            TARGET,
            "",
            RESTRICTED | libc::MS_BIND | libc::MS_REMOUNT,
            "",
        )
        .map_err(|_| "setup")?;
        Ok(())
    }

    fn mount_overlay(&mut self) -> Check<()> {
        mount(
            "overlay",
            MERGED,
            "overlay",
            RESTRICTED,
            "lowerdir=/work/system:/work/target",
        )
        .map_err(|_| "overlay_mount")?;
        self.mounted.push(MERGED);
        Ok(())
    }

    pub fn prepare(&mut self, subvolid: u64) -> Check<()> {
        self.setup_base()?;
        mount(
            DISK,
            LOWER,
            "btrfs",
            RESTRICTED,
            &format!("rescue=nologreplay,subvolid={subvolid}"),
        )
        .map_err(|_| "lower_mount")?;
        self.mounted.push(LOWER);
        btrfs_identity(subvolid)?;
        self.bind_target()
    }

    pub fn prepare_ext4(&mut self) -> Check<()> {
        self.setup_base()?;
        let ro_sysfs = bounded_read(DISK_RO_SYSFS, 16).map_err(|_| "guest_block_read_only")?;
        if ro_sysfs.trim_ascii_end() != b"1" {
            return Err("guest_block_read_only");
        }
        mount(DISK, LOWER, "ext4", RESTRICTED, "noload").map_err(|_| "lower_mount")?;
        self.mounted.push(LOWER);
        self.bind_target()?;
        Self::verify_ext4_mounts(false)
    }

    pub fn compose(&mut self, subvolid: u64) -> Check<()> {
        self.mount_overlay()?;
        Self::verify_mounts(subvolid, true)
    }

    pub fn compose_ext4(&mut self) -> Check<()> {
        self.mount_overlay()?;
        Self::verify_ext4_mounts(true)
    }

    pub(crate) fn verify_mounts(subvolid: u64, composed: bool) -> Check<()> {
        let raw = bounded_read("/proc/self/mountinfo", 64 * 1024).map_err(|_| "mount_contract")?;
        check_mountinfo(
            std::str::from_utf8(&raw).map_err(|_| "mount_contract")?,
            subvolid,
            composed,
        )
    }

    pub(crate) fn verify_ext4_mounts(composed: bool) -> Check<()> {
        let raw = bounded_read("/proc/self/mountinfo", 64 * 1024).map_err(|_| "mount_contract")?;
        check_ext4_mountinfo(
            std::str::from_utf8(&raw).map_err(|_| "mount_contract")?,
            composed,
        )
    }

    pub fn close(&mut self) -> Check<()> {
        let mut result = Ok(());
        while let Some(path) = self.mounted.pop() {
            let path = CString::new(path).map_err(|_| "unmount")?;
            // SAFETY: the pointer names a live NUL-terminated mount path; no lazy detach.
            if unsafe { libc::umount(path.as_ptr()) } != 0 {
                result = Err("unmount");
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_requires_a_canonical_explicit_numeric_id() {
        let nonce = "0123456789abcdef0123456789abcdef";
        for valid in ["5", "256", "18446744073709551360"] {
            assert!(Options::parse(format!("{nonce} {valid} 1\n").as_bytes()).is_some());
        }
        for invalid in [
            "",
            "0",
            "6",
            "05",
            "+5",
            "nested/child",
            "18446744073709551361",
        ] {
            assert!(Options::parse(format!("{nonce} {invalid} 1\n").as_bytes()).is_none());
        }
        assert!(Options::parse(format!("{nonce} 5\n").as_bytes()).is_none());
    }

    #[test]
    fn mount_records_require_exact_subvolume_and_read_only_system_first_lowerdirs() {
        let mountinfo = concat!(
            "10 1 0:1 / /work/system ro,nosuid,nodev,noexec - btrfs /dev/nvme0n1 ro,rescue=nologreplay,subvolid=5\n",
            "11 1 0:2 /target /work/target ro,nosuid,nodev,noexec - rootfs rootfs rw\n",
            "12 1 0:3 / /work/merged ro,nosuid,nodev,noexec - overlay overlay ro,lowerdir=/work/system:/work/target\n",
        );
        assert_eq!(check_mountinfo(mountinfo, 5, true), Ok(()));
        let lower_only = mountinfo.split("12 1 0:3").next().unwrap();
        assert_eq!(check_mountinfo(lower_only, 5, false), Ok(()));
        assert_eq!(check_mountinfo(mountinfo, 5, false), Err("mount_contract"));
        assert_eq!(
            check_mountinfo(&lower_only.replace("noexec", "exec"), 5, false),
            Err("mount_contract")
        );
        for (value, replacement) in [
            ("rescue=nologreplay,", ""),
            ("rescue=nologreplay,", "rescue=nologreplay:ignorebadroots,"),
            ("subvolid=5", "subvolid=6"),
            ("subvolid=5", "degraded,subvolid=5"),
            ("noexec", "exec"),
            ("ro,nosuid", "rw,nosuid"),
            ("ro,lowerdir", "rw,lowerdir"),
            ("/target /work/target", "/other /work/target"),
            ("/work/system:/work/target", "/work/target:/work/system"),
            (
                "/work/system:/work/target",
                "/work/system:/work/target,upperdir=/other",
            ),
        ] {
            assert_eq!(
                check_mountinfo(&mountinfo.replace(value, replacement), 5, true),
                Err("mount_contract")
            );
        }
    }

    #[test]
    fn ext4_mode_selector_is_explicit_and_distinct_from_btrfs() {
        let nonce = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            Mode::parse(format!("{nonce} ext4 0\n").as_bytes()),
            Some(Mode::Ext4(Ext4Options {
                nonce,
                metadata_fixture: false,
            }))
        );
        assert_eq!(
            Mode::parse(format!("{nonce} ext4 1\n").as_bytes()),
            Some(Mode::Ext4(Ext4Options {
                nonce,
                metadata_fixture: true,
            }))
        );
        assert_eq!(
            Mode::parse(format!("{nonce} 5 1\n").as_bytes()),
            Some(Mode::Btrfs(Options {
                nonce,
                subvolid: 5,
                metadata_fixture: true,
            }))
        );
        // Btrfs parser never accepts the ext4 mode token.
        assert!(Options::parse(format!("{nonce} ext4 0\n").as_bytes()).is_none());
        // Legacy two-token shell options and malformed selectors are refused.
        for invalid in [
            format!("{nonce} 0\n"),
            format!("{nonce} 1\n"),
            format!("{nonce} EXT4 0\n"),
            format!("{nonce} btrfs 0\n"),
            format!("{nonce} ext4 2\n"),
            format!("{nonce} ext4 0"),
            format!("{nonce} ext4 0 extra\n"),
            format!("{} ext4 0\n", nonce.to_ascii_uppercase()),
            format!("ext4 {nonce} 0\n"),
        ] {
            assert!(Mode::parse(invalid.as_bytes()).is_none(), "{invalid:?}");
        }
    }

    #[test]
    fn ext4_mount_records_require_read_only_noload_and_system_first_overlay() {
        let mountinfo = concat!(
            "10 1 259:0 / /work/system ro,nosuid,nodev,noexec - ext4 /dev/nvme0n1 ro,norecovery\n",
            "11 1 0:1 /target /work/target ro,nosuid,nodev,noexec - rootfs rootfs rw\n",
            "12 1 0:2 / /work/merged ro,nosuid,nodev,noexec - overlay overlay ro,lowerdir=/work/system:/work/target\n",
        );
        assert_eq!(check_ext4_mountinfo(mountinfo, true), Ok(()));
        assert_eq!(
            check_ext4_mountinfo(&mountinfo.replace("ro,norecovery", "ro,noload,errors=remount-ro"), true),
            Ok(())
        );
        let lower_only = mountinfo.split("12 1 0:2").next().unwrap();
        assert_eq!(check_ext4_mountinfo(lower_only, false), Ok(()));
        assert_eq!(check_ext4_mountinfo(mountinfo, false), Err("mount_contract"));
        assert_eq!(
            check_ext4_mountinfo(&lower_only.replace("noexec", "exec"), false),
            Err("mount_contract")
        );
        for (value, replacement) in [
            ("ro,norecovery", "ro"),
            ("ro,norecovery", "rw,norecovery"),
            ("- ext4 ", "- btrfs "),
            ("/dev/nvme0n1", "/dev/vda"),
            ("259:0 / /work/system", "259:0 /sub /work/system"),
            ("noexec", "exec"),
            ("nosuid", "suid"),
            ("nodev", "dev"),
            ("ro,nosuid", "rw,nosuid"),
            ("ro,lowerdir", "rw,lowerdir"),
            ("/target /work/target", "/other /work/target"),
            ("/work/system:/work/target", "/work/target:/work/system"),
            (
                "/work/system:/work/target",
                "/work/system:/work/target,upperdir=/other",
            ),
            (
                "/work/system:/work/target",
                "/work/system:/work/target,workdir=/other",
            ),
        ] {
            assert_eq!(
                check_ext4_mountinfo(&mountinfo.replace(value, replacement), true),
                Err("mount_contract"),
                "expected refusal when replacing {value:?} with {replacement:?}"
            );
        }
        // Duplicate mount entry on /work/system must be refused.
        let dup = format!(
            "9 1 259:0 / /work/system ro,nosuid,nodev,noexec - ext4 /dev/nvme0n1 ro,norecovery\n{mountinfo}"
        );
        assert_eq!(check_ext4_mountinfo(&dup, true), Err("mount_contract"));
    }
}
