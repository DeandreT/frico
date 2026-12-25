// SPDX-License-Identifier: MIT
//! Fixed guest mount topology for explicitly selected Btrfs subvolume or ext4 modes.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::{Check, bounded_read};

pub const LOWER: &str = "/work/system";
pub const TARGET: &str = "/work/target";
pub const BOARD_FS: &str = "/work/board-fs";
pub const BOARD: &str = "/work/board";
pub const MERGED: &str = "/work/merged";
const DISK: &str = "/dev/nvme0n1";
const DISK_RO_SYSFS: &str = "/sys/block/nvme0n1/ro";
const BOARD_DISK: &str = "/dev/nvme0n2";
const BOARD_DISK_RO_SYSFS: &str = "/sys/block/nvme0n2/ro";
const RESTRICTED: libc::c_ulong =
    libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
const BLKROSET: libc::Ioctl = 0x125d;
const BLKROGET: libc::Ioctl = 0x125e;
// musl declares the request as a signed int; the Linux UAPI uses these low 32 bits.
const BLKGETSIZE64: libc::Ioctl = 0x8008_1272_u32 as libc::Ioctl;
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
pub struct BoardOptions<'a> {
    pub nonce: &'a str,
    pub subvolid: u64,
    pub metadata_fixture: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode<'a> {
    Btrfs(Options<'a>),
    Ext4(Ext4Options<'a>),
    BtrfsBoard(BoardOptions<'a>),
}

fn parse_fixture_flag(value: &str) -> Option<bool> {
    match value {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

fn parse_subvolid(selector: &str) -> Option<u64> {
    let subvolid = selector.parse::<u64>().ok()?;
    if selector != subvolid.to_string()
        || !(subvolid == 5 || (256..=u64::MAX - 255).contains(&subvolid))
    {
        return None;
    }
    Some(subvolid)
}

impl<'a> Mode<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
        let mut parts = text.split(' ');
        let nonce = parts.next()?;
        if !crate::is_hex(nonce, 32) {
            return None;
        }
        let first = parts.next()?;
        if first == "btrfs-board" {
            let selector = parts.next()?;
            let fixture = parts.next()?;
            if parts.next().is_some() {
                return None;
            }
            let metadata_fixture = parse_fixture_flag(fixture)?;
            let subvolid = parse_subvolid(selector)?;
            return Some(Self::BtrfsBoard(BoardOptions {
                nonce,
                subvolid,
                metadata_fixture,
            }));
        }
        let fixture = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        let metadata_fixture = parse_fixture_flag(fixture)?;
        if first == "ext4" {
            return Some(Self::Ext4(Ext4Options {
                nonce,
                metadata_fixture,
            }));
        }
        let subvolid = parse_subvolid(first)?;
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

fn check_board_mountinfo(text: &str, subvolid: u64, composed: bool) -> Check<()> {
    let expected_id = format!("subvolid={subvolid}");
    let mut seen = [0u32; 4];
    let mut board_fs_dev: Option<&str> = None;
    let mut board_dev: Option<&str> = None;
    for line in text.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            return Err("mount_contract");
        };
        let mut fields = before.split_whitespace();
        let _id = fields.next().ok_or("mount_contract")?;
        let _parent = fields.next().ok_or("mount_contract")?;
        let dev_major_minor = fields.next().ok_or("mount_contract")?;
        let mount_root = fields.next().ok_or("mount_contract")?;
        let point = fields.next().ok_or("mount_contract")?;
        let vfs = fields.next().ok_or("mount_contract")?;
        if point == TARGET {
            return Err("mount_contract");
        }
        let slot = match point {
            LOWER => 0,
            BOARD_FS => 1,
            BOARD => 2,
            MERGED => 3,
            _ => continue,
        };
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
        if slot == 1 {
            if mount_root != "/"
                || kind != "ext4"
                || device != BOARD_DISK
                || !has("ro")
                || !(has("norecovery") || has("noload"))
            {
                return Err("mount_contract");
            }
            board_fs_dev = Some(dev_major_minor);
        }
        if slot == 2 {
            if mount_root != "/overlay"
                || kind != "ext4"
                || device != BOARD_DISK
                || !has("ro")
                || !(has("norecovery") || has("noload"))
            {
                return Err("mount_contract");
            }
            board_dev = Some(dev_major_minor);
        }
        if slot == 3
            && (kind != "overlay"
                || !has("ro")
                || !has("lowerdir=/work/system:/work/board")
                || options
                    .split(',')
                    .any(|part| part.starts_with("upperdir=") || part.starts_with("workdir=")))
        {
            return Err("mount_contract");
        }
        seen[slot] += 1;
    }
    if seen != [1, 1, 1, u32::from(composed)] || board_fs_dev.is_none() || board_fs_dev != board_dev
    {
        return Err("mount_contract");
    }
    Ok(())
}

fn is_numbered_virtual(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn check_sys_block(sys_block: &Path) -> Check<()> {
    let mut saw_system = false;
    let mut saw_board = false;
    for entry in fs::read_dir(sys_block).map_err(|_| "board_disk")? {
        let entry = entry.map_err(|_| "board_disk")?;
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            return Err("board_disk");
        };
        if name == "nvme0n1" || name == "nvme0n2" {
            if name == "nvme0n1" {
                saw_system = true;
            } else {
                saw_board = true;
            }
            let part_prefix = format!("{name}p");
            for child in fs::read_dir(entry.path()).map_err(|_| "board_disk")? {
                let child = child.map_err(|_| "board_disk")?;
                if child
                    .file_name()
                    .to_str()
                    .is_some_and(|sub| sub.starts_with(&part_prefix))
                {
                    return Err("board_disk");
                }
            }
            continue;
        }
        let is_nbd = is_numbered_virtual(name, "nbd");
        if is_nbd || is_numbered_virtual(name, "loop") || is_numbered_virtual(name, "zram") {
            if fs::symlink_metadata(entry.path().join("device")).is_ok() {
                return Err("board_disk");
            }
            if is_nbd {
                // Phoenix registers NBD placeholders at boot, before any connection.
                // Admit only kernel virtual entries without an active NBD client.
                let virtual_path = format!("../devices/virtual/block/{name}");
                if !fs::read_link(entry.path()).is_ok_and(|path| path == Path::new(&virtual_path))
                    || !matches!(
                        fs::symlink_metadata(entry.path().join("pid")),
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound
                    )
                {
                    return Err("board_disk");
                }
            }
            let size_path = entry.path().join("size");
            let mut size_raw = Vec::new();
            File::open(size_path)
                .map_err(|_| "board_disk")?
                .take(32)
                .read_to_end(&mut size_raw)
                .map_err(|_| "board_disk")?;
            if size_raw.trim_ascii_end() != b"0" {
                return Err("board_disk");
            }
            continue;
        }
        if is_numbered_virtual(name, "ram") {
            // Built-in kernel brd virtual ramdisks have no backing device node.
            if fs::symlink_metadata(entry.path().join("device")).is_ok() {
                return Err("board_disk");
            }
            continue;
        }
        return Err("board_disk");
    }
    if !saw_system {
        return Err("disk");
    }
    if !saw_board {
        return Err("board_disk");
    }
    Ok(())
}

fn hash_exact_reader<R: Read>(
    reader: &mut R,
    expected_bytes: u64,
    expected_sha256: &str,
) -> Check<()> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let len = reader.read(&mut buf).map_err(|_| "board_disk")?;
        if len == 0 {
            break;
        }
        total = total.checked_add(len as u64).ok_or("board_disk")?;
        if total > expected_bytes {
            return Err("board_disk");
        }
        hasher.update(&buf[..len]);
    }
    if total != expected_bytes {
        return Err("board_disk");
    }
    let digest = hasher.finalize();
    let hex = b"0123456789abcdef";
    let (pairs, rem) = expected_sha256.as_bytes().as_chunks::<2>();
    if pairs.len() != 32 || !rem.is_empty() {
        return Err("board_disk");
    }
    if !digest
        .iter()
        .zip(pairs)
        .all(|(&b, p)| *p == [hex[usize::from(b >> 4)], hex[usize::from(b & 15)]])
    {
        return Err("board_disk");
    }
    Ok(())
}

fn prepare_board_disk(expected_bytes: u64, expected_sha256: &str) -> Check<()> {
    let mut ready = false;
    for _ in 0..80 {
        if fs::symlink_metadata(BOARD_DISK).is_ok_and(|st| st.file_type().is_block_device()) {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !ready {
        return Err("board_disk");
    }
    check_sys_block(Path::new("/sys/block"))?;
    let sys_ro = bounded_read(DISK_RO_SYSFS, 16).map_err(|_| "guest_block_read_only")?;
    if sys_ro.trim_ascii_end() != b"1" {
        return Err("guest_block_read_only");
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(BOARD_DISK)
        .map_err(|_| "board_disk")?;
    if !file
        .metadata()
        .is_ok_and(|st| st.file_type().is_block_device())
    {
        return Err("board_disk");
    }
    let mut read_only = 1i32;
    // SAFETY: block RO ioctls take a pointer to an initialized int.
    if unsafe { libc::ioctl(file.as_raw_fd(), BLKROSET, &read_only) } != 0 {
        return Err("board_block_read_only");
    }
    read_only = 0;
    if unsafe { libc::ioctl(file.as_raw_fd(), BLKROGET, &mut read_only) } != 0 || read_only != 1 {
        return Err("board_block_read_only");
    }
    let board_ro = bounded_read(BOARD_DISK_RO_SYSFS, 16).map_err(|_| "board_block_read_only")?;
    if board_ro.trim_ascii_end() != b"1" {
        return Err("board_block_read_only");
    }
    let mut disk_bytes: u64 = 0;
    // SAFETY: `BLKGETSIZE64` writes a u64 byte size into `disk_bytes`.
    if unsafe { libc::ioctl(file.as_raw_fd(), BLKGETSIZE64, &mut disk_bytes) } != 0
        || disk_bytes != expected_bytes
    {
        return Err("board_size");
    }
    hash_exact_reader(&mut file, expected_bytes, expected_sha256)
}

#[derive(Default)]
pub struct Mounts {
    mounted: Vec<&'static str>,
}

impl Mounts {
    fn setup_base_dirs(&self, dirs: &[&str]) -> Check<()> {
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
        for path in dirs {
            fs::create_dir(path).map_err(|_| "setup")?;
        }
        block_read_only()
    }

    fn setup_base(&self) -> Check<()> {
        self.setup_base_dirs(&[LOWER, TARGET, MERGED])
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

    pub fn prepare_btrfs_board(
        &mut self,
        subvolid: u64,
        board_image_bytes: u64,
        board_image_sha256: &str,
    ) -> Check<()> {
        self.setup_base_dirs(&[LOWER, BOARD_FS, BOARD, MERGED])?;
        prepare_board_disk(board_image_bytes, board_image_sha256)?;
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
        mount(BOARD_DISK, BOARD_FS, "ext4", RESTRICTED, "noload").map_err(|_| "board_mount")?;
        self.mounted.push(BOARD_FS);
        let overlay_src = format!("{BOARD_FS}/overlay");
        let ov_st = fs::symlink_metadata(&overlay_src).map_err(|_| "board_root")?;
        if !ov_st.is_dir() || (ov_st.mode() & 0o7777, ov_st.uid(), ov_st.gid()) != (0o755, 0, 0) {
            return Err("board_root");
        }
        mount(&overlay_src, BOARD, "", libc::MS_BIND, "").map_err(|_| "board_mount")?;
        self.mounted.push(BOARD);
        mount(
            "",
            BOARD,
            "",
            RESTRICTED | libc::MS_BIND | libc::MS_REMOUNT,
            "",
        )
        .map_err(|_| "board_mount")?;
        Self::verify_board_mounts(subvolid, false)
    }

    pub fn compose(&mut self, subvolid: u64) -> Check<()> {
        self.mount_overlay()?;
        Self::verify_mounts(subvolid, true)
    }

    pub fn compose_ext4(&mut self) -> Check<()> {
        self.mount_overlay()?;
        Self::verify_ext4_mounts(true)
    }

    pub fn compose_btrfs_board(&mut self, subvolid: u64) -> Check<()> {
        mount(
            "overlay",
            MERGED,
            "overlay",
            RESTRICTED,
            "lowerdir=/work/system:/work/board",
        )
        .map_err(|_| "overlay_mount")?;
        self.mounted.push(MERGED);
        Self::verify_board_mounts(subvolid, true)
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

    pub(crate) fn verify_board_mounts(subvolid: u64, composed: bool) -> Check<()> {
        let raw = bounded_read("/proc/self/mountinfo", 64 * 1024).map_err(|_| "mount_contract")?;
        check_board_mountinfo(
            std::str::from_utf8(&raw).map_err(|_| "mount_contract")?,
            subvolid,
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
            check_ext4_mountinfo(
                &mountinfo.replace("ro,norecovery", "ro,noload,errors=remount-ro"),
                true
            ),
            Ok(())
        );
        let lower_only = mountinfo.split("12 1 0:2").next().unwrap();
        assert_eq!(check_ext4_mountinfo(lower_only, false), Ok(()));
        assert_eq!(
            check_ext4_mountinfo(mountinfo, false),
            Err("mount_contract")
        );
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

    #[test]
    fn btrfs_board_mode_selector_is_isolated_from_legacy_modes() {
        let nonce = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            Mode::parse(format!("{nonce} btrfs-board 256 0\n").as_bytes()),
            Some(Mode::BtrfsBoard(BoardOptions {
                nonce,
                subvolid: 256,
                metadata_fixture: false,
            }))
        );
        assert_eq!(
            Mode::parse(format!("{nonce} btrfs-board 5 1\n").as_bytes()),
            Some(Mode::BtrfsBoard(BoardOptions {
                nonce,
                subvolid: 5,
                metadata_fixture: true,
            }))
        );
        // Legacy Btrfs parser never accepts btrfs-board.
        assert!(Options::parse(format!("{nonce} btrfs-board 256 0\n").as_bytes()).is_none());
        for invalid in [
            format!("{nonce} btrfs-board 256\n"),
            format!("{nonce} btrfs-board 256 0 extra\n"),
            format!("{nonce} btrfs-board 0 0\n"),
            format!("{nonce} btrfs-board 6 0\n"),
            format!("{nonce} btrfs-board 05 0\n"),
            format!("{nonce} btrfs-board ext4 0\n"),
            format!("{nonce} btrfs-board 256 2\n"),
            format!("{nonce} BTRFS-BOARD 256 0\n"),
            format!("{nonce} btrfs-board 256 0"),
        ] {
            assert!(Mode::parse(invalid.as_bytes()).is_none(), "{invalid:?}");
        }
    }

    #[test]
    fn btrfs_board_mountinfo_enforces_two_disks_overlay_bind_and_no_target() {
        let mountinfo = concat!(
            "10 1 0:30 /rootfs /work/system ro,nosuid,nodev,noexec - btrfs /dev/nvme0n1 ro,rescue=nologreplay,subvolid=256\n",
            "11 1 259:1 / /work/board-fs ro,nosuid,nodev,noexec - ext4 /dev/nvme0n2 ro,norecovery\n",
            "12 1 259:1 /overlay /work/board ro,nosuid,nodev,noexec - ext4 /dev/nvme0n2 ro,norecovery\n",
            "13 1 0:31 / /work/merged ro,nosuid,nodev,noexec - overlay overlay ro,lowerdir=/work/system:/work/board\n",
        );
        assert_eq!(check_board_mountinfo(mountinfo, 256, true), Ok(()));
        let pre = mountinfo.split("13 1 0:31").next().unwrap();
        assert_eq!(check_board_mountinfo(pre, 256, false), Ok(()));
        assert_eq!(
            check_board_mountinfo(mountinfo, 256, false),
            Err("mount_contract")
        );
        for (old, new) in [
            ("subvolid=256", "subvolid=5"),
            ("rescue=nologreplay,", ""),
            ("ro,norecovery", "ro"),
            ("ro,norecovery", "rw,norecovery"),
            ("/dev/nvme0n2", "/dev/nvme0n1"),
            ("/overlay /work/board", "/ /work/board"),
            ("12 1 259:1 /overlay", "12 1 259:2 /overlay"),
            ("/work/system:/work/board", "/work/board:/work/system"),
            (
                "/work/system:/work/board",
                "/work/system:/work/board,upperdir=/x",
            ),
            ("noexec", "exec"),
        ] {
            assert_eq!(
                check_board_mountinfo(&mountinfo.replace(old, new), 256, true),
                Err("mount_contract"),
                "expected refusal replacing {old:?} with {new:?}"
            );
        }
        // Any legacy /work/target mount in btrfs-board mode is refused.
        let with_target = format!(
            "{mountinfo}14 1 0:1 /target /work/target ro,nosuid,nodev,noexec - rootfs rootfs rw\n"
        );
        assert_eq!(
            check_board_mountinfo(&with_target, 256, true),
            Err("mount_contract")
        );
    }

    #[test]
    fn sys_block_accepts_only_unattached_virtual_nbd() {
        let base = std::env::temp_dir().join(format!("compose-init-nbd-{}", std::process::id()));
        let block = base.join("block");
        let nbd = base.join("devices/virtual/block/nbd3");
        fs::create_dir_all(block.join("nvme0n1")).unwrap();
        fs::create_dir_all(block.join("nvme0n2")).unwrap();
        fs::create_dir_all(&nbd).unwrap();
        let entry = block.join("nbd3");
        std::os::unix::fs::symlink("../devices/virtual/block/nbd3", &entry).unwrap();
        fs::write(nbd.join("size"), b"0\n").unwrap();
        assert_eq!(check_sys_block(&block), Ok(()));

        for attr in ["pid", "device"] {
            fs::write(nbd.join(attr), b"42\n").unwrap();
            assert_eq!(check_sys_block(&block), Err("board_disk"), "{attr}");
            fs::remove_file(nbd.join(attr)).unwrap();
        }
        fs::write(nbd.join("size"), b"8\n").unwrap();
        assert_eq!(check_sys_block(&block), Err("board_disk"));

        fs::remove_file(&entry).unwrap();
        fs::create_dir(&entry).unwrap();
        fs::write(entry.join("size"), b"0\n").unwrap();
        assert_eq!(check_sys_block(&block), Err("board_disk"));
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn sys_block_and_exact_board_hash_reject_unexpected_devices_partitions_and_tamper() {
        let base =
            std::env::temp_dir().join(format!("compose-init-sysblock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("nvme0n1")).unwrap();
        fs::create_dir_all(base.join("nvme0n2")).unwrap();
        fs::create_dir_all(base.join("loop0")).unwrap();
        fs::write(base.join("loop0/size"), b"0\n").unwrap();
        assert_eq!(check_sys_block(&base), Ok(()));

        // Non-zero built-in loop device is refused.
        fs::write(base.join("loop0/size"), b"8\n").unwrap();
        assert_eq!(check_sys_block(&base), Err("board_disk"));
        fs::write(base.join("loop0/size"), b"0\n").unwrap();

        // Partition on board disk is refused.
        fs::create_dir_all(base.join("nvme0n2/nvme0n2p1")).unwrap();
        assert_eq!(check_sys_block(&base), Err("board_disk"));
        fs::remove_dir(base.join("nvme0n2/nvme0n2p1")).unwrap();

        // Unexpected block device (e.g. vda or nvme0n3) is refused.
        fs::create_dir_all(base.join("nvme0n3")).unwrap();
        assert_eq!(check_sys_block(&base), Err("board_disk"));
        fs::remove_dir(base.join("nvme0n3")).unwrap();

        let _ = fs::remove_dir_all(&base);

        // Exact stream-hash reader catches digest mismatch, short read, and trailing bytes.
        let data = vec![0x5au8; 8192];
        let digest = crate::sha256_hex(&data);
        let mut cursor = std::io::Cursor::new(&data);
        assert_eq!(hash_exact_reader(&mut cursor, 8192, &digest), Ok(()));
        let mut short = std::io::Cursor::new(&data[..8191]);
        assert_eq!(
            hash_exact_reader(&mut short, 8192, &digest),
            Err("board_disk")
        );
        let mut extra = vec![0x5au8; 8193];
        let mut extra_cur = std::io::Cursor::new(&extra);
        assert_eq!(
            hash_exact_reader(&mut extra_cur, 8192, &digest),
            Err("board_disk")
        );
        extra.pop();
        extra[0] ^= 1;
        let mut tampered = std::io::Cursor::new(&extra);
        assert_eq!(
            hash_exact_reader(&mut tampered, 8192, &digest),
            Err("board_disk")
        );
    }
}
