// SPDX-License-Identifier: MIT

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use crate::pins::{LENGTH, Pins, SUBVOL};
use crate::{
    BOOT_DIR, CMDLINE, Check, bounded_read, bounded_read_path, digest_reader, only_directories,
    open_regular,
};

pub const LOWER: &str = "/work/system";
pub const TARGET: &str = "/work/target";
pub const INSPECT: &str = "/work/merged";
pub const ROOT: &str = "/sysroot";
const DIRECT_DISK: &str = "/dev/nvme0n1";
const SESSION_DISK: &str = "/dev/nvme0n1p2";
const DISK: &str = if crate::session_disk::ENABLED {
    SESSION_DISK
} else {
    DIRECT_DISK
};
const LOWERDIR: &str = "lowerdir=/work/system:/work/target";
const RUNTIME: &str = "/work/runtime";
const RAM: &str = "/work/ram";
const TMP_FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV;
const RESTRICTED: libc::c_ulong = TMP_FLAGS | libc::MS_RDONLY | libc::MS_NOEXEC;
const BLKROSET: libc::Ioctl = 0x125d;
const BLKROGET: libc::Ioctl = 0x125e;
const BLKGETSIZE64: libc::Ioctl = 0x8008_1272_u32 as libc::Ioctl;
const BTRFS_FS_INFO: libc::Ioctl = 0x8400_941f_u32 as libc::Ioctl;
const BTRFS_INO_LOOKUP: libc::Ioctl = 0xd000_9412_u32 as libc::Ioctl;
// Verified against pinned overpressure/linux@dc26a086d9744a3fbc6f0adedd0927ea4422a67f:
// net/sched/sch_teql.c (teql_init, teql_master_setup) registers only virtual "teql0"
// with no parent device, dev->type = ARPHRD_VOID (65535), dev->flags = IFF_NOARP (0x80),
// and addr_len = 0; net/core/net-sysfs.c emits operstate "down\n" and carrier -EINVAL
// whenever !netif_running(netdev).
const ARPHRD_VOID_SYSFS: &[u8] = b"65535\n";
const IFF_UP: u32 = 1 << 0;
const IFF_BROADCAST: u32 = 1 << 1;
const IFF_LOOPBACK: u32 = 1 << 3;
const IFF_POINTOPOINT: u32 = 1 << 4;
const IFF_RUNNING: u32 = 1 << 6;
const IFF_NOARP: u32 = 1 << 7;
const IFF_PROMISC: u32 = 1 << 8;
const IFF_ALLMULTI: u32 = 1 << 9;
const IFF_MASTER: u32 = 1 << 10;
const IFF_SLAVE: u32 = 1 << 11;
const IFF_MULTICAST: u32 = 1 << 12;
const IFF_LOWER_UP: u32 = 1 << 16;
const IFF_DORMANT: u32 = 1 << 17;
const TEQL_FORBIDDEN_FLAGS: u32 = IFF_UP
    | IFF_BROADCAST
    | IFF_LOOPBACK
    | IFF_POINTOPOINT
    | IFF_RUNNING
    | IFF_PROMISC
    | IFF_ALLMULTI
    | IFF_MASTER
    | IFF_SLAVE
    | IFF_MULTICAST
    | IFF_LOWER_UP
    | IFF_DORMANT;

fn mount(source: &str, path: &str, kind: &str, flags: libc::c_ulong, data: &str) -> Check {
    let c = |arg| CString::new(arg).map_err(|_| "mount");
    let (source, path, kind, data) = (c(source)?, c(path)?, c(kind)?, c(data)?);
    // SAFETY: all pointers are to live C strings.
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            path.as_ptr(),
            kind.as_ptr(),
            flags,
            data.as_ptr().cast(),
        )
    };
    (rc == 0).then_some(()).ok_or("mount")
}

fn create(path: &str) -> Check {
    fs::create_dir(path).map_err(|_| "mountpoint")
}

pub fn guest() -> Check {
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the structure is read only after a successful statfs.
    if unsafe { libc::statfs(c"/".as_ptr(), info.as_mut_ptr()) } != 0 {
        return Err("not_initramfs");
    }
    let root_magic = unsafe { info.assume_init() }.f_type as u64;
    if ![0x8584_58f6, libc::TMPFS_MAGIC as u64].contains(&root_magic) {
        return Err("not_initramfs");
    }
    mount("", "/", "", libc::MS_REC | libc::MS_PRIVATE, "")?;
    mount("sysfs", "/sys", "sysfs", TMP_FLAGS | libc::MS_NOEXEC, "")?;
    let compatible = bounded_read("/sys/firmware/devicetree/base/compatible", 256)
        .map_err(|_| "not_qemu_virt")?;
    if !compatible
        .split(|byte| *byte == 0)
        .any(|id| id == b"linux,dummy-virt")
    {
        return Err("not_qemu_virt");
    }
    Ok(())
}

fn parse_sysfs_hex_flags(bytes: &[u8]) -> Option<u32> {
    let hex = std::str::from_utf8(bytes)
        .ok()?
        .strip_suffix('\n')?
        .strip_prefix("0x")?;
    if !(1..=8).contains(&hex.len()) || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    u32::from_str_radix(hex, 16).ok()
}

fn verify_no_device_backing(dev_dir: &Path) -> Check {
    match fs::symlink_metadata(dev_dir.join("device")) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) | Err(_) => Err("guest_network"),
    }
}

fn verify_inactive_carrier(dev_dir: &Path) -> Check {
    let file = open_regular(dev_dir.join("carrier")).map_err(|_| "guest_network")?;
    let mut data = Vec::new();
    match file.take(17).read_to_end(&mut data) {
        // net/core/net-sysfs.c carrier_show returns -EINVAL while !netif_running(netdev).
        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => Ok(()),
        Ok(_) if data == b"0\n" => Ok(()),
        Ok(_) | Err(_) => Err("guest_network"),
    }
}

fn verify_inert_teql0(sys: &Path) -> Check {
    let link = sys.join("class/net/teql0");
    if !fs::symlink_metadata(&link).is_ok_and(|meta| meta.file_type().is_symlink())
        || fs::read_link(&link).ok().as_deref()
            != Some(Path::new("../../devices/virtual/net/teql0"))
        || !only_directories(sys, "devices/virtual/net/teql0")
    {
        return Err("guest_network");
    }
    let expected = fs::canonicalize(sys)
        .map_err(|_| "guest_network")?
        .join("devices/virtual/net/teql0");
    if fs::canonicalize(&link).map_err(|_| "guest_network")? != expected {
        return Err("guest_network");
    }
    let dev_dir = sys.join("devices/virtual/net/teql0");
    verify_no_device_backing(&dev_dir)?;
    let kind = bounded_read_path(&dev_dir.join("type"), 16).map_err(|_| "guest_network")?;
    let flags_raw = bounded_read_path(&dev_dir.join("flags"), 16).map_err(|_| "guest_network")?;
    let operstate =
        bounded_read_path(&dev_dir.join("operstate"), 16).map_err(|_| "guest_network")?;
    let addr_len = bounded_read_path(&dev_dir.join("addr_len"), 16).map_err(|_| "guest_network")?;
    let carrier_ups =
        bounded_read_path(&dev_dir.join("carrier_up_count"), 16).map_err(|_| "guest_network")?;
    let flags = parse_sysfs_hex_flags(&flags_raw).ok_or("guest_network")?;
    if kind != ARPHRD_VOID_SYSFS
        || flags & TEQL_FORBIDDEN_FLAGS != 0
        || flags & IFF_NOARP == 0
        || operstate != b"down\n"
        || addr_len != b"0\n"
        || carrier_ups != b"0\n"
    {
        return Err("guest_network");
    }
    verify_inactive_carrier(&dev_dir)
}

fn check_guest_network(sys: &Path) -> Check {
    if !only_directories(sys, "class/net") {
        return Err("guest_network");
    }
    let interfaces = fs::read_dir(sys.join("class/net")).map_err(|_| "guest_network")?;
    for interface in interfaces {
        let name = interface.map_err(|_| "guest_network")?.file_name();
        if name == "lo" {
            continue;
        }
        if name == "teql0" {
            verify_inert_teql0(sys)?;
            continue;
        }
        return Err("guest_network");
    }
    Ok(())
}

pub fn configure() -> Check {
    check_guest_network(Path::new("/sys"))?;
    mount("proc", "/proc", "proc", TMP_FLAGS | libc::MS_NOEXEC, "")?;
    let cmdline = bounded_read("/proc/cmdline", 256).map_err(|_| "kernel_argv")?;
    if cmdline.strip_suffix(b"\n") != Some(CMDLINE.as_bytes()) {
        return Err("kernel_argv");
    }
    mount(
        "devtmpfs",
        "/dev",
        "devtmpfs",
        libc::MS_NOSUID | libc::MS_NOEXEC,
        "",
    )
}

fn checked_disk(pins: &Pins<'_>) -> Check {
    for _ in 0..80 {
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(DISK)
        {
            Ok(file) => {
                if !file
                    .metadata()
                    .map_err(|_| "disk")?
                    .file_type()
                    .is_block_device()
                {
                    return Err("disk");
                }
                let (mut read_only, mut size) = (1i32, 0u64);
                let fd = file.as_raw_fd();
                // SAFETY: the ioctls return an int and u64 respectively.
                if unsafe { libc::ioctl(fd, BLKROSET, &read_only) } != 0 {
                    return Err("block_identity");
                }
                read_only = 0;
                if unsafe { libc::ioctl(fd, BLKROGET, &mut read_only) } != 0
                    || read_only != 1
                    || unsafe { libc::ioctl(fd, BLKGETSIZE64, &mut size) } != 0
                    || size != LENGTH
                {
                    return Err("block_identity");
                }
                if digest_reader(file, size).map_err(|_| "volume_digest")? != pins.volume {
                    return Err("volume_digest");
                }
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("disk"),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("disk")
}

// The #106 single-device and current-tree checks, narrowed to top-level ID 5.
fn btrfs_identity() -> Check {
    let root = File::open(LOWER).map_err(|_| "btrfs_identity")?;
    let fd = root.as_raw_fd();
    let mut fs_info = [0u64; 128];
    let mut ino_lookup = [0u64; 512];
    ino_lookup[1] = 256;
    // SAFETY: buffers match the aligned sizes of the Btrfs UAPI records.
    if unsafe { libc::ioctl(fd, BTRFS_FS_INFO, fs_info.as_mut_ptr()) } != 0
        || fs_info[1] != 1
        || unsafe { libc::ioctl(fd, BTRFS_INO_LOOKUP, ino_lookup.as_mut_ptr()) } != 0
        || ino_lookup[0] != SUBVOL
    {
        return Err("btrfs_identity");
    }
    Ok(())
}

pub fn lower(pins: &Pins<'_>) -> Check {
    checked_disk(pins)?;
    mount(
        "tmpfs",
        "/work",
        "tmpfs",
        TMP_FLAGS | libc::MS_NOEXEC,
        "mode=0700,size=4m",
    )?;
    for path in [LOWER, TARGET, INSPECT, RUNTIME, RAM] {
        create(path)?;
    }
    mount(
        DISK,
        LOWER,
        "btrfs",
        RESTRICTED,
        "rescue=nologreplay,subvolid=5",
    )?;
    btrfs_identity()?;
    if !fs::symlink_metadata("/target").is_ok_and(|meta| meta.is_dir()) {
        return Err("target_root");
    }
    mount("/target", TARGET, "", libc::MS_BIND, "")?;
    mount(
        "",
        TARGET,
        "",
        RESTRICTED | libc::MS_BIND | libc::MS_REMOUNT,
        "",
    )
}

pub fn inspect(subvol: u64) -> Check {
    mount("overlay", INSPECT, "overlay", RESTRICTED, LOWERDIR)?;
    check_topology(subvol)
}

fn check_topology(subvol: u64) -> Check {
    let raw = bounded_read("/proc/self/mountinfo", 64 * 1024).map_err(|_| "mount_contract")?;
    let raw = std::str::from_utf8(&raw).map_err(|_| "mount_contract")?;
    verify_inspection(raw, subvol, DISK)
}

fn verify_inspection(text: &str, subvol: u64, disk: &str) -> Check {
    let mut seen = [false; 3];
    for line in text.lines() {
        let (left, right) = line.split_once(" - ").ok_or("mount_contract")?;
        let mut fields = left.split_whitespace().skip(3);
        let root = fields.next().ok_or("mount_contract")?;
        let path = fields.next().ok_or("mount_contract")?;
        let slot = match path {
            LOWER => 0,
            TARGET => 1,
            INSPECT => 2,
            _ if [LOWER, TARGET, INSPECT]
                .iter()
                .any(|p| path.strip_prefix(p).is_some_and(|s| s.starts_with('/'))) =>
            {
                return Err("mount_contract");
            }
            _ => continue,
        };
        let opts = fields.next().ok_or("mount_contract")?;
        if seen[slot]
            || !["ro", "nosuid", "nodev", "noexec"]
                .iter()
                .all(|flag| opts.split(',').any(|f| f == *flag))
        {
            return Err("mount_contract");
        }
        seen[slot] = true;
        let mut superblock = right.split_whitespace();
        let kind = superblock.next().ok_or("mount_contract")?;
        let source = superblock.next().ok_or("mount_contract")?;
        let options = superblock.next().ok_or("mount_contract")?;
        let has = |opt: &str| options.split(',').any(|entry| entry == opt);
        let valid = match slot {
            0 => {
                kind == "btrfs"
                    && source == disk
                    && has("ro")
                    && has(&format!("subvolid={subvol}"))
                    && (has("nologreplay") || has("rescue=nologreplay"))
                    && !options.split(',').any(|p| {
                        p == "degraded" || p.starts_with("rescue=") && p != "rescue=nologreplay"
                    })
            }
            1 => root == "/target",
            _ => {
                kind == "overlay"
                    && has("ro")
                    && has(LOWERDIR)
                    && !options
                        .split(',')
                        .any(|p| p.starts_with("upperdir=") || p.starts_with("workdir="))
            }
        };
        if !valid {
            return Err("mount_contract");
        }
    }
    (seen == [true; 3]).then_some(()).ok_or("mount_contract")
}

pub fn runtime(services: bool) -> Check {
    mount(
        "tmpfs",
        RUNTIME,
        "tmpfs",
        TMP_FLAGS,
        "mode=0755,size=16m,nr_inodes=8192",
    )?;
    for suffix in [
        "frico-compose",
        "frico-compose/empty",
        "frico-compose/backing",
        "systemd",
        "systemd/system",
    ] {
        create(&format!("{RUNTIME}/{suffix}"))?;
    }
    if services {
        create(&format!("{RUNTIME}/frico-compose/cache"))?;
    }
    Ok(())
}

pub fn runtime_path() -> &'static str {
    RUNTIME
}

pub fn graphics() -> Check {
    let path = "/work/runtime/frico-gfx";
    create(path)?;
    mount(crate::graphics::PAYLOAD, path, "", libc::MS_BIND, "")?;
    mount(
        "",
        path,
        "",
        libc::MS_BIND | libc::MS_REMOUNT | TMP_FLAGS | libc::MS_RDONLY,
        "",
    )?;
    create("/dev/shm")?;
    mount(
        "tmpfs",
        "/dev/shm",
        "tmpfs",
        TMP_FLAGS | libc::MS_NOEXEC,
        "mode=1777,size=16m",
    )
}

pub fn xr() -> Check {
    let path = "/work/runtime/frico-xr";
    create(path)?;
    mount(crate::xr::PAYLOAD, path, "", libc::MS_BIND, "")?;
    mount(
        "",
        path,
        "",
        libc::MS_BIND | libc::MS_REMOUNT | TMP_FLAGS | libc::MS_RDONLY,
        "",
    )
}

pub fn audio() -> Check {
    let path = "/work/runtime/frico-audio";
    create(path)?;
    mount(crate::audio::PAYLOAD, path, "", libc::MS_BIND, "")?;
    mount(
        "",
        path,
        "",
        libc::MS_BIND | libc::MS_REMOUNT | TMP_FLAGS | libc::MS_RDONLY,
        "",
    )
}

pub fn writable_root() -> Check {
    mount(
        "tmpfs",
        RAM,
        "tmpfs",
        TMP_FLAGS | libc::MS_NOEXEC,
        "mode=0700,size=128m,nr_inodes=32768",
    )?;
    create("/work/ram/upper")?;
    fs::set_permissions("/work/ram/upper", fs::Permissions::from_mode(0o755))
        .map_err(|_| "mountpoint")?;
    if fs::read_dir("/work/ram/upper")
        .map_err(|_| "mountpoint")?
        .next()
        .is_some()
    {
        return Err("mount_contract");
    }
    create("/work/ram/work")?;
    create(ROOT)?;
    mount(
        "overlay",
        ROOT,
        "overlay",
        TMP_FLAGS,
        &format!(
            "{LOWERDIR},upperdir=/work/ram/upper,workdir=/work/ram/work,index=off,redirect_dir=off,metacopy=off"
        ),
    )?;
    let raw = bounded_read("/proc/self/mountinfo", 64 * 1024).map_err(|_| "mount_contract")?;
    let raw = std::str::from_utf8(&raw).map_err(|_| "mount_contract")?;
    verify_writable_root(raw)?;
    for mountpoint in ["run", "dev", "proc", "sys"] {
        if !only_directories(Path::new(ROOT), mountpoint) {
            return Err("root_mountpoint");
        }
    }
    Ok(())
}

fn verify_writable_root(text: &str) -> Check {
    let mut seen = [false; 2];
    for line in text.lines() {
        let (left, right) = line.split_once(" - ").ok_or("mount_contract")?;
        let mut fields = left.split_whitespace().skip(4);
        let path = fields.next().ok_or("mount_contract")?;
        let slot = match path {
            RAM => 0,
            ROOT => 1,
            _ if [RAM, ROOT]
                .iter()
                .any(|p| path.strip_prefix(p).is_some_and(|s| s.starts_with('/'))) =>
            {
                return Err("mount_contract");
            }
            _ => continue,
        };
        let opts = fields.next().ok_or("mount_contract")?;
        let vfs_has = |flag: &str| opts.split(',').any(|entry| entry == flag);
        if seen[slot] {
            return Err("mount_contract");
        }
        seen[slot] = true;
        let mut superblock = right.split_whitespace();
        let kind = superblock.next().ok_or("mount_contract")?;
        let _source = superblock.next().ok_or("mount_contract")?;
        let options = superblock.next().ok_or("mount_contract")?;
        let sb_has = |opt: &str| options.split(',').any(|entry| entry == opt);
        let valid = match slot {
            0 => {
                kind == "tmpfs"
                    && vfs_has("rw")
                    && vfs_has("nosuid")
                    && vfs_has("nodev")
                    && vfs_has("noexec")
                    && sb_has("rw")
            }
            _ => {
                kind == "overlay"
                    && vfs_has("rw")
                    && vfs_has("nosuid")
                    && vfs_has("nodev")
                    && !vfs_has("ro")
                    && !vfs_has("noexec")
                    && sb_has("rw")
                    && sb_has(LOWERDIR)
                    && sb_has("upperdir=/work/ram/upper")
                    && sb_has("workdir=/work/ram/work")
            }
        };
        if !valid {
            return Err("mount_contract");
        }
    }
    (seen == [true; 2]).then_some(()).ok_or("mount_contract")
}

pub fn switch_root() -> Check {
    // Move the separate runtime tmpfs out before moving /work below it. The
    // lower mounts, inspection view, and RAM backing are all kept alive.
    for path in ["dev", "proc", "sys"] {
        mount(
            &format!("/{path}"),
            &format!("{ROOT}/{path}"),
            "",
            libc::MS_MOVE,
            "",
        )?;
    }
    mount(RUNTIME, "/sysroot/run", "", libc::MS_MOVE, "")?;
    mount(
        "/work",
        &format!("{ROOT}{BOOT_DIR}/backing"),
        "",
        libc::MS_MOVE,
        "",
    )?;
    std::env::set_current_dir(ROOT).map_err(|_| "switch_root")?;
    mount(".", "/", "", libc::MS_MOVE, "")?;
    // Like switch_root, but deliberately never traverse or delete the old
    // initramfs: /target is still the backing of a live bind mount.
    // SAFETY: after MS_MOVE, "." names the verified new root.
    if unsafe { libc::chroot(c".".as_ptr()) } != 0 {
        return Err("switch_root");
    }
    std::env::set_current_dir("/").map_err(|_| "switch_root")
}

pub fn poweroff() -> ! {
    // SAFETY: only called by the ARM64 bootstrap after its PID 1/virt gates.
    unsafe { libc::reboot(libc::RB_POWER_OFF) };
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspection_requires_same_read_only_system_first_topology() {
        let raw = concat!(
            "10 1 0:1 / /work/system ro,nosuid,nodev,noexec - btrfs /dev/nvme0n1 ro,rescue=nologreplay,subvolid=5\n",
            "11 1 0:2 /target /work/target ro,nosuid,nodev,noexec - rootfs rootfs rw\n",
            "12 1 0:3 / /work/merged ro,nosuid,nodev,noexec - overlay overlay ro,lowerdir=/work/system:/work/target\n",
        );
        assert_eq!(verify_inspection(raw, 5, DIRECT_DISK), Ok(()));
        let packaged = raw.replace(DIRECT_DISK, SESSION_DISK);
        assert_eq!(verify_inspection(&packaged, 5, SESSION_DISK), Ok(()));
        for disk in [DIRECT_DISK, "/dev/nvme0n1p1", "/dev/nvme1n1p2"] {
            assert_eq!(
                verify_inspection(&raw.replace(DIRECT_DISK, disk), 5, SESSION_DISK),
                Err("mount_contract")
            );
        }
        assert_eq!(
            verify_inspection(&packaged, 5, DIRECT_DISK),
            Err("mount_contract")
        );
        for (before, after) in [
            ("nologreplay", "ignorebadroots"),
            ("noexec", "exec"),
            ("subvolid=5", "subvolid=256"),
            (LOWERDIR, "lowerdir=/work/target:/work/system"),
            (LOWERDIR, "upperdir=/tmp"),
        ] {
            assert_eq!(
                verify_inspection(&raw.replace(before, after), 5, DIRECT_DISK),
                Err("mount_contract")
            );
        }
    }

    #[test]
    fn writable_root_requires_system_first_overlay_and_noexec_ram_backing() {
        let raw = concat!(
            "13 1 0:4 / /work/ram rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=131072k,nr_inodes=32768,mode=700\n",
            "14 1 0:5 / /sysroot rw,nosuid,nodev - overlay overlay rw,lowerdir=/work/system:/work/target,upperdir=/work/ram/upper,workdir=/work/ram/work,index=off\n",
        );
        assert_eq!(verify_writable_root(raw), Ok(()));
        for (before, after) in [
            (LOWERDIR, "lowerdir=/work/target:/work/system"),
            ("upperdir=/work/ram/upper", "upperdir=/tmp/upper"),
            ("workdir=/work/ram/work", "workdir=/tmp/work"),
            (
                "rw,nosuid,nodev - overlay",
                "rw,nosuid,nodev,noexec - overlay",
            ),
            ("rw,nosuid,nodev - overlay", "ro,nosuid,nodev - overlay"),
            ("rw,nosuid,nodev,noexec - tmpfs", "rw,nosuid,nodev - tmpfs"),
        ] {
            assert_eq!(
                verify_writable_root(&raw.replace(before, after)),
                Err("mount_contract")
            );
        }
    }

    struct TempSys(std::path::PathBuf);

    impl TempSys {
        fn new(tag: &str) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "frico-compose-boot-sys-{tag}-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(root.join("class/net")).unwrap();
            fs::create_dir_all(root.join("devices/virtual/net/lo")).unwrap();
            std::os::unix::fs::symlink("../../devices/virtual/net/lo", root.join("class/net/lo"))
                .unwrap();
            Self(root)
        }

        fn add_inert_teql0(&self) -> std::path::PathBuf {
            let dev = self.0.join("devices/virtual/net/teql0");
            fs::create_dir_all(&dev).unwrap();
            std::os::unix::fs::symlink(
                "../../devices/virtual/net/teql0",
                self.0.join("class/net/teql0"),
            )
            .unwrap();
            fs::write(dev.join("type"), b"65535\n").unwrap();
            fs::write(dev.join("flags"), b"0x80\n").unwrap();
            fs::write(dev.join("operstate"), b"down\n").unwrap();
            fs::write(dev.join("addr_len"), b"0\n").unwrap();
            fs::write(dev.join("carrier_up_count"), b"0\n").unwrap();
            fs::write(dev.join("carrier"), b"0\n").unwrap();
            dev
        }
    }

    impl Drop for TempSys {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn guest_network_allows_lo_and_inert_virtual_teql0_only() {
        let sys = TempSys::new("ok");
        assert_eq!(check_guest_network(&sys.0), Ok(()));
        let dev = sys.add_inert_teql0();
        assert_eq!(check_guest_network(&sys.0), Ok(()));

        // Wrong type (Ethernet, loopback, ARPHRD_NONE, missing LF).
        for bad_type in [&b"1\n"[..], b"772\n", b"65534\n", b"65535", b""] {
            fs::write(dev.join("type"), bad_type).unwrap();
            assert_eq!(check_guest_network(&sys.0), Err("guest_network"));
        }
        fs::write(dev.join("type"), b"65535\n").unwrap();

        // Active/forbidden flags (IFF_UP, IFF_RUNNING, IFF_LOWER_UP, IFF_BROADCAST, missing IFF_NOARP, malformed).
        for bad_flags in [
            &b"0x81\n"[..],
            b"0xc0\n",
            b"0x10080\n",
            b"0x82\n",
            b"0x0\n",
            b"80\n",
            b"0X80\n",
            b"0x80",
        ] {
            fs::write(dev.join("flags"), bad_flags).unwrap();
            assert_eq!(check_guest_network(&sys.0), Err("guest_network"));
        }
        fs::write(dev.join("flags"), b"0x80\n").unwrap();

        // Active operstate, non-zero addr_len, prior carrier up, or active/malformed carrier.
        for bad_state in [&b"up\n"[..], b"unknown\n", b"dormant\n", b"down"] {
            fs::write(dev.join("operstate"), bad_state).unwrap();
            assert_eq!(check_guest_network(&sys.0), Err("guest_network"));
        }
        fs::write(dev.join("operstate"), b"down\n").unwrap();

        fs::write(dev.join("addr_len"), b"6\n").unwrap();
        assert_eq!(check_guest_network(&sys.0), Err("guest_network"));
        fs::write(dev.join("addr_len"), b"0\n").unwrap();

        fs::write(dev.join("carrier_up_count"), b"1\n").unwrap();
        assert_eq!(check_guest_network(&sys.0), Err("guest_network"));
        fs::write(dev.join("carrier_up_count"), b"0\n").unwrap();

        for bad_carrier in [&b"1\n"[..], b"down\n", b""] {
            fs::write(dev.join("carrier"), bad_carrier).unwrap();
            assert_eq!(check_guest_network(&sys.0), Err("guest_network"));
        }
        fs::remove_file(dev.join("carrier")).unwrap();
        assert_eq!(check_guest_network(&sys.0), Err("guest_network"));
        fs::write(dev.join("carrier"), b"0\n").unwrap();

        // Hardware /device backing present (symlink or file).
        std::os::unix::fs::symlink("../../../pci0000:00", dev.join("device")).unwrap();
        assert_eq!(check_guest_network(&sys.0), Err("guest_network"));
        fs::remove_file(dev.join("device")).unwrap();

        // Unknown interface alongside lo and teql0.
        for extra in ["eth0", "teql1", "dummy0"] {
            let other = sys.0.join(format!("devices/virtual/net/{extra}"));
            fs::create_dir_all(&other).unwrap();
            std::os::unix::fs::symlink(
                format!("../../devices/virtual/net/{extra}"),
                sys.0.join(format!("class/net/{extra}")),
            )
            .unwrap();
            assert_eq!(check_guest_network(&sys.0), Err("guest_network"));
            fs::remove_file(sys.0.join(format!("class/net/{extra}"))).unwrap();
            fs::remove_dir_all(&other).unwrap();
        }
        assert_eq!(check_guest_network(&sys.0), Ok(()));
    }

    #[test]
    fn guest_network_rejects_nonvirtual_teql0_and_device_access_errors() {
        // Non-virtual PCI path for teql0.
        let sys = TempSys::new("nonvirtual");
        let pci = sys.0.join("devices/pci0000:00/0000:00:01.0/net/teql0");
        fs::create_dir_all(&pci).unwrap();
        for (name, body) in [
            ("type", &b"65535\n"[..]),
            ("flags", b"0x80\n"),
            ("operstate", b"down\n"),
            ("addr_len", b"0\n"),
            ("carrier_up_count", b"0\n"),
            ("carrier", b"0\n"),
        ] {
            fs::write(pci.join(name), body).unwrap();
        }
        std::os::unix::fs::symlink(
            "../../devices/pci0000:00/0000:00:01.0/net/teql0",
            sys.0.join("class/net/teql0"),
        )
        .unwrap();
        assert_eq!(check_guest_network(&sys.0), Err("guest_network"));

        // Symlink indirection at /sys/devices/virtual/net/teql0 pointing to PCI device.
        fs::remove_file(sys.0.join("class/net/teql0")).unwrap();
        std::os::unix::fs::symlink(
            "../../devices/virtual/net/teql0",
            sys.0.join("class/net/teql0"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../../pci0000:00/0000:00:01.0/net/teql0",
            sys.0.join("devices/virtual/net/teql0"),
        )
        .unwrap();
        assert_eq!(check_guest_network(&sys.0), Err("guest_network"));

        // Distinguish access error (EACCES) from missing /device when running unprivileged.
        // SAFETY: geteuid has no pointer arguments.
        if unsafe { libc::geteuid() } != 0 {
            let unreadable = sys.0.join("unreadable");
            fs::create_dir(&unreadable).unwrap();
            fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
            let outcome = verify_no_device_backing(&unreadable);
            fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(outcome, Err("guest_network"));
        }
    }
}
