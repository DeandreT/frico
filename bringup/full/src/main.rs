// SPDX-License-Identifier: MIT
//! Phoenix initramfs PID 1. The host supplies bytes, never a block-device name.
mod storage;
pub(crate) mod transport;

use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::Command;

pub(crate) fn require(ok: bool, reason: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(reason))
    }
}

pub(crate) fn mount(
    src: &str,
    dest: &str,
    kind: &str,
    flags: libc::c_ulong,
    opts: &str,
) -> io::Result<()> {
    let [src, dest, kind, opts] = [src, dest, kind, opts].map(|s| CString::new(s).unwrap());
    // SAFETY: all strings remain live throughout mount.
    if unsafe {
        libc::mount(
            src.as_ptr(),
            dest.as_ptr(),
            kind.as_ptr(),
            flags,
            opts.as_ptr().cast(),
        )
    } != 0
    {
        return Err(io::Error::other(format!(
            "mount {dest:?}: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

fn copy_root(mut input: impl Read, mut out: impl Write, length: u64, pin: &str) -> io::Result<()> {
    let mut hash = Sha256::new();
    let mut buf = vec![0; 256 * 1024];
    let mut left = length;
    while left != 0 {
        let n = left.min(buf.len() as u64) as usize;
        input.read_exact(&mut buf[..n])?;
        hash.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        left -= n as u64;
    }
    require(input.read(&mut buf[..1])? == 0, "oversized root")?;
    require(hex(&hash.finalize()) == pin, "root digest")
}

// Allocate a new device, leaving the distribution's zram0 swap device alone.
fn ram_disk(length: u64, fill: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<String> {
    let id: u32 = fs::read_to_string("/sys/class/zram-control/hot_add")?
        .trim()
        .parse()
        .map_err(io::Error::other)?;
    let sys = format!("/sys/block/zram{id}");
    fs::write(format!("{sys}/comp_algorithm"), "lz4")?;
    fs::write(format!("{sys}/disksize"), length.to_string())?;
    let path = format!("/dev/zram{id}");
    let mut disk = File::options().read(true).write(true).open(&path)?;
    fill(&mut disk)?;
    disk.sync_all()?;
    let ro: libc::c_int = 1;
    // SAFETY: BLKROSET takes a pointer to one integer on this open block device.
    if unsafe { libc::ioctl(disk.as_raw_fd(), 0x125d, &ro) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(path)
}

pub(crate) fn receive(input: &mut File, length: u64, pin: &str) -> io::Result<String> {
    let root = ram_disk(length, |disk| {
        copy_root(GzDecoder::new(&mut *input), disk, length, pin)
    })?;
    if std::os::unix::fs::FileTypeExt::is_char_device(&input.metadata()?.file_type()) {
        input.write_all(b"FRICO_ROOT_VERIFIED\n")?;
    }
    Ok(root)
}

fn boot() -> io::Result<()> {
    for (kind, path) in [
        ("devtmpfs", "/dev"),
        ("proc", "/proc"),
        ("sysfs", "/sys"),
        ("tmpfs", "/run"),
    ] {
        mount(
            kind,
            path,
            kind,
            0,
            if kind == "tmpfs" { "mode=0755" } else { "" },
        )?;
    }
    let spec = fs::read_to_string("/root.spec")?;
    let mut lines = spec.lines();
    let kind = lines.next().unwrap_or_default();
    let length: u64 = lines
        .next()
        .unwrap_or_default()
        .parse()
        .map_err(io::Error::other)?;
    let pin = lines.next().unwrap_or_default();
    let opts = match kind {
        "ext4" => "noload".to_owned(),
        "btrfs" => {
            let id: u64 = lines
                .next()
                .unwrap_or_default()
                .parse()
                .map_err(io::Error::other)?;
            format!("rescue=nologreplay,subvolid={id}")
        }
        _ => return Err(io::Error::other("root format")),
    };
    require(
        length > 0 && length.is_multiple_of(4096) && length <= 6 << 30,
        "root size",
    )?;
    let persistent = std::path::Path::new("/state.spec").try_exists()?;
    let root = if persistent {
        require(kind == "btrfs", "persistent root format")?;
        storage::open(&fs::read_to_string("/state.spec")?, length)?
    } else {
        eprintln!("phoenix-root: receiving {kind} {length}");
        let mut input = transport::open(pin)?;
        let root = receive(&mut input, length, pin)?;
        eprintln!("phoenix-root: verified {pin}");
        mount("tmpfs", "/ram", "tmpfs", 0, "mode=0755,size=3G")?;
        root
    };
    let flags = libc::MS_RDONLY | libc::MS_NODEV;
    mount(&root, "/system", kind, flags, &opts)?;
    let mut layer = File::open("/board.ext4")?;
    let board = ram_disk(layer.metadata()?.len(), |disk| {
        io::copy(&mut layer, disk).map(|_| ())
    })?;
    mount(&board, "/board", "ext4", flags, "noload")?;
    for dir in ["/ram/upper", "/ram/work"] {
        storage::directory(dir)?;
    }
    mount(
        "overlay",
        "/sysroot",
        "overlay",
        0,
        "lowerdir=/private:/board/overlay:/system,upperdir=/ram/upper,workdir=/ram/work,index=off,metacopy=off",
    )?;
    // The upper layer includes /etc and /var.
    fs::create_dir_all("/sysroot/var")?;
    if kind == "btrfs" {
        // Let steamos-create-homedir populate the normal session tree.
        require(
            fs::symlink_metadata("/sysroot/home")?.is_dir(),
            "home mountpoint",
        )?;
        if persistent {
            storage::directory("/ram/home")?;
            // /run follows the root switch. Keep the source named in
            // home.mount reachable without exposing the overlay backing tree.
            fs::create_dir("/run/frico-home")?;
            mount("/ram/home", "/run/frico-home", "", libc::MS_BIND, "")?;
            mount("/run/frico-home", "/sysroot/home", "", libc::MS_BIND, "")?;
            // The root switch hides these mounts from systemd-shutdown.
            // OverlayFS and the home binds now hold their own references.
            // Drop the staging mounts so unmounting the overlay releases
            // Btrfs, then detaching the loop can close the ext4 volume.
            for path in [c"/system", c"/ram"] {
                // SAFETY: both paths are static, NUL-terminated mountpoints.
                if unsafe { libc::umount2(path.as_ptr(), libc::MNT_DETACH) } != 0 {
                    return Err(io::Error::other(format!(
                        "detach {path:?}: {}",
                        io::Error::last_os_error()
                    )));
                }
            }
        } else {
            mount(
                "tmpfs",
                "/sysroot/home",
                "tmpfs",
                libc::MS_NODEV,
                "mode=0755,size=3G",
            )?;
        }
    }
    for dir in ["dev", "proc", "sys", "run"] {
        let dest = format!("/sysroot/{dir}");
        if !std::path::Path::new(&dest).exists() {
            fs::create_dir(&dest)?;
        }
        require(fs::symlink_metadata(&dest)?.is_dir(), "invalid mountpoint")?;
        mount(&format!("/{dir}"), &dest, "", libc::MS_MOVE, "")?;
    }
    std::env::set_current_dir("/sysroot")?;
    mount(".", "/", "", libc::MS_MOVE, "")?;
    // SAFETY: current directory is the newly moved root.
    if unsafe { libc::chroot(c".".as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    std::env::set_current_dir("/")?;
    eprintln!("phoenix-root: exec systemd");
    Err(Command::new("/usr/lib/systemd/systemd")
        .env_clear()
        .env("PATH", "/usr/bin:/usr/sbin")
        .exec())
}

fn main() {
    assert_eq!(std::process::id(), 1, "initramfs PID 1 only");
    if let Err(e) = boot() {
        eprintln!("phoenix-root: stopped: {e}");
    }
    // SAFETY: only PID 1 on a failed boot reaches this point.
    unsafe {
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_bytes_only() {
        let data = vec![17u8; 266240];
        let pin = hex(&Sha256::digest(&data));
        let n = data.len() as u64;
        let mut output = Vec::new();
        copy_root(&data[..], &mut output, n, &pin).unwrap();
        assert_eq!(data, output);
        assert!(copy_root(&data[..], io::sink(), n - 1, &pin).is_err());
        assert!(copy_root(&data[..], io::sink(), n + 1, &pin).is_err());
        assert!(copy_root(&data[..], io::sink(), n, "bad").is_err());
    }
}
