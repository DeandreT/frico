// SPDX-License-Identifier: MIT
//! Phoenix initramfs PID 1. The host supplies bytes, never a block-device name.
pub(crate) mod battery;
#[cfg(feature = "installed-trial")]
mod installed_trial;
#[cfg(feature = "permanent-return")]
mod permanent;
#[cfg(all(
    feature = "permanent-return",
    any(
        feature = "installed-trial",
        feature = "trial-stream-return",
        feature = "display-test"
    )
))]
compile_error!("permanent-return excludes trial and display profiles");
mod state_spec;
mod storage;
pub(crate) mod transport;

use flate2::read::GzDecoder;
use phoenix_ram_cooling::{Worker, consume_reports, open_phoenix_uart};
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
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

pub(crate) fn has_bootloader(modes: &[u8]) -> bool {
    modes
        .strip_suffix(b"\0")
        .unwrap_or(modes)
        .split(u8::is_ascii_whitespace)
        .any(|mode| mode == b"bootloader")
}

pub(crate) fn phoenix_return_supported() -> bool {
    fs::read("/sys/firmware/devicetree/base/compatible")
        .is_ok_and(|dt| dt == b"pico,phoenix\0qcom,sm8250\0")
        && fs::read("/sys/class/reboot-mode/qcom-pon/reboot_modes")
            .is_ok_and(|modes| has_bootloader(&modes))
}

// Close the transfer descriptor before asking the kernel to restart. The
// persistent path and failures after the handoff never enter this function.
pub(crate) fn stream_root(
    length: u64,
    pin: &str,
    open: impl FnOnce(&str) -> io::Result<File>,
) -> io::Result<String> {
    open(pin).and_then(|mut input| receive(&mut input, length, pin))
}

// Only pass the outcome of the initial transfer here. Other stop reasons
// must propagate directly to power_off, even when the transfer also failed.
pub(crate) fn stream_failure(
    error: io::Error,
    monitor: Option<battery::Monitor>,
    supported: impl FnOnce() -> bool,
) -> io::Error {
    battery::finish(monitor);
    if cfg!(feature = "trial-stream-return") && supported() {
        eprintln!("phoenix-root: transfer failed: {error}; requesting bootloader");
        // SAFETY: initramfs PID 1, fixed Linux reboot ABI and static C string.
        // If the syscall returns, propagate the error to the power-off path.
        unsafe {
            libc::syscall(
                libc::SYS_reboot,
                libc::LINUX_REBOOT_MAGIC1,
                libc::LINUX_REBOOT_MAGIC2,
                libc::LINUX_REBOOT_CMD_RESTART2,
                c"bootloader".as_ptr(),
            );
        }
    }
    error
}

#[cfg(feature = "display-test")]
fn arm_display(root: &std::path::Path, volatile_frame: bool) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let token = b"FRICO_DISPLAY_RAM_V1\n";
    require(
        volatile_frame
            && fs::read(root.join("display-test.spec"))? == token
            && fs::read_link(root.join("sysroot/etc/systemd/system/default.target"))?
                == std::path::Path::new("frico-display-test.target"),
        "display profile",
    )?;
    let mut file = File::create_new(root.join("run/frico-display-test.boot"))?;
    file.write_all(token)?;
    file.set_permissions(fs::Permissions::from_mode(0o444))
}

fn installed_cooling(sys: &'static Path, node: &'static Path) -> io::Result<Worker> {
    Worker::discover(
        move || {
            require(
                fs::read(sys.join("firmware/devicetree/base/compatible"))?
                    == b"pico,phoenix\0qcom,sm8250\0",
                "expected Phoenix",
            )?;
            open_phoenix_uart(sys, node)
        },
        &sys.join("class/thermal"),
        consume_reports(
            |_| power_off(Err(io::Error::other("hot with failed blower"))),
            |_, _| {},
        ),
    )
}

fn installed_root(
    supply: &'static Path,
    cooling: impl FnOnce() -> io::Result<Worker>,
    #[cfg(feature = "permanent-return")] confirm: impl FnOnce() -> Option<permanent::Request>,
    open: impl FnOnce() -> io::Result<String>,
) -> io::Result<(String, battery::Monitor, Option<Worker>)> {
    // Discovery and first-boot verity construction can both block PID 1.
    let monitor = battery::Monitor::try_start(supply)?;
    let fan = cooling().ok();
    #[cfg(feature = "permanent-return")]
    if let Some(request) = confirm() {
        // Join in handoff order. An emergency callback never returns.
        if let Some(worker) = fan {
            worker
                .stop()
                .map_err(|_| io::Error::other("cooling worker failed"))?;
        }
        battery::finish(Some(monitor));
        return Err(request());
    }
    Ok((open()?, monitor, fan))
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
    #[cfg(feature = "permanent-return")]
    require(
        persistent
            && fs::read("/permanent-return.spec")? == permanent::MARKER
            && state_spec::parse(&fs::read("/state.spec")?)?
                .prefix
                .is_some(),
        "permanent return requires guarded installed profile",
    )?;
    #[cfg(feature = "installed-trial")]
    require(persistent, "installed trial requires paired state")?;
    #[cfg(feature = "installed-trial")]
    let mut admitted = String::new();
    let supply = std::path::Path::new("/sys/class/power_supply/battery");
    let mut monitor = None;
    let mut fan = None;
    let root = if persistent {
        require(kind == "btrfs", "persistent root format")?;
        let cooling = || installed_cooling(Path::new("/sys"), Path::new("/dev/ttyHS1"));
        let (root, guard, worker) = installed_root(
            supply,
            cooling,
            #[cfg(feature = "permanent-return")]
            || {
                permanent::checkpoint(
                    Path::new("/sys/class/leds/rgb:status"),
                    permanent_allowed,
                    restart_bootloader,
                )
            },
            || {
                let state = fs::read_to_string("/state.spec")?;
                #[cfg(feature = "installed-trial")]
                installed_trial::admit(
                    &state,
                    &fs::read("/installed-trial.spec")?,
                    &fs::read("/sys/firmware/devicetree/base/compatible")?,
                )?;
                let root = storage::open(&state, length)?;
                #[cfg(feature = "installed-trial")]
                {
                    admitted = state;
                }
                Ok(root)
            },
        )?;
        monitor = Some(guard);
        fan = worker;
        root
    } else {
        eprintln!("phoenix-root: receiving {kind} {length}");
        let root = match stream_root(length, pin, |pin| {
            transport::open(pin, || {
                monitor = Some(battery::Monitor::start(supply));
            })
        }) {
            Ok(root) => root,
            Err(error) => return Err(stream_failure(error, monitor, phoenix_return_supported)),
        };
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
            #[cfg(feature = "installed-trial")]
            installed_trial::check_backing(Path::new("/"))?;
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
    #[cfg(feature = "installed-trial")]
    installed_trial::handoff(
        Path::new("/run"),
        admitted.as_bytes(),
        phoenix_return_supported(),
        || transport::gadget(std::time::Instant::now()),
    )?;
    #[cfg(feature = "display-test")]
    if let Err(error) = arm_display(std::path::Path::new("/"), !persistent && kind == "btrfs") {
        // Never block power or the independent status/return service on this probe.
        eprintln!("phoenix-root: display control disabled: {}", error.kind());
    }
    // Retire the UART owner while /dev and /sys are still in place. Keep
    // battery polling live through the join and recheck after chroot.
    if let Some(worker) = fan {
        let _ = worker.stop();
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
    battery::finish(monitor);
    eprintln!("phoenix-root: exec systemd");
    Err(Command::new("/usr/lib/systemd/systemd")
        .env_clear()
        .env("PATH", "/usr/bin:/usr/sbin")
        .exec())
}

#[cfg(feature = "permanent-return")]
fn normal_mode(args: &str) -> bool {
    !args.split_ascii_whitespace().any(|word| {
        let value = word
            .rsplit('=')
            .next()
            .unwrap_or_default()
            .trim_matches(['"', '\'']);
        value.eq_ignore_ascii_case("charger")
    })
}

#[cfg(feature = "permanent-return")]
fn permanent_allowed() -> bool {
    phoenix_return_supported()
        && fs::read_to_string("/proc/cmdline").is_ok_and(|s| normal_mode(&s))
        && match fs::read_to_string("/proc/bootconfig") {
            Ok(s) => normal_mode(&s),
            Err(e) => e.kind() == io::ErrorKind::NotFound,
        }
}

#[cfg(feature = "permanent-return")]
fn restart_bootloader(destination: &std::ffi::CStr) -> io::Error {
    assert_eq!(destination, c"bootloader");
    #[cfg(not(test))]
    // SAFETY: PID 1, fixed Linux ABI and NUL-terminated destination.
    unsafe {
        libc::syscall(
            libc::SYS_reboot,
            libc::LINUX_REBOOT_MAGIC1,
            libc::LINUX_REBOOT_MAGIC2,
            libc::LINUX_REBOOT_CMD_RESTART2,
            destination.as_ptr(),
        );
    }
    io::Error::last_os_error()
}

fn main() {
    assert_eq!(std::process::id(), 1, "initramfs PID 1 only");
    power_off(boot());
}

#[cfg(not(test))]
pub(crate) fn power_off(result: io::Result<()>) -> ! {
    if let Err(e) = result {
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
mod installed_tests;
#[cfg(test)]
pub(crate) use installed_tests::power_off;

#[cfg(test)]
mod tests {
    #[cfg(feature = "permanent-return")]
    #[test]
    fn charger_is_ineligible() {
        assert!(!super::normal_mode("quiet androidboot.mode=charger foo"));
        assert!(!super::normal_mode("androidboot.mode = \"charger\"\n"));
        assert!(super::normal_mode("androidboot.mode=normal"));
    }
    #[cfg(feature = "display-test")]
    #[test]
    fn display_marker_only_for_explicit_volatile_target() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = std::env::temp_dir().join(format!("frico-arm-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(root.join("run")).unwrap();
        let target = root.join("sysroot/etc/systemd/system/default.target");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        let marker = root.join("run/frico-display-test.boot");
        assert!(super::arm_display(&root, true).is_err());
        std::fs::write(root.join("display-test.spec"), b"FRICO_DISPLAY_RAM_V1\n").unwrap();
        symlink("graphical.target", &target).unwrap();
        assert!(super::arm_display(&root, true).is_err());
        std::fs::remove_file(&target).unwrap();
        symlink("frico-display-test.target", &target).unwrap();
        assert!(super::arm_display(&root, false).is_err());
        assert!(!marker.exists());
        super::arm_display(&root, true).unwrap();
        assert_eq!(
            marker.metadata().unwrap().permissions().mode() & 0o777,
            0o444
        );
        assert_eq!(std::fs::read(marker).unwrap(), b"FRICO_DISPLAY_RAM_V1\n");
        assert!(super::arm_display(&root, true).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
    use super::*;
    #[test]
    fn registered_mode_is_a_whole_token() {
        assert!(has_bootloader(b"recovery bootloader\n\0"));
        assert!(has_bootloader(b"bootloader normal\n"));
        assert!(!has_bootloader(b"reboot-bootloader bootloader-extra\n"));
        assert!(!has_bootloader(b""));
    }

    #[test]
    fn failed_greeting_reaches_the_same_power_off_fallback() {
        let error =
            stream_root(4096, "pin", |_| Err(io::ErrorKind::UnexpectedEof.into())).unwrap_err();
        let mut checked = false;
        let error = stream_failure(error, None, || {
            checked = true;
            false
        });
        assert_eq!(checked, cfg!(feature = "trial-stream-return"));
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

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
