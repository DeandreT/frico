// SPDX-License-Identifier: MIT
//! Dedicated RAM PID 1. No command dispatcher, block write or fallback boot.
use phoenix_ram_cooling::{Worker, consume_reports};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[path = "../../../full/src/battery.rs"]
mod battery;
#[path = "../capture.rs"]
mod capture;
#[allow(dead_code)]
#[path = "../../../full/src/transport.rs"]
mod gadget;
#[allow(dead_code)]
#[path = "../inventory.rs"]
mod inventory;
#[path = "../quiet.rs"]
mod quiet;
#[path = "../session_source.rs"]
mod session_source;
#[allow(dead_code)]
#[path = "../source.rs"]
mod source;
#[allow(dead_code)]
#[path = "../preservation_transport.rs"]
mod transport;
#[path = "../wire.rs"]
mod wire;

const SECTORS: u64 = 222_432_912;
const SYS: &str = "/sys";
#[cfg(test)]
const ROLES: [&str; 6] = ["userdata", "recovery", "dtbo", "vbmeta", "boot", "other"];

fn require(ok: bool, reason: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(reason))
    }
}

fn mount(src: &str, dest: &str, kind: &str, flags: libc::c_ulong, opts: &str) -> io::Result<()> {
    let [src, dest, kind, opts] = [src, dest, kind, opts].map(|s| CString::new(s).unwrap());
    // SAFETY: fixed virtual filesystems, with live NUL-terminated strings.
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
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn power_off(_: io::Result<()>) -> ! {
    // SAFETY: only entered by the dedicated privileged PID 1. No I/O,
    // joins or logging on the independent emergency and timeout paths.
    loop {
        unsafe {
            libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn uart_path(sys: &Path) -> io::Result<PathBuf> {
    let controller = sys
        .join("bus/platform/devices/984000.serial")
        .canonicalize()?;
    let tty = sys.join("class/tty/ttyHS1").canonicalize()?;
    require(tty.starts_with(controller), "wrong fan UART")?;
    Ok(tty)
}

fn fan() -> io::Result<Worker> {
    let tty = uart_path(Path::new(SYS))?;
    let file = File::options()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_NONBLOCK)
        .open("/dev/ttyHS1")?;
    let meta = file.metadata()?;
    let id = meta.rdev();
    require(
        meta.file_type().is_char_device()
            && fs::read_to_string(tty.join("dev"))?.trim()
                == format!("{}:{}", libc::major(id), libc::minor(id)),
        "wrong fan device",
    )?;
    Worker::start(
        file.into(),
        Path::new("/sys/class/thermal"),
        consume_reports(|_| power_off(Ok(())), |_, _| {}),
    )
}

fn scan() -> io::Result<(PathBuf, session_source::Inventory)> {
    let sys = Path::new(SYS);
    let host = inventory::phoenix_controller(sys)?;
    let inventory = session_source::scan(sys, &host)?;
    Ok((host, inventory))
}

fn bounded(path: &str, max: u64) -> io::Result<Vec<u8>> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let m = file.metadata()?;
    require(m.is_file() && m.len() <= max, "invalid backup input")?;
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    require(bytes.len() as u64 == m.len(), "changed backup input")?;
    Ok(bytes)
}

fn run() -> io::Result<()> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: statfs initializes the buffer on success.
    if unsafe { libc::statfs(c"/".as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let kind = unsafe { stat.assume_init() }.f_type as u64;
    require(
        kind == 0x8584_58f6 || kind == libc::TMPFS_MAGIC as u64,
        "RAM only",
    )?;
    mount("sysfs", SYS, "sysfs", libc::MS_NODEV, "")?;
    let monitor = battery::Monitor::try_start(Path::new("/sys/class/power_supply/battery"))?;
    mount("proc", "/proc", "proc", libc::MS_NODEV, "")?;
    mount("devtmpfs", "/dev", "devtmpfs", 0, "")?;
    capture::inspect()?;
    let start = Instant::now();
    let dt = fs::read("/sys/firmware/devicetree/base/compatible")?;
    require(
        dt.starts_with(b"pico,phoenix\0qcom,sm8250\0"),
        "wrong board",
    )?;
    let geometry = bounded("/geometry.txt", 65536)?;
    let plan = bounded("/backup.plan", 176)?;
    let key = bounded("/usr/lib/frico/ufs-recipient.der", 4096)?;
    let mut cooling = None;
    // Built-in drivers can finish probing after PID 1 starts. Do not bind
    // ACM until all six groups are present and the approved layout matches.
    let (controller, initial) = loop {
        require(
            start.elapsed() < Duration::from_secs(60),
            "discovery timeout",
        )?;
        if cooling.is_none() && Path::new("/dev/ttyHS1").exists() {
            cooling = Some(fan()?);
        }
        if cooling.is_some()
            && let Ok((host, live)) = scan()
            && inventory::geometry(&live.rows)? == geometry
        {
            break (host, live);
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    quiet::holders(&initial.rows)?;
    let request = capture::Request::new(geometry, &plan, &key, &initial)?;
    let port = gadget::gadget(start)?;
    let result = request.run(
        &port,
        initial,
        || {
            let (host, live) = scan()?;
            require(controller == host, "controller changed")?;
            Ok(live)
        },
        |_| power_off(Ok(())),
    );
    drop(port);
    if let Some(worker) = cooling {
        worker
            .stop()
            .map_err(|_| io::Error::other("cooling stopped"))?;
    }
    battery::finish(Some(monitor));
    result.map_err(|(_, e)| e)
}

fn main() -> io::Result<()> {
    std::hint::black_box(b"FRICO_PHOENIX_BACKUP_INIT_V1\n");
    // SAFETY: geteuid takes no arguments.
    require(
        cfg!(target_arch = "aarch64") && std::process::id() == 1 && unsafe { libc::geteuid() } == 0,
        "requires ARM64 root PID 1",
    )?;
    std::panic::set_hook(Box::new(|_| power_off(Ok(()))));
    power_off(run())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn physical_profile_and_ancestry() -> io::Result<()> {
        assert_eq!(SECTORS * 512, 113_885_650_944);
        let dir = tempfile::tempdir()?;
        let sys = dir.path();
        let bus = sys.join("bus/platform/devices");
        let dt = sys.join("firmware/devicetree/base");
        let fan = bus.join("984000.serial");
        let host = bus.join("1d84000.ufshc");
        for path in [
            fan.join("tty/ttyHS1"),
            bus.join("980000.serial/tty/ttyHS1"),
            sys.join("class/tty"),
            host.clone(),
            dt.join("soc@0/ufshc@1d84000"),
        ] {
            fs::create_dir_all(path)?;
        }
        let tty = sys.join("class/tty/ttyHS1");
        symlink(bus.join("980000.serial/tty/ttyHS1"), &tty)?;
        assert!(uart_path(sys).is_err());
        fs::remove_file(&tty)?;
        symlink(fan.join("tty/ttyHS1"), &tty)?;
        assert_eq!(uart_path(sys)?, fan.join("tty/ttyHS1"));
        symlink(dt.join("soc@0/ufshc@1d84000"), host.join("of_node"))?;
        fs::write(dt.join("compatible"), b"linux,dummy-virt\0")?;
        assert!(inventory::phoenix_controller(sys).is_err());
        fs::write(dt.join("compatible"), b"pico,phoenix\0qcom,sm8250\0")?;
        assert_eq!(inventory::phoenix_controller(sys)?, host);
        fs::remove_file(host.join("of_node"))?;
        symlink(&fan, host.join("of_node"))?;
        assert!(inventory::phoenix_controller(sys).is_err());
        Ok(())
    }
}
