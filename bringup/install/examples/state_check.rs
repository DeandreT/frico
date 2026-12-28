// SPDX-License-Identifier: MIT
//! Separate, one-shot verifier. No installer session or payload receiver.
#[path = "../../full/src/battery.rs"]
mod battery;
#[allow(dead_code)]
#[path = "../../ufs/src/inventory.rs"]
mod inventory;
#[allow(dead_code)]
#[path = "../src/plan.rs"]
mod plan;
#[allow(dead_code)]
#[path = "../../full/src/transport.rs"]
mod transport;

use inventory::{Partition, open_checked};
use phoenix_ram_cooling::{Worker, consume_reports, open_phoenix_uart};
use plan::Plan;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

fn require(ok: bool, why: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(why))
    }
}

#[cfg(not(feature = "guest-fixture"))]
fn scan() -> io::Result<Vec<Partition>> {
    inventory::inventory(Path::new("/sys"))
}

#[cfg(feature = "guest-fixture")]
fn scan() -> io::Result<Vec<Partition>> {
    let sys = Path::new("/sys");
    let mut rows =
        inventory::partitions(sys, &fs::canonicalize("/sys/bus/pci/devices/0000:00:01.0")?)?;
    // Only the fixture inventory uses LUN-relative aliases. Retain the
    // kernel's real node and dev_t for checked opens and size validation.
    for row in &mut rows {
        let path = sys
            .join("class/block")
            .join(&row.disk)
            .join("device")
            .canonicalize()?;
        let lun = path
            .to_str()
            .and_then(|s| s.rsplit(':').next())
            .and_then(|s| s.parse::<u8>().ok())
            .filter(|n| *n < 6)
            .ok_or_else(inventory::invalid)?;
        row.disk = format!("sd{}", char::from(b'a' + lun));
    }
    rows.sort();
    Ok(rows)
}

fn select<'a>(plan: &Plan, rows: &'a [Partition]) -> io::Result<&'a Partition> {
    require(!plan.boot, "state only")?;
    Ok(plan.select(rows)?.0)
}

fn verify() -> io::Result<()> {
    eprintln!("FRICO_GUARDED_CHECK_V2");
    let plan = Plan::parse(&fs::read("/state.plan")?)?;
    let start = Instant::now();
    let rows = loop {
        if let Ok(rows) = scan()
            && select(&plan, &rows).is_ok()
        {
            break rows;
        }
        require(start.elapsed().as_secs() < 45, "inventory unavailable")?;
        std::thread::sleep(Duration::from_millis(100));
    };
    let mut disk = open_checked(select(&plan, &rows)?, File::options().read(true))?;
    plan.check_state(&disk)?;
    plan.verify(&mut disk)?;
    if plan.guarded() {
        inventory::check_file(select(&plan, &rows)?, &disk)?;
        plan.check_state(&disk)?;
    }
    require(scan()? == rows, "inventory changed")
}

fn report(
    tty: &mut (impl Read + Write),
    passed: bool,
    supported: bool,
    ticket: &[u8],
) -> io::Result<bool> {
    let mut hello = [0];
    tty.read_exact(&mut hello)?;
    require(hello == *b"V", "greeting")?;
    tty.write_all(b"FRICO_STATE_V1\n")?;
    let mut request = [0; 32];
    tty.read_exact(&mut request)?;
    require(request[..16] == *ticket, "wrong package")?;
    let nonce = &request[16..];
    tty.write_all(nonce)?;
    tty.write_all(&[u8::from(passed), u8::from(supported)])?;
    let mut action = [0; 17];
    tty.read_exact(&mut action)?;
    require(action[1..] == *nonce, "wrong observation")?;
    let reboot = action[0] == b'R' && supported;
    require(reboot || action[0] == b'Q', "unexpected action")?;
    tty.write_all(&action)?;
    Ok(reboot)
}

#[cfg(not(feature = "guest-fixture"))]
fn mount(src: &str, dst: &str, kind: &str, flags: libc::c_ulong, opts: &str) -> io::Result<()> {
    let [s, d, k, o] = [src, dst, kind, opts].map(|s| std::ffi::CString::new(s).unwrap());
    // SAFETY: these strings live through the pseudo-filesystem mount.
    if unsafe { libc::mount(s.as_ptr(), d.as_ptr(), k.as_ptr(), flags, o.as_ptr().cast()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(feature = "guest-fixture")]
fn mount(_: &str, _: &str, _: &str, _: libc::c_ulong, _: &str) -> io::Result<()> {
    Err(inventory::invalid())
}

fn run() -> io::Result<bool> {
    #[cfg(not(feature = "guest-fixture"))]
    {
        for (kind, path) in [("devtmpfs", "/dev"), ("sysfs", "/sys"), ("proc", "/proc")] {
            mount(kind, path, kind, 0, "")?;
        }
        require(
            fs::read("/sys/firmware/devicetree/base/compatible")? == b"pico,phoenix\0qcom,sm8250\0",
            "Phoenix verifier only",
        )?;
    }
    #[cfg(feature = "guest-fixture")]
    require(
        fs::read("/sys/firmware/devicetree/base/compatible")?.starts_with(b"linux,dummy-virt\0"),
        "guest verifier only",
    )?;
    #[cfg(not(feature = "guest-fixture"))]
    let supply = Path::new("/sys/class/power_supply/battery");
    #[cfg(feature = "guest-fixture")]
    let supply = Path::new("/battery");
    #[cfg(not(feature = "guest-fixture"))]
    let (sys, node) = (Path::new("/sys"), Path::new("/dev/ttyHS1"));
    #[cfg(feature = "guest-fixture")]
    let (sys, node) = (Path::new("/fan"), Path::new("/dev/pts/0"));
    monitored(supply, sys, node, || check_and_report(supply))
}

fn monitored(
    supply: &'static Path,
    sys: &'static Path,
    node: &'static Path,
    work: impl FnOnce() -> io::Result<bool>,
) -> io::Result<bool> {
    let monitor = battery::Monitor::try_start(supply)?;
    let fan = Worker::discover(
        move || open_phoenix_uart(sys, node),
        &sys.join("class/thermal"),
        consume_reports(|_| power_off(Err(io::ErrorKind::Other.into())), |_, _| {}),
    )
    .ok();
    let result = work();
    // Keep the battery worker live through cancellation, including on errors.
    let _ = fan.map(Worker::stop);
    battery::finish(Some(monitor));
    result
}

fn check_and_report(_supply: &Path) -> io::Result<bool> {
    let ticket = fs::read("/state.ticket")?;
    let passed = verify().is_ok();
    #[cfg(not(feature = "guest-fixture"))]
    let (mut tty, supported) = (
        transport::gadget(Instant::now())?,
        fs::read("/sys/class/reboot-mode/qcom-pon/reboot_modes").is_ok_and(|m| {
            m.strip_suffix(b"\0")
                .unwrap_or(&m)
                .split(u8::is_ascii_whitespace)
                .any(|s| s == b"bootloader")
        }),
    );
    #[cfg(feature = "guest-fixture")]
    let (mut tty, supported) = {
        let mut tty = transport::raw_tty("/dev/ttyAMA0")?;
        if Path::new("/late").exists() {
            fs::rename("/late", _supply)?;
        }
        tty.write_all(b"CHECK_READY\n")?;
        (tty, true)
    };
    let reboot = report(&mut tty, passed, supported, &ticket)?;
    // Give the peer time to consume the final acknowledgement before detach.
    std::thread::sleep(Duration::from_millis(500));
    #[cfg(feature = "guest-fixture")]
    if Path::new("/final").exists() {
        fs::rename("/final", _supply)?;
    }
    Ok(reboot)
}

#[cfg(not(test))]
fn power_off(_result: io::Result<()>) -> ! {
    #[cfg(feature = "guest-fixture")]
    eprintln!("CHECK_EMERGENCY");
    // SAFETY: verifier PID 1 or the isolated QEMU helper. Never resume a
    // pending loader return if emergency shutdown itself fails.
    unsafe {
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
fn power_off(_: io::Result<()>) -> ! {
    std::process::exit(86)
}

#[cfg(not(feature = "guest-fixture"))]
fn main() {
    assert_eq!(std::process::id(), 1);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(run().unwrap_or(false));
    });
    let reboot = rx.recv_timeout(Duration::from_secs(7200)).unwrap_or(false);
    // SAFETY: dedicated PID 1, static NUL-terminated restart argument.
    unsafe {
        if reboot {
            libc::syscall(
                libc::SYS_reboot,
                libc::LINUX_REBOOT_MAGIC1,
                libc::LINUX_REBOOT_MAGIC2,
                libc::LINUX_REBOOT_CMD_RESTART2,
                c"bootloader".as_ptr(),
            );
        }
    }
    power_off(Ok(()))
}

#[cfg(feature = "guest-fixture")]
fn main() -> io::Result<()> {
    require(run()?, "expected fixture return")
}

#[cfg(test)]
mod tests {
    use super::*;
    use inventory::geometry;
    use plan::hash;
    use std::os::unix::net::UnixStream;

    #[test]
    #[ignore = "driven by tests/state_cooling.py with a private PTY and socket"]
    fn cooling_peer() -> io::Result<()> {
        let mut wire = UnixStream::connect("observer")?;
        let node = Box::leak(fs::read_to_string("node")?.into_boxed_str());
        let reboot = monitored(
            Path::new("battery"),
            Path::new("sys"),
            Path::new(node),
            || {
                wire.write_all(b"scan")?;
                // Stand in for a blocked scan. Only the private peer releases it.
                let mut ready = [0];
                wire.read_exact(&mut ready)?;
                let reboot = report(&mut wire, true, true, &[1; 16])?;
                std::thread::sleep(Duration::from_millis(500));
                Ok(reboot)
            },
        )?;
        require(reboot, "expected loader request")
    }

    fn plan(rows: &[Partition], boot: bool) -> io::Result<Plan> {
        let mut bytes = b"FRICOI01".to_vec();
        bytes.push(boot as u8);
        bytes.extend(4096u64.to_le_bytes());
        bytes.extend(hash(&geometry(rows)?));
        bytes.extend([0; 48]);
        Plan::parse(&bytes)
    }

    #[test]
    fn only_unique_measured_state() -> io::Result<()> {
        let mut rows: Vec<_> = ["boot", "userdata", "other"]
            .into_iter()
            .enumerate()
            .map(|(i, r)| Partition {
                disk: format!("sd{}", char::from(b'a' + i as u8)),
                index: 1,
                start: 2048,
                sectors: 16,
                dev: format!("8:{i}"),
                node: format!("node{i}"),
                role: r.into(),
            })
            .collect();
        let measured = plan(&rows, false)?;
        assert_eq!(select(&measured, &rows)?.role, "userdata");
        assert!(select(&plan(&rows, true)?, &rows).is_err());
        rows[1].start += 8;
        assert!(select(&measured, &rows).is_err());
        rows[1].role = "other".into();
        assert!(select(&plan(&rows, false)?, &rows).is_err());
        rows[1].role = "userdata".into();
        rows[2].role = "userdata".into();
        assert!(select(&plan(&rows, false)?, &rows).is_err());
        rows[2].role = "other".into();
        rows[1].sectors = 7;
        assert!(select(&plan(&rows, false)?, &rows).is_err());
        Ok(())
    }

    #[test]
    fn bounded_verdict_and_explicit_return() -> io::Result<()> {
        for (ticket, mode, action, echo, expected) in [
            (1, true, b'R', 2, Some(true)),
            (1, false, b'Q', 2, Some(false)),
            (1, false, b'R', 2, None),
            (1, true, b'R', 3, None),
            (0, true, b'R', 2, None),
        ] {
            let mut request = vec![b'V'];
            request.extend([ticket; 16]);
            request.extend([2; 16]);
            request.push(action);
            request.extend([echo; 16]);
            let (mut wire, mut peer) = UnixStream::pair()?;
            peer.write_all(&request)?;
            peer.shutdown(std::net::Shutdown::Write)?;
            assert_eq!(report(&mut wire, false, mode, &[1; 16]).ok(), expected);
            if ticket == 0 {
                let mut banner = [0; 15];
                peer.read_exact(&mut banner)?;
                assert_eq!(&banner, b"FRICO_STATE_V1\n");
            }
        }
        Ok(())
    }
}
