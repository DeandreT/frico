// SPDX-License-Identifier: MIT
//! PID 1 for the isolated six-LUN guest. PL011 carries diagnostics only.
use rsa::{RsaPublicKey, pkcs8::DecodePublicKey};
use std::os::unix::fs::FileTypeExt;

#[path = "../../full/src/battery.rs"]
mod battery;
include!("lun/shared.rs");
include!("lun/source.rs");

fn quiet() -> io::Result<()> {
    for line in fs::read_to_string("/proc/mounts")?.lines() {
        let mut fields = line.split_whitespace().skip(1);
        require(
            matches!(
                (fields.next(), fields.next()),
                (Some("/"), Some("rootfs" | "tmpfs" | "ramfs"))
                    | (Some("/dev"), Some("devtmpfs"))
                    | (Some("/sys"), Some("sysfs"))
                    | (Some("/proc"), Some("proc"))
            ),
            "unexpected mount",
        )?;
    }
    require(
        fs::read_to_string("/proc/swaps")?.lines().count() == 1,
        "active swap",
    )?;
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>()
            && pid != 1
        {
            let status = fs::read_to_string(entry.path().join("status"))?;
            require(
                status
                    .lines()
                    .any(|line| line.split_whitespace().eq(["Kthread:", "1"])),
                "other userspace process",
            )?;
        }
    }
    for fd in fs::read_dir("/proc/1/fd")? {
        require(
            !fs::metadata(fd?.path())?.file_type().is_block_device(),
            "inherited block fd",
        )?;
    }
    Ok(())
}

fn run(host: &Path, case: &str) -> io::Result<()> {
    quiet()?;
    let rows = discover(host, true)?;
    for p in &rows {
        for node in [&p.disk, &p.node] {
            let holders = Path::new("/sys/class/block").join(node).join("holders");
            require(fs::read_dir(holders)?.next().is_none(), "block holder")?;
        }
    }
    quiet()?;
    let p = select(&rows)?;
    let recipient = RsaPublicKey::from_public_key_der(&fs::read("/recipient.der")?)
        .map_err(|_| inventory::invalid())?;
    // A dedicated virtio serial port has no line discipline or console traffic.
    let port = File::options()
        .read(true)
        .write(true)
        .open("/dev/vport0p1")?;
    if matches!(case, "blocked" | "late") {
        std::thread::spawn(|| {
            let mut signal = [0; 4];
            File::open("/dev/ttyAMA0")
                .unwrap()
                .read_exact(&mut signal)
                .unwrap();
            assert_eq!(&signal, b"hot\n");
            fs::rename("/hot", "/battery/temp").unwrap();
        });
    }
    println!("PRESERVE quiet");
    let mut send = exporter::paced(&port, &recipient)?;
    send(&geometry(&rows)?)?;
    send(b"userdata")?;
    let start = Instant::now();
    let result = capture(
        &rows,
        || {
            busy(claim(p))?;
            let mut after = inventory::partitions(Path::new("/sys"), host)?;
            if case == "changed" {
                let i = after
                    .iter()
                    .position(|q| q.role == "userdata")
                    .ok_or_else(inventory::invalid)?;
                after[i].start += 8;
            }
            Ok(after)
        },
        |data| {
            busy(claim(p))?;
            send(data)?;
            busy(claim(p))
        },
    );
    drop(claim(p)?);
    match case {
        "cut" => require(
            result.is_err() && start.elapsed() >= Duration::from_secs(14),
            "credit timeout",
        )?,
        "changed" => require(
            result.unwrap_err().to_string() == "changed inventory",
            "wrong rejection",
        )?,
        "blocked" => return Err(io::Error::other("missed blocked emergency")),
        _ => result?,
    }
    println!("PRESERVE reclaimed {case}");
    if case == "late" {
        std::thread::sleep(Duration::from_secs(15));
        return Err(io::Error::other("missed late emergency"));
    }
    Ok(())
}

fn power_off(result: io::Result<()>) -> ! {
    if let Err(reason) = result {
        println!("PRESERVE emergency {reason}");
    }
    // SAFETY: the fixture is PID 1 on the validated QEMU machine.
    unsafe {
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
    loop {
        std::thread::park();
    }
}

fn main() -> io::Result<()> {
    require(std::process::id() == 1, "requires PID 1")?;
    let host = controller()?;
    let case = fs::read_to_string("/proc/cmdline")?
        .split_whitespace()
        .find_map(|s| s.strip_prefix("preserve="))
        .ok_or_else(inventory::invalid)?
        .to_owned();
    require(
        matches!(
            case.as_str(),
            "success" | "cut" | "changed" | "blocked" | "late"
        ),
        "unknown fixture",
    )?;
    let monitor = battery::Monitor::start(Path::new("/battery"));
    let result = run(&host, &case);
    println!("PRESERVE returned");
    battery::finish(Some(monitor));
    if let Err(error) = result {
        println!("PRESERVE failed {error}");
    }
    power_off(Ok(()))
}
