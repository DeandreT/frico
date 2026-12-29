// SPDX-License-Identifier: MIT
#[path = "../../../full/src/battery.rs"]
mod battery;
#[path = "../../src/capture.rs"]
mod capture;
#[path = "../../../install/src/final_boot.rs"]
mod final_boot;
#[path = "../../src/measurement.rs"]
mod measurement;
#[cfg(feature = "paired-recovery")]
#[path = "paired_io.rs"]
mod paired_io;
#[cfg(feature = "paired-recovery")]
#[path = "../../src/paired_recovery.rs"]
mod paired_recovery;
#[path = "../../../install/src/plan.rs"]
mod plan;
#[path = "../../../install/src/protocol.rs"]
mod protocol;
#[path = "../../src/quiet.rs"]
mod quiet;
#[path = "../../../install/examples/return_reader.rs"]
mod reader;
#[cfg(feature = "stock-recovery")]
#[path = "../../src/stock_recovery.rs"]
mod recovery;
#[cfg(feature = "stock-recovery")]
#[path = "stock_io.rs"]
mod recovery_io;
#[cfg(feature = "stock-recovery")]
#[path = "../../../install/src/stock_return.rs"]
mod stock_return;
use reader::inventory;
#[path = "../../src/session_source.rs"]
mod session_source;
#[path = "../../src/source.rs"]
mod source;
#[path = "../../src/preservation_transport.rs"]
mod transport;
#[path = "../../../install/src/whole_return.rs"]
mod whole_return;
#[path = "../../src/wire.rs"]
mod wire;
include!("shared.rs");
#[path = "return_target.rs"]
mod target;
use final_boot::Target as _;
use phoenix_ram_cooling::{Worker, consume_reports};
use plan::{Hash, Plan};
use std::cell::Cell;
use std::io::Write;
use std::sync::mpsc;
use target::{Disks, flush};

const SECTORS: u64 = TOTAL / 512;
const LINKS: [u8; 6] = [0, 1, 2, 3, 4, 5];

fn halt(command: libc::c_int) -> ! {
    // SAFETY: only after checking PID 1 and QEMU virt PCI UFS.
    unsafe {
        libc::reboot(command);
    }
    loop {
        std::thread::park()
    }
}
static EVENTS: std::sync::OnceLock<File> = std::sync::OnceLock::new();
fn power_off(result: io::Result<()>) -> ! {
    if result.is_err()
        && let Some(mut tty) = EVENTS.get()
    {
        let _ = tty.write(b"RETURN battery emergency\n");
    }
    halt(libc::LINUX_REBOOT_CMD_POWER_OFF)
}
fn expired(_: transport::Phase) -> ! {
    halt(libc::LINUX_REBOOT_CMD_RESTART)
}

fn cooling() -> io::Result<Worker> {
    fs::create_dir_all("/thermal/thermal_zone0")?;
    fs::write("/thermal/thermal_zone0/type", "gpu-bottom-thermal\n")?;
    fs::write("/thermal/thermal_zone0/temp", "62000\n")?;
    let uart = File::options().read(true).write(true).open("/dev/ttyS0")?;
    let (tx, rx) = mpsc::sync_channel(1);
    let worker = Worker::start(
        uart.into(),
        Path::new("/thermal"),
        consume_reports(
            |_| halt(libc::LINUX_REBOOT_CMD_POWER_OFF),
            move |r, _| {
                if r.current_zones == 1
                    && r.hottest_now_mc == Some(62000)
                    && r.acknowledged.map(|v| v.0) == Some(30)
                    && r.rpm.map(|v| v.0) == Some(2317)
                    && r.fault.is_none()
                    && !r.request_power_off
                {
                    let _ = tx.try_send(());
                }
            },
        ),
    )?;
    require(
        rx.recv_timeout(Duration::from_secs(4)).is_ok(),
        "fan startup",
    )?;
    println!("RETURN fan ready");
    Ok(worker)
}

fn pin(path: &str) -> io::Result<Hash> {
    fs::read(path)?.try_into().map_err(|_| inventory::invalid())
}

fn mounted(disks: &Disks) -> io::Result<()> {
    let rows = disks.scan()?.rows;
    let boot = disks.open(&rows[4], false)?;
    let plan = Plan::parse(&fs::read("/wire.plan")?)?;
    require(plan.boot && plan.guarded(), "guarded pair")?;
    plan.admit_boot(&rows, &boot, &disks.open(&rows[0], false)?)?;
    let run = |args: &[&str]| {
        require(
            std::process::Command::new("/busybox")
                .args(args)
                .status()?
                .success(),
            "ext4 operation",
        )
    };
    for module in ["crc32c_generic", "crc16", "mbcache", "jbd2", "ext4"] {
        run(&["insmod", &format!("/{module}.ko")])?;
    }
    fs::create_dir("/state")?;
    disks.scan()?;
    run(&[
        "mount",
        "-t",
        "ext4",
        &format!("/dev/{}", rows[0].node),
        "/state",
    ])?;
    run(&[
        "dd",
        "if=/dev/urandom",
        "of=/state/witness",
        "bs=1048576",
        &format!("count={WRITE_MIB}"),
    ])?;
    require(
        fs::metadata("/state/witness")?.len() == WRITE_MIB << 20,
        "short witness",
    )?;
    run(&["sync"])?;
    run(&["umount", "/state"])?;
    drop(boot);
    capture::inspect()?;
    disks.scan()?;
    println!("RETURN unmounted");
    Ok(())
}

fn install(disks: &Disks, port: &mut File, boot: bool) -> io::Result<()> {
    let raw = fs::read("/wire.plan")?;
    let plan = Plan::parse(&raw)?;
    require(
        raw.starts_with(b"FRICOI02") && plan.boot == boot,
        "install role",
    )?;
    protocol::session(port, &pin("/key")?, &raw, |input| {
        let rows = disks.scan()?.rows;
        let (row, state) = plan.select(&rows)?;
        let mut disk = disks.open(row, true)?;
        let admit = |file: &File| {
            disks.scan()?;
            plan.admit_boot(&rows, file, &disks.open(state, false)?)
        };
        if boot {
            admit(&disk)?;
        }
        plan.deliver_checked(&mut disk, |_, buf| input.read_exact(buf), admit)?;
        flush(&disk)?;
        drop(disk);
        let mut fresh = disks.open(row, false)?;
        plan.verify(&mut fresh)?;
        if !boot {
            plan.check_state(&fresh)?;
        }
        disks.scan()?;
        Ok(())
    })
}

// Faults are fixed in the generated initramfs. The unsolicited verified
// reply is the only output after the expected greetings and boot contact.
struct Link<'a> {
    file: File,
    phase: &'a str,
    sent: Cell<usize>,
    received: Cell<usize>,
    fault: Cell<bool>,
}
impl Read for &Link<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.phase == "cut" && self.received.get() == 4 * 65 + plan::BLOCK {
            self.fault.set(true);
            return Ok(0);
        }
        let n = (&self.file).read(buf)?;
        self.received.set(self.received.get() + n);
        Ok(n)
    }
}
impl Write for &Link<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let hello = b"FRICO_INSTALL_V1\n".len() + 96;
        if (self.phase == "data-loss" && self.sent.get() == 5 * hello)
            || (self.phase == "boot-loss" && self.sent.get() == hello + 64)
        {
            self.fault.set(true);
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let n = (&self.file).write(buf)?;
        self.sent.set(self.sent.get() + n);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        (&self.file).flush()
    }
}

fn run(phase: &str, disks: &mut Disks) -> io::Result<()> {
    if phase == "use" {
        return mounted(disks);
    }
    if phase == "cold" {
        disks.hold_inputs()?;
        let raw = fs::read("/operation")?;
        let op = final_boot::Operation::parse(&raw, pin("/approved")?, TOTAL)?;
        match op.classify(disks) {
            Ok(state) => println!("RETURN cold {state:?}"),
            Err(e) if e.to_string() == "userdata differs" => println!("RETURN cold Different"),
            Err(e) => return Err(e),
        }
        return disks.report();
    }
    let mut port = File::options()
        .read(true)
        .write(true)
        .open("/dev/vport0p1")?;
    port.write_all(b"READY\n")?;
    #[cfg(feature = "paired-recovery")]
    if phase.starts_with("paired-") {
        return paired_io::run(phase, disks, &port);
    }
    #[cfg(feature = "stock-recovery")]
    if phase == "stock" {
        let initial = disks.scan()?;
        let request = recovery::Request::new(
            fs::read("/geometry.txt")?,
            &fs::read("/stock.plan")?,
            &pin("/stock.key")?,
            &initial,
        )?;
        request
            .run(&port, initial, || disks.scan(), expired)
            .map_err(|(_, e)| e)?;
        println!("STOCK verified and acknowledged");
        return Ok(());
    }
    if phase == "measure" {
        let initial = disks.scan()?;
        let request = measurement::Request::new(
            inventory::geometry(&initial.rows)?,
            &fs::read("/measure.plan")?,
            &fs::read("/recipient.der")?,
            &initial,
        )?;
        return request
            .run(&port, initial, || disks.scan(), expired)
            .map_err(|(_, e)| e);
    }
    if matches!(phase, "boot" | "stage") {
        return install(disks, &mut port, phase == "boot");
    }
    let key = pin("/key")?;
    let link = Link {
        file: port,
        phase,
        sent: Cell::new(0),
        received: Cell::new(0),
        fault: Cell::new(false),
    };
    let result = match phase {
        "data" | "data-loss" | "cut" | "battery" => {
            let pins = whole_return::Pins {
                wire: pin("/table.pin")?,
                context: pin("/context.pin")?,
                measurement: pin("/baseline.pin")?,
                original: pin("/original")?,
                links: LINKS,
                total: TOTAL,
            };
            let evidence: [u8; 562] = fs::read("/baseline")?
                .try_into()
                .map_err(|_| inventory::invalid())?;
            let op = whole_return::Return {
                pins: &pins,
                wire: &fs::read("/table")?,
                context: &fs::read("/context")?,
                measurement: &evidence,
            };
            if phase == "battery" {
                fs::rename("/hot", "/battery/temp")?;
            }
            op.session(disks, &mut &link, &key)
        }
        "final" | "boot-loss" | "refuse" => {
            disks.hold_inputs()?;
            let raw = fs::read("/operation")?;
            let op = final_boot::Operation::parse(&raw, pin("/approved")?, TOTAL)?;
            op.transfer(disks, &link, &key)
        }
        _ => return Err(inventory::invalid()),
    };
    match phase {
        "data-loss" | "boot-loss" => require(
            link.fault.get() && result.is_err_and(|e| e.kind() == io::ErrorKind::BrokenPipe),
            "missing verified reply fault",
        ),
        "cut" => require(
            link.fault.get() && result.is_err_and(|e| e.kind() == io::ErrorKind::UnexpectedEof),
            "wrong interruption",
        ),
        "refuse" => require(
            result.is_err_and(|e| e.to_string() == "userdata differs")
                && link.sent.get() == b"FRICO_INSTALL_V1\n".len() + 96,
            "unexpected boot outcome",
        ),
        _ => result,
    }
}

fn main() -> io::Result<()> {
    require(std::process::id() == 1, "RAM PID 1")?;
    let host = controller()?;
    quiet::check()?;
    let phase = fs::read_to_string("/phase")?;
    use std::os::unix::fs::OpenOptionsExt;
    EVENTS
        .set(
            File::options()
                .write(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
                .open("/dev/ttyAMA0")?,
        )
        .unwrap();
    let monitor = battery::Monitor::try_start(Path::new("/battery"))?;
    let limit = watchdog(&phase);
    std::thread::Builder::new().spawn(move || {
        std::thread::sleep(Duration::from_secs(limit));
        halt(libc::LINUX_REBOOT_CMD_RESTART)
    })?;
    let worker = cooling()?;
    let result = (|| {
        let mut disks = Disks::discover(host, &phase)?;
        println!(
            "RETURN boot {}",
            fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()
        );
        run(&phase, &mut disks)?;
        disks.scan()?;
        Ok::<_, io::Error>(())
    })();
    worker.stop().map_err(|_| io::Error::other("fan join"))?;
    battery::finish(Some(monitor));
    match result {
        Ok(()) => println!("RETURN completed {phase}"),
        Err(e) => {
            println!("RETURN failed {e}");
            halt(libc::LINUX_REBOOT_CMD_RESTART)
        }
    }
    power_off(Ok(()))
}
