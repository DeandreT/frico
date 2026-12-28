// SPDX-License-Identifier: MIT
//! Six-LUN RAM PID 1. Separate simulated fan UART, PL011 and data port.
use phoenix_ram_cooling::{Fault, Worker, consume_reports};
use rsa::{RsaPublicKey, pkcs8::DecodePublicKey};
use std::io::Write;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicUsize, Ordering},
    mpsc,
};

#[path = "../../full/src/battery.rs"]
mod battery;
#[path = "../src/capture.rs"]
mod capture;
#[path = "lun/observation.rs"]
mod observation;
#[path = "../src/quiet.rs"]
mod quiet;
#[path = "../src/session_source.rs"]
mod session_source;
#[path = "../src/preservation_transport.rs"]
mod transport;
include!("lun/shared.rs");
include!("lun/source.rs");

struct CheckedWriter<'a>(transport::Port<'a>, &'a Partition);

impl Write for CheckedWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        busy(claim(self.1))?;
        let n = self.0.write(bytes)?;
        busy(claim(self.1))?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        busy(claim(self.1))?;
        self.0.flush()
    }
}

const TEMP: &str = "/thermal/thermal_zone0/temp";

// Fixture-only, separate from stdout's lock and the paced data descriptor.
// A dropped diagnostic fails the host assertion; shutdown never awaits it.
static EVENTS: OnceLock<File> = OnceLock::new();

fn event(bytes: &[u8]) {
    if let Some(mut tty) = EVENTS.get() {
        let _ = tty.write(bytes);
    }
}

fn cooling() -> io::Result<(Worker, Arc<AtomicUsize>)> {
    fs::create_dir_all("/thermal/thermal_zone0")?;
    fs::write("/thermal/thermal_zone0/type", "gpu-bottom-thermal\n")?;
    fs::write(TEMP, "62000\n")?;
    let uart = File::options().read(true).write(true).open("/dev/ttyS0")?;
    let samples = Arc::new(AtomicUsize::new(0));
    let count = samples.clone();
    let (tx, rx) = mpsc::sync_channel(1);
    let mut boosted = false;
    let worker = Worker::start(
        uart.into(),
        Path::new("/thermal"),
        consume_reports(
            |r| {
                if r.hot_warning
                    && r.request_power_off
                    && r.fault == Some(Fault::Stalled)
                    && r.current_zones == 2
                    && r.hottest_mean_mc == Some(96000)
                    && r.acknowledged.map(|v| v.0) == Some(100)
                    && r.rpm.map(|v| v.0) == Some(0)
                {
                    event(b"PRESERVE sustained hot stall shutdown\n");
                }
                power_off(Ok(()))
            },
            move |r, _| {
                if !boosted
                    && r.current_zones == 2
                    && r.hottest_now_mc == Some(96000)
                    && r.boosting
                    && r.target == 100
                    && r.acknowledged.map(|v| v.0) == Some(100)
                {
                    boosted = true;
                    event(b"PRESERVE late zone acknowledged 100\n");
                }
                let healthy = r.current_zones == 1
                    && r.hottest_now_mc == Some(62000)
                    && r.acknowledged.map(|v| v.0) == Some(30)
                    && r.rpm.map(|v| v.0) == Some(2317)
                    && r.fault.is_none()
                    && !r.request_power_off;
                if healthy {
                    count.fetch_add(1, Ordering::Relaxed);
                }
                let _ = tx.try_send(healthy);
            },
        ),
    )?;
    require(
        rx.recv_timeout(Duration::from_secs(4)) == Ok(true),
        "fan duty/RPM",
    )?;
    println!("PRESERVE fan 30 2317");
    Ok((worker, samples))
}

fn run(host: &Path, rows: &[Partition], case: &str) -> io::Result<()> {
    // Worker has cached its sensor descriptor. No block fd is open yet.
    quiet::holders(rows)?;
    // Battery reads can close a transient fd between readdir and stat.
    // Repeat the entire inspection once; never skip an unexamined entry.
    match quiet::check() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => quiet::check()?,
        result => result?,
    }
    let layout = fixture_layout(host)?;
    let p =
        source::select(rows, &layout).map_err(|_| io::Error::other("fixture layout mismatch"))?;
    let recipient = RsaPublicKey::from_public_key_der(&fs::read("/recipient.der")?)
        .map_err(|_| inventory::invalid())?;
    // A dedicated virtio serial port has no line discipline or console traffic.
    let port = File::options()
        .read(true)
        .write(true)
        .open("/dev/vport0p1")?;
    if matches!(case, "capture-boost" | "capture-battery" | "capture-stall") {
        let mut console = File::open("/dev/ttyAMA0")?;
        let battery = case == "capture-battery";
        std::thread::spawn(move || {
            let mut signal = [0; 4];
            console.read_exact(&mut signal).unwrap();
            assert_eq!(&signal, b"add\n");
            fs::create_dir("/new-zone").unwrap();
            fs::write("/new-zone/type", "cpu1-thermal\n").unwrap();
            fs::write("/new-zone/temp", "96000\n").unwrap();
            fs::rename("/new-zone", "/thermal/thermal_zone7").unwrap();
            if battery {
                console.read_exact(&mut signal).unwrap();
                assert_eq!(&signal, b"hot\n");
                fs::rename("/hot", "/battery/temp").unwrap();
            }
        });
    }
    if matches!(case, "blocked" | "late" | "capture-blocked") {
        let blocked = case != "late";
        let mut console = File::open("/dev/ttyAMA0")?;
        std::thread::spawn(move || {
            let mut signal = [0; 4];
            if blocked {
                console.read_exact(&mut signal).unwrap();
                assert_eq!(&signal, b"fan\n");
                File::options()
                    .write(true)
                    .open(TEMP)
                    .unwrap()
                    .write_all_at(b"96000", 0)
                    .unwrap();
            }
            console.read_exact(&mut signal).unwrap();
            assert_eq!(&signal, b"hot\n");
            fs::rename("/hot", "/battery/temp").unwrap();
        });
    }
    println!("PRESERVE quiet");
    if case.starts_with("capture-") {
        let scan = || {
            require(controller()? == host, "fixture controller changed")?;
            let now = session_source::scan(Path::new("/sys"), host)?;
            require(now.rows == rows, "fixture inventory changed")?;
            Ok(now)
        };
        let initial = scan()?;
        let request = capture::Request::new(
            layout,
            &fs::read("/state.plan")?,
            &fs::read("/recipient.der")?,
            &initial,
        )?;
        let outcome = request.run(&port, initial, scan, expired);
        drop(claim(p)?);
        println!("PRESERVE reclaimed {case}");
        return match (case, outcome) {
            ("capture-success" | "capture-interop" | "capture-boost", Ok(())) => {
                println!("PRESERVE receipt confirmed");
                Ok(())
            }
            ("capture-wrong", Err((transport::Phase::Stream, e)))
                if e.to_string() == "invalid UFS reference set" =>
            {
                println!("PRESERVE bad pin rejected");
                Ok(())
            }
            (_, other) => Err(io::Error::other(format!("capture: {other:?}"))),
        };
    }
    let limits = transport::Limits {
        greeting: Duration::from_secs(10),
        total: Duration::from_secs(60),
        idle: Duration::from_secs(22),
        receipt: Duration::from_secs(12),
    };
    let send = |link: transport::Port<'_>| {
        let result = if case.starts_with("observe-") {
            observation::send(host, rows, &layout, &recipient, link, case)
        } else {
            source::session(
                CheckedWriter(link, p),
                link,
                &layout,
                &recipient,
                rows,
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
            )
        };
        drop(claim(p)?);
        println!("PRESERVE reclaimed {case}");
        result?;
        println!("PRESERVE emitted");
        Ok(())
    };
    let result = if case.starts_with("observe-") {
        transport::session_with_start(&port, limits, expired, observation::START, send)
    } else {
        transport::session(&port, limits, expired, send)
    };
    use transport::Phase::{Receipt, Stream};
    match (case, result) {
        ("success" | "observe-success" | "observe-mismatch", Ok(())) => {
            println!("PRESERVE receipt confirmed")
        }
        ("observe-drift", Err((Stream, e))) if e.to_string() == "final link drift" => {
            println!("PRESERVE drift rejected")
        }
        ("cut", Err((Stream, e))) if e.kind() == io::ErrorKind::TimedOut => (),
        ("changed", Err((Stream, e))) if e.to_string() == "changed inventory" => (),
        ("disconnect" | "observe-disconnect", Err((Receipt, e)))
            if matches!(
                e.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof
            ) =>
        {
            println!("PRESERVE receipt disconnected")
        }
        (_, other) => {
            return Err(io::Error::other(format!(
                "unexpected transport result: {other:?}"
            )));
        }
    }
    Ok(())
}

fn halt(command: libc::c_int) -> ! {
    // SAFETY: the fixture is PID 1 on the validated QEMU machine.
    unsafe {
        libc::reboot(command);
    }
    loop {
        std::thread::park();
    }
}

fn power_off(result: io::Result<()>) -> ! {
    if result.is_err() {
        event(b"PRESERVE battery shutdown\n");
    }
    halt(libc::LINUX_REBOOT_CMD_POWER_OFF)
}

fn expired(_: transport::Phase) -> ! {
    event(b"PRESERVE watchdog timeout\n");
    // -no-reboot: a reset cannot satisfy the host's poweroff assertion.
    halt(libc::LINUX_REBOOT_CMD_RESTART)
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
            "success"
                | "cut"
                | "changed"
                | "blocked"
                | "late"
                | "disconnect"
                | "observe-success"
                | "observe-mismatch"
                | "observe-drift"
                | "observe-disconnect"
                | "capture-success"
                | "capture-interop"
                | "capture-wrong"
                | "capture-blocked"
                | "capture-boost"
                | "capture-battery"
                | "capture-stall"
        ),
        "unknown fixture",
    )?;
    quiet::check()?;
    if matches!(
        case.as_str(),
        "capture-boost" | "capture-battery" | "capture-stall"
    ) {
        EVENTS
            .set(
                File::options()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
                    .open("/dev/ttyAMA0")?,
            )
            .unwrap();
    }
    let monitor = battery::Monitor::try_start(Path::new("/battery"))?;
    let result = (|| {
        let rows = if case.starts_with("observe-") || case.starts_with("capture-") {
            fixture_rows(&host)?
        } else {
            discover(&host, true)?
        };
        let (worker, samples) = cooling()?;
        let result = run(&host, &rows, &case);
        let stop = Instant::now();
        worker.stop().map_err(|_| io::Error::other("fan join"))?;
        require(
            stop.elapsed() < Duration::from_secs(2),
            "slow fan cancellation",
        )?;
        println!(
            "PRESERVE joined samples={} stop_ms={}",
            samples.load(Ordering::Relaxed),
            stop.elapsed().as_millis()
        );
        result
    })();
    println!("PRESERVE returned");
    battery::finish(Some(monitor));
    if let Err(error) = result {
        println!("PRESERVE failed {error}");
        halt(libc::LINUX_REBOOT_CMD_RESTART);
    }
    power_off(Ok(()))
}
