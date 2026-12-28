// SPDX-License-Identifier: MIT
//! PID 1 for the isolated six-LUN guest. PL011 carries diagnostics only.
use rsa::{RsaPublicKey, pkcs8::DecodePublicKey};
use std::io::Write;

#[path = "../../full/src/battery.rs"]
mod battery;
#[path = "../src/quiet.rs"]
mod quiet;
include!("lun/shared.rs");
include!("lun/source.rs");

struct CheckedWriter<'a>(&'a File, &'a Partition);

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

fn run(host: &Path, case: &str) -> io::Result<()> {
    quiet::check()?;
    let rows = discover(host, true)?;
    quiet::holders(&rows)?;
    quiet::check()?;
    let layout = fixture_layout(host)?;
    let p =
        source::select(&rows, &layout).map_err(|_| io::Error::other("fixture layout mismatch"))?;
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
    let start = Instant::now();
    let result = source::session(
        CheckedWriter(&port, p),
        port.try_clone()?,
        &layout,
        &recipient,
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
    );
    drop(claim(p)?);
    match case {
        "cut" => require(
            result.is_err_and(|e| e.kind() == io::ErrorKind::TimedOut)
                && start.elapsed() >= Duration::from_secs(14),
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
