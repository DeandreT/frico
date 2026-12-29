// SPDX-License-Identifier: MIT
//! Private QEMU UFS comparison. No device or operation choice on the wire.
#[allow(dead_code)]
#[path = "return_reader.rs"]
mod reader;
use reader::inventory;
#[path = "../src/plan.rs"]
mod plan;
#[path = "../src/protocol.rs"]
mod protocol;
#[allow(dead_code)]
#[path = "../../full/src/transport.rs"]
mod transport;

use inventory::{Partition, open_checked};
use plan::{BLOCK, Plan, hash};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

const SIZE: usize = 64 << 20;
const END: usize = SIZE - 4096;
const TOTAL: usize = SIZE + 1_908_736;
const CUT: usize = 2 * BLOCK;
const ARMED: [u8; 4096] = [b'X'; 4096];

fn require(ok: bool, why: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(why))
    }
}

// Only raw_tty is used. Gadget setup is unavailable here.
fn mount(_: &str, _: &str, _: &str, _: libc::c_ulong, _: &str) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

fn flush_disk(file: &File) -> io::Result<()> {
    file.sync_all()?;
    // SAFETY: BLKFLSBUF takes no pointer, on our exclusive generated partition.
    if unsafe { libc::ioctl(file.as_raw_fd(), 0x1261, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read_data(file: &File) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; TOTAL];
    file.read_exact_at(&mut bytes, 0)?;
    Ok(bytes)
}

fn matches(bytes: &[u8], name: &str) -> io::Result<()> {
    require(
        hash(bytes).as_slice() == fs::read(format!("/{name}"))?,
        "measurement mismatch",
    )
}

// The original page travels in its normal authenticated chunk. Hold it
// back until the reopened body and the local zero range pass verification.
struct Body {
    file: File,
    at: usize,
    page: Option<Vec<u8>>,
}

impl Write for Body {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let end = self.at + buf.len();
        if self.at < SIZE && end > END {
            require(end == SIZE && self.at <= END, "unaligned guard chunk")?;
            self.file
                .write_all_at(&buf[..END - self.at], self.at as u64)?;
            self.page = Some(buf[END - self.at..].to_vec());
        } else {
            self.file.write_all_at(buf, self.at as u64)?;
        }
        self.at = end;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn interrupted(data: &[u8]) -> io::Result<()> {
    matches(&data[..CUT], "restored")?;
    matches(&data[CUT..END], "survivor")?;
    matches(&data[SIZE..], "tail")?;
    require(
        data[BLOCK..CUT].iter().all(|b| *b == 0)
            && data[1080..1082] != [0x53, 0xef]
            && data[END..SIZE] == ARMED,
        "unknown interruption",
    )
}

fn recover(
    rows: &[Partition],
    plan: &Plan,
    wire: &mut dyn Read,
    phase: &str,
    stable: &dyn Fn() -> io::Result<()>,
) -> io::Result<()> {
    let (target, _) = plan.select(rows)?;
    require(
        !plan.boot && !plan.guarded() && plan.bytes == TOTAL as u64,
        "full userdata only",
    )?;
    let stock = Plan::parse(&fs::read("/context")?)?;
    require(stock.boot && stock.guarded(), "paired context")?;
    stock.select(rows)?;
    let boot = open_checked(&rows[4], File::options().read(true))?;
    reader::read_only(&boot, true)?;
    let context = || {
        stable()?;
        reader::read_only(&boot, false)?;
        inventory::check_file(&rows[4], &boot)?;
        stock.check_context(rows, &boot)?;
        let mut marker = Vec::new();
        open_checked(&rows[5], File::options().read(true))?.read_to_end(&mut marker)?;
        matches(&marker, "target")
    };
    context()?;
    let disk = open_checked(target, File::options().read(true))?;
    let before = read_data(&disk)?;
    if phase == "replay" {
        interrupted(&before)?;
        require(stock.check_state(&disk).is_err(), "Linux header survived")?;
    } else {
        stock.admit_boot(rows, &boot, &disk)?;
        matches(&before, "used")?;
    }
    drop(disk);
    let writable = || open_checked(target, File::options().read(true).write(true));
    let disk = writable()?;
    require(read_data(&disk)? == before, "late drift")?;
    if phase != "replay" {
        disk.write_all_at(&ARMED, END as u64)?;
        flush_disk(&disk)?;
    }
    let mut armed = before;
    armed[END..SIZE].copy_from_slice(&ARMED);
    require(read_data(&disk)? == armed, "exclusion readback")?;
    context()?;
    println!("EXCLUSION_READBACK");
    let mut body = Body {
        file: disk,
        at: 0,
        page: None,
    };
    let delivery = plan.deliver_checked(
        &mut body,
        |at, buf| {
            if phase == "cut" && at == CUT as u64 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            wire.read_exact(buf)
        },
        |_| unreachable!(),
    );
    flush_disk(&body.file)?;
    drop(body.file);
    let disk = open_checked(target, File::options().read(true))?;
    let mut actual = read_data(&disk)?;
    drop(disk);
    context()?;
    if phase == "cut" {
        require(
            body.at == CUT && delivery.is_err_and(|e| e.kind() == io::ErrorKind::Interrupted),
            "cut boundary",
        )?;
        interrupted(&actual)?;
        println!("CUT_READBACK 8388608");
        return Err(io::ErrorKind::Interrupted.into());
    }
    delivery?;
    require(
        body.at == TOTAL && actual[END..SIZE] == ARMED,
        "exclusion lost",
    )?;
    let page = body.page.ok_or_else(inventory::invalid)?;
    actual[END..SIZE].copy_from_slice(&page);
    plan.verify(&mut io::Cursor::new(&actual))?;
    matches(&actual, "original")?;
    println!("BODY_READBACK");
    let disk = writable()?;
    disk.write_all_at(&page, END as u64)?;
    flush_disk(&disk)?;
    drop(disk);
    let mut reopened = open_checked(target, File::options().read(true))?;
    plan.verify(&mut reopened)?;
    matches(&read_data(&reopened)?, "original")?;
    context()?;
    println!("PAGE_LAST_FULL_READBACK");
    Ok(())
}

// Fail the verified reply write, only after the session callback succeeded.
struct Link(File, std::rc::Rc<std::cell::Cell<bool>>);
impl Read for Link {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.0.read(b)
    }
}
impl Write for Link {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.1.get() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.0.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn main() -> io::Result<()> {
    let phase = fs::read_to_string("/phase")?;
    let phase = phase.as_str();
    require(
        matches!(phase, "stage" | "boot" | "use" | "ack" | "cut" | "replay"),
        "fixture phase",
    )?;
    let (host, rows) = reader::discover()?;
    let stable = || require(reader::scan(&host)? == rows, "changed inventory");
    let raw = fs::read("/wire.plan")?;
    let plan = Plan::parse(&raw)?;
    println!(
        "WIRE_BOOT {}",
        fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()
    );
    if phase == "use" {
        let boot = open_checked(&rows[4], File::options().read(true))?;
        reader::read_only(&boot, true)?;
        plan.admit_boot(
            &rows,
            &boot,
            &open_checked(&rows[0], File::options().read(true))?,
        )?;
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
            "count=12",
        ])?;
        require(
            fs::metadata("/state/witness")?.len() == 12 << 20,
            "short witness",
        )?;
        run(&["sync"])?;
        run(&["umount", "/state"])?;
        println!("USED_UNMOUNTED");
        return stable();
    }
    let key = fs::read("/key")?
        .try_into()
        .map_err(|_| inventory::invalid())?;
    let lose = std::rc::Rc::new(std::cell::Cell::new(false));
    let mut link = Link(transport::raw_tty("/dev/hvc0")?, lose.clone());
    link.write_all(b"READY\n")?;
    let result = protocol::session(&mut link, &key, &raw, |wire| {
        stable()?;
        if phase == "stage" || phase == "boot" {
            require(
                plan.guarded() && plan.boot == (phase == "boot"),
                "install role",
            )?;
            let (target, state) = plan.select(&rows)?;
            let mut disk = open_checked(target, File::options().read(true).write(true))?;
            let admit = |file: &File| {
                stable()?;
                plan.admit_boot(
                    &rows,
                    file,
                    &open_checked(state, File::options().read(true))?,
                )
            };
            if plan.boot {
                admit(&disk)?;
            }
            plan.deliver_checked(&mut disk, |_, b| wire.read_exact(b), admit)?;
            flush_disk(&disk)?;
            plan.verify(&mut disk)?;
            if !plan.boot {
                plan.check_state(&disk)?;
            }
            stable()?;
            println!("INSTALL_READBACK {phase}");
        } else {
            recover(&rows, &plan, wire, phase, &stable)?;
            lose.set(phase == "replay");
        }
        Ok(())
    });
    match phase {
        "cut" => require(
            result.is_err_and(|e| e.kind() == io::ErrorKind::Interrupted),
            "unexpected completion",
        ),
        "replay" => {
            require(
                lose.get() && result.is_err_and(|e| e.kind() == io::ErrorKind::BrokenPipe),
                "reply fault",
            )?;
            println!("VERIFIED_REPLY_LOST");
            Ok(())
        }
        _ => {
            result?;
            println!("ACKED {phase}");
            Ok(())
        }
    }
}
