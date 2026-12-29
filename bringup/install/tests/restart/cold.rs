// SPDX-License-Identifier: MIT
//! Re-exec the ignored test. Only the private fixture directory survives.
use super::*;
use std::os::unix::{fs::MetadataExt, process::ExitStatusExt};

const ARMED: [u8; 4096] = [b'X'; 4096];
const MODE: &str = "FRICO_GENERATED_COLD_PHASE";

fn publish(name: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = File::create_new(name)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    File::open(name.parent().unwrap())?.sync_all()
}

fn inventory_at(dir: &Path) -> io::Result<Vec<Partition>> {
    ROLES
        .into_iter()
        .chain(["userdata", "other"])
        .enumerate()
        .map(|(i, role)| {
            let path = dir.join(role);
            let m = path.symlink_metadata()?;
            require(m.is_file() && m.nlink() == 1, "regular fixture only")?;
            Ok(row(&path, i, role, m.len() as usize))
        })
        .collect()
}

// Independently retained before arming. Device/inode only models identity
// within this private directory; the pins directory is trusted custody.
fn binding(dir: &Path, rows: &[Partition]) -> io::Result<Vec<u8>> {
    let mut record = inventory::geometry(rows)?;
    for r in rows {
        let m = fs::metadata(&r.node)?;
        record.extend(m.dev().to_le_bytes());
        record.extend(m.ino().to_le_bytes());
    }
    for name in [
        "other",
        "data.plan",
        "stock.plan",
        "final.receipt",
        "original.geometry",
        "pins/host",
    ] {
        record.extend(hash(&fs::read(dir.join(name))?));
    }
    Ok(record)
}

fn prepare() -> io::Result<tempfile::TempDir> {
    let mut rig = Rig::new()?;
    rig.install(false)?;
    rig.install(true)?;
    rig.pins.push(hex(&rig.read("final.receipt")?));
    rig.host("use")?;
    rig.host("entry")?;
    let stock = Plan::parse(&rig.read("stock.plan")?)?;
    stock.admit_boot(&rig.rows, &rig.open(0, false)?, &rig.open(4, false)?)?;
    let used = rig.read("userdata")?;
    assert!(used[..SIZE] != rig.read("state.ext4")? && used[SIZE..] == rig.originals[4][SIZE..]);
    assert!(used[..BLOCK] != rig.originals[4][..BLOCK]);
    let dir = rig.tmp.path();
    fs::create_dir(dir.join("pins"))?;
    let save = |name: &str, data: &[u8]| publish(&dir.join(name), data);
    save("pins/host", rig.pins.join("\n").as_bytes())?;
    let mut entry = noise(16);
    entry.extend(hash(&used));
    entry.extend(hash(&used[CUT..END]));
    entry.extend(hash(&used[SIZE..]));
    entry.extend(binding(dir, &rig.rows)?);
    save("entry", &entry)?;
    save("pins/entry", &hash(&entry))?;
    for r in &rig.rows {
        File::open(&r.node)?.sync_all()?;
    }
    fs::set_permissions(dir.join("boot"), fs::Permissions::from_mode(0o400))?;
    // Drop the rig, originals, plans, used bytes and pins before any worker.
    Ok(rig.tmp)
}

// The only writable target opener. Record even attempts across SIGKILL.
fn writable(row: &Partition) -> io::Result<File> {
    if row.role == "boot" {
        publish(Path::new("./boot-write"), b"attempt")?;
    }
    require(row.role == "userdata", "userdata only")?;
    let file = File::options().write(true).open(&row.node)?;
    inventory::check_file(row, &file)?;
    Ok(file)
}

// Consume the checked chunk stream, leaving the exclusion page untouched.
struct Body {
    disk: File,
    at: usize,
}
impl Write for Body {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let end = self.at + bytes.len();
        if self.at < END {
            self.disk
                .write_all_at(&bytes[..end.min(END) - self.at], self.at as u64)?;
        }
        if end > SIZE {
            let start = self.at.max(SIZE);
            self.disk
                .write_all_at(&bytes[start - self.at..], start as u64)?;
        }
        self.at = end;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.disk.flush()
    }
}

fn worker(mode: &str) -> io::Result<()> {
    let dir = std::env::current_dir()?;
    for fd in fs::read_dir("/proc/self/fd")? {
        if let Ok(path) = fd?.path().read_link() {
            require(!path.starts_with(&dir), "inherited fixture descriptor")?;
        }
    }
    require(
        dir.join("fixture-only").is_file() && dir.metadata()?.mode() & 0o077 == 0,
        "private fixture",
    )?;
    let rows = inventory_at(&dir)?;
    require(Path::new("entry").is_file(), "missing entry")?;
    let entry = fs::read("entry")?;
    let check = || {
        require(
            fs::read("pins/entry")? == hash(&entry)
                && fs::read("entry")? == entry
                && entry.get(112..) == Some(binding(&dir, &rows)?.as_slice()),
            "operation or target",
        )
    };
    check()?;
    let pins: Vec<_> = fs::read_to_string("pins/host")?
        .lines()
        .map(String::from)
        .collect();
    let stock = Plan::parse(&fs::read("stock.plan")?)?;
    let raw = fs::read("data.plan")?;
    let plan = Plan::parse(&raw)?;
    plan.select(&rows)?;
    stock.select(&rows)?;
    require(
        !plan.boot && plan.bytes == TOTAL as u64 && rows[4].sectors * 512 == plan.bytes,
        "whole data",
    )?;
    let context = || {
        check()?;
        stock.check_context(&rows, &File::open("boot")?)
    };
    context()?;
    require(
        captured(&plan, &mut File::open("preserved/userdata.img")?).is_ok(),
        "changed backup",
    )?;
    let first = mode == "cut";
    let before = fs::read("userdata")?;
    let admit = stock.admit_boot(&rows, &File::open("boot")?, &File::open("userdata")?);
    if first {
        admit?;
        require(hash(&before) == entry[16..48], "changed used state")?;
    } else {
        let original = fs::read("preserved/userdata.img")?;
        require(
            admit.is_err()
                && before[1080..1082] != [0x53, 0xef]
                && original.get(..CUT) == Some(&before[..CUT])
                && before[BLOCK..CUT].iter().all(|b| *b == 0)
                && hash(&before[CUT..END]) == entry[48..80]
                && before[END..SIZE] == ARMED
                && hash(&before[SIZE..]) == entry[80..112],
            "unknown cut",
        )?;
    }
    // The feeder independently revalidates the backup, pair and receipt
    // and reconstructs the same plan before it can authenticate a write.
    let (mut rx, tx) = UnixStream::pair()?;
    rx.set_read_timeout(Some(Duration::from_secs(45)))?;
    let disconnect = rx.try_clone()?;
    let mut host = client(&dir, "data", &pins)
        .stdin(Stdio::from(OwnedFd::from(tx)))
        .spawn()?;
    let mut verified = false;
    let result = protocol::session(&mut rx, &[11; 32], &raw, |wire| {
        context()?;
        require(fs::read("userdata")? == before, "late drift")?;
        if first {
            let disk = writable(&rows[4])?;
            disk.write_all_at(&ARMED, END as u64)?;
            disk.sync_all()?;
            drop(disk);
        }
        let mut page = [0; 4096];
        File::open("userdata")?.read_exact_at(&mut page, END as u64)?;
        require(page == ARMED, "exclusion")?;
        let mut body = Body {
            disk: writable(&rows[4])?,
            at: 0,
        };
        plan.deliver_checked(
            &mut body,
            |offset, chunk| {
                if first && offset == CUT as u64 {
                    // No error return, cleanup, post-cut sync or session teardown.
                    host.kill()?;
                    assert_eq!(host.wait()?.signal(), Some(libc::SIGKILL));
                    eprintln!("feeder killed at {offset}; killing receiver");
                    // SAFETY: SIGKILL takes no pointer and targets this worker.
                    unsafe { libc::raise(libc::SIGKILL) };
                    unreachable!()
                }
                wire.read_exact(chunk)
            },
            |_| unreachable!(),
        )?;
        require(body.at == TOTAL, "short body")?;
        if mode == "damage" {
            body.disk.write_all_at(b"?", TOTAL as u64 - 1)?;
        }
        body.disk.sync_all()?;
        drop(body);
        let saved = fs::read("preserved/userdata.img")?;
        plan.verify(&mut io::Cursor::new(&saved))?;
        let body = fs::read("userdata")?;
        context()?;
        require(
            body.len() == TOTAL
                && saved.len() == TOTAL
                && body[..END] == saved[..END]
                && body[END..SIZE] == ARMED
                && body[SIZE..] == saved[SIZE..],
            "body readback",
        )?;
        let disk = writable(&rows[4])?;
        disk.write_all_at(&saved[END..SIZE], END as u64)?;
        disk.sync_all()?;
        drop(disk);
        captured(&plan, &mut File::open("userdata")?)?;
        require(
            client(&dir, "check", &pins).status()?.success(),
            "independent full comparison",
        )?;
        context()?;
        verified = true;
        if mode == "lost" {
            disconnect.shutdown(Shutdown::Write)?;
        }
        Ok(())
    });
    drop(rx);
    drop(disconnect);
    let status = host.wait()?;
    if mode == "lost" {
        require(
            verified
                && result.unwrap_err().kind() == io::ErrorKind::BrokenPipe
                && status.code() == Some(4)
                && !Path::new("data.receipt").exists(),
            "lost reply",
        )
    } else {
        result?;
        require(
            verified && status.success() && fs::read("data.receipt")? == hash(&raw),
            "acknowledged",
        )
    }
}

#[test]
#[ignore = "private generated records; see tests/USED-RETURN.md"]
fn cold_restart() -> io::Result<()> {
    if let Ok(mode) = std::env::var(MODE) {
        let result = worker(&mode);
        if let Some(reason) = mode.strip_prefix("reject:") {
            assert_eq!(result.unwrap_err().to_string(), reason);
        } else if mode == "damage" {
            assert_eq!(result.unwrap_err().to_string(), "body readback");
        } else {
            result?;
        }
        return Ok(());
    }
    for outcome in ["damage", "lost", "ack"] {
        let tmp = prepare()?;
        eprintln!("fresh generated series: {outcome}");
        let dir = tmp.path();
        let run = |mode: &str| -> io::Result<()> {
            let status = Command::new(std::env::current_exe()?)
                .current_dir(dir)
                .args([
                    "--ignored",
                    "--exact",
                    "authenticated::cold::cold_restart",
                    "--nocapture",
                ])
                .env(MODE, mode)
                .stdin(Stdio::null())
                .status()?;
            assert!(!dir.join("boot-write").exists());
            if mode == "cut" {
                assert_eq!(status.signal(), Some(libc::SIGKILL));
            } else {
                assert!(status.success());
            }
            Ok(())
        };
        let boot = dir.join("boot");
        let stamp = boot.metadata()?.modified()?;
        run("cut")?;
        assert!(!dir.join("data.receipt").exists());
        let data = dir.join("userdata");
        if outcome == "ack" {
            let entry = dir.join("entry");
            let hidden = dir.join("withheld");
            fs::rename(&entry, &hidden)?;
            run("reject:missing entry")?;
            fs::rename(hidden, entry)?;
            // Keep the verifier's read-only original intact.
            let backup = dir.join("preserved/userdata.img");
            let retained = dir.join("retained");
            fs::rename(&backup, &retained)?;
            let mut damaged = fs::read(&retained)?;
            damaged[END] ^= 1;
            fs::write(&backup, damaged)?;
            fs::set_permissions(&backup, fs::Permissions::from_mode(0o400))?;
            run("reject:changed backup")?;
            fs::rename(retained, backup)?;
            for (name, at, reason) in [
                ("entry", 0, "operation or target"),
                ("pins/host", 0, "operation or target"),
                ("final.receipt", 0, "operation or target"),
                ("recovery", 0, "installed context mismatch"),
                ("dtbo", 0, "installed context mismatch"),
                ("vbmeta", 0, "installed context mismatch"),
                ("userdata", 0, "unknown cut"),
                ("userdata", BLOCK, "unknown cut"),
                ("userdata", CUT, "unknown cut"),
                ("userdata", END, "unknown cut"),
                ("userdata", TOTAL - 1, "unknown cut"),
            ] {
                let file = File::options()
                    .read(true)
                    .write(true)
                    .open(dir.join(name))?;
                let mut byte = [0];
                file.read_exact_at(&mut byte, at as u64)?;
                file.write_all_at(&[byte[0] ^ 1], at as u64)?;
                drop(file);
                let before = data.metadata()?.modified()?;
                run(&format!("reject:{reason}"))?;
                assert_eq!(data.metadata()?.modified()?, before);
                File::options()
                    .write(true)
                    .open(dir.join(name))?
                    .write_all_at(&byte, at as u64)?;
            }
            let old = dir.join("displaced");
            fs::rename(&data, &old)?;
            fs::copy(&old, &data)?;
            run("reject:operation or target")?;
            fs::rename(old, &data)?;
        }
        run(outcome)?;
        assert_eq!(stamp, boot.metadata()?.modified()?);
        assert_eq!(dir.join("data.receipt").exists(), outcome == "ack");
        if outcome == "damage" {
            assert!(fs::read(data)?[END..SIZE] == ARMED);
        } else {
            assert!(fs::read(data)? == fs::read(dir.join("preserved/userdata.img"))?);
        }
    }
    Ok(())
}
