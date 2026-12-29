// SPDX-License-Identifier: MIT
//! Actual protected measurement, separate authenticated return and detached oracle.
use super::*;
use inventory::Partition;
use plan::hash;
use std::cell::{Cell, RefCell};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::time::Duration;
use stock_return::{Approval, StockTarget};
use whole_return::Target;

mod adapter;
mod interrupted;
mod trial;

const LINKS: [u8; 6] = [2, 5, 3, 0, 1, 4];
const END: u64 = PREFIX - 4096;

fn stamp(f: &File) -> io::Result<(u64, u64, i64, i64)> {
    let m = f.metadata()?;
    assert!(m.is_file() && m.nlink() == 1);
    Ok((m.dev(), m.ino(), m.ctime(), m.ctime_nsec()))
}

struct Files<'a> {
    dir: &'a Path,
    case: &'a str,
    before: (u64, u64, i64, i64),
    opens: Cell<usize>,
    writes: RefCell<Vec<(u64, usize)>>,
    window: Option<std::ops::Range<u64>>,
}

impl Target for Files<'_> {
    fn scan(&self) -> io::Result<(Vec<Partition>, [u8; 6])> {
        let mut links = LINKS;
        let mut rows = inventory_at(self.dir).rows;
        if self.case == "boot" {
            rows[0].node = self.dir.join("bad-padding").to_str().unwrap().into();
        }
        if self.case == "links" {
            links.swap(0, 1);
        }
        Ok((rows, links))
    }
    fn read_only(&self, row: &Partition) -> io::Result<File> {
        inventory::open_checked(row, File::options().read(true))
    }
    fn userdata(&self, row: &Partition) -> io::Result<File> {
        assert_eq!(row.role, "userdata");
        assert_eq!(Path::new(&row.node), self.dir.join("current"));
        self.opens.set(self.opens.get() + 1);
        let file = File::options().read(true).write(true).open(&row.node)?;
        if self.case == "claim" {
            file.write_all_at(b"?", TOTAL - 1)?;
        }
        Ok(file)
    }
    fn invalidate(&self, file: &File) -> io::Result<()> {
        if self.case == "late" {
            file.write_all_at(b"?", TOTAL - 1)?;
        }
        require(self.case != "invalidate", "injected invalidation failure")
    }
}

impl StockTarget for Files<'_> {
    fn unchanged(&self, file: &File) -> io::Result<()> {
        require(stamp(file)? == self.before, "changed claim")
    }
    fn write_at(&self, file: &File, at: u64, bytes: &[u8]) -> io::Result<()> {
        // The wire still authenticates whole chunks. Only the detached
        // comparison can narrow writes in the interrupted-file exercise.
        let (at, bytes) = if let Some(window) = &self.window {
            let start = at.max(window.start);
            let end = (at + bytes.len() as u64).min(window.end);
            if start >= end {
                return Ok(());
            }
            (start, &bytes[(start - at) as usize..(end - at) as usize])
        } else {
            (at, bytes)
        };
        self.writes.borrow_mut().push((at, bytes.len()));
        file.write_all_at(bytes, at)
    }
    fn sync(&self, file: &File) -> io::Result<()> {
        require(self.case != "sync", "injected sync failure")?;
        file.sync_all()
    }
}

struct Link<'a> {
    socket: UnixStream,
    case: &'a str,
    sent: usize,
    injected: bool,
}
impl Read for Link<'_> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.socket.read(b)
    }
}
impl Write for Link<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        // Drop the body challenge or the verified reply, never a body byte.
        let greeting = b"FRICO_INSTALL_V1\n".len() + 96;
        if (self.case == "drop" && self.sent == 2 * greeting)
            || (self.case == "reply" && self.sent == 4 * greeting)
        {
            self.injected = true;
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let n = self.socket.write(b)?;
        self.sent += n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

fn original_table(original: &[u8], end: u64, geometry: &[u8]) -> Vec<u8> {
    let mut table = b"FRICOS01\0".to_vec();
    table.extend(end.to_le_bytes());
    table.extend(hash(geometry));
    table.extend([0; 16]);
    for chunk in original[..end as usize].chunks(BLOCK as usize) {
        table.extend(if chunk.iter().all(|b| *b == 0) {
            [0; 32]
        } else {
            hash(chunk)
        });
    }
    table
}

fn exercise(case: &str, end: u64) -> io::Result<()> {
    peer_case(case, end, false)
}

fn peer_case(case: &str, end: u64, used: bool) -> io::Result<()> {
    let tmp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    run_in(tmp.path(), case, end, used).map(|_| ())
}

fn run_in(dir: &Path, case: &str, end: u64, used: bool) -> io::Result<Option<trial::Checkpoints>> {
    fs::write(dir.join("generated-only"), [])?;
    let mut key = [0; 32];
    getrandom::getrandom(&mut key).unwrap();
    fs::write(dir.join("key"), key)?;
    let (mut local, remote) = UnixStream::pair()?;
    let script = if used {
        "used_stock_peer.py"
    } else {
        "stock_peer.py"
    };
    let mut child = Command::new("python3")
        .current_dir(dir)
        .arg("-B")
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../install/tests")
                .join(script),
        )
        .arg(case)
        .stdin(Stdio::from(OwnedFd::from(remote)))
        .stdout(Stdio::piped())
        .spawn()?;
    let mut signal = [0; 5];
    let output = child.stdout.as_mut().unwrap();
    let trial = if used {
        output.read_exact(&mut signal)?;
        assert_eq!(&signal, b"SEAL!");
        let seal = trial::Checkpoints::retain(dir, case)?;
        local.write_all(b"+")?;
        Some(seal)
    } else {
        None
    };
    output.read_exact(&mut signal)?;
    assert_eq!(&signal, b"SCAN!");
    let initial = inventory_at(dir);
    let request = fs::read(dir.join("measure.plan"))?;
    let geometry = fs::read(dir.join("images/geometry.txt"))?;
    let boot = dir.join("paired");
    let untouched = stamp(&File::open(&boot)?)?;
    let current = dir.join("current");
    let before = stamp(&File::open(&current)?)?;
    let start = fs::read(&current)?;
    let original = fs::read(dir.join("original"))?;
    let port = File::from(OwnedFd::from(local));
    Request::new(
        geometry.clone(),
        &request,
        &fs::read(dir.join("overlay/usr/lib/frico/ufs-recipient.der"))?,
        &initial,
    )?
    .run(
        &port,
        initial,
        || Ok(inventory_at(dir)),
        |_| panic!("measurement timeout"),
    )
    .map_err(|(_, e)| e)?;
    drop(port);
    output.read_exact(&mut signal)?;
    if matches!(
        case,
        "sector" | "unknown" | "ambiguous" | "expired" | "foreign" | "tail"
    ) {
        assert_eq!(&signal, b"STOP!");
        assert!(child.wait()?.success());
        assert_eq!(stamp(&File::open(&current)?)?, before);
        assert_eq!(stamp(&File::open(&boot)?)?, untouched);
        if let Some(seal) = trial {
            seal.verify(dir, &request, &original)?;
            assert!(!seal.matches(&start, &original));
            assert!(!dir.join("receipt").exists());
            assert!(fs::read(current)? == start);
        }
        return Ok(None);
    }
    assert_eq!(&signal, b"READY");
    let socket = UnixStream::connect(dir.join("prepared.sock"))?;
    socket.set_read_timeout(Some(Duration::from_secs(45)))?;
    socket.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut link = Link {
        socket,
        case,
        sent: 0,
        injected: false,
    };
    let evidence: [u8; 562] = fs::read(dir.join("observation"))?.try_into().unwrap();
    assert_eq!(&evidence[..224], request);
    assert_eq!(evidence[306..338], hash(&start));
    // Independent local approval: known generated sources, exact endpoint
    // and table. None of these are supplied via the return socket.
    let k = end as usize;
    if let Some(seal) = &trial {
        seal.verify(dir, &request, &original)?;
        if end == 0 {
            assert!(start == original);
        } else {
            assert!(seal.matches(&start, &original));
        }
    } else {
        let stage = fs::read(dir.join("media/state.ext4"))?;
        assert!(start[..k] == stage[..k] && start[k..] == original[k..]);
    }
    let mut table = original_table(&original, end, &geometry);
    assert_eq!(fs::read(dir.join("table"))?, table);
    assert!(plan::Plan::parse(&table).is_err());
    if case == "purpose" {
        table[..8].copy_from_slice(b"FRICOU01");
    }
    let approved = Approval {
        table: hash(&table),
        evidence: hash(&evidence),
        original: hash(&original),
        links: LINKS,
        total: TOTAL,
        end: if case == "endpoint" { BLOCK } else { end },
    };
    let files = Files {
        dir,
        case,
        before,
        opens: Cell::new(0),
        writes: RefCell::default(),
        window: None,
    };
    if case == "stale" {
        File::options()
            .write(true)
            .open(&current)?
            .write_all_at(b"?", TOTAL - 1)?;
    }
    if case == "revert" {
        let at = BLOCK as usize;
        assert!(start[at..at + 512] != original[at..at + 512]);
        File::options()
            .write(true)
            .open(&current)?
            .write_all_at(&original[at..at + 512], BLOCK)?;
    }
    let result = approved.session(&files, &mut link, &key, &table, &evidence);
    assert_eq!(link.injected, matches!(case, "drop" | "reply"), "{case}");
    drop(link);
    if used && matches!(case, "boot" | "revert") {
        let reason = if case == "boot" {
            "stock reference"
        } else {
            "used measurement changed"
        };
        assert_eq!(result.as_ref().unwrap_err().to_string(), reason);
    }
    if used && matches!(case, "interrupt" | "reply") {
        output.read_exact(&mut signal)?;
        assert_eq!(&signal, b"READY");
        trial::rescan(dir, &request, geometry)?;
    }
    assert!(child.wait()?.success(), "host failed: {case}");
    let ok = matches!(
        case,
        "original" | "first" | "pre" | "full" | "zero" | "zero-short" | "used-one" | "used-two"
    );
    assert_eq!(result.is_ok(), ok, "{case}: {result:?}");
    let receipt = dir.join("receipt").exists();
    assert_eq!(receipt, (ok && end != 0) || case == "ack-lost");
    let claimed = !matches!(
        case,
        "original" | "purpose" | "endpoint" | "links" | "stale" | "boot" | "mismatch" | "revert"
    );
    assert_eq!(files.opens.get(), usize::from(claimed));
    let written = if !claimed || matches!(case, "claim" | "drop" | "contact") {
        0
    } else if case == "interrupt" {
        BLOCK
    } else {
        end
    };
    let expected: Vec<_> = (0..written)
        .step_by(BLOCK as usize)
        .map(|at| (at, (written - at).min(BLOCK) as usize))
        .collect();
    assert_eq!(*files.writes.borrow(), expected);
    let mut detached = start.clone();
    detached[..written as usize].copy_from_slice(&original[..written as usize]);
    if matches!(case, "late" | "claim" | "stale" | "contact") {
        *detached.last_mut().unwrap() = b'?';
    }
    if case == "revert" {
        let at = BLOCK as usize;
        detached[at..at + 512].copy_from_slice(&original[at..at + 512]);
    }
    let reopened = fs::read(current)?;
    assert!(reopened == detached);
    if let Some(seal) = &trial {
        seal.verify(dir, &request, &original)?;
        if ok || case == "reply" {
            assert!(reopened == original);
        }
        if case == "interrupt" {
            assert!(reopened != original && reopened != start);
        }
    }
    assert_eq!(stamp(&File::open(boot)?)?, untouched);
    Ok(trial)
}

#[test]
#[ignore = "generated protected observation and authenticated stock-prefix socket"]
fn authenticated_return() -> io::Result<()> {
    for case in [
        "original",
        "first",
        "pre",
        "full",
        "zero-short",
        "zero",
        "ambiguous",
        "unknown",
        "sector",
        "purpose",
        "mismatch",
        "endpoint",
        "links",
        "stale",
        "boot",
        "claim",
        "contact",
        "drop",
        "interrupt",
        "sync",
        "invalidate",
        "late",
        "reply",
        "ack-failed",
        "ack-lost",
    ] {
        eprintln!("stock return: {case}");
        exercise(
            case,
            match case {
                "original" => 0,
                "first" => BLOCK,
                "pre" | "zero-short" => END,
                _ => PREFIX,
            },
        )?;
    }
    Ok(())
}
