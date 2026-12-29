// SPDX-License-Identifier: MIT
//! Only self-created regular files. The combined return policy lives here.
use super::*;

#[path = "cold.rs"]
mod cold;
use plan::hash;
use std::io::Write;
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;

const SIZE: usize = 64 << 20;
const END: usize = SIZE - 4096;
const TOTAL: usize = SIZE + (1 << 20);
const CUT: usize = 2 * BLOCK;

struct Rig {
    tmp: tempfile::TempDir,
    rows: Vec<Partition>,
    originals: Vec<Vec<u8>>,
    pins: Vec<String>,
}

fn row(path: &Path, i: usize, role: &str, len: usize) -> Partition {
    Partition {
        disk: format!("sd{}", char::from(b'a' + i as u8)),
        index: 1,
        start: 2048,
        sectors: (len / 512) as u64,
        dev: format!("8:{i}"),
        node: path.to_str().unwrap().into(),
        role: role.into(),
    }
}

fn client(dir: &Path, phase: &str, pins: &[String]) -> Command {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let paths = [
        ".",
        "../ufs",
        "../full",
        "../root-status",
        "../../vm",
        "../../native/src",
        "../../system/src",
        "../../board",
        "../../src",
    ];
    let mut cmd = Command::new("python3");
    cmd.current_dir(dir)
        .env(
            "PYTHONPATH",
            std::env::join_paths(paths.map(|p| root.join(p))).unwrap(),
        )
        .args(["-B", "-c", include_str!("authenticated.py"), phase])
        .args(pins);
    cmd
}

impl Rig {
    fn new() -> io::Result<Self> {
        let tmp = tempfile::tempdir()?;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700))?;
        let mut rows = vec![];
        let mut originals = vec![];
        for (i, role) in ROLES.into_iter().chain(["userdata", "other"]).enumerate() {
            let path = tmp.path().join(role);
            let mut bytes = vec![0xa0 + i as u8; 128 << 10];
            if role == "boot" {
                bytes[..8].copy_from_slice(b"ANDROID!");
            } else if role == "userdata" {
                bytes = vec![b'A'; TOTAL];
                bytes[BLOCK..CUT].fill(0);
                bytes[SIZE..].fill(b'T');
            }
            fs::write(&path, &bytes)?;
            rows.push(row(&path, i, role, bytes.len()));
            originals.push(bytes);
        }
        fs::write(
            tmp.path().join("original.geometry"),
            inventory::geometry(&rows)?,
        )?;
        fs::write(tmp.path().join("fixture-only"), [])?;
        let mut rig = Self {
            tmp,
            rows,
            originals,
            pins: vec![],
        };
        rig.host("capture")?;
        for path in [
            "images/installed.json",
            "preserved/manifest.json",
            "original.geometry",
            "state.spec",
        ] {
            rig.pins.push(hex(&hash(&rig.read(path)?)));
        }
        for (i, role) in ROLES.iter().enumerate() {
            assert!(rig.read(&format!("images/{role}.img"))? == rig.originals[i]);
        }
        assert!(rig.read("preserved/userdata.img")? == rig.originals[4]);
        Ok(rig)
    }

    fn read(&self, name: &str) -> io::Result<Vec<u8>> {
        fs::read(self.tmp.path().join(name))
    }

    fn client(&self, phase: &str) -> Command {
        client(self.tmp.path(), phase, &self.pins)
    }

    fn host(&self, phase: &str) -> io::Result<()> {
        require(self.client(phase).status()?.success(), "external check")
    }

    fn open(&self, i: usize, write: bool) -> io::Result<File> {
        let row = &self.rows[i];
        let file = File::options().read(true).write(write).open(&row.node)?;
        inventory::check_file(row, &file)?;
        Ok(file)
    }

    fn context(&self, pair: &Plan) -> io::Result<()> {
        pair.select(&self.rows)?;
        for i in 0..self.rows.len() {
            self.open(i, false)?;
        }
        require(self.read("other")? == self.originals[5], "unrelated extent")?;
        pair.check_context(&self.rows, &self.open(0, false)?)
    }

    fn bind(&self, used: &[u8]) -> io::Result<Vec<u8>> {
        let mut record = self.pins.concat().into_bytes();
        for name in ["data.plan", "stock.plan", "final.receipt"] {
            record.extend(hash(&self.read(name)?));
        }
        record.extend(hash(used));
        Ok(record)
    }

    fn reopen(&self, entry: &[u8], used: &[u8]) -> io::Result<()> {
        require(
            self.read("entry")? == entry && self.bind(used)? == entry[16..],
            "operation",
        )?;
        self.context(&Plan::parse(&self.read("stock.plan")?)?)
    }

    fn complete_data(&self) -> io::Result<()> {
        let data = Plan::parse(&self.read("data.plan")?)?;
        captured(&data, &mut self.open(4, false)?)?;
        require(
            self.read("userdata")? == self.originals[4],
            "original userdata",
        )?;
        self.host("check")
    }

    fn session(
        &self,
        phase: &str,
        lost: bool,
        work: impl FnOnce(&Plan, &mut dyn Read) -> io::Result<()>,
    ) -> io::Result<()> {
        let raw = self.read(&format!("{phase}.plan"))?;
        let plan = Plan::parse(&raw)?;
        plan.select(&self.rows)?;
        let (mut rx, tx) = UnixStream::pair()?;
        rx.set_read_timeout(Some(Duration::from_secs(45)))?;
        let disconnect = rx.try_clone()?;
        let mut child = self
            .client(phase)
            .stdin(Stdio::from(OwnedFd::from(tx)))
            .spawn()?;
        let result = protocol::session(&mut rx, &[11; 32], &raw, |wire| {
            work(&plan, wire)?;
            if lost {
                disconnect.shutdown(Shutdown::Write)?;
            }
            Ok(())
        });
        drop(disconnect);
        drop(rx);
        let status = child.wait()?;
        let receipt = self.tmp.path().join(format!("{phase}.receipt"));
        if result.is_ok() {
            assert!(status.success());
            assert_eq!(fs::read(receipt)?, hash(&raw));
        } else {
            assert_eq!(status.code(), Some(4));
            assert!(!receipt.exists());
        }
        result
    }

    fn install(&self, boot: bool) -> io::Result<()> {
        self.session(if boot { "final" } else { "stage" }, false, |plan, wire| {
            assert!(plan.guarded() && plan.boot == boot);
            let i = if boot { 0 } else { 4 };
            let mut disk = self.open(i, true)?;
            let admit = |file: &File| plan.admit_boot(&self.rows, file, &self.open(4, false)?);
            if boot {
                admit(&disk)?;
            }
            plan.deliver_checked(&mut disk, |_, chunk| wire.read_exact(chunk), admit)?;
            disk.sync_all()?;
            drop(disk);
            plan.verify(&mut self.open(i, false)?)?;
            plan.check_state(&self.open(4, false)?)
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Counted(File, usize);

impl Write for Counted {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.1 += 1;
        self.0.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[test]
#[ignore = "generated paired host tools; see tests/USED-RETURN.md"]
fn authenticated_return() -> io::Result<()> {
    let mut rig = Rig::new()?;
    rig.install(false)?;
    assert!(rig.read("userdata")?[SIZE..] == rig.originals[4][SIZE..]);
    rig.install(true)?;
    rig.pins.push(hex(&rig.read("final.receipt")?));
    rig.host("use")?;
    let used = rig.read("userdata")?;
    assert!(used[..SIZE] != rig.read("state.ext4")? && used[SIZE..] == rig.originals[4][SIZE..]);
    let paired = rig.read("boot")?;
    let pristine = rig.read("boot.img")?;
    assert!(paired.starts_with(&pristine) && pristine.len() < paired.len());
    assert!(paired[pristine.len()..] == rig.originals[0][pristine.len()..]);

    for (i, reason) in [
        "capture metadata mismatch",
        "capture metadata mismatch",
        "original geometry mismatch",
        "guarded repack needs the original state specification digest",
        "wrong final boot installation receipt",
    ]
    .iter()
    .enumerate()
    {
        let pin = std::mem::replace(&mut rig.pins[i], "0".repeat(64));
        let rejected = rig.client("entry").output()?;
        assert!(
            !rejected.status.success()
                && String::from_utf8_lossy(&rejected.stderr).contains(reason),
            "{}",
            String::from_utf8_lossy(&rejected.stderr)
        );
        rig.pins[i] = pin;
    }
    assert!(rig.read("boot")? == paired && rig.read("userdata")? == used);
    rig.host("entry")?;
    let stock = Plan::parse(&rig.read("stock.plan")?)?;
    rig.rows[5].start += 8;
    assert_eq!(
        rig.context(&stock).unwrap_err().to_string(),
        "stale geometry"
    );
    rig.rows[5].start -= 8;
    let admit = || stock.admit_boot(&rig.rows, &rig.open(0, false)?, &rig.open(4, false)?);
    admit()?;
    let mut entry = vec![0; 16];
    getrandom::getrandom(&mut entry).unwrap();
    entry.extend(rig.bind(&used)?);
    let record = rig.tmp.path().join("entry");
    let mut out = File::create_new(&record)?;
    out.write_all(&entry)?;
    out.sync_all()?;
    drop(out);
    File::open(rig.tmp.path())?.sync_all()?;

    let mut interrupted = used.clone();
    interrupted[END..SIZE].fill(b'X');
    interrupted[..CUT].copy_from_slice(&rig.originals[4][..CUT]);
    let replay = |first: bool| {
        rig.session("data", !first, |plan, wire| {
            rig.reopen(&entry, &used)?;
            require(!plan.boot && plan.bytes == TOTAL as u64, "whole data only")?;
            let mut disk = rig.open(4, true)?;
            if first {
                admit()?;
                require(rig.read("userdata")? == used, "used state drift")?;
                disk.write_all_at(&[b'X'; 4096], END as u64)?;
                disk.sync_all()?;
                require(rig.read("userdata")?[END..SIZE] == [b'X'; 4096], "arm")?;
            } else {
                require(
                    rig.read("userdata")? == interrupted,
                    "unknown surviving bytes",
                )?;
            }
            let delivered = plan.deliver_checked(
                &mut disk,
                |at, chunk| {
                    if first && at == CUT as u64 {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    wire.read_exact(chunk)
                },
                |_| unreachable!(),
            );
            disk.sync_all()?;
            drop(disk);
            delivered?;
            rig.reopen(&entry, &used)?;
            rig.complete_data()
        })
    };
    assert_eq!(replay(true).unwrap_err().kind(), io::ErrorKind::Interrupted);
    assert!(rig.read("userdata")? == interrupted && rig.read("boot")? == paired);
    assert!(admit().is_err());
    let mut wrong = entry.clone();
    wrong[0] ^= 1;
    fs::write(&record, wrong)?;
    let unchanged = || -> io::Result<_> {
        rig.rows
            .iter()
            .map(|row| fs::metadata(&row.node)?.modified())
            .collect::<io::Result<Vec<_>>>()
    };
    let before = unchanged()?;
    assert_eq!(replay(false).unwrap_err().to_string(), "operation");
    assert_eq!(unchanged()?, before);
    fs::write(&record, &entry)?;
    rig.open(4, true)?.write_all_at(b"?", (TOTAL - 1) as u64)?;
    let before = unchanged()?;
    assert_eq!(
        replay(false).unwrap_err().to_string(),
        "unknown surviving bytes"
    );
    assert_eq!(unchanged()?, before);
    rig.open(4, true)?.write_all_at(b"T", (TOTAL - 1) as u64)?;
    assert!(rig.read("userdata")? == interrupted);
    assert_eq!(replay(false).unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    rig.complete_data()?;
    rig.reopen(&entry, &used)?;
    assert!(admit().is_err());

    // Only this regular-file callback replaces #465 admission after displacement.
    // Check again *after* receiving the complete boot, before its first write.
    let commit = |fault: Option<(usize, usize)>| -> io::Result<()> {
        let mut boot = Counted(rig.open(0, true)?, 0);
        let result = rig.session("stock", false, |plan, wire| {
            rig.reopen(&entry, &used)?;
            rig.complete_data()?;
            plan.deliver_checked(
                &mut boot,
                |_, chunk| wire.read_exact(chunk),
                |disk| {
                    assert_eq!(disk.1, 0);
                    if let Some((i, at)) = fault {
                        rig.open(i, true)?.write_all_at(b"?", at as u64)?;
                    }
                    rig.reopen(&entry, &used)?;
                    rig.complete_data()
                },
            )?;
            boot.0.sync_all()?;
            captured(plan, &mut rig.open(0, false)?)?;
            rig.host("complete")
        });
        if result.is_err() {
            assert_eq!(boot.1, 0);
        }
        result
    };
    for (i, at) in [(1, 0), (0, paired.len() - 1), (4, END), (4, TOTAL - 1)] {
        let error = commit(Some((i, at))).unwrap_err();
        assert_eq!(
            error.to_string(),
            if i == 4 {
                "readback digest"
            } else {
                "installed context mismatch"
            }
        );
        let expected = if i == 0 { &paired } else { &rig.originals[i] };
        rig.open(i, true)?
            .write_all_at(&expected[at..at + 1], at as u64)?;
        assert!(rig.read("boot")? == paired);
    }
    rig.open(0, true)?
        .write_all_at(&rig.originals[0][..4096], 0)?;
    let mixed = rig.read("boot")?;
    assert!(mixed != paired && mixed != rig.originals[0]);
    assert_eq!(
        commit(None).unwrap_err().to_string(),
        "installed context mismatch"
    );
    assert!(rig.read("boot")? == mixed);
    rig.open(0, true)?.write_all_at(&paired[..4096], 0)?;
    commit(None)?;
    for (row, original) in rig.rows.iter().zip(&rig.originals) {
        assert!(fs::read(&row.node)? == *original);
    }
    Ok(())
}
