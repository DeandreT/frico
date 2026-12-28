// SPDX-License-Identifier: MIT
//! Hypothetical ordering only. Assume a separate recovery environment remains
//! available, excludes other writers and prevents normal startup even with a
//! torn boot. Assume stable synthetic board and storage labels and independent
//! custody of the capture and operation records. Geometry supplies none of these.
use super::*;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::io::Write;

mod guard;

#[derive(Clone, Copy)]
struct Unit {
    board: u8,
    storage: u8,
}

const A: Unit = Unit {
    board: 1,
    storage: 2,
};
const B: Unit = Unit {
    board: 3,
    storage: 4,
};

// The observation is independent of the files the host saved. Only the
// pre-install call reads the five original target extents.
fn capture_binding(
    dir: &Path,
    rows: &[Partition],
    unit: Unit,
    key: &[u8],
    observe: bool,
) -> io::Result<Vec<u8>> {
    require(unit.board != 0 && unit.storage != 0, "missing unit label")?;
    let mut bytes = fs::read(dir.join("capture.tag"))?;
    require(bytes.len() == 16, "session")?;
    for (role, label) in [("board", unit.board), ("ufs", unit.storage)] {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(role.as_bytes());
        mac.update(&bytes[..16]);
        mac.update(&[label]);
        bytes.extend(mac.finalize().into_bytes());
    }
    let geometry = inventory::geometry(rows)?;
    for name in ["images/geometry.txt", "preserved/geometry.txt"] {
        require(fs::read(dir.join(name))? == geometry, "different geometry")?;
    }
    bytes.extend(plan::hash(&geometry));
    for name in ["images/installed.json", "preserved/manifest.json"] {
        bytes.extend(plan::hash(&fs::read(dir.join(name))?));
    }
    for (row, role) in rows.iter().zip(ROLES.into_iter().chain(["userdata"])) {
        require(row.role == role, "fixture order")?;
        let path = if observe {
            dir.join(role)
        } else if role == "userdata" {
            dir.join("full")
        } else {
            dir.join(format!("images/{role}.img"))
        };
        let data = fs::read(path)?;
        let len = data.len() as u64;
        require(len == row.sectors * 512, "incomplete extent")?;
        bytes.extend(len.to_le_bytes());
        bytes.extend(plan::hash(&data));
    }
    Ok(bytes)
}

fn captured_fixture(
    twin: Option<&Fixture>,
    unit: Unit,
    capture: &Path,
) -> io::Result<(Fixture, Vec<u8>)> {
    // Fresh in-memory comparison key, unrelated to any transfer or plan.
    let key = noise(32);
    let fixture = fixture_with_capture(twin, |dir, rows| {
        fs::write(dir.join("capture.tag"), noise(16))?;
        let status = Command::new("python3")
            .current_dir(dir)
            .args(["-IB", "-c", include_str!("observe.py")])
            .status()?;
        require(status.success(), "capture manifests")?;
        let observed = capture_binding(dir, rows, unit, &key, true)?;
        require(
            observed == capture_binding(dir, rows, unit, &key, false)?,
            "mixed capture",
        )?;
        let mut record = File::create_new(capture)?;
        record.write_all(&observed)?;
        record.sync_all()
    })?;
    Ok((fixture, key))
}

#[derive(Clone, Copy)]
struct Recovery<'a> {
    fixture: &'a Fixture,
    record: &'a Path,
    capture: &'a Path,
    key: &'a [u8],
    unit: Unit,
}

impl Recovery<'_> {
    fn file(&self, name: &str) -> std::path::PathBuf {
        self.fixture.tmp.path().join(name)
    }

    // Fixed-size comparisons of test inputs, not a portable record format.
    fn bindings(&self) -> io::Result<Vec<u8>> {
        let mut bytes = fs::read(self.capture)?;
        require(
            bytes
                == capture_binding(
                    self.fixture.tmp.path(),
                    &self.fixture.rows,
                    self.unit,
                    self.key,
                    false,
                )?,
            "different capture or target",
        )?;
        for name in [
            "boot.receipt",
            "boot.img",
            "state.spec",
            "capture.pin",
            "return.plan",
            "full.plan",
        ] {
            bytes.extend(plan::hash(&fs::read(self.file(name))?));
        }
        Ok(bytes)
    }

    fn context(&self) -> io::Result<(Plan, Plan)> {
        let boot = Plan::parse(&fs::read(self.file("return.plan"))?)?;
        let data = Plan::parse(&fs::read(self.file("full.plan"))?)?;
        let rows = &self.fixture.rows;
        let (target, state) = boot.select(rows)?;
        data.select(rows)?;
        require(
            boot.boot && !data.boot && data.bytes == state.sectors * 512,
            "wrong extent",
        )?;
        let current = File::open(self.file("boot"))?;
        require(
            current.metadata()?.len() == target.sectors * 512,
            "boot length",
        )?;
        boot.check_context(rows, &current)?;
        captured(&boot, &mut File::open(self.file("images/boot.img"))?)?;
        captured(&data, &mut File::open(self.file("full"))?)?;
        Ok((boot, data))
    }

    fn paired_preflight(&self) -> io::Result<()> {
        require(
            host(self.fixture.tmp.path(), "entry").status()?.success(),
            "pair",
        )?;
        let (boot, _) = self.context()?;
        boot.check_state(&File::open(self.file("userdata"))?)?;
        require(
            fs::read(self.file("full"))? == self.fixture.originals[4],
            "wrong pre-install capture",
        )
    }

    fn enter(&self) -> io::Result<()> {
        let bindings = self.bindings()?;
        self.paired_preflight()?;
        let mut record = File::create_new(self.record)?;
        record.write_all(&bindings)?;
        record.sync_all()
    }

    fn reopen(&self) -> io::Result<(Plan, Plan)> {
        require(
            fs::read(self.record)? == self.bindings()?,
            "different operation",
        )?;
        self.context()
    }

    fn replay(&self, cut: bool) -> io::Result<()> {
        let (_, data) = self.reopen()?;
        let source = File::open(self.file("full"))?;
        let mut dest = File::options()
            .read(true)
            .write(true)
            .open(self.file("userdata"))?;
        data.deliver(&mut dest, |at, chunk| {
            if cut && at != 0 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            source.read_exact_at(chunk, at)
        })?;
        dest.sync_all()
    }

    fn commit(&self, cut: bool) -> io::Result<()> {
        let (boot, data) = self.reopen()?;
        // Never trust a prior success flag. Sync and re-open the entire target
        // even after a restart between the last data write and the boot write.
        File::options()
            .write(true)
            .open(self.file("userdata"))?
            .sync_all()?;
        captured(&data, &mut File::open(self.file("userdata"))?)?;

        // Model a write to this fixture's regular file only. The actual boot
        // return still rejects the missing Linux header, as #736 demonstrates.
        let stock = fs::read(self.file("images/boot.img"))?;
        let mut dest = File::options().write(true).open(self.file("boot"))?;
        if cut {
            dest.write_all(&stock[..4096])?;
            return Err(io::ErrorKind::Interrupted.into());
        }
        dest.write_all(&stock)?;
        dest.sync_all()?;
        captured(&boot, &mut File::open(self.file("boot"))?)
    }
}

#[test]
fn identical_targets_need_independent_capture_identity_before_entry() -> io::Result<()> {
    let independent = tempfile::tempdir()?;
    let path = |name| independent.path().join(name);
    let (ca, cb, missing) = (path("capture-a"), path("capture-b"), path("absent"));
    let (oa, ob) = (path("operation-a"), path("operation-b"));
    let (first, ka) = captured_fixture(None, A, &ca)?;
    let (second, kb) = captured_fixture(Some(&first), B, &cb)?;
    let a = Recovery {
        fixture: &first,
        record: &oa,
        capture: &ca,
        key: &ka,
        unit: A,
    };
    let b = Recovery {
        fixture: &second,
        record: &ob,
        capture: &cb,
        key: &kb,
        unit: B,
    };

    // The old entry checks pass for both targets before any operation exists.
    assert_eq!(
        inventory::geometry(&first.rows)?,
        inventory::geometry(&second.rows)?
    );
    for (left, right) in first.rows.iter().zip(&second.rows) {
        assert_ne!(left.node, right.node);
        assert!(fs::read(&left.node)? == fs::read(&right.node)?);
    }
    a.paired_preflight()?;
    let wrong_target = Recovery {
        capture: &ca,
        key: &ka,
        ..b
    };
    wrong_target.paired_preflight()?;
    // Even carrying A's exact backup tag to B cannot change the observed pair.
    let other_tag = fs::read(b.file("capture.tag"))?;
    fs::copy(a.file("capture.tag"), b.file("capture.tag"))?;
    assert!(wrong_target.enter().is_err() && !ob.exists());
    fs::write(b.file("capture.tag"), other_tag)?;
    let with_labels = |board, storage| Recovery {
        unit: Unit { board, storage },
        ..a
    };
    let wrong = [
        Recovery { key: &kb, ..a },
        with_labels(B.board, A.storage),
        with_labels(A.board, B.storage),
        with_labels(0, A.storage),
        with_labels(A.board, 0),
        Recovery {
            capture: &missing,
            ..a
        },
        Recovery { capture: &cb, ..a },
        wrong_target,
    ];
    let unchanged = |r: Recovery<'_>, data: &[u8]| -> io::Result<()> {
        assert!(fs::read(r.file("boot"))? == r.fixture.installed);
        assert!(fs::read(r.file("userdata"))? == data);
        Ok(())
    };
    for case in wrong {
        assert!(case.enter().is_err());
        assert!(!oa.exists() && !ob.exists());
        unchanged(case, &case.fixture.staged)?;
    }
    // Identical files have no observable origin. The separate session matters.
    for name in ["images/installed.json", "preserved/manifest.json"] {
        assert!(fs::read(a.file(name))? == fs::read(b.file(name))?);
        fs::copy(b.file(name), a.file(name))?;
    }
    a.bindings()?;
    let reject_mixed = |data: &[u8], operation: Option<&[u8]>| -> io::Result<()> {
        let reject = || -> io::Result<()> {
            if let Some(expected) = operation {
                assert!(a.replay(false).is_err());
                assert!(fs::read(&oa)? == expected);
            } else {
                assert!(a.enter().is_err() && !oa.exists());
            }
            unchanged(a, data)
        };
        for name in [
            "capture.tag",
            "images/geometry.txt",
            "preserved/geometry.txt",
            "images/installed.json",
            "preserved/manifest.json",
        ] {
            let file = a.file(name);
            let original = fs::read(&file)?;
            fs::remove_file(&file)?;
            reject()?;
            let other = match name {
                "capture.tag" => fs::read(b.file(name))?,
                "images/installed.json" => fs::read(a.file("other-installed.json"))?,
                "preserved/manifest.json" => fs::read(a.file("other-manifest.json"))?,
                _ => String::from_utf8(original.clone())
                    .unwrap()
                    .replace("sda ", "sdb ")
                    .into_bytes(),
            };
            assert!(other != original);
            fs::write(&file, other)?;
            reject()?;
            fs::write(file, original)?;
        }
        for name in [
            "images/boot.img",
            "images/recovery.img",
            "images/dtbo.img",
            "images/vbmeta.img",
            "full",
        ] {
            let file = File::options().read(true).write(true).open(a.file(name))?;
            let last = file.metadata()?.len() - 1;
            let mut byte = [0];
            file.read_exact_at(&mut byte, last)?;
            file.write_all_at(&[byte[0] ^ 1], last)?;
            reject()?;
            file.write_all_at(&byte, last)?;
        }
        Ok(())
    };
    reject_mixed(&first.staged, None)?;
    b.enter()?;
    assert!(Recovery { record: &ob, ..a }.enter().is_err());
    b.reopen()?;
    a.enter()?;
    let operation = fs::read(&oa)?;
    assert_eq!(
        a.replay(true).unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    let partial = fs::read(a.file("userdata"))?;
    assert!(partial[..BLOCK] == first.originals[4][..BLOCK]);
    assert!(partial[BLOCK..] == first.staged[BLOCK..]);
    reject_mixed(&partial, Some(&operation))?;
    for case in wrong.into_iter().chain([
        Recovery {
            record: &missing,
            ..a
        },
        Recovery { record: &ob, ..a },
        Recovery { record: &oa, ..b },
    ]) {
        assert!(case.replay(false).is_err());
        assert!(case.commit(false).is_err());
        unchanged(a, &partial)?;
        unchanged(b, &second.staged)?;
        assert_eq!(fs::read(&oa)?, operation);
    }
    a.replay(false)?;
    // With all data correct, the operation reference still matters for boot.
    assert!(Recovery { record: &ob, ..a }.commit(false).is_err());
    unchanged(a, &first.originals[4])?;
    a.commit(false)?;
    for (row, original) in first.rows.iter().zip(&first.originals) {
        assert!(fs::read(&row.node)? == *original);
    }
    unchanged(b, &second.staged)?;
    Ok(())
}

#[test]
fn restart_requires_the_same_operation_and_fresh_full_readback() -> io::Result<()> {
    let independent = tempfile::tempdir()?;
    let capture = independent.path().join("capture");
    let (mut fixture, key) = captured_fixture(None, A, &capture)?;
    let path = independent.path().join("operation");
    let r = Recovery {
        fixture: &fixture,
        record: &path,
        capture: &capture,
        key: &key,
        unit: A,
    };
    assert!(r.replay(false).is_err());
    let header = File::options().write(true).open(r.file("userdata"))?;
    header.write_all_at(&[8], 1128)?;
    assert!(r.enter().is_err() && !path.exists());
    header.write_all_at(&[9], 1128)?;
    drop(header);
    r.enter()?;
    fixture.rows[4].start += 8;
    assert!(
        Recovery {
            fixture: &fixture,
            record: &path,
            capture: &capture,
            key: &key,
            unit: A,
        }
        .reopen()
        .is_err()
    );
    fixture.rows[4].start -= 8;
    let mut r = Recovery {
        fixture: &fixture,
        record: &path,
        capture: &capture,
        key: &key,
        unit: A,
    };
    let protected =
        || assert!(fs::read(fixture.tmp.path().join("boot")).unwrap() == fixture.installed);
    // Stop before touching the header, then reopen with no live handles.
    assert!(r.commit(false).is_err());
    assert!(fs::read(r.file("userdata"))? == fixture.staged);
    protected();
    assert_eq!(
        r.replay(true).unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    let partial = fs::read(r.file("userdata"))?;
    assert!(partial[..BLOCK] == fixture.originals[4][..BLOCK]);
    assert!(partial[BLOCK..] == fixture.staged[BLOCK..]);
    let (boot, _) = r.reopen()?;
    assert!(boot.check_state(&File::open(r.file("userdata"))?).is_err());
    assert!(r.commit(false).is_err());
    protected();

    r.unit = B;
    assert!(r.replay(false).is_err());
    r.unit = A;
    for file in [
        path.clone(),
        r.file("boot.receipt"),
        r.file("boot.img"),
        r.file("state.spec"),
        r.file("capture.pin"),
        r.file("images/geometry.txt"),
        r.file("full.plan"),
        r.file("images/boot.img"),
        r.file("recovery"),
        r.file("full"),
    ] {
        let mut saved = fs::read(&file)?;
        let last = saved.len() - 1;
        saved[last] ^= 1;
        fs::write(&file, &saved)?;
        assert!(r.replay(false).is_err(), "accepted changed input");
        saved[last] ^= 1;
        fs::write(file, saved)?;
    }
    fs::write(r.file("full"), &fixture.originals[4][..PREFIX])?;
    assert!(r.replay(false).is_err());
    fs::write(r.file("full"), &fixture.originals[4])?;
    assert!(fs::read(r.file("userdata"))? == partial);
    protected();

    r.replay(false)?;
    let (_, full) = r.reopen()?;
    captured(&full, &mut File::open(r.file("userdata"))?)?;
    // Change the last byte after a good verification, before reopening.
    File::options()
        .write(true)
        .open(r.file("userdata"))?
        .set_len((FULL - 1) as u64)?;
    assert!(r.commit(false).is_err());
    File::options()
        .write(true)
        .open(r.file("userdata"))?
        .write_all_at(&[0], (FULL - 1) as u64)?;
    assert!(r.commit(false).is_err());
    protected();
    r.replay(false)?;
    assert!(fs::read(r.file("userdata"))? == fixture.originals[4]);
    r.commit(false)?;
    for (row, original) in fixture.rows.iter().zip(&fixture.originals) {
        assert!(fs::read(&row.node)? == *original);
    }
    Ok(())
}

#[test]
fn torn_boot_is_neither_complete_nor_safe_to_retry() -> io::Result<()> {
    let independent = tempfile::tempdir()?;
    let capture = independent.path().join("capture");
    let (fixture, key) = captured_fixture(None, B, &capture)?;
    let path = independent.path().join("operation");
    let r = Recovery {
        fixture: &fixture,
        record: &path,
        capture: &capture,
        key: &key,
        unit: B,
    };
    r.enter()?;
    r.replay(false)?;
    assert_eq!(
        r.commit(true).unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    let torn = fs::read(r.file("boot"))?;
    assert!(torn[..4096] == fixture.originals[0][..4096]);
    assert!(torn[4096..] == fixture.installed[4096..]);
    let boot = Plan::parse(&fs::read(r.file("return.plan"))?)?;
    assert!(boot.verify(&mut File::open(r.file("boot"))?).is_err());
    assert!(r.commit(false).is_err());
    assert!(fs::read(r.file("boot"))? == torn);
    assert!(fs::read(r.file("userdata"))? == fixture.originals[4]);
    Ok(())
}
