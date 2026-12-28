// SPDX-License-Identifier: MIT
//! Hypothetical ordering only. Assume a separate recovery environment remains
//! available, excludes other writers and prevents normal startup even with a
//! torn boot. It supplies a stable synthetic unit ID and a trusted, independent
//! operation record. Neither property comes from the partition geometry.
use super::*;
use std::io::Write;

struct Recovery<'a> {
    fixture: &'a Fixture,
    record: &'a Path,
    unit: [u8; 16],
}

impl Recovery<'_> {
    fn file(&self, name: &str) -> std::path::PathBuf {
        self.fixture.tmp.path().join(name)
    }

    // Fixed-size comparisons of test inputs, not a portable record format.
    fn bindings(&self) -> io::Result<Vec<u8>> {
        let mut bytes = self.unit.to_vec();
        for name in [
            "boot.receipt",
            "boot.img",
            "state.spec",
            "capture.pin",
            "images/installed.json",
            "images/geometry.txt",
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

    fn enter(&self) -> io::Result<()> {
        // Only the original, paired preflight can establish the test record.
        require(
            host(self.fixture.tmp.path(), "entry").status()?.success(),
            "pair",
        )?;
        let (boot, _) = self.context()?;
        boot.check_state(&File::open(self.file("userdata"))?)?;
        require(
            fs::read(self.file("full"))? == self.fixture.originals[4],
            "wrong pre-install capture",
        )?;
        let mut record = File::create_new(self.record)?;
        record.write_all(&self.bindings()?)?;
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
fn restart_requires_the_same_operation_and_fresh_full_readback() -> io::Result<()> {
    let mut fixture = installed_fixture()?;
    let independent = tempfile::tempdir()?;
    let path = independent.path().join("operation");
    let r = Recovery {
        fixture: &fixture,
        record: &path,
        unit: [1; 16],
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
            unit: [1; 16]
        }
        .reopen()
        .is_err()
    );
    fixture.rows[4].start -= 8;
    let mut r = Recovery {
        fixture: &fixture,
        record: &path,
        unit: [1; 16],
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

    r.unit[0] ^= 1;
    assert!(r.replay(false).is_err());
    r.unit[0] ^= 1;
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
    let fixture = installed_fixture()?;
    let independent = tempfile::tempdir()?;
    let path = independent.path().join("operation");
    let r = Recovery {
        fixture: &fixture,
        record: &path,
        unit: [2; 16],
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
