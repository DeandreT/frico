// SPDX-License-Identifier: MIT
//! Regular-file fault model. Only this generated pair reserves the first
//! unit after PREFIX. Its original contents are in the independent capture.
use super::*;

const UNIT: usize = 4096;
const END: usize = PREFIX + UNIT;
const NORMAL: [u8; UNIT] = [b'G'; UNIT];
const ARMED: [u8; UNIT] = [b'X'; UNIT];

#[derive(Clone, Copy)]
enum Step {
    Arm,
    Header,
    Body,
    Release,
}

#[derive(Clone, Copy)]
enum Cut {
    Lost,
    Prefix(usize),
    Complete,
}

// The independent observer supplies this only after publishing the entry
// record and syncing its directory. Availability and custody are assumptions.
fn binding(r: Recovery<'_>) -> io::Result<Vec<u8>> {
    r.reopen()?;
    let mut binding = r.bindings()?;
    binding.extend(b"generated-reservation-v1");
    binding.extend((PREFIX as u64).to_le_bytes());
    binding.extend((UNIT as u64).to_le_bytes());
    binding.extend(plan::hash(&NORMAL));
    binding.extend(plan::hash(&ARMED));
    Ok(binding)
}

fn publish(r: Recovery<'_>, path: &Path) -> io::Result<()> {
    r.paired_preflight()?;
    require(
        fs::read(r.file("userdata"))?[PREFIX..END] == NORMAL,
        "not ordinary",
    )?;
    let mut f = File::create_new(path)?;
    f.write_all(&binding(r)?)?;
    f.sync_all()?;
    File::open(path.parent().unwrap())?.sync_all()?;
    require(fs::read(path)? == binding(r)?, "publication")
}

fn detached(r: Recovery<'_>, proof: Option<&Path>) -> io::Result<Vec<u8>> {
    let proof = proof.ok_or_else(|| io::Error::other("no independent admission"))?;
    // A visible name alone does not establish a completed publication.
    // This generated observer keeps all three records in one directory.
    for path in [r.capture, r.record, proof] {
        require(path.parent() == proof.parent(), "different custody")?;
        File::open(path)?.sync_all()?;
    }
    File::open(proof.parent().unwrap())?.sync_all()?;
    require(fs::read(proof)? == binding(r)?, "wrong admission")?;
    // Re-establish the barrier and compare actual bytes on each restart.
    // Reopening a host file does not simulate controller cache eviction.
    File::options()
        .write(true)
        .open(r.file("userdata"))?
        .sync_all()?;
    let bytes = fs::read(r.file("userdata"))?;
    require(bytes.len() == FULL, "short userdata")?;
    Ok(bytes)
}

fn finish(r: Recovery<'_>, proof: Option<&Path>, cut: bool) -> io::Result<()> {
    require(
        detached(r, proof)? == r.fixture.originals[4],
        "fresh full readback",
    )?;
    r.commit(cut)
}

fn advance(r: Recovery<'_>, proof: Option<&Path>, step: Step, cut: Cut) -> io::Result<()> {
    let mut expected = detached(r, proof)?;
    let original = &r.fixture.originals[4];
    let armed = expected[PREFIX..END] == ARMED;
    let exact = expected[..UNIT] == original[..UNIT];
    let displaced = expected[1080..1082] != [0x53, 0xef] || expected[1128..1144] != [9; 16];
    match step {
        Step::Arm => {
            require(
                expected[..PREFIX] == r.fixture.linux[..] && expected[END..] == original[END..],
                "not the staged fixture",
            )?;
            expected[PREFIX..END].copy_from_slice(&ARMED);
        }
        Step::Header => {
            require(
                armed && original[1080..1082] != [0x53, 0xef],
                "not excluded",
            )?;
            expected[..UNIT].copy_from_slice(&original[..UNIT]);
        }
        Step::Body => {
            require(
                armed && exact && displaced,
                "incomplete first unit or guard",
            )?;
            expected[UNIT..PREFIX].copy_from_slice(&original[UNIT..PREFIX]);
            expected[END..].copy_from_slice(&original[END..]);
        }
        Step::Release => {
            // A torn release can be repeated only while the entire remainder
            // still compares equal. No dependence on the departed Linux UUID.
            require(
                displaced
                    && expected[..PREFIX] == original[..PREFIX]
                    && expected[END..] == original[END..],
                "incomplete body",
            )?;
            expected[PREFIX..END].copy_from_slice(&original[PREFIX..END]);
        }
    }
    let ranges = match step {
        Step::Arm | Step::Release => &[(PREFIX, END)][..],
        Step::Header => &[(0, UNIT)],
        Step::Body => &[(UNIT, PREFIX), (END, FULL)],
    };
    // Inject a chosen surviving prefix or no surviving bytes. Never infer
    // durability from write completion. Only fixture-created files are used.
    let mut remaining = match cut {
        Cut::Lost => return Err(io::ErrorKind::Interrupted.into()),
        Cut::Prefix(n) => n,
        Cut::Complete => FULL,
    };
    let out = File::options().write(true).open(r.file("userdata"))?;
    for &(start, end) in ranges {
        let len = remaining.min(end - start);
        out.write_all_at(&expected[start..start + len], start as u64)?;
        remaining -= len;
    }
    out.sync_all()?;
    drop(out);
    if !matches!(cut, Cut::Complete) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    require(detached(r, proof)? == expected, "changed after barrier")
}

#[test]
fn independent_restart_through_reserved_unit() -> io::Result<()> {
    restart(false)
}

#[test]
fn interrupted_boot_after_guard_release() -> io::Result<()> {
    restart(true)
}

fn restart(torn_boot: bool) -> io::Result<()> {
    use Cut::*;
    use Step::*;
    let independent = tempfile::tempdir()?;
    let capture = independent.path().join("capture");
    let record = independent.path().join("operation");
    let (fixture, key) = captured_fixture(None, A, &capture)?;
    let r = Recovery {
        fixture: &fixture,
        record: &record,
        capture: &capture,
        key: &key,
        unit: A,
    };
    let original = &fixture.originals[4];
    assert_ne!(original[PREFIX..END], NORMAL);
    assert_ne!(original[PREFIX..END], ARMED);
    let inject = |offset: usize, data: &[u8]| -> io::Result<()> {
        let f = File::options().write(true).open(r.file("userdata"))?;
        f.write_all_at(data, offset as u64)?;
        f.sync_all()
    };
    inject(PREFIX, &NORMAL)?;
    File::open(independent.path())?.sync_all()?;
    r.enter()?;
    let snapshot = || fs::read(r.file("userdata"));
    let refuse = |other: Recovery<'_>, proof: Option<&Path>, step| -> io::Result<()> {
        let before = snapshot()?;
        assert!(advance(other, proof, step, Complete).is_err());
        assert_eq!(snapshot()?, before);
        assert_eq!(fs::read(r.file("boot"))?, fixture.installed);
        Ok(())
    };
    refuse(r, None, Arm)?;
    let admission = independent.path().join("admission");
    publish(r, &admission)?;
    let proof = Some(admission.as_path());
    let run = |step, cut| advance(r, proof, step, cut);
    let interrupt = |step, cut| {
        assert_eq!(
            run(step, cut).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        )
    };
    let staged = snapshot()?;
    interrupt(Arm, Lost);
    assert_eq!(snapshot()?, staged);
    interrupt(Arm, Prefix(512));
    assert_eq!(snapshot()?[..PREFIX], staged[..PREFIX]);
    refuse(r, proof, Header)?;
    run(Arm, Complete)?;
    refuse(r, proof, Body)?;
    interrupt(Header, Lost);
    refuse(r, proof, Body)?;
    interrupt(Header, Prefix(512));
    r.context()?
        .0
        .check_state(&File::open(r.file("userdata"))?)?;
    refuse(r, proof, Body)?;
    interrupt(Header, Prefix(UNIT - 1));
    inject(UNIT - 1, &[original[UNIT - 1] ^ 1])?;
    assert!(
        r.context()?
            .0
            .check_state(&File::open(r.file("userdata"))?)
            .is_err()
    );
    refuse(r, proof, Body)?;
    interrupt(Header, Prefix(UNIT)); // lost acknowledgement, bytes survived
    refuse(r, None, Body)?;
    let absent = independent.path().join("absent");
    for other in [
        Recovery {
            capture: &absent,
            ..r
        },
        Recovery {
            record: &absent,
            ..r
        },
        Recovery { unit: B, ..r },
    ] {
        refuse(other, proof, Body)?;
    }
    let bad = independent.path().join("bad");
    fs::write(&bad, [])?;
    refuse(r, Some(&bad), Body)?;
    inject(END - 1, b"?")?;
    refuse(r, proof, Body)?;
    inject(END - 1, b"X")?;
    interrupt(Body, Prefix(UNIT));
    refuse(r, proof, Release)?;
    assert!(finish(r, proof, false).is_err());
    run(Body, Complete)?;
    assert!(finish(r, proof, false).is_err());
    inject(FULL - 1, &[original[FULL - 1] ^ 1])?;
    refuse(r, proof, Release)?;
    run(Body, Complete)?;
    interrupt(Release, Prefix(512));
    assert!(finish(r, proof, false).is_err());
    run(Release, Complete)?;
    assert_eq!(detached(r, proof)?, *original);
    inject(PREFIX, &[original[PREFIX] ^ 1])?;
    assert!(finish(r, proof, false).is_err());
    run(Release, Complete)?;
    assert_eq!(detached(r, proof)?, *original);
    assert!(finish(r, None, false).is_err());
    assert!(finish(r, Some(&bad), false).is_err());
    assert_eq!(fs::read(r.file("boot"))?, fixture.installed);
    if torn_boot {
        assert_eq!(
            finish(r, proof, true).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        let mut mixed = fixture.installed.clone();
        mixed[..UNIT].copy_from_slice(&fixture.originals[0][..UNIT]);
        assert!(finish(r, proof, false).is_err());
        assert!(run(Body, Complete).is_err());
        assert_eq!(fs::read(r.file("boot"))?, mixed);
    } else {
        finish(r, proof, false)?;
    }
    for (row, saved) in fixture
        .rows
        .iter()
        .zip(&fixture.originals)
        .skip(usize::from(torn_boot))
    {
        assert_eq!(fs::read(&row.node)?, *saved);
    }
    Ok(())
}
