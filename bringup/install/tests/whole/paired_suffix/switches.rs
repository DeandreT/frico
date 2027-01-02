// SPDX-License-Identifier: MIT
//! Local file receipt, two full boot switches and independent Android returns.
use super::*;

#[path = "../../../examples/frame_wire/reader.rs"]
mod reader;

fn peer(dir: &Path, mode: &str, generation: &str, action: &str) -> Command {
    let mut cmd = Command::new("python3");
    cmd.current_dir(dir).args([
        "-B",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/frame_switches.py"),
        mode,
        generation,
        action,
    ]);
    cmd
}

fn file_delivery(dir: &Path, mode: &str) -> io::Result<()> {
    let read = |name: &str| fs::read(dir.join(name));
    let key = hash(&noise(32));
    fs::write(dir.join("file.key"), key)?;
    let (mut stream, mut child) = prepared_peer(dir, peer(dir, mode, "B", "file"), 45, 30)?;
    let raw = read("file.plan")?;
    let candidate = read("candidate")?;
    let expected = reader::Expected {
        size: candidate.len() as u64,
        sha256: hash(&candidate),
        measurement: read("verity")?.try_into().unwrap(),
    };
    let binding = read("binding")?;
    let frame = reader::Frame::parse(
        &raw,
        expected,
        hash(&read("images/geometry.txt")?),
        &binding,
    )?;
    assert!(Plan::parse(&raw).is_err());
    protocol::session(&mut stream, &key, &raw, |wire| {
        let mut out = File::create_new(dir.join("delivered"))?;
        io::copy(&mut frame.reader(wire), &mut out)?;
        out.sync_all()?;
        drop(out);
        assert!(read("delivered")? == candidate);
        Ok(())
    })?;
    assert!(child.wait()?.success());
    assert_eq!(read("file.receipt")?, hash(&raw));
    Ok(())
}

// Replay the checked payload into an empty sink with a corrupt guard on
// the disposable return copy. Admission must fail before the first write.
fn refuse_guard(dir: &Path, copy: &Path) -> io::Result<()> {
    let raw = fs::read(dir.join("full.plan"))?;
    let plan = Plan::parse(&raw)?;
    let payload = File::open(dir.join("full.payload"))?;
    let state = File::options()
        .read(true)
        .write(true)
        .open(copy.join("userdata"))?;
    plan.check_state(&state)?;
    state.write_all_at(b"!", END as u64)?;
    let mut sink = Vec::new();
    let error = plan
        .deliver_checked(
            &mut sink,
            |at, data| payload.read_exact_at(data, at),
            |_| plan.check_state(&state),
        )
        .unwrap_err();
    assert_eq!(error.to_string(), "state guard mismatch");
    assert!(sink.is_empty());
    state.write_all_at(b"G", END as u64)?;
    plan.check_state(&state)
}

fn compare(mode: &str) -> io::Result<()> {
    let tmp = used_media("used")?;
    let dir = tmp.path();
    let read = |name: &str| fs::read(dir.join(name));
    let stock = read("images/boot.img")?;
    let original = read("boot")?;
    if mode == "measured" {
        update(dir, client(dir, "update"), &original)?;
        fs::rename(dir.join("full.receipt"), dir.join("initial.receipt"))?;
        assert_ne!(read("initial.receipt")?, read("boot.receipt")?);
    }
    file_delivery(dir, mode)?;
    assert!(read("boot")? == original && read("userdata")? == read("baseline")?);
    for generation in ["B", "A"] {
        let command = |action: &str| peer(dir, mode, generation, action);
        assert!(command("prepare").status()?.success());
        let mut expected = read(&format!("{generation}/boot.img"))?;
        assert!(expected.len() < stock.len());
        if generation == "B" {
            assert!(expected.len() > read("boot.img")?.len());
        }
        expected.extend_from_slice(&stock[expected.len()..]);
        assert!((expected == original) == (generation == "A"));
        update(dir, command("update"), &expected)?;
        assert!(command("compare").status()?.success());
        let live = read("userdata")?;
        assert!(live[END..SIZE] == [b'G'; 4096]);
        assert!(live[SIZE..] == read("preserved/userdata.img")?[SIZE..]);
        assert!(read(&format!("linux-{generation}/preserved/userdata.img"))? == live);
        drop(live);
        // Only the native target writes to this copy. Keep the live pair for rollback.
        let copy = tempfile::tempdir()?;
        for role in NAMES {
            fs::copy(dir.join(role), copy.path().join(role))?;
        }
        refuse_guard(dir, copy.path())?;
        restore(dir, copy.path(), command)?;
        assert!(read("boot")? == expected && read("userdata")? == read("baseline")?);
    }
    Ok(())
}

#[test]
#[ignore = "generated longer ordinary repack control; see tests/PAIRED-SUFFIX.md"]
fn repack() -> io::Result<()> {
    compare("repack")
}

#[test]
#[ignore = "generated measured Frame and rollback; see tests/PAIRED-SUFFIX.md"]
fn measured() -> io::Result<()> {
    compare("measured")
}
