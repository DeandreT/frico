// SPDX-License-Identifier: MIT
//! Private files and socket pairs only. No device or package entry point.
use super::*;
use plan::hash;
use std::io::Write;

#[path = "successor.rs"]
mod successor;
#[path = "update.rs"]
mod update;

fn client(dir: &Path, phase: &str) -> Command {
    let mut cmd = Command::new("python3");
    cmd.current_dir(dir).env("PYTHONPATH", python_path()).args([
        "-B",
        "-c",
        include_str!("versioned.py"),
        phase,
    ]);
    cmd
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// Retain the historical one-chunk encoding as an independent oracle.
fn parse(raw: &[u8], final_boot: bool) -> io::Result<Plan> {
    let end = if final_boot { 97 } else { 225 };
    let magic = if final_boot { b"FRICOI02" } else { b"FRICOR02" };
    require(
        raw.len() > end && raw.starts_with(magic) && raw[8] == 1,
        "operation",
    )?;
    let spec = std::str::from_utf8(&raw[end..]).map_err(|_| inventory::invalid())?;
    let measurement = spec.lines().nth(2).unwrap_or_default();
    require(
        measurement.len() == 64
            && measurement
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "measurement",
    )?;
    let expected = format!(
        "FRICO_STATE_V2\n{}\n{measurement}\n{SIZE} {END} {PAGE}\n{}\n",
        hex(&raw[49..65]),
        hex(&hash(&[b'G'; PAGE]))
    );
    require(spec == expected, "guard specification")?;
    Plan::parse(raw)
}

struct Counted(File, usize);

impl Write for Counted {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let written = self.0.write(data)?;
        self.1 += written;
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[derive(PartialEq)]
enum Outcome {
    Disagree,
    Early,
    Late,
    Commit,
}
use Outcome::*;

// Preserve the original target's first gate independently of Plan::parse.
fn legacy_header(raw: &[u8]) -> bool {
    raw.len() >= 65
        && if raw.starts_with(b"FRICOR01") {
            raw[8] == 1
        } else {
            raw.starts_with(b"FRICOI01") && raw[8] <= 1
        }
}

fn attempt(
    dir: &Path,
    pin: &[u8; 32],
    rows: &[Partition],
    final_boot: bool,
    expected: Outcome,
    drift: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let accept = expected == Commit;
    let phase = if final_boot { "final" } else { "guarded" };
    let mut raw = fs::read(dir.join(format!("{phase}.plan")))?;
    if expected == Disagree {
        // A different, still canonical verity measurement on the target.
        // The host retains its original plan, including the same payload.
        let start = if final_boot { 97 } else { 225 };
        let at = start + b"FRICO_STATE_V2\n".len() + 33;
        raw[at] = if raw[at] == b'0' { b'1' } else { b'0' };
    }
    let mut old = raw.clone();
    old[7] = b'1';
    assert!(!legacy_header(&raw) && legacy_header(&old));
    assert!(Plan::parse(&old).is_err());
    let plan = parse(&raw, final_boot)?;
    assert!(parse(&raw, !final_boot).is_err());
    assert!(Plan::parse(&raw[..raw.len() - 1]).is_err());
    for i in [49, raw.len() - 2] {
        let mut bad = raw.clone();
        bad[i] ^= 1;
        assert!(Plan::parse(&bad).is_err());
    }
    let state = File::open(dir.join("userdata"))?;
    let mut disk = Counted(
        File::options()
            .read(true)
            .write(true)
            .open(dir.join("boot"))?,
        0,
    );
    let (mut receiver, sender) = UnixStream::pair()?;
    receiver.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut host = client(dir, phase)
        .arg(hex(pin))
        .stdin(Stdio::from(OwnedFd::from(sender)))
        .spawn()?;
    let mut entered = false;
    let mut buffered = false;
    let result = protocol::session(&mut receiver, &[11; 32], &raw, |wire| {
        entered = true;
        plan.admit_boot(rows, &disk.0, &state)?;
        plan.deliver_checked(
            &mut disk,
            |_, block| wire.read_exact(block),
            |d| {
                buffered = true;
                drift()?;
                plan.admit_boot(rows, &d.0, &state)
            },
        )?;
        disk.0.sync_all()?;
        plan.verify(&mut File::open(dir.join("boot"))?)
    });
    drop(receiver);
    let status = host.wait()?;
    assert_eq!(entered, expected != Disagree);
    let code = match expected {
        Disagree => 4,
        Early | Late => 3,
        Commit => 0,
    };
    assert_eq!(status.code(), Some(code));
    assert_eq!(disk.1, if accept { plan.bytes as usize } else { 0 });
    if accept {
        result?;
    } else {
        assert!(result.is_err());
    }
    assert_eq!(buffered, matches!(expected, Late | Commit));
    Ok(())
}

#[test]
#[ignore = "generated pair tools; see tests/GUARD.md"]
fn versioned_return() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let rows = backings(dir)?;
    assert!(client(dir, "generate").status()?.success());
    let read = |name: &str| fs::read(dir.join(name));
    let rw = |name: &str| File::options().read(true).write(true).open(dir.join(name));
    // Hold pins outside the host's mutable files, across separate processes.
    let capture = hash(&read("images/installed.json")?);
    let pin = hash(&read("state.spec")?);
    let state = rw("userdata")?;
    let original = read("state.ext4")?;
    let raw = read("stage.plan")?;
    let stage = Plan::parse(&raw)?;
    assert!(!stage.boot && stage.guarded());
    stage.select(&rows)?;
    let mut old = raw.clone();
    old[7] = b'1';
    assert!(!legacy_header(&raw) && legacy_header(&old));
    assert!(Plan::parse(&old).is_err());
    let (mut receiver, sender) = UnixStream::pair()?;
    receiver.set_read_timeout(Some(Duration::from_secs(15)))?;
    let mut host = client(dir, "stage")
        .arg(hex(&pin))
        .stdin(Stdio::from(OwnedFd::from(sender)))
        .spawn()?;
    let mut disk = rw("userdata")?;
    protocol::session(&mut receiver, &[11; 32], &raw, |wire| {
        stage.deliver_checked(
            &mut disk,
            |_, block| wire.read_exact(block),
            |_| unreachable!(),
        )?;
        disk.sync_all()?;
        stage.verify(&mut disk)?;
        stage.check_state(&disk)
    })?;
    assert!(host.wait()?.success());
    assert!(read("userdata")?[..SIZE] == original);
    state.write_all_at(&[b'X'; PAGE], END as u64)?;
    attempt(dir, &pin, &rows, true, Early, || Ok(()))?;
    assert!(!dir.join("completed").exists());
    state.write_all_at(&original[END..], END as u64)?;
    attempt(dir, &pin, &rows, true, Late, || {
        state.write_all_at(&[0], (SIZE - 1) as u64)
    })?;
    state.write_all_at(&original[END..], END as u64)?;
    attempt(dir, &pin, &rows, true, Disagree, || Ok(()))?;
    assert!(!dir.join("completed").exists());
    attempt(dir, &pin, &rows, true, Commit, || Ok(()))?;
    let receipt = read("completed")?;
    assert_eq!(receipt, hash(&read("final.plan")?));
    fs::remove_file(dir.join("completed"))?;
    assert!(
        client(dir, "compare")
            .args([hex(&capture), hex(&pin), hex(&receipt)])
            .status()?
            .success()
    );
    let installed = read("boot")?;
    attempt(dir, &pin, &rows, false, Disagree, || Ok(()))?;
    for (at, bytes) in [
        (END, vec![b'X'; 512]),
        (END, vec![b'X'; PAGE]),
        (END, vec![0; PAGE]),
        (SIZE - 1, vec![b'?']),
        (0, vec![0xab; PAGE]),
        (1128, vec![original[1128] ^ 1]),
        (1028, vec![0; 4]),
    ] {
        state.write_all_at(&bytes, at as u64)?;
        attempt(dir, &pin, &rows, false, Early, || Ok(()))?;
        state.write_all_at(&original[at..at + bytes.len()], at as u64)?;
    }
    state.set_len((SIZE - 1) as u64)?;
    attempt(dir, &pin, &rows, false, Early, || Ok(()))?;
    state.write_all_at(&original[SIZE - 1..], (SIZE - 1) as u64)?;
    state.write_all_at(&vec![0xab; TAIL], SIZE as u64)?;
    attempt(dir, &pin, &rows[..4], false, Early, || Ok(()))?;
    for role in ROLES.into_iter().chain(["userdata"]) {
        let file = rw(role)?;
        let at = if role == "userdata" {
            (SIZE - 1) as u64
        } else {
            file.metadata()?.len() - 1
        };
        let mut byte = [0];
        file.read_exact_at(&mut byte, at)?;
        attempt(dir, &pin, &rows, false, Late, || {
            file.write_all_at(&[byte[0] ^ 1], at)
        })?;
        file.write_all_at(&byte, at)?;
    }
    assert_eq!(read("boot")?, installed);
    attempt(dir, &pin, &rows, false, Commit, || Ok(()))?;
    for role in ROLES {
        assert_eq!(read(role)?, read(&format!("images/{role}.img"))?);
    }
    let all = read("userdata")?;
    assert!(all[..SIZE] == original && all[SIZE..] == vec![0xab; TAIL]);
    Ok(())
}

#[test]
#[ignore = "generated pair tools; see tests/GUARD.md"]
fn legacy_return() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let rows = backings(dir)?;
    assert!(
        Command::new("python3")
            .current_dir(dir)
            .env("PYTHONPATH", python_path())
            .args([
                "-B",
                "-c",
                "from pathlib import Path; from test_prefix import pair; pair(Path.cwd(), False)"
            ])
            .status()?
            .success()
    );
    for name in ["linux", "prefix"] {
        fs::hard_link(dir.join("state.ext4"), dir.join(name))?;
    }
    fs::copy(dir.join("userdata"), dir.join("full"))?;
    assert!(host(dir, "prepare").status()?.success());
    let state = File::options()
        .read(true)
        .write(true)
        .open(dir.join("userdata"))?;
    state.write_all_at(&fs::read(dir.join("linux"))?, 0)?;
    let mut boot = File::options()
        .read(true)
        .write(true)
        .open(dir.join("boot"))?;
    for (phase, name) in [("install", "boot"), ("return", "return")] {
        let raw = fs::read(dir.join(format!("{name}.plan")))?;
        let plan = Plan::parse(&raw)?;
        plan.select(&rows)?;
        plan.check_state(&state)?;
        plan.check_context(&rows, &boot)?;
        exchange(dir, phase, &raw, &mut boot)?;
    }
    assert_eq!(
        fs::read(dir.join("boot"))?,
        fs::read(dir.join("images/boot.img"))?
    );
    Ok(())
}
