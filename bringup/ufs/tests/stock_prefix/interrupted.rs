// SPDX-License-Identifier: MIT
//! Independent local decision after the previous peer and session have ended.
use super::*;
use sha2::{Digest, Sha256};
use std::ops::Range;

// Inclusive possible cuts: [left, changed.start], [changed.end, right].
// Keep only the outer differences, even if equal bytes alternate throughout.
#[derive(Debug, PartialEq)]
struct Bounds {
    left: u64,
    changed: Range<u64>,
    right: u64,
}

impl Bounds {
    fn new() -> Self {
        Self {
            left: 0,
            changed: PREFIX..PREFIX,
            right: PREFIX,
        }
    }

    fn observe(&mut self, base: u64, old: &[u8], seen: &[u8], known: &[u8]) -> io::Result<()> {
        for (i, ((a, b), c)) in old.iter().zip(seen).zip(known).enumerate() {
            let pos = base + i as u64;
            if b != a {
                require(b == c && self.right == PREFIX, "incompatible mixture")?;
                self.changed.start = self.changed.start.min(pos);
                self.changed.end = pos + 1;
            } else if a != c {
                if self.changed.is_empty() {
                    self.left = pos + 1;
                } else {
                    self.right = self.right.min(pos);
                }
            }
        }
        Ok(())
    }
}

fn recognize(
    dir: &Path,
    source: (&str, [u8; 32]),
    original: [u8; 32],
    observed: &[u8],
) -> io::Result<Bounds> {
    let mut bounds = Bounds::new();
    let open = |name: &str| {
        let file = File::open(dir.join(name))?;
        stamp(&file)?;
        Ok::<_, io::Error>((file, Sha256::new(), vec![0u8; BLOCK as usize]))
    };
    let mut streams = [
        open("preserved/userdata.img")?,
        open("current")?,
        open(source.0)?,
    ];
    for base in (0..TOTAL).step_by(BLOCK as usize) {
        let n = (TOTAL - base).min(BLOCK) as usize;
        for (file, digest, buf) in streams.iter_mut().take(if base < PREFIX { 3 } else { 2 }) {
            file.read_exact(&mut buf[..n])?;
            digest.update(&buf[..n]);
        }
        let [old, seen, known] = &streams;
        if base < PREFIX {
            bounds.observe(base, &old.2, &seen.2, &known.2)?;
        } else {
            require(old.2[..n] == seen.2[..n], "changed tail")?;
        }
    }
    for ((mut file, digest, _), pin) in
        streams
            .into_iter()
            .zip([&original[..], observed, &source.1[..]])
    {
        require(
            file.read(&mut [0])? == 0 && &digest.finalize()[..] == pin,
            "changed input",
        )?;
    }
    require(!bounds.changed.is_empty(), "no displacement")?;
    Ok(bounds)
}

// Interrupt the real chunk decoder during a short final write, after the
// locally generated zero chunk. Do not convey the injected cut to admission.
struct ShortStage(File, usize);
impl Write for ShortStage {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = data.len().min(self.1);
        self.0.write_all(&data[..n])?;
        self.1 -= n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.sync_all()
    }
}

fn partial_stage(dir: &Path) -> io::Result<()> {
    let plan = plan::Plan::parse(&fs::read(dir.join("stage/install.plan"))?)?;
    assert!(!plan.boot && plan.guarded() && plan.bytes == PREFIX);
    let data = dir.join("current");
    fs::copy(dir.join("original"), &data)?;
    let src = File::open(dir.join("media/state.ext4"))?;
    let mut disk = ShortStage(
        File::options().write(true).open(data)?,
        (2 * BLOCK + 37) as usize,
    );
    let err = plan
        .deliver_checked(
            &mut disk,
            |at, buf| src.read_exact_at(buf, at),
            |_| unreachable!(),
        )
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WriteZero);
    assert_eq!(disk.1, 0);
    disk.flush()
}

fn check(dir: &Path, seal: &trial::Checkpoints, case: &str) -> io::Result<()> {
    let current = dir.join("current");
    let original = fs::read(dir.join("original"))?;
    let request = fs::read(dir.join("measure.plan"))?;
    let geometry = fs::read(dir.join("images/geometry.txt"))?;
    seal.verify(dir, &request, &original)?;
    let fresh = case == "stage";
    let source = seal.source(fresh);
    let boot = stamp(&File::open(dir.join("paired"))?)?;
    let before = stamp(&File::open(&current)?)?;
    let start = fs::read(&current)?;
    let mut child = Command::new("python3")
        .current_dir(dir)
        .arg("-B")
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../install/tests/interrupted_stock_peer.py"),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut signal = [0; 5];
    let out = child.stdout.as_mut().unwrap();
    out.read_exact(&mut signal)?;
    assert_eq!(&signal, b"READY");
    trial::rescan(dir, &request, geometry.clone())?;
    out.read_exact(&mut signal)?;
    assert_eq!(&signal, if case == "tail" { b"TAIL!" } else { b"CHECK" });
    let evidence: [u8; 562] = fs::read(dir.join("new-observation"))?.try_into().unwrap();
    assert_eq!(&evidence[..224], fs::read(dir.join("rescan"))?);
    assert_ne!(&evidence[..16], &fs::read(dir.join("after"))?[..16]);
    assert_eq!(&evidence[16..224], &request[16..]);
    let nonce = evidence[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let later = dir.join(nonce).join("preserved/userdata.img");
    assert!(fs::read(&later)? == start);
    whole_return::used(
        &File::open(&current)?,
        TOTAL,
        PREFIX,
        BLOCK,
        &evidence[306..],
    )?;
    let decision = recognize(dir, source, hash(&original), &evidence[306..338]);
    if matches!(case, "hole" | "wrong-trial" | "tail" | "foreign") {
        let reason = if case == "tail" {
            "changed tail"
        } else {
            "incompatible mixture"
        };
        assert_eq!(decision.unwrap_err().to_string(), reason);
        drop(child.stdin.take());
        assert!(child.wait()?.success());
        assert!(!dir.join("new-receipt").exists());
        assert_eq!(stamp(&File::open(&current)?)?, before);
        assert!(fs::read(current)? == start);
        assert!(fs::read(later)? == start);
        assert_eq!(stamp(&File::open(dir.join("paired"))?)?, boot);
        return seal.verify(dir, &request, &original);
    }
    let bounds = decision?;
    // The injected cuts serve only as the test oracle.
    let (left, right) = if fresh {
        (0, 2 * BLOCK + 37)
    } else {
        (BLOCK, PREFIX)
    };
    assert!((bounds.left..=bounds.changed.start).contains(&left));
    assert!((bounds.changed.end..=bounds.right).contains(&right));
    let mut key = [0; 32];
    getrandom::getrandom(&mut key).unwrap();
    assert_ne!(fs::read(dir.join("key"))?, key);
    fs::write(dir.join("new-key"), key)?;
    child.stdin.take().unwrap().write_all(b"+")?;
    out.read_exact(&mut signal)?;
    assert_eq!(&signal, b"READY");
    let mut socket = UnixStream::connect(dir.join("prepared.sock"))?;
    socket.set_read_timeout(Some(Duration::from_secs(45)))?;
    let table = fs::read(dir.join("new-table"))?;
    assert_eq!(table, original_table(&original, PREFIX, &geometry));
    let approved = Approval {
        table: hash(&table),
        evidence: hash(&evidence),
        original: hash(&original),
        links: LINKS,
        total: TOTAL,
        end: PREFIX,
    };
    let files = Files {
        dir,
        case,
        before,
        opens: Cell::new(0),
        writes: RefCell::default(),
        window: Some(bounds.changed.clone()),
    };
    if case == "drift" {
        File::options()
            .write(true)
            .open(&current)?
            .write_all_at(&[start[0] ^ 1], 0)?;
    }
    let result = approved.session(&files, &mut socket, &key, &table, &evidence);
    drop(socket);
    assert!(child.wait()?.success());
    let reopened = fs::read(&current)?;
    assert!(fs::read(later)? == start);
    if case == "drift" {
        assert_eq!(result.unwrap_err().to_string(), "used measurement changed");
        assert_eq!(files.opens.get(), 0);
        assert!(files.writes.borrow().is_empty());
        assert!(!dir.join("new-receipt").exists());
        assert_eq!(reopened[0], start[0] ^ 1);
        assert!(reopened[1..] == start[1..]);
    } else {
        result?;
        assert_eq!(files.opens.get(), 1);
        let mut next = bounds.changed.start;
        for &(at, n) in files.writes.borrow().iter() {
            assert_eq!(at, next);
            next += n as u64;
        }
        assert_eq!(next, bounds.changed.end);
        assert!(reopened == original);
        assert_eq!(fs::read(dir.join("new-receipt"))?.len(), 32);
    }
    assert_eq!(stamp(&File::open(dir.join("paired"))?)?, boot);
    seal.verify(dir, &request, &original)
}

#[test]
fn equal_cut_windows() -> io::Result<()> {
    let mut bounds = Bounds::new();
    bounds.observe(0, b"00000000", b"00a0b000", b"x0a0b00x")?;
    assert_eq!(
        bounds,
        Bounds {
            left: 1,
            changed: 2..5,
            right: 7
        }
    );
    Ok(())
}

#[test]
#[ignore = "new protected decision on generated interrupted stock files"]
fn independent_return() -> io::Result<()> {
    let tmp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let dir = tmp.path();
    // Finish the original failure, including its read-only refusal. No
    // callback from that session can start the new peer.
    let seal = run_in(dir, "interrupt", PREFIX, true)?.unwrap();
    let interrupted = fs::read(dir.join("current"))?;
    let first = fs::read(dir.join("trial-one"))?;
    let original = fs::read(dir.join("original"))?;
    for case in [
        "hole",
        "foreign",
        "wrong-trial",
        "tail",
        "drift",
        "trial",
        "stage",
    ] {
        eprintln!("independent stock decision: {case}");
        let mut data = interrupted.clone();
        let at = (2 * BLOCK) as usize;
        match case {
            "hole" => data[at..at + 512].copy_from_slice(&original[at..at + 512]),
            "foreign" => {
                data[at] = (0..=255)
                    .find(|&b| b != original[at] && b != interrupted[at])
                    .unwrap()
            }
            "wrong-trial" => {
                data[BLOCK as usize..PREFIX as usize].copy_from_slice(&first[BLOCK as usize..])
            }
            "tail" => *data.last_mut().unwrap() ^= 1,
            _ => (),
        }
        fs::write(dir.join("current"), data)?;
        if case == "stage" {
            partial_stage(dir)?;
        }
        if dir.join("new-receipt").exists() {
            fs::remove_file(dir.join("new-receipt"))?;
        }
        check(dir, &seal, case)?;
    }
    Ok(())
}
