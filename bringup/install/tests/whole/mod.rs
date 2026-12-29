// SPDX-License-Identifier: MIT
//! Private regular files only. Never accept externally supplied paths or keys.
use super::*;
use crate::whole_return::{Pins, Return, Target};
use plan::hash;
use std::cell::Cell;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

mod paired_suffix;

const SIZE: usize = 64 << 20;
const END: usize = SIZE - 4096;
pub(super) const TOTAL: usize = SIZE + 69_017_600;
const CUT: usize = BLOCK * 2;
const LINKS: [u8; 6] = [2, 0, 3, 1, 5, 4];
const NAMES: [&str; 6] = ["userdata", "recovery", "dtbo", "vbmeta", "boot", "other"];

fn peer(dir: &Path, phase: &str) -> Command {
    let mut c = Command::new("python3");
    c.current_dir(dir).args([
        "-B",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/whole_peer.py"),
        phase,
    ]);
    c
}

fn connect(
    dir: &Path,
    phase: &str,
    name: &str,
) -> io::Result<(UnixStream, std::process::Child, plan::Hash)> {
    let key = hash(&noise(32));
    fs::write(dir.join(format!("{name}.key")), key)?;
    if name == "return" {
        let (socket, child) = prepared_peer(dir, peer(dir, phase), 45, 30)?;
        return Ok((socket, child, key));
    }
    let (socket, client) = UnixStream::pair()?;
    socket.set_read_timeout(Some(Duration::from_secs(45)))?;
    socket.set_write_timeout(Some(Duration::from_secs(30)))?;
    let child = peer(dir, phase)
        .stdin(Stdio::from(OwnedFd::from(client)))
        .spawn()?;
    Ok((socket, child, key))
}

struct Files<'a> {
    dir: &'a Path,
    fault: &'a str,
    flushes: Cell<usize>,
    opens: Cell<usize>,
}

impl Target for Files<'_> {
    fn scan(&self) -> io::Result<(Vec<Partition>, [u8; 6])> {
        let mut rows = vec![];
        for (index, role) in NAMES.into_iter().enumerate() {
            let path = self.dir.join(role);
            let m = path.symlink_metadata()?;
            assert!(m.is_file() && m.nlink() == 1);
            rows.push(Partition {
                role: role.into(),
                node: path.to_str().unwrap().into(),
                index: 1,
                disk: format!("sd{}", char::from(b'a' + index as u8)),
                start: 2048,
                sectors: m.len() / 512,
                dev: format!("{}:{}", m.dev(), m.ino()),
            });
        }
        let mut links = LINKS;
        if self.fault == "links" {
            links.swap(1, 2);
        }
        Ok((rows, links))
    }
    fn read_only(&self, p: &Partition) -> io::Result<File> {
        assert_eq!(PathBuf::from(&p.node), self.dir.join(&p.role));
        let f = File::open(&p.node)?;
        inventory::check_file(p, &f)?;
        Ok(f)
    }
    fn userdata(&self, p: &Partition) -> io::Result<File> {
        assert_eq!(p.role, "userdata");
        assert_eq!(PathBuf::from(&p.node), self.dir.join("userdata"));
        self.opens.set(self.opens.get() + 1);
        File::options().read(true).write(true).open(&p.node)
    }
    fn invalidate(&self, disk: &File) -> io::Result<()> {
        // File tests inject failures between sync and the independent reopen.
        let n = self.flushes.get() + 1;
        self.flushes.set(n);
        let mut page = [0; 4096];
        disk.read_exact_at(&mut page, END as u64)?;
        if n <= 2 {
            assert_eq!(page, [b'X'; 4096]);
        }
        match (n, self.fault) {
            (1, "arm") | (2, "lost-arm") => disk.write_all_at(b"!", END as u64)?,
            (1, "survivor") => disk.write_all_at(b"!", CUT as u64)?,
            (2, "body") | (3, "final") => disk.write_all_at(b"!", TOTAL as u64 - 1)?,
            (2, "sync") => return Err(io::Error::other("injected sync boundary")),
            _ => {}
        }
        Ok(())
    }
}

fn install(files: &Files<'_>, role: &str) -> io::Result<()> {
    let dir = files.dir;
    let raw = fs::read(dir.join(format!("{role}.plan")))?;
    let plan = Plan::parse(&raw)?;
    let (rows, _) = files.scan()?;
    let (target, state) = plan.select(&rows)?;
    assert!(plan.guarded() && target.role == role);
    let (mut stream, mut child, key) = connect(dir, role, role)?;
    let result = protocol::session(&mut stream, &key, &raw, |wire| {
        let mut disk = File::options().read(true).write(true).open(&target.node)?;
        let admit = |file: &File| plan.admit_boot(&rows, file, &files.read_only(state)?);
        if plan.boot {
            admit(&disk)?;
        }
        plan.deliver_checked(&mut disk, |_, b| wire.read_exact(b), admit)?;
        disk.sync_all()?;
        plan.verify(&mut disk)?;
        if !plan.boot {
            plan.check_state(&disk)?;
        }
        Ok(())
    });
    drop(stream);
    assert!(child.wait()?.success());
    result?;
    assert!(dir.join(format!("{role}.receipt")).is_file());
    Ok(())
}

struct Link<'a> {
    socket: UnixStream,
    fault: &'a str,
    received: usize,
    sent: usize,
    reply_attempted: bool,
}
impl Read for Link<'_> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        if self.fault == "cut" && self.received == 4 * (33 + 32) + BLOCK {
            return Ok(0);
        }
        let n = self.socket.read(data)?;
        self.received += n;
        Ok(n)
    }
}
impl Write for Link<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.sent == 5 * (b"FRICO_INSTALL_V1\n".len() + 96) {
            self.reply_attempted = true;
            if self.fault == "lost" {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
        }
        let n = self.socket.write(data)?;
        self.sent += n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

pub(super) fn used_media(phase: &str) -> io::Result<tempfile::TempDir> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    fs::write(dir.join("generated-only"), [])?;
    assert!(peer(dir, "setup").status()?.success());
    let make = |fault| Files {
        dir,
        fault,
        flushes: Cell::new(0),
        opens: Cell::new(0),
    };
    for role in ["userdata", "boot"] {
        install(&make(""), role)?;
    }
    assert!(peer(dir, phase).status()?.success());
    Ok(tmp)
}

pub(super) fn deliver(dir: &Path, case: &str) -> io::Result<()> {
    let wire = fs::read(dir.join("wire"))?;
    let context = fs::read(dir.join("context"))?;
    let measurement: [u8; 562] = fs::read(dir.join("measurement.bin"))?.try_into().unwrap();
    let pins = Pins {
        wire: hash(&wire),
        context: hash(&context),
        measurement: hash(&measurement),
        original: fs::read(dir.join("original"))?.try_into().unwrap(),
        links: LINKS,
        total: TOTAL as u64,
    };
    let op = Return {
        pins: &pins,
        wire: &wire,
        context: &context,
        measurement: &measurement,
    };
    let files = Files {
        dir,
        fault: case,
        flushes: Cell::new(0),
        opens: Cell::new(0),
    };
    let (socket, mut child, key) = connect(dir, case, "return")?;
    let mut link = Link {
        socket,
        fault: case,
        received: 0,
        sent: 0,
        reply_attempted: false,
    };
    let result = op.session(&files, &mut link, &key);
    assert_eq!(link.reply_attempted, case != "drop-release");
    drop(link);
    assert!(child.wait()?.success());
    assert_eq!(dir.join("data.receipt").exists(), case == "success");
    match case {
        "success" => result?,
        "lost" => assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe),
        "drop-release" => assert!(result.is_err()),
        _ => unreachable!(),
    }
    Ok(())
}

#[test]
#[ignore = "generated ext4, Android image tools and Python capture dependencies"]
fn first_return() -> io::Result<()> {
    let tmp = used_media("baseline")?;
    let dir = tmp.path();
    let make = |fault| Files {
        dir,
        fault,
        flushes: Cell::new(0),
        opens: Cell::new(0),
    };
    let read = |name: &str| fs::read(dir.join(name)).unwrap();
    let originals = read("preserved/userdata.img");
    let baseline = read("baseline");
    let refs = NAMES[1..]
        .iter()
        .map(|name| {
            fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o400)).unwrap();
            read(name)
        })
        .collect::<Vec<_>>();
    let wire = read("wire");
    let context = read("context");
    let measurement: [u8; 562] = read("measurement.bin").try_into().unwrap();
    let pins = Pins {
        wire: hash(&wire),
        context: hash(&context),
        measurement: hash(&measurement),
        original: read("original").try_into().unwrap(),
        links: LINKS,
        total: TOTAL as u64,
    };
    assert_eq!(hash(&originals), pins.original);
    let physical = 113_885_650_944usize;
    assert_eq!(physical - (106 << 30), TOTAL - SIZE);
    assert_eq!(physical.div_ceil(BLOCK), 27_153);
    assert_eq!(physical % BLOCK, TOTAL % BLOCK);
    assert_eq!(physical % (1 << 20), TOTAL % (1 << 20));
    let data = dir.join("userdata");
    // Check pre-authentication refusals directly. No peer, no device opens.
    let op = Return {
        pins: &pins,
        wire: &wire,
        context: &context,
        measurement: &measurement,
    };
    assert!(Plan::parse(&wire).is_err());
    for raw in [read("userdata.plan"), read("boot.plan"), context.clone(), {
        let mut staging = wire.clone();
        staging[..8].copy_from_slice(b"FRICOI01");
        staging
    }] {
        let ordinary = Pins {
            wire: hash(&raw),
            ..pins
        };
        let candidate = Return {
            pins: &ordinary,
            wire: &raw,
            ..op
        };
        let err = candidate
            .session(&make(""), &mut io::Cursor::new(Vec::new()), &[0; 32])
            .unwrap_err();
        assert_eq!(err.to_string(), "return purpose");
    }
    let refuse = |files: &Files<'_>, expected: &str| {
        let error = op
            .session(files, &mut io::Cursor::new(Vec::new()), &[0; 32])
            .unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(files.opens.get(), 0);
    };
    refuse(&make("links"), "wrong return context");
    for name in ["boot", "vbmeta"] {
        let original = dir.join(name);
        let held = dir.join("held");
        fs::rename(&original, &held)?;
        let mut damaged = fs::read(&held)?;
        *damaged.last_mut().unwrap() ^= 1;
        fs::write(&original, damaged)?;
        fs::set_permissions(&original, fs::Permissions::from_mode(0o400))?;
        let (mut socket, mut child, key) = connect(dir, "drift", "return")?;
        let files = make("");
        let err = op.session(&files, &mut socket, &key).unwrap_err();
        drop(socket);
        assert!(child.wait()?.success());
        assert_eq!(err.to_string(), "boot or companion drift");
        assert_eq!(files.opens.get(), 0);
        fs::rename(held, original)?;
    }
    for case in [
        "mismatch",
        "drop-claim",
        "drop-exclude",
        "drop-body",
        "drop-release",
        "expired",
        "late",
        "pins",
        "changed",
        "arm",
        "survivor",
        "cut",
        "sync",
        "body",
        "lost-arm",
        "final",
        "lost",
        "success",
    ] {
        eprintln!("generated first return: {case}");
        fs::copy(dir.join("baseline"), &data)?;
        let files = make(case);
        let mut evidence = measurement;
        if case == "pins" {
            evidence[561] ^= 1;
        }
        if case == "changed" {
            File::options()
                .write(true)
                .open(&data)?
                .write_all_at(b"!", (TOTAL - 1) as u64)?;
        }
        let op = Return {
            pins: &pins,
            wire: &wire,
            context: &context,
            measurement: &evidence,
        };
        let before = read("userdata");
        let (socket, mut child, key) = connect(dir, case, "return")?;
        let mut link = Link {
            socket,
            fault: case,
            received: 0,
            sent: 0,
            reply_attempted: false,
        };
        let result = op.session(&files, &mut link, &key);
        assert_eq!(link.reply_attempted, matches!(case, "success" | "lost"));
        drop(link);
        assert!(child.wait()?.success());
        assert_eq!(dir.join("data.receipt").exists(), case == "success");
        let actual = read("userdata");
        if case != "success" {
            assert!(result.is_err());
        }
        for (name, expected) in NAMES[1..].iter().zip(&refs) {
            assert_eq!(hash(&read(name)), hash(expected));
        }
        match case {
            "mismatch" | "drop-claim" | "drop-exclude" | "expired" | "late" => {
                assert!(actual == before);
                assert_eq!(files.flushes.get(), 0);
                if case == "late" {
                    assert_eq!(result.unwrap_err().to_string(), "stale return contact");
                }
            }
            "drop-body" | "drop-release" => {
                let expected = if case == "drop-body" {
                    &baseline
                } else {
                    &originals
                };
                assert!(
                    actual[..END] == expected[..END]
                        && actual[END..SIZE] == [b'X'; 4096]
                        && actual[SIZE..] == expected[SIZE..]
                );
            }
            "pins" | "changed" => {
                assert_eq!(files.opens.get(), 0);
                assert!(actual == before);
            }
            "arm" | "survivor" => {
                assert_eq!(files.flushes.get(), 1);
                assert!(actual[..CUT] == baseline[..CUT]);
            }
            "cut" => {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
                assert!(
                    actual[..CUT] == originals[..CUT] && actual[BLOCK..CUT].iter().all(|&b| b == 0)
                );
                assert!(
                    actual[CUT..END] == baseline[CUT..END]
                        && actual[END..SIZE] == [b'X'; 4096]
                        && actual[SIZE..] == baseline[SIZE..]
                );
                // A fresh first-return admission cannot treat this cut as guarded use.
                refuse(&make(""), "guarded state extent or identity");
            }
            "sync" | "body" | "lost-arm" => {
                assert_eq!(files.flushes.get(), 2);
                assert!(actual[END..SIZE] != originals[END..SIZE]);
            }
            "final" => {
                assert_eq!(files.flushes.get(), 3);
                assert!(actual != originals);
            }
            "lost" | "success" => {
                if case == "lost" {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
                } else {
                    result?;
                }
                assert_eq!(files.flushes.get(), 3);
                assert!(actual == originals);
            }
            _ => unreachable!(),
        }
    }
    Ok(())
}
