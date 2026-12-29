// SPDX-License-Identifier: MIT
use super::*;
use crate::final_boot::{Claim, Operation, State, Target};
use std::cell::Cell;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

const TOTAL: u64 = whole::TOTAL as u64;
const ROLES_HERE: [&str; 6] = ["userdata", "recovery", "dtbo", "vbmeta", "boot", "other"];
const LINKS: [u8; 6] = [2, 0, 3, 1, 5, 4];

struct Files<'a> {
    dir: &'a Path,
    case: &'a str,
    writes: Cell<usize>,
}

impl Target for Files<'_> {
    fn claim(&self) -> io::Result<Claim> {
        let mut rows = vec![];
        let mut revision = vec![];
        for (i, role) in ROLES_HERE.into_iter().enumerate() {
            let path = self.dir.join(role);
            let m = path.symlink_metadata()?;
            assert!(m.is_file() && m.nlink() == 1);
            revision.extend(m.ctime().to_le_bytes());
            revision.extend(m.ctime_nsec().to_le_bytes());
            rows.push(Partition {
                disk: format!("sd{}", char::from(b'a' + i as u8)),
                index: 1,
                start: 2048,
                sectors: m.len() / 512,
                node: path.to_str().unwrap().into(),
                role: role.into(),
                dev: format!("{}:{}", m.dev(), m.ino()),
            });
        }
        let mut links = LINKS;
        if self.case == "links" {
            links.swap(1, 2);
        }
        if self.case == "geometry" {
            rows[0].start += 8;
        }
        Ok(Claim {
            rows,
            links,
            revision,
        })
    }
    fn read_only(&self, row: &Partition) -> io::Result<File> {
        assert_eq!(Path::new(&row.node), self.dir.join(&row.role));
        File::open(&row.node)
    }
    fn commit_boot(&self, claim: &Claim, boot: &Partition, bytes: &[u8]) -> io::Result<()> {
        assert_eq!(boot.role, "boot");
        assert_eq!(Path::new(&boot.node), self.dir.join("boot"));
        let disk = File::options()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&boot.node)?;
        inventory::check_file(boot, &disk)?;
        require(self.claim()? == *claim, "changed boot target")?;
        self.writes.set(self.writes.get() + 1);
        if self.case == "partial" {
            disk.write_all_at(&bytes[..4096], 0)?;
            disk.sync_all()?;
            return Err(io::Error::other("interrupted boot"));
        }
        disk.write_all_at(bytes, 0)?;
        if self.case == "readback" {
            disk.write_all_at(b"?", bytes.len() as u64 - 1)?;
        }
        disk.sync_all()
    }
}

use std::os::unix::fs::OpenOptionsExt;

fn peer(dir: &Path, case: &str) -> Command {
    let mut c = Command::new("python3");
    c.current_dir(dir).args([
        "-B",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/final_peer.py"),
        case,
    ]);
    c
}

fn connect(dir: &Path, case: &str) -> io::Result<(UnixStream, std::process::Child, plan::Hash)> {
    let key = plan::hash(&noise(32));
    fs::write(dir.join("key"), key)?;
    let (link, client) = prepared_peer(dir, peer(dir, case), 60, 60)?;
    Ok((link, client, key))
}

// A competing fixture owner replaces an input, never editing the held file.
fn replace(dir: &Path, role: &str, at: usize) -> io::Result<()> {
    let path = dir.join(role);
    let mut data = fs::read(&path)?;
    data[at] ^= 1;
    let new = dir.join("replacement");
    fs::write(&new, data)?;
    fs::set_permissions(&new, fs::metadata(&path)?.permissions())?;
    fs::rename(new, path)
}

struct Link<'a> {
    socket: UnixStream,
    dir: &'a Path,
    case: &'a str,
    sent: Cell<usize>,
}
const HELLO: usize = b"FRICO_INSTALL_V1\n".len() + 96;
impl Read for &Link<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.case == "ack-discarded" && self.sent.get() == HELLO + 96 {
            let mut ack = [0];
            (&self.socket).read_exact(&mut ack)?;
            assert_eq!(ack, *b".");
            return Ok(0);
        }
        (&self.socket).read(buf)
    }
}
impl Write for &Link<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.sent.get() == HELLO {
            match self.case {
                "late-data" => replace(self.dir, "userdata", TOTAL as usize - 1)?,
                "late-boot" => replace(self.dir, "boot", 0)?,
                "late-companion" => replace(self.dir, "recovery", 0)?,
                _ => {}
            }
        }
        if self.sent.get() == HELLO + 64 && self.case == "lost-reply" {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let n = (&self.socket).write(buf)?;
        self.sent.set(self.sent.get() + n);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn reopened(path: &Path) -> io::Result<plan::Hash> {
    use sha2::Digest;
    let mut digest = sha2::Sha256::new();
    io::copy(&mut File::open(path)?, &mut digest)?;
    Ok(digest.finalize().into())
}

#[test]
#[ignore = "same generated media, protected MSR1 and two private return sessions"]
fn same_media() -> io::Result<()> {
    for case in [
        "intermediate",
        "data-reply",
        "changed",
        "lost-reply",
        "ack-send-failed",
        "ack-discarded",
        "success",
    ] {
        eprintln!("same-media sequence: {case}");
        let tmp = whole::used_media("used")?;
        let dir = tmp.path();
        let data = dir.join("userdata");
        let boot = dir.join("boot");
        let original = reopened(&dir.join("preserved/userdata.img"))?;
        let stock = reopened(&dir.join("images/boot.img"))?;
        let paired = reopened(&boot)?;
        let inode = fs::metadata(&data)?.ino();
        assert_ne!(stock, paired);
        assert_eq!(fs::metadata(&data)?.len(), TOTAL);
        assert_ne!(reopened(&data)?, original);
        let refs = ["recovery", "dtbo", "vbmeta", "other"].map(|name| {
            let path = dir.join(name);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
            (name, reopened(&path).unwrap())
        });
        fs::set_permissions(&boot, fs::Permissions::from_mode(0o400))?;
        // Independent operation approval; the current media must still pass inspection.
        assert!(peer(dir, "approve").status()?.success());
        let id: plan::Hash = fs::read(dir.join("approved"))?.try_into().unwrap();
        let raw = fs::read(dir.join("operation"))?;
        let op = Operation::parse(&raw, id, TOTAL)?;
        let files = || Files {
            dir,
            case,
            writes: Cell::new(0),
        };
        let classify = || {
            let fresh = files();
            let state =
                Operation::parse(&fs::read(dir.join("operation"))?, id, TOTAL)?.classify(&fresh);
            assert_eq!(fresh.writes.get(), 0);
            state
        };
        whole::deliver(
            dir,
            match case {
                "intermediate" => "drop-release",
                "data-reply" => "lost",
                _ => "success",
            },
        )?;
        assert_eq!(fs::metadata(&data)?.ino(), inode);
        assert_eq!(reopened(&boot)?, paired);
        for (name, pin) in refs {
            assert_eq!(reopened(&dir.join(name))?, pin);
        }
        if case == "intermediate" {
            let mut page = [0; 4096];
            File::open(&data)?.read_exact_at(&mut page, (64 << 20) - 4096)?;
            assert_eq!(page, [b'X'; 4096]);
            assert_ne!(reopened(&data)?, original);
        } else {
            assert_eq!(reopened(&data)?, original);
            assert_eq!(classify()?, State::Paired);
        }
        if case == "data-reply" {
            // Equality has been observed; neither a retry nor a boot session follows.
            assert!(!dir.join("key").exists() && !dir.join("receipt").exists());
            continue;
        }
        if case == "changed" {
            let file = File::options().write(true).open(&data)?;
            file.write_all_at(b"?", TOTAL - 1)?;
            file.sync_all()?;
        }
        let refused = matches!(case, "intermediate" | "changed");
        if refused {
            assert_eq!(classify().unwrap_err().to_string(), "userdata differs");
        }
        let before = reopened(&data)?;
        fs::set_permissions(&data, fs::Permissions::from_mode(0o400))?;
        fs::set_permissions(&boot, fs::Permissions::from_mode(0o600))?;
        let target = files();
        let (socket, mut child, key) = connect(dir, case)?;
        assert_ne!(key.as_slice(), fs::read(dir.join("return.key"))?);
        let link = Link {
            socket,
            dir,
            case,
            sent: Cell::new(0),
        };
        let result = op.transfer(&target, &link, &key);
        let sent = link.sent.get();
        drop(link);
        assert!(child.wait()?.success());
        assert_eq!(target.writes.get(), usize::from(!refused));
        assert_eq!(result.is_ok(), case == "success");
        let received = matches!(case, "success" | "ack-discarded");
        assert_eq!(dir.join("receipt").exists(), received);
        if received {
            assert_eq!(fs::read(dir.join("receipt"))?, id);
        }
        assert_eq!(reopened(&data)?, before);
        assert_eq!(fs::metadata(&data)?.ino(), inode);
        for (name, pin) in refs {
            assert_eq!(reopened(&dir.join(name))?, pin);
        }
        if refused {
            assert_eq!(result.unwrap_err().to_string(), "userdata differs");
            assert_eq!(reopened(&boot)?, paired);
            assert_eq!(sent, HELLO);
        } else {
            assert_eq!(sent, HELLO + if case == "lost-reply" { 64 } else { 96 });
            assert_eq!(classify()?, State::Original);
            assert_eq!(reopened(&boot)?, stock);
        }
    }
    Ok(())
}

#[test]
#[ignore = "generated boot images, ext4 and Python backup dependencies"]
fn verified_transition() -> io::Result<()> {
    let tmp = whole::used_media("used")?;
    let dir = tmp.path();
    let files = |case| Files {
        dir,
        case,
        writes: Cell::new(0),
    };
    whole::deliver(dir, "success")?;
    assert!(peer(dir, "controls").status()?.success());
    let raw = fs::read(dir.join("operation"))?;
    let id: plan::Hash = fs::read(dir.join("approved"))?.try_into().unwrap();
    let op = Operation::parse(&raw, id, TOTAL)?;
    assert!(Operation::parse(&raw, id, 113_885_650_944).is_err());
    let legacy = fs::read(dir.join("boot.plan"))?;
    assert!(Operation::parse(&legacy, plan::hash(&legacy), TOTAL).is_err());
    assert!(Operation::parse(&raw, [0; 32], TOTAL).is_err());
    let paired = fs::read(dir.join("boot"))?;
    let stock = fs::read(dir.join("images/boot.img"))?;
    assert_ne!(stock, paired);
    let baseline = ROLES_HERE.map(|role| {
        let p = dir.join(role);
        if role != "boot" {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
        }
        plan::hash(&fs::read(p).unwrap())
    });
    for case in [
        "links",
        "geometry",
        "guard",
        "tail",
        "companion",
        "original",
        "padding",
        "mixed",
        "purpose",
        "payload",
        "disconnect",
        "wrong-contact",
        "late-host",
        "late-data",
        "late-companion",
        "late-boot",
        "partial",
        "readback",
        "lost-reply",
        "ack-send-failed",
        "success",
    ] {
        eprintln!("generated final boot: {case}");
        fs::write(dir.join("boot"), &paired)?;
        let other = match case {
            "guard" => Some(("userdata", (64 << 20) - 1)),
            "tail" | "late-data" => Some(("userdata", TOTAL as usize - 1)),
            "companion" | "late-companion" => Some(("recovery", 0)),
            _ => None,
        };
        if let Some((role, at)) = other
            && !case.starts_with("late")
        {
            replace(dir, role, at)?;
        }
        match case {
            "original" => fs::write(dir.join("boot"), &stock)?,
            "padding" => replace(dir, "boot", paired.len() - 1)?,
            "mixed" => File::options()
                .write(true)
                .open(dir.join("boot"))?
                .write_all_at(&stock[..4096], 0)?,
            _ => {}
        }
        let target = files(case);
        let before = fs::read(dir.join("boot"))?;
        let (socket, mut child, key) = connect(dir, case)?;
        let link = Link {
            socket,
            dir,
            case,
            sent: Cell::new(0),
        };
        let result = op.transfer(&target, &link, &key);
        let sent = link.sent.get();
        drop(link);
        assert!(child.wait()?.success());
        let changed = matches!(
            case,
            "partial" | "readback" | "lost-reply" | "ack-send-failed" | "success"
        );
        assert_eq!(target.writes.get(), usize::from(changed));
        assert_eq!(result.is_ok(), case == "success");
        assert_eq!(dir.join("receipt").exists(), case == "success");
        if case == "success" {
            assert_eq!(fs::read(dir.join("receipt"))?, id);
        }
        if matches!(case, "ack-send-failed" | "success") {
            assert_eq!(sent, HELLO + 96);
        }
        if case == "lost-reply" {
            assert_eq!(sent, HELLO + 64);
        }
        if case.starts_with("late") || matches!(case, "disconnect" | "wrong-contact") {
            assert_eq!(sent, HELLO + 64);
        }
        if !changed && case != "late-boot" {
            assert_eq!(fs::read(dir.join("boot"))?, before);
        }
        if let Some((role, at)) = other {
            replace(dir, role, at)?;
        }
        for (role, pin) in ROLES_HERE.into_iter().zip(baseline) {
            if role != "boot" {
                assert_eq!(plan::hash(&fs::read(dir.join(role))?), pin);
            }
        }
        let fresh = files("");
        let state =
            Operation::parse(&fs::read(dir.join("operation"))?, id, TOTAL)?.classify(&fresh)?;
        let expected = match case {
            "original" | "ack-send-failed" | "lost-reply" | "success" => State::Original,
            "mixed" | "padding" | "partial" | "readback" | "late-boot" => State::Unknown,
            _ => State::Paired,
        };
        assert_eq!(state, expected);
        assert_eq!(fresh.writes.get(), 0);
        if state == State::Original {
            assert!(fs::read(dir.join("boot"))? == stock);
        }
    }
    Ok(())
}
