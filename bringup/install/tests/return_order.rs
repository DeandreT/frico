// SPDX-License-Identifier: MIT
//! No block devices. Use the production plan and wire session with private files.
#[allow(dead_code)]
#[path = "../../ufs/src/inventory.rs"]
mod physical;
mod inventory {
    pub(crate) use super::physical::{Partition, ROLES, geometry, invalid};
    use std::fs::{File, OpenOptions};
    use std::io;

    pub fn check_file(p: &Partition, file: &File) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let m = file.metadata()?;
        let current = std::fs::symlink_metadata(&p.node)?;
        crate::require(
            m.is_file()
                && m.len() == p.sectors * 512
                && (m.dev(), m.ino()) == (current.dev(), current.ino()),
            "fixture extent or identity",
        )
    }

    // Only the three companion reads in Plan::check_context use this shim.
    pub fn open_checked(p: &Partition, options: &mut OpenOptions) -> io::Result<File> {
        assert!(ROLES[1..].contains(&p.role.as_str()));
        assert!(std::fs::symlink_metadata(&p.node)?.is_file());
        let file = options.open(&p.node)?;
        check_file(p, &file)?;
        Ok(file)
    }
}
#[path = "../src/plan.rs"]
mod plan;
#[path = "../src/protocol.rs"]
mod protocol;

use inventory::{Partition, ROLES};
use plan::{BLOCK, Plan};
use std::fs::{self, File};
use std::io::{self, Read, Seek};
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

const PREFIX: usize = BLOCK + 4096;
const FULL: usize = PREFIX + 3 * 4096;

fn require(ok: bool, why: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(why))
    }
}

fn noise(size: usize) -> Vec<u8> {
    let mut data = vec![0; size];
    getrandom::getrandom(&mut data).unwrap();
    data
}

fn host(dir: &Path, phase: &str) -> Command {
    let mut cmd = Command::new("python3");
    cmd.current_dir(dir)
        .env(
            "PYTHONPATH",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                ":",
                env!("CARGO_MANIFEST_DIR"),
                "/../full"
            ),
        )
        .args(["-B", "-c", include_str!("paired.py"), phase]);
    cmd
}

// The real session must complete, including the feeder's receipt check and ACK.
fn exchange(dir: &Path, phase: &str, raw: &[u8], boot: &mut File) -> io::Result<()> {
    let plan = Plan::parse(raw)?;
    let (mut receiver, sender) = UnixStream::pair()?;
    receiver.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut client = host(dir, phase)
        .stdin(Stdio::from(OwnedFd::from(sender)))
        .spawn()?;
    boot.rewind()?;
    let result = protocol::session(&mut receiver, &[11; 32], raw, |wire| {
        plan.deliver(boot, |_, chunk| wire.read_exact(chunk))?;
        boot.sync_all()?;
        plan.verify(boot)
    });
    drop(receiver);
    assert!(client.wait()?.success());
    result
}

// Test-only policy: Plan::verify intentionally compares just its prefix.
fn captured(plan: &Plan, file: &mut File) -> io::Result<()> {
    require(file.metadata()?.len() == plan.bytes, "capture length")?;
    plan.verify(file)
}

#[path = "restart/authenticated.rs"]
mod authenticated;
mod boot_first;
#[path = "../src/final_boot.rs"]
mod final_boot;
mod final_transition;
mod prefix;
mod restart;
mod whole;
#[path = "../src/whole_return.rs"]
mod whole_return;

// The host binds only after verifying the saved images. Preparation time
// cannot consume a receiver deadline. READY is local fixture IPC only.
fn prepared_peer(
    dir: &Path,
    mut command: Command,
    read: u64,
    write: u64,
) -> io::Result<(UnixStream, std::process::Child)> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut ready = [0; 5];
    if child
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut ready)
        .is_err()
    {
        return Err(io::Error::other(format!(
            "host preparation failed: {}",
            child.wait()?
        )));
    }
    require(&ready == b"READY", "unexpected peer output")?;
    let socket = UnixStream::connect(dir.join("prepared.sock"))?;
    socket.set_read_timeout(Some(Duration::from_secs(read)))?;
    socket.set_write_timeout(Some(Duration::from_secs(write)))?;
    Ok((socket, child))
}

struct Fixture {
    tmp: tempfile::TempDir,
    rows: Vec<Partition>,
    originals: Vec<Vec<u8>>,
    installed: Vec<u8>,
    staged: Vec<u8>,
    linux: Vec<u8>,
}

fn installed_fixture() -> io::Result<Fixture> {
    fixture_with_capture(None, |_, _| Ok(()))
}

fn fixture_with_capture(
    twin: Option<&Fixture>,
    retain: impl FnOnce(&Path, &[Partition]) -> io::Result<()>,
) -> io::Result<Fixture> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().canonicalize()?;
    let images = dir.join("images");
    fs::create_dir(&images)?;
    fs::write(dir.join("fixture-only"), [])?;
    let mut rows = Vec::new();
    let mut originals = Vec::new();
    for (i, role) in ROLES.into_iter().chain(["userdata"]).enumerate() {
        let mut data = twin.map_or_else(
            || noise(if role == "userdata" { FULL } else { 16384 }),
            |other| other.originals[i].clone(),
        );
        if role == "boot" {
            data[..8].copy_from_slice(b"ANDROID!");
        } else if role == "userdata" {
            data[1080..1082].fill(0); // Definitely not the paired ext4 header.
            for byte in &mut data[PREFIX..] {
                *byte = (*byte).max(1);
            }
        }
        let path = dir.join(role);
        fs::write(&path, &data)?;
        if role != "userdata" {
            fs::copy(&path, images.join(format!("{role}.img")))?;
        } else {
            fs::copy(&path, dir.join("full"))?;
            fs::write(dir.join("prefix"), &data[..PREFIX])?;
        }
        rows.push(Partition {
            disk: "sda".into(),
            index: i as u64 + 1,
            start: 2048 * (i as u64 + 1),
            sectors: data.len() as u64 / 512,
            dev: format!("8:{}", i + 1),
            node: path.to_str().unwrap().into(),
            role: role.into(),
        });
        originals.push(data);
    }
    fs::write(images.join("geometry.txt"), inventory::geometry(&rows)?)?;
    let mut paired = twin.map_or_else(|| noise(8192), |other| other.installed[..8192].to_vec());
    paired[..8].copy_from_slice(b"ANDROID!");
    fs::write(dir.join("boot.img"), &paired)?;
    let mut linux = twin.map_or_else(|| noise(PREFIX), |other| other.linux.clone());
    linux[1080..1082].copy_from_slice(&[0x53, 0xef]);
    linux[1128..1144].fill(9);
    fs::write(dir.join("state.spec"), "09090909090909090909090909090909\n")?;
    fs::write(dir.join("linux"), &linux)?;
    assert!(host(&dir, "prepare").status()?.success());
    retain(&dir, &rows)?;
    let load = |name: &str| Plan::parse(&fs::read(dir.join(format!("{name}.plan")))?);
    let (prefix, full, stage) = (load("prefix")?, load("full")?, load("linux")?);
    let mut state = File::options()
        .read(true)
        .write(true)
        .open(dir.join("userdata"))?;
    let mut boot = File::options()
        .read(true)
        .write(true)
        .open(dir.join("boot"))?;
    let original = &originals[4];
    captured(&full, &mut state)?;
    let mut source = File::open(dir.join("prefix"))?;
    captured(&prefix, &mut source)?;
    assert!(captured(&prefix, &mut state).is_err());
    for plan in [&prefix, &full] {
        let mut bad = tempfile::tempfile()?;
        let end = plan.bytes as usize;
        bad.write_all_at(&original[..end - 1], 0)?;
        assert!(captured(plan, &mut bad).is_err());
        bad.write_all_at(&[original[end - 1] ^ 1], plan.bytes - 1)?;
        assert!(captured(plan, &mut bad).is_err());
    }

    stage.select(&rows)?;
    state.rewind()?;
    stage.deliver(&mut state, |at, buf| {
        (&linux[at as usize..]).read_exact(buf)
    })?;
    stage.verify(&mut state)?;
    let install = load("boot")?;
    install.select(&rows)?;
    install.check_state(&state)?;
    exchange(
        &dir,
        "install",
        &fs::read(dir.join("boot.plan"))?,
        &mut boot,
    )?;
    let mut installed = originals[0].clone();
    installed[..paired.len()].copy_from_slice(&paired);
    assert_eq!(fs::read(dir.join("boot"))?, installed);
    let mut staged = original.clone();
    staged[..PREFIX].copy_from_slice(&linux);
    assert!(fs::read(dir.join("userdata"))? == staged);
    Ok(Fixture {
        tmp,
        rows,
        originals,
        installed,
        staged,
        linux,
    })
}

#[test]
fn paired_return_order() -> io::Result<()> {
    let Fixture {
        tmp,
        rows,
        originals,
        installed,
        mut staged,
        linux,
    } = installed_fixture()?;
    let dir = tmp.path().canonicalize()?;
    let original = &originals[4];
    let load = |name: &str| Plan::parse(&fs::read(dir.join(format!("{name}.plan")))?);
    let (prefix, full, stage) = (load("prefix")?, load("full")?, load("linux")?);
    let source = File::open(dir.join("prefix"))?;
    let mut state = File::options()
        .read(true)
        .write(true)
        .open(dir.join("userdata"))?;
    let boot = File::open(dir.join("boot"))?;
    let raw = fs::read(dir.join("return.plan"))?;
    let restore = Plan::parse(&raw)?;
    let preflight = |state: &File, boot: &File| {
        restore.select(&rows)?;
        restore.check_state(state)?;
        restore.check_context(&rows, boot)
    };
    preflight(&state, &boot)?;
    state.write_all_at(&[8], 1128)?;
    assert!(preflight(&state, &boot).is_err());
    state.write_all_at(&[9], 1128)?;
    // A boot-first control on a separate file. A valid UUID is enough even
    // with damaged bytes outside the header and no original data restored.
    state.write_all_at(&[linux[PREFIX - 1] ^ 1], (PREFIX - 1) as u64)?;
    assert!(stage.verify(&mut state).is_err());
    let mut early = tempfile::tempfile()?;
    early.write_all_at(&installed, 0)?;
    early.write_all_at(
        &[installed[installed.len() - 1] ^ 1],
        installed.len() as u64 - 1,
    )?;
    assert!(preflight(&state, &early).is_err());
    early.write_all_at(&installed, 0)?;
    preflight(&state, &early)?;
    exchange(&dir, "return", &raw, &mut early)?;
    early.rewind()?;
    let mut returned = Vec::new();
    early.read_to_end(&mut returned)?;
    assert!(returned == originals[0]);
    assert!(full.verify(&mut state).is_err());
    assert!(restore.check_context(&rows, &early).is_err());
    state.write_all_at(&linux[PREFIX - 1..], (PREFIX - 1) as u64)?;

    // Simulate a data-first return. There is no production userdata restore.
    // Interrupt within the second chunk, then restart from byte zero.
    state.rewind()?;
    let cut = prefix.deliver(&mut state, |at, buf| {
        (&original[..PREFIX - 1][at as usize..]).read_exact(buf)
    });
    assert_eq!(cut.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    staged[..BLOCK].copy_from_slice(&original[..BLOCK]);
    assert!(fs::read(dir.join("userdata"))? == staged);
    assert!(full.verify(&mut state).is_err());
    assert!(preflight(&state, &boot).is_err());
    assert_eq!(fs::read(dir.join("boot"))?, installed);
    state.rewind()?;
    prefix.deliver(&mut state, |at, buf| source.read_exact_at(buf, at))?;
    state.sync_all()?;
    captured(&full, &mut state)?;
    assert!(fs::read(dir.join("userdata"))? == *original);
    assert!(preflight(&state, &boot).is_err());
    state.write_all_at(&[original[FULL - 1] ^ 1], (FULL - 1) as u64)?;
    prefix.verify(&mut state)?;
    assert!(full.verify(&mut state).is_err());
    // Only the full capture can repair a changed tail.
    let mut backup = File::open(dir.join("full"))?;
    captured(&full, &mut backup)?;
    state.rewind()?;
    full.deliver(&mut state, |at, buf| backup.read_exact_at(buf, at))?;
    state.sync_all()?;
    captured(&full, &mut state)?;
    assert!(fs::read(dir.join("userdata"))? == *original);
    assert!(restore.check_state(&state).is_err());
    assert!(preflight(&state, &boot).is_err());
    restore.check_context(&rows, &boot)?;
    assert_eq!(fs::read(dir.join("boot"))?, installed);
    // Do not bypass the failed preflight or claim a combined return.
    for (row, expected) in rows[1..].iter().zip(&originals[1..]) {
        assert!(fs::read(&row.node)? == *expected);
    }
    Ok(())
}
