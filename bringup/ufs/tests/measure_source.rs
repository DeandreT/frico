// SPDX-License-Identifier: MIT
//! Only substitute the RAM environment and checked block ops. Exercise the
//! actual request, source, late recheck, protected records and host verifier.
#![cfg(feature = "measure-target")]
#![allow(dead_code)]
use measurement::Request;
use session_source::Inventory;
use std::fs;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};

#[path = "../src/inventory.rs"]
mod physical;
mod inventory {
    pub(crate) use super::physical::{Partition, ROLES, geometry, invalid, partitions};
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::unix::fs::MetadataExt;
    pub fn check_file(p: &Partition, file: &File) -> io::Result<()> {
        let current = std::fs::symlink_metadata(&p.node)?;
        let fd = file.metadata()?;
        if !current.is_file()
            || current.len() != p.sectors * 512
            || (fd.dev(), fd.ino()) != (current.dev(), current.ino())
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn open_checked(p: &Partition, options: &mut OpenOptions) -> io::Result<File> {
        use std::os::fd::AsRawFd;
        let file = options.open(&p.node)?;
        // SAFETY: inspect the live generated file without changing its flags.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY);
        check_file(p, &file)?;
        Ok(file)
    }
}
mod quiet {
    pub fn environment() -> std::io::Result<()> {
        Ok(())
    }
    pub fn check() -> std::io::Result<()> {
        Ok(())
    }
    pub fn holders(_: &[super::inventory::Partition]) -> std::io::Result<()> {
        Ok(())
    }
}
#[path = "../src/capture.rs"]
mod capture;
#[path = "../src/measurement.rs"]
mod measurement;
#[path = "../src/session_source.rs"]
mod session_source;
#[path = "../src/source.rs"]
mod source;
#[path = "../src/preservation_transport.rs"]
mod transport;
#[path = "../src/wire.rs"]
mod wire;

// Exercise the RAM adapter with only the block and environment hooks replaced.
#[path = "../src/stock_recovery.rs"]
mod recovery;
mod recovery_io {
    use super::*;
    pub fn claim(row: &inventory::Partition) -> io::Result<File> {
        let path = Path::new(&row.node);
        assert_eq!(path.file_name().unwrap(), "current");
        File::create_new(path.with_extension("claimed"))?;
        let file = File::options().read(true).write(true).open(path)?;
        inventory::check_file(row, &file)?;
        Ok(file)
    }
    pub fn invalidate(file: &File) -> io::Result<()> {
        file.sync_all()
    }
}
#[path = "../../install/src/final_boot.rs"]
mod final_boot;
#[path = "paired/adapter.rs"]
mod paired;
#[path = "../src/paired_recovery.rs"]
mod paired_recovery;
#[path = "../../install/src/plan.rs"]
mod plan;
#[path = "../../install/src/protocol.rs"]
mod protocol;
mod stock_prefix;
#[path = "../../install/src/stock_return.rs"]
mod stock_return;
#[path = "../../install/src/whole_return.rs"]
mod whole_return;
use paired::paired_io;

fn require(ok: bool, why: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(why))
    }
}

const ROLES: [&str; 6] = ["boot", "recovery", "dtbo", "vbmeta", "userdata", "other"];
const BLOCK: u64 = 4 << 20;
const PREFIX: u64 = 3 * BLOCK;
const TOTAL: u64 = PREFIX + 1_908_736;
const SECTORS: u64 = TOTAL / 512;

fn inventory_at(dir: &Path) -> Inventory {
    let mut rows = vec![];
    let mut links = session_source::Links::new();
    for (i, role) in ROLES.into_iter().enumerate() {
        let path = match role {
            "boot" => dir.join("paired"),
            "userdata" => dir.join("current"),
            _ => dir.join(format!("images/{role}.img")),
        };
        let disk = format!("sd{}", char::from(b'a' + i as u8));
        links.insert(disk.clone(), [2, 5, 3, 0, 1, 4][i]);
        rows.push(inventory::Partition {
            disk,
            index: 1,
            start: 2048,
            sectors: if role == "userdata" { SECTORS } else { 2048 },
            dev: format!("8:{i}"),
            node: path.to_str().unwrap().into(),
            role: role.into(),
        });
    }
    Inventory { rows, links }
}

#[test]
#[ignore = "generated host package and private socket; see MEASURE.md"]
fn host_interop() -> io::Result<()> {
    cases(
        "measure_peer.py",
        &["used", "cut", "padding", "late", "complete"],
    )
}

#[test]
#[ignore = "generated guarded staging and protected stock observation"]
fn stock_interop() -> io::Result<()> {
    cases(
        "stock_measure_peer.py",
        &[
            "original",
            "torn",
            "partial",
            "zero",
            "before-guard",
            "tail",
            "padding",
            "companion",
            "late",
            "complete",
            "ambiguous",
        ],
    )
}

fn cases(script: &str, cases: &[&str]) -> io::Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let dir = root.path();
    fs::write(dir.join(".generated-measurement"), [])?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join(script);
    for &case in cases {
        eprintln!("generated measurement: {case}");
        let (local, remote) = UnixStream::pair()?;
        let mut peer = Command::new("python3")
            .arg("-B")
            .arg(&script)
            .arg(case)
            .current_dir(dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(Stdio::from(OwnedFd::from(remote)))
            .spawn()?;
        let port = File::from(OwnedFd::from(local));
        let mut ready = [0; 5];
        if let Err(e) = peer.stdout.as_mut().unwrap().read_exact(&mut ready) {
            let failure = peer.wait_with_output()?;
            eprintln!("{}", String::from_utf8_lossy(&failure.stderr));
            return Err(e);
        }
        assert_eq!(&ready, b"READY");
        let kit = dir.join(case);
        let inventory = || {
            let mut inventory = inventory_at(dir);
            if case == "companion" {
                inventory.rows[1].node = dir.join("changed-recovery").to_str().unwrap().into();
            }
            inventory
        };
        let initial = inventory();
        let request = Request::new(
            fs::read(dir.join("images/geometry.txt"))?,
            &fs::read(kit.join("measure.plan"))?,
            &fs::read(kit.join("overlay/usr/lib/frico/ufs-recipient.der"))?,
            &initial,
        )?;
        let mut scans = 0;
        let result = request.run(
            &port,
            initial,
            || {
                scans += 1;
                if case == "late" && scans == 2 {
                    // After the complete first reference pass, before the
                    // final pass over the same open file descriptions.
                    File::options()
                        .write(true)
                        .open(dir.join("paired"))?
                        .write_all_at(b"?", (1 << 20) - 1)?;
                }
                Ok(inventory())
            },
            |_| panic!("fixture timeout"),
        );
        drop(port);
        let output = peer.wait_with_output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stdout.is_empty() && output.stderr.is_empty(),
            "unexpected host output"
        );
        if matches!(case, "padding" | "companion" | "late") {
            assert_eq!(scans, if case == "late" { 2 } else { 1 });
            let (phase, error) = result.unwrap_err();
            assert!(matches!(phase, transport::Phase::Stream));
            assert_eq!(error.to_string(), "invalid UFS reference set");
        } else if case == "complete" {
            assert!(matches!(result, Err((transport::Phase::Receipt, _))));
        } else {
            result.map_err(|(_, e)| e)?;
        }
    }
    Ok(())
}
