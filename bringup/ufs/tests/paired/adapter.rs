// SPDX-License-Identifier: MIT
use super::*;
use std::io::Write;
use std::time::Duration;

pub(crate) mod paired_io {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    pub fn revision(live: &Inventory) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for row in &live.rows {
            let m = fs::metadata(&row.node)?;
            bytes.extend(m.ctime().to_le_bytes());
            bytes.extend(m.ctime_nsec().to_le_bytes());
        }
        Ok(bytes)
    }

    pub fn claim(row: &inventory::Partition) -> io::Result<File> {
        let path = Path::new(&row.node);
        let role = match path.file_name().unwrap().to_str().unwrap() {
            "current" => b'U',
            "paired" => b'B',
            _ => panic!("unexpected writable role"),
        };
        File::options()
            .create(true)
            .append(true)
            .open(path.with_file_name("claims"))?
            .write_all(&[role])?;
        let file = File::options().read(true).write(true).open(path)?;
        inventory::check_file(row, &file)?;
        Ok(file)
    }

    pub fn invalidate(file: &File) -> io::Result<()> {
        file.sync_all()
    }
}

#[test]
#[ignore = "generated paired host, real ARM64 package, private file receiver"]
fn paired_ram() -> io::Result<()> {
    for mode in ["canonical", "suffix"] {
        exercise(mode, false)?;
    }
    Ok(())
}

#[test]
#[ignore = "generated paired Linux backup and protected CAP1 exchange"]
fn paired_backup() -> io::Result<()> {
    for mode in ["canonical", "suffix"] {
        exercise(mode, true)?;
    }
    Ok(())
}

fn exercise(mode: &str, backup: bool) -> io::Result<()> {
    let tmp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let dir = tmp.path();
    fs::write(dir.join("generated-only"), [])?;
    let mut child = Command::new("python3")
        .current_dir(dir)
        .arg("-B")
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../install/tests")
                .join(if backup {
                    "paired_backup_peer.py"
                } else {
                    "paired_ram_peer.py"
                }),
        )
        .arg(mode)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let out = child.stdout.as_mut().unwrap();
    loop {
        let mut event = [0; 5];
        out.read_exact(&mut event)?;
        if &event == b"DONE!" {
            break;
        }
        assert_eq!(&event, b"READY");
        let socket = UnixStream::connect(dir.join("prepared.sock"))?;
        socket.set_read_timeout(Some(Duration::from_secs(30)))?;
        let mut port = File::from(OwnedFd::from(socket));
        let phase = fs::read_to_string(dir.join("phase"))?;
        eprintln!("{mode}: {phase}");
        let geometry = fs::read(dir.join("images/geometry.txt"))?;
        let raw = fs::read(dir.join("unpacked.plan"))?;
        let key = fs::read(dir.join("unpacked.key"))?;
        match phase.as_str() {
            "install" => {
                let plan = plan::Plan::parse(&raw)?;
                let live = inventory_at(dir);
                let (boot, data) = plan.select(&live.rows)?;
                let mut file = File::options().read(true).write(true).open(&boot.node)?;
                protocol::session(&mut port, &key.try_into().unwrap(), &raw, |wire| {
                    plan.deliver_checked(
                        &mut file,
                        |_, buf| wire.read_exact(buf),
                        |disk| plan.admit_boot(&live.rows, disk, &File::open(&data.node)?),
                    )?;
                    file.sync_all()?;
                    plan.verify(&mut File::open(&boot.node)?)
                })?;
            }
            "observe" => {
                Request::new(geometry, &raw, &key, &inventory_at(dir))?
                    .run(
                        &port,
                        inventory_at(dir),
                        || Ok(inventory_at(dir)),
                        |_| panic!("measurement timeout"),
                    )
                    .map_err(|(_, e)| e)?;
            }
            "capture" | "stock" | "bad-padding" | "bad-companion" => {
                let live = || {
                    let mut now = inventory_at(dir);
                    match phase.as_str() {
                        "stock" => {
                            now.rows[0].node = dir.join("images/boot.img").to_str().unwrap().into()
                        }
                        "bad-padding" => {
                            now.rows[0].node = dir.join("bad-padding").to_str().unwrap().into()
                        }
                        "bad-companion" => {
                            now.rows[1].node = dir.join("changed-recovery").to_str().unwrap().into()
                        }
                        _ => (),
                    }
                    now
                };
                let result = capture::Request::new(geometry, &raw, &key, &live())?.run(
                    &port,
                    live(),
                    || Ok(live()),
                    |_| panic!("capture timeout"),
                );
                if phase.starts_with("bad-") {
                    assert!(result.is_err());
                } else {
                    result.map_err(|(_, e)| e)?;
                }
            }
            _ => {
                assert!(!backup);
                let live = || {
                    let mut snapshot = inventory_at(dir);
                    if phase == "companion" {
                        snapshot.rows[1].node =
                            dir.join("changed-recovery").to_str().unwrap().into();
                    }
                    snapshot
                };
                let receiver = paired_recovery::Request::new(geometry, &raw, &key, &live())?;
                let result =
                    receiver.run(&port, live(), || Ok(live()), |_| panic!("paired timeout"));
                if matches!(
                    phase.as_str(),
                    "userdata" | "classify" | "boot" | "original" | "unknown"
                ) {
                    result.map_err(|(_, e)| e)?;
                } else {
                    assert!(result.is_err(), "unexpected success: {phase}");
                }
            }
        }
        drop(port);
        child.stdin.as_mut().unwrap().write_all(b"+")?;
    }
    assert!(child.wait()?.success());
    if backup {
        assert!(!dir.join("claims").exists());
        return Ok(());
    }
    assert!(fs::read(dir.join("current"))? == fs::read(dir.join("preserved/userdata.img"))?);
    assert!(fs::read(dir.join("paired"))? == fs::read(dir.join("images/boot.img"))?);
    Ok(())
}
