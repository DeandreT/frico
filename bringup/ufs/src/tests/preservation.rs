// SPDX-License-Identifier: MIT
//! Generated-file preservation sender. No command, path argument or device opener.
use super::*;
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::io::Seek;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::process::Stdio;
use std::time::Duration;

mod capacity;

const SMALL: usize = CHUNK + 860_160;
const GEOMETRY: &[u8] = b"sda 1 2048 3728 userdata\n";

fn preserve(
    out: impl Write,
    key: &RsaPublicKey,
    source: &mut File,
    recheck: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let before = source.metadata()?;
    if !before.is_file() || before.len() != SMALL as u64 {
        return Err(invalid());
    }
    source.rewind()?;
    let mut send = records(out, key)?;
    send(GEOMETRY)?;
    send(b"userdata")?;
    image(&mut *source, before.len(), &mut vec![0; CHUNK], &mut send)?;
    let after = source.metadata()?;
    if before.len() != after.len() || before.modified()? != after.modified()? {
        return Err(invalid());
    }
    recheck()?;
    send(b"complete")
}

#[test]
fn paced_preservation() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    let dest = dir.join("preserved");
    let mut data = vec![0; SMALL];
    OsRng.fill_bytes(&mut data);
    for b in &mut data[CHUNK..] {
        *b = (*b).max(1);
    }
    let mut source = tempfile::tempfile()?;
    source.write_all(&data)?;
    for case in [
        "ack-cut",
        "interrupt",
        "truncated",
        "geometry",
        "length",
        "recheck",
        "readback",
        "empty",
        "success",
        "existing",
    ] {
        if case == "empty" {
            fs::create_dir(&dest)?;
        }
        let recipient = tempfile::tempdir()?;
        assert!(
            Command::new("python3")
                .args(["-B", "fixture.py", "prepare"])
                .arg(recipient.path())
                .status()?
                .success()
        );
        let key = RsaPublicKey::from_public_key_der(&fs::read(
            recipient
                .path()
                .join("overlay/usr/lib/frico/ufs-recipient.der"),
        )?)
        .map_err(|_| invalid())?;
        let (peer, host) = UnixStream::pair()?;
        peer.set_write_timeout(Some(Duration::from_secs(10)))?;
        let mut child = Command::new("python3")
            .args(["-B", "preserve_fixture.py", case])
            .arg(dir)
            .arg(recipient.path())
            .stdin(Stdio::from(OwnedFd::from(host)))
            .spawn()?;
        let mut link = Link {
            out: peer.try_clone()?,
            input: peer,
            credit: Some(WINDOW),
        };
        match case {
            "ack-cut" | "interrupt" | "truncated" => {
                let mut wire = Vec::new();
                preserve(&mut wire, &key, &mut source, || Ok(()))?;
                let end = if case == "ack-cut" {
                    CHUNK + WINDOW
                } else if case == "interrupt" {
                    // Consume the next credit before closing so the receiver
                    // sees a short read instead of racing the last ACK.
                    CHUNK + WINDOW + 1
                } else {
                    wire.len() - 1
                };
                link.write_all(&wire[..end])?;
            }
            "geometry" | "length" => {
                let mut send = records(&mut link, &key)?;
                if case == "geometry" {
                    send(b"sda 1 2048 3720 userdata\n")?;
                } else {
                    send(GEOMETRY)?;
                    send(b"userdata")?;
                    send(&data[..4096])?;
                }
            }
            "recheck" => {
                assert!(preserve(&mut link, &key, &mut source, || Err(invalid())).is_err())
            }
            _ => preserve(&mut link, &key, &mut source, || Ok(()))?,
        }
        drop(link);
        assert!(child.wait()?.success(), "{case}");
        match case {
            "success" | "existing" => assert!(fs::read(dest.join("userdata.img"))? == data),
            "empty" => fs::remove_dir(&dest)?,
            _ => assert!(fs::read_dir(dir)?.next().is_none()),
        }
        // Change an already transmitted byte. Every new invocation must
        // start at zero, even with the same open file at the previous EOF.
        if case == "interrupt" || case == "success" {
            source.rewind()?;
            source.write_all(&[data[0] ^ 1])?;
            if case == "interrupt" {
                data[0] ^= 1;
            }
        }
    }
    Ok(())
}
