// SPDX-License-Identifier: MIT
//! Local-only qualification. Generate one indexed page at a time from a
//! deterministic tile larger than the filesystem compression window.
use super::*;
use std::time::Instant;

const FULL: u64 = 113_885_650_944;

struct Pages {
    tile: Vec<u8>,
    offset: u64,
}

impl Read for Pages {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let start = (self.offset % CHUNK as u64) as usize;
        let n = buf.len().min(CHUNK - start);
        if n > 0 && start == 0 {
            for (i, page) in self.tile.as_chunks_mut::<4096>().0.iter_mut().enumerate() {
                page[..8].copy_from_slice(&(self.offset / 4096 + i as u64 + 1).to_le_bytes());
            }
        }
        buf[..n].copy_from_slice(&self.tile[start..start + n]);
        self.offset += n as u64;
        Ok(n)
    }
}

struct Meter {
    link: Link<UnixStream, UnixStream>,
    wire: u64,
    acks: u64,
    max_credit_write: Duration,
    max_write: Duration,
}

impl Write for Meter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let credit = self.link.credit == Some(0);
        let start = Instant::now();
        let n = self.link.write(buf)?;
        let elapsed = start.elapsed();
        if credit {
            // Link has consumed and validated one ACK before this write.
            self.acks += 1;
            self.max_credit_write = self.max_credit_write.max(elapsed);
        }
        self.max_write = self.max_write.max(elapsed);
        self.wire += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.link.flush()
    }
}

fn transfer(bytes: u64) -> io::Result<()> {
    let root = tempfile::tempdir()?;
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))?;
    assert!(
        Command::new("python3")
            .args(["-B", "fixture.py", "prepare"])
            .arg(root.path())
            .status()?
            .success()
    );
    let key = RsaPublicKey::from_public_key_der(&fs::read(
        root.path().join("overlay/usr/lib/frico/ufs-recipient.der"),
    )?)
    .map_err(|_| invalid())?;
    let mut pages = Pages {
        tile: vec![0; CHUNK],
        offset: 0,
    };
    for (i, word) in pages.tile.as_chunks_mut::<32>().0.iter_mut().enumerate() {
        word.copy_from_slice(&Sha256::digest((i as u64).to_le_bytes()));
    }
    let geometry = format!("sda 1 2048 {} userdata\n", bytes / 512);
    let (peer, host) = UnixStream::pair()?;
    peer.set_write_timeout(Some(Duration::from_secs(15)))?;
    let mut meter = Meter {
        link: Link {
            out: peer.try_clone()?,
            input: peer,
            credit: Some(WINDOW),
        },
        wire: 0,
        acks: 0,
        max_credit_write: Duration::ZERO,
        max_write: Duration::ZERO,
    };
    let mut child = Command::new("python3")
        .args(["-B", "capacity_fixture.py"])
        .arg(root.path())
        .arg(bytes.to_string())
        .stdin(Stdio::from(OwnedFd::from(host)))
        .spawn()?;
    let start = Instant::now();
    let result = (|| {
        let mut send = records(&mut meter, &key)?;
        send(geometry.as_bytes())?;
        send(b"userdata")?;
        image(&mut pages, bytes, &mut vec![0; CHUNK], &mut send)?;
        send(b"complete")
    })();
    let sent = start.elapsed();
    drop(meter.link);
    let status = child.wait()?;
    result?;
    assert!(status.success());
    assert_eq!(pages.offset, bytes);
    let count = bytes.div_ceil(CHUNK as u64) + 4;
    let expected = 13 + 384 + geometry.len() as u64 + 8 + bytes + 32 + 8 + count * 20;
    assert_eq!(meter.wire, expected);
    assert_eq!(meter.acks, (expected - 1) / WINDOW as u64);
    eprintln!(
        "bytes={bytes} wire={expected} acks={} sent={sent:?} total={:?} max_write={:?} max_credit_write={:?}",
        meter.acks,
        start.elapsed(),
        meter.max_write,
        meter.max_credit_write
    );
    root.close()
}

#[test]
fn indexed_partial_record() -> io::Result<()> {
    transfer(SMALL as u64)
}

#[test]
#[ignore = "requires separately admitted private storage for a complete userdata image"]
fn full_paced_preservation() -> io::Result<()> {
    assert_eq!(
        std::env::var("FRICO_FULL_PRESERVATION").as_deref(),
        Ok("113885650944")
    );
    transfer(FULL)
}
