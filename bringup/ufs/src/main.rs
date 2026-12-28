// SPDX-License-Identifier: MIT
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use rand::{RngCore, rngs::OsRng};
use rsa::{Oaep, RsaPublicKey, pkcs8::DecodePublicKey, traits::PublicKeyParts};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
mod inventory;
use inventory::{Partition, ROLES, geometry, invalid, inventory, open_checked};
const CHUNK: usize = 1024 * 1024;

// V2 limits outstanding bytes across all record boundaries, including headers.
const WINDOW: usize = 64 * 1024;

struct Link<W, R> {
    out: W,
    input: R,
    credit: Option<usize>,
}

impl Link<io::StdoutLock<'static>, io::Stdin> {
    fn new() -> Self {
        Self {
            out: io::stdout().lock(),
            input: io::stdin(),
            credit: (std::env::args().nth(1).as_deref() == Some("--paced")).then_some(WINDOW),
        }
    }
}

impl<W: Write, R: Read + AsRawFd> Write for Link<W, R> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let Some(left) = &mut self.credit else {
            return self.out.write(data);
        };
        if *left == 0 {
            self.out.flush()?;
            let mut poll = libc::pollfd {
                fd: self.input.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll receives one live descriptor entry for this call.
            if unsafe { libc::poll(&mut poll, 1, 15_000) } != 1 {
                return Err(invalid());
            }
            let mut ack = [0];
            self.input.read_exact(&mut ack)?;
            if ack != [0x06] {
                return Err(invalid());
            }
            *left = WINDOW;
        }
        let n = self.out.write(&data[..data.len().min(*left)])?;
        *left -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

fn select(rows: &[Partition]) -> io::Result<Vec<&Partition>> {
    let mut out: Vec<&Partition> = Vec::new();
    for (role, limit) in ROLES.into_iter().zip([128, 128, 32, 8]) {
        let mut matches = rows.iter().filter(|p| p.role == role);
        let p = matches.next().ok_or_else(invalid)?;
        if matches.next().is_some()
            || p.sectors > limit * 2048
            || out.iter().any(|q| q.dev == p.dev)
            || rows.iter().any(|q| {
                q.disk == p.disk
                    && q.node != p.node
                    && q.start < p.start + p.sectors
                    && p.start < q.start + q.sectors
            })
        {
            return Err(invalid());
        }
        out.push(p);
    }
    Ok(out)
}

fn open_partition(p: &Partition) -> io::Result<File> {
    open_checked(p, File::options().read(true))
}

// A fresh session key per invocation. Each authenticated record has an implicit
// sequence number; the host requires the final record before publishing files.
fn records(
    mut out: impl Write,
    recipient: &RsaPublicKey,
) -> io::Result<impl FnMut(&[u8]) -> io::Result<()>> {
    if recipient.n().bits() != 3072 {
        return Err(invalid());
    }
    let mut key = [0; 32];
    OsRng.try_fill_bytes(&mut key).map_err(|_| invalid())?;
    let wrapped = recipient
        .encrypt(&mut OsRng, Oaep::new::<Sha256>(), &key)
        .map_err(|_| invalid())?;
    out.write_all(b"FRICO_UFS_V1\n")?;
    out.write_all(&wrapped)?;
    let cipher = Aes256Gcm::new(&key.into());
    let mut seq = 0u64;
    Ok(move |data: &[u8]| -> io::Result<()> {
        let mut nonce = Nonce::default();
        nonce[4..].copy_from_slice(&seq.to_be_bytes());
        seq += 1;
        let record = cipher.encrypt(&nonce, data).map_err(|_| invalid())?;
        out.write_all(&(record.len() as u32).to_be_bytes())?;
        out.write_all(&record)
    })
}

fn image(
    mut source: impl Read,
    mut remaining: u64,
    buf: &mut [u8],
    send: &mut impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut digest = Sha256::new();
    while remaining > 0 {
        let chunk = &mut buf[..remaining.min(CHUNK as u64) as usize];
        source.read_exact(chunk)?;
        digest.update(&*chunk);
        send(chunk)?;
        remaining -= chunk.len() as u64;
    }
    send(&digest.finalize())
}

fn export(
    out: impl Write,
    recipient: &RsaPublicKey,
    rows: &[Partition],
    mut open: impl FnMut(&Partition) -> io::Result<File>,
    recheck: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let mut send = records(out, recipient)?;
    send(&geometry(rows)?)?;
    let Ok(selected) = select(rows) else {
        return send(b"inventory-only");
    };
    let mut files = Vec::new();
    for p in selected {
        let Ok(f) = open(p) else {
            return send(b"inventory-only");
        };
        files.push((p, f));
    }
    send(b"images")?;
    let mut buf = vec![0; CHUNK];
    for (p, f) in files {
        image(f, p.sectors * 512, &mut buf, &mut send)?;
    }
    recheck()?;
    send(b"complete")
}

fn main() -> io::Result<()> {
    // Bound exclusive use of the status port even if the reader disappears.
    // SAFETY: this single-purpose process owns its timer and uses default SIGALRM.
    unsafe { libc::alarm(285) };
    let key = RsaPublicKey::from_public_key_der(&fs::read("/usr/lib/frico/ufs-recipient.der")?)
        .map_err(|_| invalid())?;
    let sys = Path::new("/sys");
    let rows = inventory(sys)?;
    export(Link::new(), &key, &rows, open_partition, || {
        if inventory(sys)? != rows {
            return Err(invalid());
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests;
