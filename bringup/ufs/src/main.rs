// SPDX-License-Identifier: MIT
use rsa::{RsaPublicKey, pkcs8::DecodePublicKey};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
mod inventory;
mod wire;
use inventory::{Partition, ROLES, geometry, invalid, inventory, open_checked};
use wire::{CHUNK, WINDOW, image, records};
type Link<W, R> = wire::Transport<W, R, false>;

impl Link<io::StdoutLock<'static>, io::Stdin> {
    fn new() -> Self {
        Self {
            out: io::stdout().lock(),
            input: io::stdin(),
            credit: (std::env::args().nth(1).as_deref() == Some("--paced")).then_some(WINDOW),
        }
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
