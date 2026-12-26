// SPDX-License-Identifier: MIT
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use rand::{RngCore, rngs::OsRng};
use rsa::{Oaep, RsaPublicKey, pkcs8::DecodePublicKey, traits::PublicKeyParts};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

const ROLES: [&str; 4] = ["boot", "recovery", "dtbo", "vbmeta"];
const CHUNK: usize = 1024 * 1024;

fn invalid() -> io::Error {
    io::Error::other("invalid UFS reference set")
}
fn number(path: &Path, name: &str) -> io::Result<u64> {
    fs::read_to_string(path.join(name))?
        .trim()
        .parse()
        .map_err(|_| invalid())
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Partition {
    disk: String,
    index: u64,
    start: u64,
    sectors: u64,
    dev: String,
    node: String,
    role: String,
}

fn inventory(sys: &Path) -> io::Result<Vec<Partition>> {
    let dt = sys.join("firmware/devicetree/base");
    let host = sys
        .join("bus/platform/devices/1d84000.ufshc")
        .canonicalize()?;
    if !fs::read(dt.join("compatible"))?.starts_with(b"pico,phoenix\0qcom,sm8250\0")
        || host.join("of_node").canonicalize()? != dt.join("soc@0/ufshc@1d84000")
    {
        return Err(invalid());
    }
    partitions(sys, &host)
}

fn partitions(sys: &Path, host: &Path) -> io::Result<Vec<Partition>> {
    let mut rows = Vec::new();
    for entry in fs::read_dir(sys.join("class/block"))? {
        let path = entry?.path().canonicalize()?;
        if !path.starts_with(host) || !path.join("partition").try_exists()? {
            continue;
        }
        let disk = path.parent().ok_or_else(invalid)?;
        let name = |p: &Path| {
            p.file_name()
                .and_then(|s| s.to_str())
                .map(String::from)
                .ok_or_else(invalid)
        };
        let events = fs::read_to_string(path.join("uevent"))?;
        let label = events
            .lines()
            .find_map(|s| s.strip_prefix("PARTNAME="))
            .unwrap_or("");
        // Report geometry for every partition, without identifiers or arbitrary labels.
        let role = if ROLES.contains(&label)
            || matches!(
                label,
                "super" | "userdata" | "cache" | "vbmeta_system" | "dtbobak" | "vbmetabak"
            ) {
            label
        } else {
            "other"
        };
        let start = number(&path, "start")?;
        let sectors = number(&path, "size")?;
        if sectors == 0 || start.checked_add(sectors).ok_or_else(invalid)? > number(disk, "size")? {
            return Err(invalid());
        }
        rows.push(Partition {
            disk: name(disk)?,
            index: number(&path, "partition")?,
            start,
            sectors,
            dev: fs::read_to_string(path.join("dev"))?.trim().into(),
            node: name(&path)?,
            role: role.into(),
        });
    }
    rows.sort();
    if rows.is_empty() || rows.len() > 512 {
        return Err(invalid());
    }
    Ok(rows)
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
    let f = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_EXCL)
        .open(Path::new("/dev").join(&p.node))?;
    let m = f.metadata()?;
    let id = m.rdev();
    let mut bytes = 0u64;
    // BLKGETSIZE64 on Linux ARM64; f owns the live block descriptor.
    if !m.file_type().is_block_device()
        || format!("{}:{}", libc::major(id), libc::minor(id)) != p.dev
        || unsafe { libc::ioctl(f.as_raw_fd(), 0x80081272u32 as _, &mut bytes) } != 0
        || bytes != p.sectors * 512
    {
        return Err(invalid());
    }
    Ok(f)
}

// A fresh session key per invocation. Each authenticated record has an implicit
// sequence number; the host requires the final record before publishing files.
fn export(
    mut out: impl Write,
    recipient: &RsaPublicKey,
    rows: &[Partition],
    mut open: impl FnMut(&Partition) -> io::Result<File>,
    recheck: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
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
    let mut send = |data: &[u8]| -> io::Result<()> {
        let mut nonce = Nonce::default();
        nonce[4..].copy_from_slice(&seq.to_be_bytes());
        seq += 1;
        let record = cipher.encrypt(&nonce, data).map_err(|_| invalid())?;
        out.write_all(&(record.len() as u32).to_be_bytes())?;
        out.write_all(&record)
    };
    let mut geometry = Vec::new();
    for p in rows {
        writeln!(
            geometry,
            "{} {} {} {} {}",
            p.disk, p.index, p.start, p.sectors, p.role
        )?;
    }
    send(&geometry)?;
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
    for (p, mut f) in files {
        let mut remaining = p.sectors * 512;
        let mut digest = Sha256::new();
        while remaining > 0 {
            let chunk = &mut buf[..remaining.min(CHUNK as u64) as usize];
            f.read_exact(chunk)?;
            digest.update(&*chunk);
            send(chunk)?;
            remaining -= chunk.len() as u64;
        }
        send(&digest.finalize())?;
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
    export(io::stdout().lock(), &key, &rows, open_partition, || {
        if inventory(sys)? != rows {
            return Err(invalid());
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests;
