// SPDX-License-Identifier: MIT
use crate::inventory::{Partition, ROLES, geometry, open_checked};
use crate::require;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;

pub const BLOCK: usize = 4 << 20;
pub type Hash = [u8; 32];

pub fn hash(data: &[u8]) -> Hash {
    Sha256::digest(data).into()
}

pub struct Plan {
    pub boot: bool,
    pub bytes: u64,
    layout: Hash,
    uuid: [u8; 16],
    chunks: Vec<Hash>,
    // Full post-install boot (including untouched tail), recovery, dtbo, vbmeta.
    context: Option<[Hash; 4]>,
}

impl Plan {
    pub fn parse(raw: &[u8]) -> io::Result<Self> {
        let restore = raw.starts_with(b"FRICOR01");
        require(
            raw.len() >= 65
                && if restore {
                    raw[8] == 1
                } else {
                    raw.starts_with(b"FRICOI01") && raw[8] <= 1
                },
            "plan header",
        )?;
        let boot = raw[8] == 1;
        let bytes = u64::from_le_bytes(raw[9..17].try_into().unwrap());
        let end = 65 + bytes.div_ceil(BLOCK as u64) as usize * 32;
        require(
            bytes != 0
                && bytes.is_multiple_of(4096)
                && bytes <= if boot { 128 << 20 } else { 1 << 40 }
                && raw.len() == end + if restore { 128 } else { 0 },
            "plan extent",
        )?;
        Ok(Self {
            boot,
            bytes,
            layout: raw[17..49].try_into().unwrap(),
            uuid: raw[49..65].try_into().unwrap(),
            chunks: raw[65..end].as_chunks::<32>().0.to_vec(),
            context: restore.then(|| raw[end..].as_chunks::<32>().0.try_into().unwrap()),
        })
    }

    pub fn select<'a>(&self, rows: &'a [Partition]) -> io::Result<(&'a Partition, &'a Partition)> {
        require(hash(&geometry(rows)?) == self.layout, "stale geometry")?;
        let unique = |role: &str| {
            let mut matches = rows.iter().filter(|p| p.role == role);
            let p = matches
                .next()
                .ok_or_else(|| io::Error::other("missing partition"))?;
            require(
                matches.next().is_none()
                    && !rows.iter().any(|q| {
                        !std::ptr::eq(p, q)
                            && (p.dev == q.dev
                                || p.disk == q.disk
                                    && q.start < p.start + p.sectors
                                    && p.start < q.start + q.sectors)
                    }),
                "ambiguous partition",
            )?;
            Ok::<_, io::Error>(p)
        };
        let state = unique("userdata")?;
        let boot = unique("boot")?;
        if self.context.is_some() {
            require(self.bytes / 512 == boot.sectors, "partial boot restore")?;
            for (role, mib) in ROLES[1..].iter().zip([128, 32, 8]) {
                require(unique(role)?.sectors <= mib * 2048, "stock extent")?;
            }
        }
        let target = if self.boot { boot } else { state };
        require(self.bytes / 512 <= target.sectors, "partition too small")?;
        Ok((target, state))
    }

    pub fn check_context(&self, rows: &[Partition], disk: &File) -> io::Result<()> {
        let Some(expected) = self.context else {
            return Ok(());
        };
        let mut buf = vec![0; BLOCK];
        for (role, digest) in ROLES.into_iter().zip(expected) {
            let p = rows
                .iter()
                .find(|p| p.role == role)
                .ok_or_else(crate::inventory::invalid)?;
            let reference;
            let file = if role == "boot" {
                disk
            } else {
                reference = open_checked(p, File::options().read(true))?;
                &reference
            };
            let mut h = Sha256::new();
            let bytes = p.sectors * 512;
            for offset in (0..bytes).step_by(BLOCK) {
                let data = &mut buf[..(bytes - offset).min(BLOCK as u64) as usize];
                file.read_exact_at(data, offset)?;
                h.update(data);
            }
            require(
                Hash::from(h.finalize()) == digest,
                "installed context mismatch",
            )?;
        }
        Ok(())
    }

    pub fn check_state(&self, file: &File) -> io::Result<()> {
        let mut sb = [0; 120];
        file.read_exact_at(&mut sb, 1024)?;
        require(
            sb[56..58] == [0x53, 0xef] && sb[104..120] == self.uuid,
            "wrong staged state",
        )
    }

    fn valid(digest: &Hash, data: &[u8]) -> bool {
        if *digest == [0; 32] {
            data.iter().all(|b| *b == 0)
        } else {
            hash(data) == *digest
        }
    }

    pub fn deliver(
        &self,
        disk: &mut (impl Write + Read + Seek),
        mut receive: impl FnMut(u64, &mut [u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut buffer = vec![0; BLOCK];
        let mut boot = Vec::new();
        for (index, digest) in self.chunks.iter().enumerate() {
            let offset = (index * BLOCK) as u64;
            let chunk = &mut buffer[..(self.bytes - offset).min(BLOCK as u64) as usize];
            if *digest == [0; 32] {
                chunk.fill(0);
            } else {
                receive(offset, chunk)?;
                require(Self::valid(digest, chunk), "transfer digest")?;
            }
            if self.boot {
                // Keep stock boot untouched until the entire payload is verified.
                boot.extend_from_slice(chunk);
            } else {
                disk.write_all(chunk)?;
            }
        }
        if self.boot {
            disk.write_all(&boot)?;
        }
        Ok(())
    }

    pub fn verify(&self, disk: &mut (impl Read + Seek)) -> io::Result<()> {
        disk.seek(SeekFrom::Start(0))?;
        let mut buffer = vec![0; BLOCK];
        for (index, digest) in self.chunks.iter().enumerate() {
            let chunk = &mut buffer[..(self.bytes as usize - index * BLOCK).min(BLOCK)];
            disk.read_exact(chunk)?;
            require(Self::valid(digest, chunk), "readback digest")?;
        }
        Ok(())
    }
}
