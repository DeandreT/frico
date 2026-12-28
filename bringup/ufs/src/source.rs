// SPDX-License-Identifier: MIT
use super::inventory::{Partition, check_file, geometry, invalid, open_checked};
use super::{SECTORS, wire};
use rsa::RsaPublicKey;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;

fn end(p: &Partition) -> io::Result<u64> {
    let end = p.start.checked_add(p.sectors).ok_or_else(invalid)?;
    if p.index == 0 || p.start == 0 || p.sectors == 0 || end.checked_mul(512).is_none() {
        return Err(invalid());
    }
    Ok(end)
}

pub(crate) fn select<'a>(rows: &'a [Partition], expected: &[u8]) -> io::Result<&'a Partition> {
    if geometry(rows)? != expected {
        return Err(invalid());
    }
    let mut matches = rows.iter().filter(|p| p.role == "userdata");
    let p = matches.next().ok_or_else(invalid)?;
    if matches.next().is_some() || p.sectors != SECTORS || !p.start.is_multiple_of(8) {
        return Err(invalid());
    }
    let stop = end(p)?;
    for q in rows.iter().filter(|q| !std::ptr::eq(*q, p)) {
        let other = end(q)?;
        if p.dev == q.dev
            || p.node == q.node
            || (p.disk == q.disk && (p.index == q.index || (q.start < stop && p.start < other)))
        {
            return Err(invalid());
        }
    }
    Ok(p)
}

pub(crate) struct Source<'a> {
    rows: &'a [Partition],
    target: &'a Partition,
    file: File,
}

impl<'a> Source<'a> {
    pub(crate) fn acquire(rows: &'a [Partition], expected: &[u8]) -> io::Result<Self> {
        let target = select(rows, expected)?;
        let file = open_checked(target, File::options().read(true))?;
        Ok(Self { rows, target, file })
    }

    pub(crate) fn capture(
        &self,
        recheck: impl FnOnce() -> io::Result<Vec<Partition>>,
        mut emit: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        wire::image(
            &self.file,
            SECTORS * 512,
            &mut vec![0; wire::CHUNK],
            &mut emit,
        )?;
        if recheck()? != self.rows {
            return Err(io::Error::other("changed inventory"));
        }
        check_file(self.target, &self.file)?;
        emit(b"complete")
    }
}

pub(crate) fn session(
    out: impl Write,
    input: impl Read + AsRawFd,
    expected: &[u8],
    recipient: &RsaPublicKey,
    rows: &[Partition],
    recheck: impl FnOnce() -> io::Result<Vec<Partition>>,
) -> io::Result<()> {
    let source = Source::acquire(rows, expected)?;
    let mut link = wire::Transport::<_, _, true> {
        out,
        input,
        credit: Some(wire::WINDOW),
    };
    {
        let mut send = wire::records(&mut link, recipient)?;
        send(expected)?;
        send(b"userdata")?;
        source.capture(recheck, send)?;
    }
    link.flush()
}
