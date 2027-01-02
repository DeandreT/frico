// SPDX-License-Identifier: MIT
//! Only the trusted two-load AArch64 PIE layout. The first mmap covers
//! the entire image; the loader then unmaps its tail before loading data.
use std::fs::{File, Metadata};
use std::io::Read;
use std::os::unix::fs::{FileExt, MetadataExt};

const PAGE: u64 = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Layout {
    pub text: u64,
    pub reservation: u64,
    data: u64,
    file_end: u64,
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}

fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

impl Layout {
    pub(super) fn read(file: &File) -> Option<Self> {
        let meta = file.metadata().ok()?;
        let mut header = [0; 64];
        file.read_exact_at(&mut header, 0).ok()?;
        let count = u16_at(&header, 56);
        if !meta.is_file()
            || &header[..7] != b"\x7fELF\x02\x01\x01"
            || u16_at(&header, 16) != 3
            || u16_at(&header, 18) != 183
            || u64_at(&header, 32) != 64
            || u16_at(&header, 52) != 64
            || u16_at(&header, 54) != 56
            || !(3..=32).contains(&count)
        {
            return None;
        }
        let mut table = vec![0; usize::from(count) * 56];
        file.read_exact_at(&mut table, 64).ok()?;
        Self::loads(&table, meta.len(), u64_at(&header, 24))
    }

    fn loads(table: &[u8], len: u64, entry: u64) -> Option<Self> {
        let (rows, []) = table.as_chunks::<56>() else {
            return None;
        };
        let headers = rows.iter();
        if headers
            .clone()
            .filter(|p| p[..4] == 3u32.to_le_bytes())
            .count()
            != 1
        {
            return None;
        }
        let mut loads = headers.filter(|p| p[..4] == 1u32.to_le_bytes());
        let rx = loads.next()?;
        let rw = loads.next()?;
        let text = u64_at(rx, 32);
        let offset = u64_at(rw, 8);
        let addr = u64_at(rw, 16);
        let size = u64_at(rw, 32);
        let mem = u64_at(rw, 40);
        if loads.next().is_some()
            || rx[4..8] != 5u32.to_le_bytes()
            || rw[4..8] != 6u32.to_le_bytes()
            || u64_at(rx, 8) != 0
            || u64_at(rx, 16) != 0
            || text != u64_at(rx, 40)
            || u64_at(rx, 48) != PAGE
            || u64_at(rw, 48) != PAGE
            || text < 64 + table.len() as u64
            || entry >= text
            || !entry.is_multiple_of(4)
            || offset < text
            || addr != offset.checked_add(PAGE)?
            || size == 0
            || size > mem
            || offset.checked_add(size)? > len
        {
            return None;
        }
        let data = addr / PAGE * PAGE;
        let gap = data.checked_sub(text.checked_next_multiple_of(PAGE)?)?;
        if gap > PAGE {
            return None;
        }
        Some(Self {
            text,
            data,
            file_end: addr.checked_add(size)?.checked_next_multiple_of(PAGE)?,
            reservation: addr.checked_add(mem)?.checked_next_multiple_of(PAGE)?,
        })
    }

    pub(super) fn live(self, pid: u32, file: &File) -> Option<u64> {
        // Discard the snapshot within the live bracket. No map names or
        // addresses go to the public result.
        const LIMIT: u64 = 1024 * 1024;
        let mut maps = String::new();
        let n = File::open(format!("/proc/{pid}/maps"))
            .ok()?
            .take(LIMIT + 1)
            .read_to_string(&mut maps)
            .ok()?;
        if n as u64 > LIMIT {
            return None;
        }
        self.verify(&maps, &file.metadata().ok()?)
    }

    fn verify(self, maps: &str, meta: &Metadata) -> Option<u64> {
        let hex = |s: &str| u64::from_str_radix(s, 16).ok();
        let mut base = None;
        let mut cursor = self.data;
        let mut tail = self.file_end == self.reservation;
        let mut previous = 0;
        if !maps.ends_with('\n') {
            return None;
        }
        for line in maps.lines() {
            let mut fields = line.split_ascii_whitespace();
            let (lo, hi) = fields.next()?.split_once('-')?;
            let (start, end) = (hex(lo)?, hex(hi)?);
            if start < previous
                || start >= end
                || !start.is_multiple_of(PAGE)
                || !end.is_multiple_of(PAGE)
            {
                return None;
            }
            previous = end;
            let perms = fields.next()?;
            let offset = hex(fields.next()?)?;
            let (maj, min) = fields.next()?.split_once(':')?;
            let inode = fields.next()?.parse::<u64>().ok()?;
            let same = inode == meta.ino()
                && hex(maj)? == u64::from(libc::major(meta.dev()))
                && hex(min)? == u64::from(libc::minor(meta.dev()));
            if let Some(origin) = base {
                let at = start.checked_sub(origin)?;
                if same {
                    // RELRO can split the file-backed data into R and RW.
                    if !matches!(perms, "r--p" | "rw-p")
                        || at != cursor
                        || offset != at.checked_sub(PAGE)?
                    {
                        return None;
                    }
                    cursor = end.checked_sub(origin)?;
                } else if at < self.reservation {
                    if at != self.file_end
                        || inode != 0
                        || offset != 0
                        || hex(maj)? != 0
                        || hex(min)? != 0
                        || perms != "rw-p"
                        || end.checked_sub(origin)? != self.reservation
                    {
                        return None;
                    }
                    tail = true;
                }
            } else if same {
                if start == 0
                    || perms != "r-xp"
                    || offset != 0
                    || end - start != self.text.checked_next_multiple_of(PAGE)?
                {
                    return None;
                }
                base = Some(start);
            }
        }
        (tail && cursor == self.file_end).then_some(base?)
    }
}

#[cfg(test)]
impl Layout {
    pub(crate) fn synthetic() -> Self {
        Self {
            text: 3000,
            data: 8192,
            file_end: 16384,
            reservation: 20480,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_two_ordered_loads_with_file_backed_text() {
        let mut table = [0u8; 168];
        table[0] = 3;
        for (i, flags, offset, addr, size, mem) in [
            (56, 5, 0u64, 0u64, 3000u64, 3000u64),
            (112, 6, 4200, 8296, 4100, 9000),
        ] {
            table[i] = 1;
            table[i + 4] = flags;
            for (n, v) in [(8, offset), (16, addr), (32, size), (40, mem), (48, PAGE)] {
                table[i + n..i + n + 8].copy_from_slice(&v.to_le_bytes());
            }
        }
        let load = |b: &[u8]| Layout::loads(b, 8300, 512);
        assert!(load(&table) == Some(Layout::synthetic()));
        for index in [0, 60, 64, 72, 96, 104, 116, 120, 128, 144, 160] {
            let mut bad = table;
            bad[index] ^= 1;
            assert!(load(&bad).is_none(), "byte {index}");
        }
        assert!(load(&[&table[..], &table[112..]].concat()).is_none());
        assert!(Layout::loads(&table, 8299, 512).is_none());
    }

    #[test]
    fn require_exact_live_trim_and_nonexecutable_data() {
        let m = std::fs::metadata("Cargo.toml").unwrap();
        let file = format!(
            "{:x}:{:x} {}",
            libc::major(m.dev()),
            libc::minor(m.dev()),
            m.ino()
        );
        let rows = format!(
            "1000-2000 r-xp 0 {file}\n3000-4000 r--p 1000 {file}\n4000-5000 rw-p 2000 {file}\n5000-6000 rw-p 0 00:00 0\n"
        );
        let verify = |s: &str| Layout::synthetic().verify(s, &m);
        assert_eq!(verify(&rows), Some(4096));
        for (old, new) in [
            ("1000-2000", "1000-6000"),
            ("1000-2000", "1000-3000"),
            ("r-xp 0", "r-xp 1000"),
            ("r-xp", "rwxp"),
            ("r-xp", "r-xs"),
            ("r--p 1000", "r--p 0"),
            ("r--p", "r-xp"),
            ("5000-6000 rw-p", "5000-6000 r-xp"),
            ("5000-6000 rw-p", "5000-7000 rw-p"),
            ("rw-p 0 00:00", "rw-p 1000 00:00"),
            ("3000-4000", "2000-3000"),
            ("5000-6000 rw-p 0 00:00 0\n", ""),
            (&file, "00:00 0"),
        ] {
            assert!(verify(&rows.replacen(old, new, 1)).is_none(), "{old}");
        }
    }
}
