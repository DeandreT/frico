// SPDX-License-Identifier: MIT
//! Shared by installed PID 1 and boot admission. No crate-specific dependencies.
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

pub const GUARD: [u8; 4096] = [b'G'; 4096];
const DIGEST: &str = "4f936eee8955a5e746d06143545f337bdc303a4b18b48220e3934c65e0c1c019";

#[derive(Debug)]
pub struct StateSpec<'a> {
    pub identity: &'a str,
    pub measurement: &'a str,
    pub prefix: Option<u64>,
}

fn invalid() -> io::Error {
    io::Error::other("invalid state specification")
}

pub fn parse(raw: &[u8]) -> io::Result<StateSpec<'_>> {
    if raw.len() > 256 {
        return Err(invalid());
    }
    let text = std::str::from_utf8(raw).map_err(|_| invalid())?;
    let guarded = text.starts_with("FRICO_STATE_V2\n");
    let mut lines = text.lines().skip(usize::from(guarded));
    let identity = lines.next().ok_or_else(invalid)?;
    let measurement = lines.next().ok_or_else(invalid)?;
    if identity.len() != 32
        || measurement.len() != 64
        || !identity
            .bytes()
            .chain(measurement.bytes())
            .all(|c| c.is_ascii_hexdigit() && (!guarded || !c.is_ascii_uppercase()))
    {
        return Err(invalid());
    }
    let prefix = if guarded {
        let extent = lines.next().ok_or_else(invalid)?;
        let (size, _) = extent.split_once(' ').ok_or_else(invalid)?;
        let size = size.parse::<u64>().map_err(|_| invalid())?;
        if !(8192..=1 << 40).contains(&size)
            || size % 4096 != 0
            || extent != format!("{size} {} 4096", size - 4096)
            || lines.next() != Some(DIGEST)
            || text.contains('\r')
            || !text.ends_with('\n')
        {
            return Err(invalid());
        }
        Some(size)
    } else {
        None
    };
    if lines.next().is_some() {
        return Err(invalid());
    }
    Ok(StateSpec {
        identity,
        measurement,
        prefix,
    })
}

impl StateSpec<'_> {
    /// Recheck the selected partition at admission, before mount or boot commit.
    pub fn check_guard(&self, file: &File) -> io::Result<()> {
        let Some(prefix) = self.prefix else {
            return Ok(());
        };
        let mut sb = [0; 1024];
        file.read_exact_at(&mut sb, 1024)?;
        let offset = prefix.checked_sub(4096).ok_or_else(invalid)?;
        if sb[56..58] != [0x53, 0xef]
            || sb[104..120]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
                != self.identity
            || sb[24..28] != 2u32.to_le_bytes()
            || sb[4..8] != ((offset / 4096) as u32).to_le_bytes()
            || sb[336..340] != [0; 4]
        {
            return Err(io::Error::other("guarded state extent or identity"));
        }
        let mut unit = [0; 4096];
        file.read_exact_at(&mut unit, offset)?;
        if unit != GUARD {
            return Err(io::Error::other("state guard mismatch"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_vectors() {
        for line in include_str!("../state_spec.vectors").lines() {
            let (expected, data) = line.split_once(' ').unwrap();
            let data = data
                .replace("\\n", "\n")
                .replace("\\r", "\r")
                .replace("{id}", &"a".repeat(32))
                .replace("{root}", &"b".repeat(64))
                .replace("{guard}", DIGEST);
            let result = parse(data.as_bytes());
            if expected == "bad" {
                assert!(result.is_err(), "{line}");
            } else {
                assert_eq!(
                    result.unwrap().prefix.unwrap_or(0),
                    expected.parse::<u64>().unwrap()
                );
            }
        }
    }
}
