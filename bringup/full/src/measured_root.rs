// SPDX-License-Identifier: MIT
//! Opt-in measured Frame root selection for guarded FRICO_STATE_V2 storage only.
use super::state_spec;
use std::io;

pub const LEGACY_MAX_ROOT_BYTES: u64 = 6 << 30;
pub const MEASURED_MAX_ROOT_BYTES: u64 = 10 << 30;
pub const BLOCK: u64 = 4096;
pub const MAX_SPEC: usize = 256;
pub const CAPABILITY: &str = "FRICO_MEASURED_ROOT_V1 selected";

#[used]
pub static CAPABILITY_MARKER: &[u8] = b"FRICO_MEASURED_ROOT_V1 selected\n";

#[derive(Debug, PartialEq, Eq)]
pub struct MeasuredRoot<'a> {
    pub name: &'a str,
    pub length: u64,
    pub sha256: &'a str,
    pub measurement: &'a str,
}

impl MeasuredRoot<'_> {
    pub fn is_valid(&self) -> bool {
        (BLOCK..=MEASURED_MAX_ROOT_BYTES).contains(&self.length)
            && self.length.is_multiple_of(BLOCK)
            && is_lower_hex64(self.sha256)
            && is_lower_hex64(self.measurement)
            && self.sha256 != self.measurement
            && !self.name.contains('/')
            && !self.name.contains('\0')
            && self.name == format!("frame-{}.btrfs", self.measurement)
    }

    pub fn state_dir(&self) -> String {
        format!("state-{}", self.measurement)
    }

    pub fn partial_state_dir(&self) -> String {
        format!(".state-{}.partial", self.measurement)
    }
}

fn invalid() -> io::Error {
    io::Error::other("invalid measured root specification")
}

fn is_lower_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn parse_canonical_u64(value: &str) -> io::Result<u64> {
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(invalid());
    }
    value.parse::<u64>().map_err(|_| invalid())
}

pub fn parse(raw: &[u8]) -> io::Result<MeasuredRoot<'_>> {
    if raw.len() > MAX_SPEC || raw.contains(&b'\r') || !raw.ends_with(b"\n") {
        return Err(invalid());
    }
    let text = std::str::from_utf8(raw).map_err(|_| invalid())?;
    let mut lines = text[..text.len() - 1].split('\n');
    if lines.next() != Some("FRICO_MEASURED_ROOT_V1") {
        return Err(invalid());
    }
    let name = lines.next().ok_or_else(invalid)?;
    let raw_length = lines.next().ok_or_else(invalid)?;
    let sha256 = lines.next().ok_or_else(invalid)?;
    let measurement = lines.next().ok_or_else(invalid)?;
    if lines.next().is_some() {
        return Err(invalid());
    }
    if !is_lower_hex64(sha256) || !is_lower_hex64(measurement) || sha256 == measurement {
        return Err(invalid());
    }
    let length = parse_canonical_u64(raw_length)?;
    if !(BLOCK..=MEASURED_MAX_ROOT_BYTES).contains(&length) || !length.is_multiple_of(BLOCK) {
        return Err(invalid());
    }
    if name.contains('/') || name.contains('\0') || name != format!("frame-{measurement}.btrfs") {
        return Err(invalid());
    }
    Ok(MeasuredRoot {
        name,
        length,
        sha256,
        measurement,
    })
}

/// Bind root.spec, guarded state.spec and measured-root.spec with no staleness.
pub fn validate_binding(
    root_spec: &str,
    state_spec: &str,
    measured: &MeasuredRoot<'_>,
) -> io::Result<u64> {
    if !measured.is_valid() {
        return Err(invalid());
    }
    let state = state_spec::parse(state_spec.as_bytes())?;
    if state.prefix.is_none() {
        return Err(io::Error::other("measured root requires guarded state"));
    }
    if state.measurement != measured.measurement {
        return Err(io::Error::other("measured root state mismatch"));
    }
    if root_spec.contains('\r') || !root_spec.ends_with('\n') {
        return Err(io::Error::other("measured root spec mismatch"));
    }
    let mut lines = root_spec[..root_spec.len() - 1].split('\n');
    let kind = lines.next();
    let length = lines.next();
    let pin = lines.next();
    let subvol = lines.next();
    if lines.next().is_some() || kind != Some("btrfs") {
        return Err(io::Error::other("measured root spec mismatch"));
    }
    let id = parse_canonical_u64(subvol.unwrap_or_default())
        .map_err(|_| io::Error::other("measured root spec mismatch"))?;
    if id == 0 || length != Some(&measured.length.to_string()) || pin != Some(measured.sha256) {
        return Err(io::Error::other("measured root spec mismatch"));
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUARD: &str = "4f936eee8955a5e746d06143545f337bdc303a4b18b48220e3934c65e0c1c019";

    #[test]
    fn shared_vectors() {
        let sha = "a".repeat(64);
        let verity = "b".repeat(64);
        for line in include_str!("../measured_root.vectors").lines() {
            let (expected, data) = line.split_once(' ').unwrap();
            let data = data
                .replace("\\n", "\n")
                .replace("\\r", "\r")
                .replace("{s}", &sha)
                .replace("{S}", &"A".repeat(64))
                .replace("{m}", &verity)
                .replace("{M}", &"B".repeat(64));
            let result = parse(data.as_bytes());
            if expected == "bad" {
                assert!(result.is_err(), "{line}");
            } else {
                let parsed = result.unwrap_or_else(|e| panic!("{line}: {e}"));
                assert_eq!(parsed.length, expected.parse::<u64>().unwrap());
                assert_eq!(parsed.name, format!("frame-{verity}.btrfs"));
                assert_eq!(parsed.sha256, sha);
                assert_eq!(parsed.measurement, verity);
            }
        }
    }

    #[test]
    fn binding_checks_all_three_specs() {
        let id = "1".repeat(32);
        let sha = "a".repeat(64);
        let verity = "b".repeat(64);
        let other = "c".repeat(64);
        let guarded = format!("FRICO_STATE_V2\n{id}\n{verity}\n67108864 67104768 4096\n{GUARD}\n");
        let legacy = format!("{id}\n{verity}\n");
        let stale_state =
            format!("FRICO_STATE_V2\n{id}\n{other}\n67108864 67104768 4096\n{GUARD}\n");

        for size in [
            4096u64,
            (4 << 30) + 4096,
            5 << 30,
            (6 << 30) + 4096,
            10_737_418_240,
        ] {
            let raw = format!("FRICO_MEASURED_ROOT_V1\nframe-{verity}.btrfs\n{size}\n{sha}\n{verity}\n");
            let measured = parse(raw.as_bytes()).unwrap();
            let root_spec = format!("btrfs\n{size}\n{sha}\n5\n");
            assert_eq!(measured.state_dir(), format!("state-{verity}"));
            assert_eq!(measured.partial_state_dir(), format!(".state-{verity}.partial"));
            assert_eq!(validate_binding(&root_spec, &guarded, &measured).unwrap(), 5);
            assert!(validate_binding(&root_spec, &legacy, &measured).is_err());
            assert!(validate_binding(&root_spec, &stale_state, &measured).is_err());
            assert!(validate_binding(&format!("ext4\n{size}\n{sha}\n5\n"), &guarded, &measured).is_err());
            assert!(validate_binding(&format!("btrfs\n{}\n{sha}\n5\n", size - 4096), &guarded, &measured).is_err());
            assert!(validate_binding(&format!("btrfs\n{size}\n{other}\n5\n"), &guarded, &measured).is_err());
            assert!(validate_binding(&format!("btrfs\n{size}\n{verity}\n5\n"), &guarded, &measured).is_err());
            assert!(validate_binding(&format!("btrfs\n{size}\n{sha}\n0\n"), &guarded, &measured).is_err());
            assert!(validate_binding(&format!("btrfs\n{size}\n{sha}\n05\n"), &guarded, &measured).is_err());
            assert!(validate_binding(&format!("btrfs\n{size}\n{sha}\n5\nextra\n"), &guarded, &measured).is_err());
        }
        let forged = MeasuredRoot {
            name: "frame.btrfs",
            length: 4096,
            sha256: &sha,
            measurement: &verity,
        };
        assert!(validate_binding(&format!("btrfs\n4096\n{sha}\n5\n"), &guarded, &forged).is_err());
    }
}
