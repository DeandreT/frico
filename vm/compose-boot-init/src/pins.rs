// SPDX-License-Identifier: MIT

use crate::{Check, POLICY, digest, is_hex};

pub const LENGTH: u64 = 1024 * 1024 * 1024;
pub const SUBVOL: u64 = 5;
pub const ROOT_INDEX: &str = "8599d5a04e591ff532419e63bbeffc0a1909c4199a5145fd35a62aa38589b0e0";
pub const TARGET_TREE: &str = "89075495e212a8ce19737f9cdd70812994b098c497992e525e6321f4267296c7";
pub const TARGET_INDEX: &str = "01ec517b7683bee9d94ac2d75157cc619063b1765eddfa2b47eec3162000ed6a";
pub const EXECUTOR_SHA: &str = "de19c0a9d52625a19d054a647b8d0aa3266ba0664f99d4beecfd246e61ffba2e";
pub const SHUTDOWN_SHA: &str = "fc338bce163ce072871aefaa43df78c79de1db7693e4da873c28e51cc7073b42";
pub const INTERPRETER: &str = "/lib/ld-linux-aarch64.so.1";
pub const INTERPRETER_SHA: &str =
    "a814ebde7a77b799144a08d790de3d9e7defdaf6df3396131d06e89214d0c3e1";
pub const MAX_EXEC: u64 = 8 * 1024 * 1024;

const fn matches_at(haystack: &[u8], start: usize, needle: &[u8]) -> bool {
    if start + needle.len() > haystack.len() {
        return false;
    }
    let mut index = 0;
    while index < needle.len() {
        if haystack[start + index] != needle[index] {
            return false;
        }
        index += 1;
    }
    true
}

const fn is_hex64_at(bytes: &[u8], start: usize) -> bool {
    if start + 64 > bytes.len() {
        return false;
    }
    let mut index = 0;
    while index < 64 {
        if !matches!(bytes[start + index], b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
        index += 1;
    }
    true
}

/// Compile-time check for the fixed 4-line FRICO_COMPOSE_BOOT_PINS grammar.
pub const fn valid_const(raw: &[u8]) -> bool {
    const HEADER: &[u8] = b"foss-compose-boot-v1\nvolume_length=1073741824\nvolume_sha256=";
    const WITNESS_KEY: &[u8] = b"\nwitness_sha256=";
    raw.len() == HEADER.len() + 64 + WITNESS_KEY.len() + 64 + 1
        && matches_at(raw, 0, HEADER)
        && is_hex64_at(raw, HEADER.len())
        && matches_at(raw, HEADER.len() + 64, WITNESS_KEY)
        && is_hex64_at(raw, HEADER.len() + 64 + WITNESS_KEY.len())
        && raw[raw.len() - 1] == b'\n'
}

pub struct Pins<'a> {
    pub volume: &'a str,
    pub witness: &'a str,
}

impl<'a> Pins<'a> {
    pub fn parse(raw: &'a str) -> Check<Self> {
        let mut lines = raw.strip_suffix('\n').ok_or("build_pins")?.split('\n');
        if lines.next() != Some(POLICY) || lines.next() != Some("volume_length=1073741824") {
            return Err("build_pins");
        }
        let volume = lines
            .next()
            .and_then(|line| line.strip_prefix("volume_sha256="))
            .ok_or("build_pins")?;
        let witness = lines
            .next()
            .and_then(|line| line.strip_prefix("witness_sha256="))
            .ok_or("build_pins")?;
        if lines.next().is_some() || !is_hex(volume, 64) || !is_hex(witness, 64) {
            return Err("build_pins");
        }
        Ok(Self { volume, witness })
    }

    pub fn context(&self, nonce: &str) -> String {
        digest(format!(
            "{POLICY}\n{nonce}\n{LENGTH}\n{SUBVOL}\n{}\n{ROOT_INDEX}\n{TARGET_TREE}\n{TARGET_INDEX}\n{}\n",
            self.volume, self.witness
        ).as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_pins_bind_nonce_and_cannot_override_catalog() {
        let raw = include_str!(env!("FRICO_COMPOSE_BOOT_PINS"));
        assert!(valid_const(raw.as_bytes()));
        let pins = Pins::parse(raw).unwrap();
        let nonce = "a".repeat(32);
        let expected_context = digest(
            format!(
                "foss-compose-boot-v1\n{nonce}\n1073741824\n5\n{}\n{ROOT_INDEX}\n89075495e212a8ce19737f9cdd70812994b098c497992e525e6321f4267296c7\n{TARGET_INDEX}\n{}\n",
                pins.volume, pins.witness
            )
            .as_bytes(),
        );
        let legacy_manifest_context = digest(
            format!(
                "foss-compose-boot-v1\n{nonce}\n1073741824\n5\n{}\n{ROOT_INDEX}\n7cb3c0297252e1d5ff3c88112b0d3fab6db579b8b525a88a19242ae6dee0d050\n{TARGET_INDEX}\n{}\n",
                pins.volume, pins.witness
            )
            .as_bytes(),
        );
        assert_eq!(pins.context(&nonce), expected_context);
        assert_ne!(pins.context(&nonce), legacy_manifest_context);
        assert_ne!(pins.context(&nonce), pins.context(&"b".repeat(32)));
        for bad in [
            format!("{raw}root_index_sha256={ROOT_INDEX}\n"),
            format!("{raw}target_tree_sha256={TARGET_TREE}\n"),
            format!("{raw}unit=owner.target\n"),
            raw.replace("1073741824", "1073741825"),
            raw.replace("foss-compose-boot-v1", "foss-compose-boot-v2"),
            raw.replace('\n', "\r\n"),
            raw.trim_end().to_owned(),
            raw.to_uppercase(),
        ] {
            assert!(!valid_const(bad.as_bytes()));
            assert!(Pins::parse(&bad).is_err());
        }
    }
}
