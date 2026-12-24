// SPDX-License-Identifier: MIT
//! Diagnostic argument/configuration policy and the canonical six-entry initramfs.

use std::collections::BTreeMap;
use std::io::{Read, Write};

use flate2::{Compression, GzBuilder, bufread::GzDecoder};

use crate::{Error, MAX_CPIO, MAX_RAMDISK, Result, require};

pub const DEFAULT_ARGS: &str = "rdinit=/init debugfs=off loglevel=7";

pub(crate) fn boot_args(value: &str, packaged: bool) -> Result<()> {
    require(
        value.len() <= 511 && value.is_ascii(),
        "boot args must be ASCII and at most 511 bytes",
    )?;
    let mut seen = 0;
    for token in value.split(' ').filter(|_| !value.is_empty()) {
        let bit = match token {
            "rdinit=/init" => 1,
            "debugfs=off" if packaged => 2,
            _ if matches!(
                token.as_bytes(),
                [
                    b'l',
                    b'o',
                    b'g',
                    b'l',
                    b'e',
                    b'v',
                    b'e',
                    b'l',
                    b'=',
                    b'0'..=b'8'
                ]
            ) =>
            {
                4
            }
            _ => return Err(Error("boot args may only use approved diagnostic tokens")),
        };
        require(seen & bit == 0, "duplicate boot argument")?;
        seen |= bit;
    }
    require(
        !packaged || seen & 3 == 3,
        "packaged boot args require rdinit=/init and debugfs=off",
    )
}

const REQUIRED: &[&str] = &[
    "CONFIG_ARM64",
    "CONFIG_ARM64_4K_PAGES",
    "CONFIG_BLK_DEV_INITRD",
    "CONFIG_RD_GZIP",
    "CONFIG_BINFMT_ELF",
    "CONFIG_DEBUG_FS",
    "CONFIG_DEBUG_FS_ALLOW_NONE",
];
const DISABLED: &[&str] = &[
    "CONFIG_CPU_BIG_ENDIAN",
    "CONFIG_MODULES",
    "CONFIG_MTD",
    "CONFIG_MMC",
    "CONFIG_USB_STORAGE",
    "CONFIG_USB_UAS",
    "CONFIG_SCSI",
    "CONFIG_SCSI_UFSHCD",
    "CONFIG_SCSI_UFS_QCOM",
    "CONFIG_PHY_QCOM_QMP_UFS",
    "CONFIG_KEXEC",
    "CONFIG_KEXEC_FILE",
    "CONFIG_HIBERNATION",
    "CONFIG_BOOT_CONFIG",
    "CONFIG_CMDLINE_FORCE",
    "CONFIG_CMDLINE_EXTEND",
    "CONFIG_DEBUG_FS_ALLOW_ALL",
    "CONFIG_DEBUG_FS_DISALLOW_MOUNT",
];

fn config_symbol(key: &str) -> bool {
    key.strip_prefix("CONFIG_").is_some_and(|suffix| {
        !suffix.is_empty()
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

pub(crate) fn check_config(data: &[u8]) -> Result<()> {
    require(!data.contains(&0), "config: embedded NUL")?;
    let text = std::str::from_utf8(data).map_err(|_| Error("config: invalid UTF-8"))?;
    let mut config = BTreeMap::new();
    // Match Python's splitlines rather than allowing a second setting to hide in a comment.
    for line in text.split([
        '\n', '\r', '\u{b}', '\u{c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}', '\u{2028}',
        '\u{2029}',
    ]) {
        let (key, value) = if let Some(key) = line
            .strip_prefix("# ")
            .and_then(|line| line.strip_suffix(" is not set"))
            .filter(|key| config_symbol(key))
        {
            (key, "n")
        } else if line.is_empty() || line.starts_with('#') {
            continue;
        } else {
            line.split_once('=')
                .filter(|(key, value)| config_symbol(key) && !value.is_empty())
                .ok_or(Error("config: malformed Kconfig line"))?
        };
        require(
            config.insert(key, value).is_none(),
            "config: duplicate Kconfig symbol",
        )?;
    }
    require(
        REQUIRED.iter().all(|key| config.get(key) == Some(&"y")),
        "config: missing ARM64, initramfs, or restricted debugfs settings",
    )?;
    require(
        config.get("CONFIG_BLOCK") == Some(&"n"),
        "config: explicit CONFIG_BLOCK=n required",
    )?;
    require(
        DISABLED
            .iter()
            .all(|key| config.get(key).copied().unwrap_or("n") == "n"),
        "config: unsafe storage, module, boot, or debugfs option enabled",
    )?;
    require(
        ["CONFIG_INITRAMFS_SOURCE", "CONFIG_EXTRA_FIRMWARE"]
            .iter()
            .all(|key| config.get(key).copied().unwrap_or("\"\"") == "\"\""),
        "config: built-in initramfs and firmware must be empty",
    )?;
    let cmdline = config.get("CONFIG_CMDLINE").copied().unwrap_or("\"\"");
    let args = cmdline
        .strip_prefix('"')
        .and_then(|text| text.strip_suffix('"'))
        .ok_or(Error("config: malformed CONFIG_CMDLINE"))?;
    boot_args(args, false)
}

fn newc_entry(
    out: &mut Vec<u8>,
    name: &str,
    data: &[u8],
    ino: u32,
    mode: u32,
    major: u32,
    minor: u32,
) {
    let fields = [
        ino,
        mode,
        0,
        0,
        1,
        0,
        data.len() as u32,
        0,
        0,
        major,
        minor,
        name.len() as u32 + 1,
        0,
    ];
    out.extend_from_slice(b"070701");
    for field in fields {
        out.extend_from_slice(format!("{field:08x}").as_bytes());
    }
    out.extend_from_slice(name.as_bytes());
    out.resize((out.len() + 1).next_multiple_of(4), 0);
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(4), 0);
}

pub(crate) fn ramdisk(init: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut archive = Vec::with_capacity(init.len() + 1024);
    for (index, (name, mode, data, major, minor)) in [
        ("dev", 0o040755, &b""[..], 0, 0),
        ("dev/console", 0o020600, &b""[..], 5, 1),
        ("dev/null", 0o020666, &b""[..], 1, 3),
        ("proc", 0o040755, &b""[..], 0, 0),
        ("sys", 0o040755, &b""[..], 0, 0),
        ("init", 0o100755, init, 0, 0),
    ]
    .into_iter()
    .enumerate()
    {
        newc_entry(
            &mut archive,
            name,
            data,
            index as u32 + 1,
            mode,
            major,
            minor,
        );
    }
    newc_entry(&mut archive, "TRAILER!!!", b"", 0, 0, 0, 0);
    require(archive.len() <= MAX_CPIO, "ramdisk: archive too large")?;
    // Match Python GzipFile: no filename, mtime=0, OS=255, level=9/system deflate.
    let mut encoder = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), Compression::best());
    encoder
        .write_all(&archive)
        .map_err(|_| Error("ramdisk: compression failed"))?;
    let compressed = encoder
        .finish()
        .map_err(|_| Error("ramdisk: compression failed"))?;
    require(
        compressed.len() <= MAX_RAMDISK,
        "ramdisk: compressed archive too large",
    )?;
    Ok((archive, compressed))
}

/// Require one complete gzip member whose decoded bytes match the independently bounded reference.
/// Only a fixed-size comparison buffer plus a single extra byte can be inflated.
pub(crate) fn check_gzip(encoded: &[u8], expected: &[u8], mismatch: &'static str) -> Result<()> {
    let mut decoder = GzDecoder::new(encoded);
    let mut buffer = vec![0; 64 * 1024];
    for block in expected.chunks(buffer.len()) {
        let actual = &mut buffer[..block.len()];
        decoder
            .read_exact(actual)
            .map_err(|_| Error("gzip: invalid or truncated stream"))?;
        require(actual == block, mismatch)?;
    }
    require(
        decoder
            .read(&mut buffer[..1])
            .map_err(|_| Error("gzip: invalid or truncated stream"))?
            == 0,
        mismatch,
    )?;
    require(
        decoder.into_inner().is_empty(),
        "gzip: expected one member with no trailing data",
    )
}
