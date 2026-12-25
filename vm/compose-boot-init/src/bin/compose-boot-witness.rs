// SPDX-License-Identifier: MIT

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::ExitCode;

use compose_boot_init::*;

const BACKING: &str = "/run/frico-compose/backing";
const OVERLAY_MAGIC: u64 = 0x794c_7630;
const BTRFS_MAGIC: u64 = 0x9123_683e;
const TMPFS_MAGIC: u64 = libc::TMPFS_MAGIC as u64;

fn context(bytes: &[u8]) -> Check<(&str, &str)> {
    let (nonce, digest) = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| text.strip_suffix('\n'))
        .and_then(|text| text.split_once('\n'))
        .ok_or("witness_context")?;
    if !is_hex(nonce, 32) || !is_hex(digest, 64) {
        return Err("witness_context");
    }
    Ok((nonce, digest))
}

fn witness(nonce: &str) -> Check {
    // SAFETY: getppid and geteuid have no pointer arguments.
    if !cfg!(target_arch = "aarch64")
        || unsafe { libc::getppid() } != 1
        || unsafe { libc::geteuid() } != 0
    {
        return Err("witness_not_systemd_service");
    }
    let executable = "/proc/1/exe";
    let running = fs::metadata(executable).map_err(|_| "witness_pid1")?;
    let expected = fs::symlink_metadata(SYSTEMD).map_err(|_| "witness_pid1")?;
    if !only_directories(Path::new("/"), "usr/lib/systemd")
        || !expected.is_file()
        || !running.is_file()
        || running.len() > 8 * 1024 * 1024
        || (running.dev(), running.ino()) != (expected.dev(), expected.ino())
        || fs::read_link(executable).map_err(|_| "witness_pid1")? != Path::new(SYSTEMD)
        || file_digest(SYSTEMD, 8 * 1024 * 1024).map_err(|_| "witness_pid1")? != SYSTEMD_SHA
    {
        return Err("witness_pid1");
    }
    let running_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(executable)
        .map_err(|_| "witness_pid1")?;
    if digest_reader(running_file, running.len()).map_err(|_| "witness_pid1")? != SYSTEMD_SHA {
        return Err("witness_pid1");
    }
    inspect_fs(c"/", OVERLAY_MAGIC, false, false)?;
    inspect_fs(
        c"/run/frico-compose/backing/system",
        BTRFS_MAGIC,
        true,
        true,
    )?;
    // The target is a bind of initramfs rather than a particular fs type.
    let target_flags = inspect_fs(
        c"/run/frico-compose/backing/target",
        TMPFS_MAGIC,
        true,
        true,
    )
    .or_else(|_| {
        inspect_fs(
            c"/run/frico-compose/backing/target",
            0x8584_58f6,
            true,
            true,
        )
    });
    target_flags?;
    inspect_fs(
        c"/run/frico-compose/backing/merged",
        OVERLAY_MAGIC,
        true,
        true,
    )?;
    inspect_fs(c"/run/frico-compose/backing/ram", TMPFS_MAGIC, false, true)?;
    for root in ["/", "/run/frico-compose/backing/target"] {
        let witness_path = Path::new(root).join(TARGET_FILE);
        let parent = TARGET_FILE.rsplit_once('/').ok_or("target_witness")?.0;
        if !only_directories(Path::new(root), parent)
            || file_digest(witness_path, 1024 * 1024).map_err(|_| "target_witness")?
                != TARGET_FILE_SHA
        {
            return Err("target_witness");
        }
    }
    let path = Path::new("/").join(WRITE_PROBE);
    let upper = format!("{BACKING}/ram/upper/{WRITE_PROBE}");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut file| file.write_all(nonce.as_bytes()))
        .map_err(|_| "witness_ram_write")?;
    if bounded_read(&upper, 32).map_err(|_| "witness_ram_write")? != nonce.as_bytes() {
        return Err("witness_ram_write");
    }
    for layer in ["system", "target", "merged"] {
        if !fs::symlink_metadata(format!("{BACKING}/{layer}/{WRITE_PROBE}"))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            return Err("witness_lower_write");
        }
    }
    fs::remove_file(path).map_err(|_| "witness_ram_write")
}

fn main() -> ExitCode {
    let raw = bounded_read("/run/frico-compose/context", 98);
    let result = raw
        .as_deref()
        .map_err(|_| "witness_context")
        .and_then(context);
    let outcome = match result {
        Ok((nonce, digest)) => match witness(nonce) {
            Ok(()) => {
                return if emit(nonce, "pass", digest).is_ok() {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                };
            }
            Err(reason) => (nonce, reason),
        },
        Err(reason) => ("00000000000000000000000000000000", reason),
    };
    let _ = emit(outcome.0, "fail", outcome.1);
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn witness_context_rejects_truncated_and_extended_records() {
        let good = format!("{}\n{}\n", "a".repeat(32), "b".repeat(64));
        assert!(context(good.as_bytes()).is_ok());
        assert!(context(good.trim_end().as_bytes()).is_err());
        assert!(context(format!("{good}pass\n").as_bytes()).is_err());
    }
}
