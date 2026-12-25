// SPDX-License-Identifier: MIT

use std::convert::Infallible;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode};

use compose_boot_init::*;

// The existing noexec crate retains its original source and build. Reuse
// its bounded tree/index reader and the common ELF records without adopting
// either crate's command-line entry point, features, or execution policy.
#[allow(dead_code)]
#[path = "../../../rust/artifact-integrity/src/elf.rs"]
mod elf;
mod inventory;
mod loader;
mod mounts;
mod pins;
#[path = "../../compose-init/src/tree.rs"]
mod tree;

const BUILD_PINS: &str = include_str!(env!("FRICO_COMPOSE_BOOT_PINS"));
const _: () = assert!(
    pins::valid_const(BUILD_PINS.as_bytes()),
    "FRICO_COMPOSE_BOOT_PINS must match foss-compose-boot-v1 4-line contract"
);
const TARGET_UNIT: &str = "\
[Unit]
Description=Frico curated FOSS composed boot
DefaultDependencies=no
AllowIsolate=yes
Requires=frico-compose-witness.service
After=frico-compose-witness.service
";
const WITNESS_UNIT: &str = "\
[Unit]
Description=Frico composed boot witness
DefaultDependencies=no
SuccessAction=poweroff-force
FailureAction=poweroff-force
[Service]
Type=oneshot
ExecStart=/run/frico-compose/witness
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
TimeoutStartSec=20s
";

fn same_directory(a: &Path, b: &Path) -> Check {
    let a = fs::symlink_metadata(a).map_err(|_| "system_metadata")?;
    let b = fs::symlink_metadata(b).map_err(|_| "system_metadata")?;
    same_dir(&a, &b).then_some(()).ok_or("system_metadata")
}

fn write_runtime(relative: &str, data: &[u8], mode: u32) -> Check {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(Path::new(mounts::runtime_path()).join(relative))
        .and_then(|mut file| file.write_all(data))
        .map_err(|_| "stage_runtime")
}

fn boot(nonce: &str) -> Check<Infallible> {
    mounts::configure()?;
    let pins = pins::Pins::parse(BUILD_PINS)?;
    let context = pins.context(nonce);
    let witness = bounded_read("/boot-witness", pins::MAX_EXEC).map_err(|_| "witness_input")?;
    if digest(&witness) != pins.witness {
        return Err("witness_pin");
    }
    let image = elf::Header::decode(&witness).ok_or("witness_input")?;
    if image.machine != elf::EM_AARCH64
        || !matches!(image.kind, 2 | 3)
        || witness
            .get(image.programs.range(witness.len()).ok_or("witness_input")?)
            .filter(|_| {
                image.programs.stride as usize == elf::Segment::SIZE && image.programs.count > 0
            })
            .is_none_or(|table| {
                table
                    .as_chunks::<{ elf::Segment::SIZE }>()
                    .0
                    .iter()
                    .any(|row| {
                        elf::Segment::decode(row).is_none_or(|segment| {
                            segment.kind == elf::PT_INTERP || segment.kind == elf::PT_DYNAMIC
                        })
                    })
            })
    {
        return Err("witness_input");
    }
    mounts::lower(&pins)?;
    inventory::verify()?;
    loader::verify()?;
    mounts::runtime()?;
    write_runtime("frico-compose/witness", &witness, 0o500)?;
    write_runtime(
        "frico-compose/context",
        format!("{nonce}\n{context}\n").as_bytes(),
        0o400,
    )?;
    write_runtime(
        "systemd/system/frico-compose-boot.target",
        TARGET_UNIT.as_bytes(),
        0o400,
    )?;
    write_runtime(
        "systemd/system/frico-compose-witness.service",
        WITNESS_UNIT.as_bytes(),
        0o400,
    )?;
    mounts::writable_root()?;
    inspect_fs(c"/sysroot", 0x794c_7630, false, false)?;
    mounts::switch_root()?;
    emit(nonce, "handoff", &context).map_err(|_| "console")?;
    let _error = Command::new(SYSTEMD)
        .arg(format!("--unit={TARGET}"))
        .env_clear()
        .env("PATH", "/usr/bin")
        .env("SYSTEMD_UNIT_PATH", "/run/systemd/system")
        .env("SYSTEMD_GENERATOR_PATH", "/run/frico-compose/empty")
        .env(
            "SYSTEMD_ENVIRONMENT_GENERATOR_PATH",
            "/run/frico-compose/empty",
        )
        .env("SYSTEMD_LOG_TARGET", "console")
        .exec();
    Err("systemd_exec")
}

fn main() -> ExitCode {
    // SAFETY: geteuid has no arguments.
    if !cfg!(target_arch = "aarch64") || std::process::id() != 1 || unsafe { libc::geteuid() } != 0
    {
        return ExitCode::FAILURE;
    }
    let nonce = read_nonce();
    let label = nonce
        .as_deref()
        .unwrap_or("00000000000000000000000000000000");
    if let Err(reason) = mounts::guest() {
        let _ = emit(label, "fail", reason);
        loop {
            std::thread::park();
        }
    }
    let Err(reason) = nonce.as_deref().map_err(|&reason| reason).and_then(boot);
    let _ = emit(label, "fail", reason);
    mounts::poweroff()
}
