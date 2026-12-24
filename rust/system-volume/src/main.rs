// SPDX-License-Identifier: MIT

use std::io;
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::ExitCode;

use artifact_integrity::digest::Sha256Digest;
use clap::Parser;
use system_volume::{Filesystem, Selector, check_socket, select};

#[derive(Parser)]
#[command(about = "Select one pinned private system volume and pass it as a sealed read-only FD")]
struct Args {
    #[arg(long)]
    image: PathBuf,
    #[arg(long)]
    image_sha256: String,
    #[arg(long)]
    partition_name: String,
    #[arg(long)]
    partition_offset_bytes: u64,
    #[arg(long)]
    volume_bytes: u64,
    #[arg(long, value_enum)]
    filesystem: Filesystem,
}

fn inherited_socket() -> io::Result<OwnedFd> {
    // The launcher supplies only the fixed handoff role. The syscall checks it is open.
    let dup = unsafe { libc::fcntl(3, libc::F_DUPFD_CLOEXEC, 4) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    // fcntl returned a fresh owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

fn run(args: Args) -> io::Result<()> {
    let socket = inherited_socket()?;
    check_socket(socket.as_fd())?;
    let expected = Sha256Digest::parse_pin(&args.image_sha256)
        .map_err(|_| io::Error::other("invalid original image SHA-256 pin"))?;
    select(
        &args.image,
        expected,
        &Selector {
            name: args.partition_name,
            offset_bytes: args.partition_offset_bytes,
            volume_bytes: args.volume_bytes,
            filesystem: args.filesystem,
        },
    )?
    .send(socket.as_fd())
}

fn main() -> ExitCode {
    match Args::try_parse() {
        Ok(args) => match run(args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("system-volume: {error}");
                ExitCode::FAILURE
            }
        },
        Err(error) if !error.use_stderr() => ExitCode::from(u8::from(error.print().is_err())),
        Err(_) => {
            eprintln!("system-volume: invalid arguments; see --help");
            ExitCode::FAILURE
        }
    }
}
