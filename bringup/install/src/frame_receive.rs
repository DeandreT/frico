// SPDX-License-Identifier: MIT
//! Single attempt in isolated RAM PID 1. All selection and pairing inputs
//! are local. Never retry, remove published entries or activate a generation.
use crate::frame_admission::{Trusted, admit};
use crate::generation::Measurement;
use crate::{frame_stage, generation, open_checked, protocol, require};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

fn absent(path: &Path) -> io::Result<()> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "existing Frame delivery",
        )),
    }
}

fn vacant(root: &Path, m: Measurement) -> io::Result<()> {
    absent(&m.frame(root))?;
    absent(&m.state(root))?;
    absent(&m.partial(root))
}

#[derive(Debug, PartialEq)]
pub enum Phase {
    Admission,
    Authentication,
    // From here, reconcile storage even if the last sync or unmount failed.
    Staging,
    FilePublished,
    StatePublished,
    ReceiptOrAck,
}

pub fn receive<W: Read + Write>(
    raw: &[u8],
    local: Trusted<'_>,
    controller: impl Fn() -> io::Result<PathBuf>,
    connect: impl FnOnce() -> io::Result<W>,
    key: &[u8; 32],
    checkpoint: impl Fn(&Phase) -> io::Result<()>,
) -> Result<(), (Phase, io::Error)> {
    let root = Path::new("/state");
    let mut phase = Phase::Admission;
    let result = admit(
        raw,
        local,
        controller,
        |expected| {
            let m = Measurement(expected.measurement);
            vacant(root, m)?;
            generation::inspect(root, m)
        },
        |frame, volume, recheck| {
            let expected = frame_stage::Expected {
                size: frame.expected.size,
                sha256: frame.expected.sha256,
                measurement: frame.expected.measurement,
            };
            let m = Measurement(expected.measurement);
            phase = Phase::Authentication;
            let mut wire = connect()?;
            let (_, receipt) = protocol::authenticate(&mut wire, key, raw)?;
            recheck()?;
            checkpoint(&phase)?;
            phase = Phase::Staging;
            volume.mounted(true, || {
                volume.original()?;
                vacant(root, m)?;
                frame_stage::stage(&File::open(root)?, frame.reader(&mut wire), expected)?;
                phase = Phase::FilePublished;
                checkpoint(&phase)?;
                generation::prepare(root, m)?;
                phase = Phase::StatePublished;
                volume.original()
            })?;
            {
                let disk = open_checked(volume.target, File::options().read(true))?;
                // SAFETY: BLKFLSBUF on the exclusive unmounted partition, no pointer.
                if unsafe { libc::ioctl(disk.as_raw_fd(), 0x1261, 0) } != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            volume.mounted(false, || {
                volume.original()?;
                let file = File::options()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOATIME)
                    .open(m.frame(root))?;
                let meta = file.metadata()?;
                require(
                    meta.is_file()
                        && meta.nlink() == 1
                        && meta.len() == expected.size
                        && meta.dev() == root.metadata()?.dev(),
                    "published Frame attributes",
                )?;
                frame_stage::verify(&file, expected)?;
                absent(&m.partial(root))?;
                generation::verify(root, m)
            })?;
            recheck()?;
            checkpoint(&phase)?;
            phase = Phase::ReceiptOrAck;
            protocol::finish(&mut wire, &receipt)
        },
    );
    result.map_err(|error| (phase, error))
}
