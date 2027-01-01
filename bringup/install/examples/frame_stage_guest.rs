// SPDX-License-Identifier: MIT
//! Generated ARM64 guest assertions. No installer, transport or device selection.
#[path = "../src/frame_stage.rs"]
mod frame_stage;

use frame_stage::{Expected, stage, verify};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, symlink};
use std::os::unix::process::ExitStatusExt;
use std::process::Command;

fn expected(path: &str) -> Expected {
    let bytes = fs::read(path).unwrap();
    Expected {
        size: u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        sha256: bytes[8..40].try_into().unwrap(),
        measurement: bytes[40..].try_into().unwrap(),
    }
}

fn entries() -> Vec<std::ffi::OsString> {
    let mut names: Vec<_> = fs::read_dir(".")
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    names
}

// Fail immediately if stage() reads input when preflight checks must reject.
struct NeverRead;

impl Read for NeverRead {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        panic!("source read despite precheck failure");
    }
}

// Create a conflicting entry after stage()'s precheck passes and before linkat.
struct RaceCreate<'a, F: FnOnce() -> io::Result<()>> {
    data: &'a [u8],
    on_first_read: Option<F>,
    bytes_read: usize,
}

impl<F: FnOnce() -> io::Result<()>> Read for RaceCreate<'_, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(create) = self.on_first_read.take() {
            create()?;
        }
        let n = self.data.read(buf)?;
        self.bytes_read += n;
        Ok(n)
    }
}

// Kill the staging process on its next read after a complete chunk was written.
struct Interrupted<'a>(&'a [u8]);

impl Read for Interrupted<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.0.is_empty() {
            // SAFETY: signal only this disposable child.
            unsafe { libc::raise(libc::SIGKILL) };
            unreachable!();
        }
        self.0.read(buf)
    }
}

fn verify_controls(name: &str, pin: Expected) -> io::Result<()> {
    let mut bad = pin;
    bad.sha256[0] ^= 1;
    assert_ne!(bad.sha256, pin.measurement);
    let mut wrong = pin;
    wrong.measurement[0] ^= 1;
    assert_ne!(wrong.measurement, pin.sha256);
    for (case, error) in [
        (Expected { size: 0, ..pin }, "invalid Frame expectations"),
        (Expected { size: 4095, ..pin }, "invalid Frame expectations"),
        (
            Expected {
                size: pin.size - 1,
                ..pin
            },
            "invalid Frame expectations",
        ),
        (
            Expected {
                size: 10_737_418_240 + 4096,
                ..pin
            },
            "invalid Frame expectations",
        ),
        (
            Expected {
                size: u64::MAX - 4095,
                ..pin
            },
            "invalid Frame expectations",
        ),
        (
            Expected {
                measurement: pin.sha256,
                ..pin
            },
            "invalid Frame expectations",
        ),
        (wrong, "Frame fs-verity measurement"),
        (bad, "Frame readback"),
        (
            Expected {
                size: pin.size - 4096,
                ..pin
            },
            "Frame readback",
        ),
        (
            Expected {
                size: pin.size + 4096,
                ..pin
            },
            "Frame readback",
        ),
    ] {
        let file = File::open(name)?;
        assert_eq!(verify(&file, case).unwrap_err().to_string(), error);
    }
    println!("FRAME_STAGE direct verify rejected invalid bounds, measurement, SHA and size");
    Ok(())
}

fn controls(dir: &File, data: &[u8], pin: Expected) -> io::Result<()> {
    let before = entries();
    // A short stream must still need more input even when its length equals
    // the low 32 bits of the declared size. No multi-GiB fixture is required.
    for size in [5_u64 << 30, (8_u64 << 30) + pin.size, 10_737_418_240] {
        assert_eq!(
            stage(dir, data, Expected { size, ..pin })
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
    for size in [10_737_418_240_u64 + 4096, u64::MAX - 4095] {
        assert_eq!(
            stage(dir, NeverRead, Expected { size, ..pin })
                .unwrap_err()
                .to_string(),
            "invalid Frame expectations"
        );
    }
    println!("FRAME_STAGE 5 and 10 GiB short streams, 32-bit alias and oversized lengths rejected");
    let mut bad = pin;
    bad.sha256[0] ^= 1;
    let mut wrong = pin;
    wrong.measurement[0] ^= 1;
    for case in [
        Expected { size: 0, ..pin },
        Expected { size: 4095, ..pin },
        Expected {
            size: pin.size - 1,
            ..pin
        },
        Expected {
            measurement: pin.sha256,
            ..pin
        },
    ] {
        assert_eq!(
            stage(dir, NeverRead, case).unwrap_err().to_string(),
            "invalid Frame expectations"
        );
    }
    for (input, expected, error) in [
        (data, bad, "Frame SHA-256"),
        (data, wrong, "Frame fs-verity measurement"),
        (
            data,
            Expected {
                size: pin.size - 4096,
                ..pin
            },
            "extra Frame bytes",
        ),
    ] {
        assert_eq!(stage(dir, input, expected).unwrap_err().to_string(), error);
    }
    assert_eq!(
        stage(dir, &data[..data.len() - 1], pin).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    let status = Command::new("/check").arg("interrupt").status()?;
    assert_eq!(status.signal(), Some(libc::SIGKILL));
    assert_eq!(entries(), before);
    println!("FRAME_STAGE rejected invalid, truncated, extra, SHA, measurement; SIGKILL clean");

    let name = pin.name();
    symlink("frame.btrfs", &name)?;
    assert_eq!(
        stage(dir, NeverRead, pin).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read_link(&name)?.to_str(), Some("frame.btrfs"));
    fs::remove_file(&name)?;

    symlink("missing-target", &name)?;
    assert_eq!(
        stage(dir, NeverRead, pin).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(
        stage(
            dir,
            NeverRead,
            Expected {
                size: 10_737_418_240,
                ..pin
            }
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read_link(&name)?.to_str(), Some("missing-target"));
    fs::remove_file(&name)?;

    let witness = File::create_new(&name)?;
    witness.set_len(pin.size)?;
    let inode = witness.metadata()?.ino();
    drop(witness);
    assert_eq!(
        verify(&File::open(&name)?, pin).unwrap_err().raw_os_error(),
        Some(libc::ENODATA)
    );
    assert_eq!(
        stage(dir, NeverRead, pin).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::metadata(&name)?.ino(), inode);
    assert_eq!(fs::read(&name)?, vec![0; data.len()]);
    fs::remove_file(&name)?;
    let non_dir = File::open("frame.btrfs")?;
    assert_eq!(
        stage(&non_dir, NeverRead, pin).unwrap_err().raw_os_error(),
        Some(libc::ENOTDIR)
    );
    println!("FRAME_STAGE rejected pre-existing symlink, dangling symlink and file before reading");

    let mut concurrent_inode = 0;
    let mut file_race = RaceCreate {
        data,
        on_first_read: Some(|| {
            let witness = File::create_new(&name)?;
            witness.set_len(pin.size)?;
            concurrent_inode = witness.metadata()?.ino();
            Ok(())
        }),
        bytes_read: 0,
    };
    assert_eq!(
        stage(dir, &mut file_race, pin).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert!(file_race.on_first_read.is_none());
    assert_eq!(file_race.bytes_read, data.len());
    assert_eq!(fs::metadata(&name)?.ino(), concurrent_inode);
    assert_eq!(fs::read(&name)?, vec![0; data.len()]);
    fs::remove_file(&name)?;

    let mut link_race = RaceCreate {
        data,
        on_first_read: Some(|| symlink("missing-concurrent", &name)),
        bytes_read: 0,
    };
    assert_eq!(
        stage(dir, &mut link_race, pin).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert!(link_race.on_first_read.is_none());
    assert_eq!(link_race.bytes_read, data.len());
    assert_eq!(fs::read_link(&name)?.to_str(), Some("missing-concurrent"));
    fs::remove_file(&name)?;
    assert_eq!(entries(), before);
    println!("FRAME_STAGE linkat preserved concurrent regular file and dangling symlink");
    Ok(())
}

fn main() -> io::Result<()> {
    assert!(
        fs::read("/sys/firmware/devicetree/base/compatible")?.starts_with(b"linux,dummy-virt\0")
    );
    std::env::set_current_dir("/state")?;
    let dir = File::open(".")?;
    assert_eq!(dir.metadata()?.dev(), fs::metadata("/dev/vda")?.rdev());
    let pin = expected("/candidate.pin");
    let name = pin.name();
    if fs::read_to_string("/phase")? == "stage" {
        let small = expected("/small.pin");
        let mut data = vec![0; small.size as usize];
        File::open("/candidate")?.read_exact(&mut data)?;
        if std::env::args().nth(1).as_deref() == Some("interrupt") {
            return stage(&dir, Interrupted(&data[..128 * 1024]), small);
        }
        controls(&dir, &data, small)?;
        let mut names = entries();
        stage(&dir, File::open("/candidate")?, pin)?;
        names.push(name.clone().into());
        names.sort();
        assert_eq!(entries(), names);
        assert_eq!(
            File::options()
                .write(true)
                .open(&name)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EPERM)
        );
    } else {
        assert!(!std::path::Path::new("/candidate").try_exists()?);
    }
    verify_controls(&name, pin)?;
    let root = File::open(&name)?;
    verify(&root, pin)?;
    assert_eq!(root.metadata()?.nlink(), 1);
    println!("FRAME_STAGE measured {name}");
    Ok(())
}
