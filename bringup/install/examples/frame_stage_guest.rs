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
            stage(dir, data, Expected { size, ..pin })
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
    for (input, expected, error) in [
        (
            data,
            Expected { size: 0, ..pin },
            "invalid Frame expectations",
        ),
        (
            data,
            Expected {
                size: pin.size - 1,
                ..pin
            },
            "invalid Frame expectations",
        ),
        (
            data,
            Expected {
                measurement: pin.sha256,
                ..pin
            },
            "invalid Frame expectations",
        ),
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
        stage(dir, data, pin).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read_link(&name)?.to_str(), Some("frame.btrfs"));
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
        stage(dir, data, pin).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::metadata(&name)?.ino(), inode);
    assert_eq!(fs::read(&name)?, vec![0; data.len()]);
    fs::remove_file(&name)?;
    assert_eq!(entries(), before);
    println!("FRAME_STAGE preserved symlink and unverified file");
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
    let root = File::open(&name)?;
    verify(&root, pin)?;
    assert_eq!(root.metadata()?.nlink(), 1);
    println!("FRAME_STAGE measured {name}");
    Ok(())
}
