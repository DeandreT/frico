// SPDX-License-Identifier: MIT
//! Offline staging only. The caller supplies the verified, exclusively mounted
//! state directory and trusted expectations independent of the candidate stream.
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};

// Uncompressed ARM64 Frame 0.5.11 root. Keep all length accounting in u64.
const MAX_ROOT_BYTES: u64 = 10 << 30;

#[derive(Clone, Copy)]
pub struct Expected {
    pub size: u64,
    pub sha256: [u8; 32],
    pub measurement: [u8; 32],
}

impl Expected {
    pub fn name(self) -> String {
        let hex: String = self
            .measurement
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("frame-{hex}.btrfs")
    }
}

fn require(ok: bool, reason: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidData, reason))
    }
}

// Linux fsverity.h: SHA-256, 4096-byte blocks, no salt or signature.
fn enable(file: &File) -> io::Result<()> {
    let mut args = [0u32; 32];
    args[..3].copy_from_slice(&[1, 1, 4096]);
    // SAFETY: the kernel reads a 128-byte argument with no nested buffers.
    if unsafe { libc::ioctl(file.as_raw_fd(), 0x40806685, args.as_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Check an independently opened reader at offset zero. Never enable on reuse.
pub fn verify(mut file: &File, expected: Expected) -> io::Result<()> {
    #[repr(C)]
    struct Measurement {
        algorithm: u16,
        size: u16,
        bytes: [u8; 32],
    }
    let mut result = Measurement {
        algorithm: 0,
        size: 32,
        bytes: [0; 32],
    };
    // SAFETY: the size field describes the writable buffer following the header.
    if unsafe { libc::ioctl(file.as_raw_fd(), 0xc0046686u32 as _, &mut result) } < 0 {
        return Err(io::Error::last_os_error());
    }
    require(
        result.algorithm == 1 && result.size == 32 && result.bytes == expected.measurement,
        "Frame fs-verity measurement",
    )?;
    let mut hash = Sha256::new();
    let size = io::copy(&mut file, &mut hash)?;
    require(
        size == expected.size && hash.finalize()[..] == expected.sha256,
        "Frame readback",
    )
}

pub fn stage(dir: &File, mut source: impl Read, expected: Expected) -> io::Result<()> {
    require(
        (4096..=MAX_ROOT_BYTES).contains(&expected.size)
            && expected.size.is_multiple_of(4096)
            && expected.sha256 != expected.measurement,
        "invalid Frame expectations",
    )?;
    // No directory entry exists until the entire verified inode is ready.
    // SAFETY: live directory fd, static relative path and creation mode.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c".".as_ptr(),
            libc::O_TMPFILE | libc::O_WRONLY | libc::O_CLOEXEC,
            0o400 as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new owned descriptor.
    let mut writer = unsafe { File::from_raw_fd(fd) };
    let mut hash = Sha256::new();
    let mut left = expected.size;
    let mut buf = vec![0; 128 * 1024];
    while left != 0 {
        let n = left.min(buf.len() as u64) as usize;
        source.read_exact(&mut buf[..n])?;
        writer.write_all(&buf[..n])?;
        hash.update(&buf[..n]);
        left -= n as u64;
    }
    require(source.read(&mut [0])? == 0, "extra Frame bytes")?;
    require(hash.finalize()[..] == expected.sha256, "Frame SHA-256")?;
    writer.sync_all()?;
    let reader = File::open(format!("/proc/self/fd/{fd}"))?;
    drop(writer);
    enable(&reader)?;
    reader.sync_all()?;
    verify(&reader, expected)?;

    let name = CString::new(expected.name())?;
    // SAFETY: link the live unnamed inode into the pinned directory. linkat
    // refuses every existing entry, including dangling symlinks.
    if unsafe {
        libc::linkat(
            reader.as_raw_fd(),
            c"".as_ptr(),
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::AT_EMPTY_PATH,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    dir.sync_all()
}
