// SPDX-License-Identifier: MIT
//! Select the paired ext4 partition and mount the Valve image on demand.
use crate::{hex, mount, require};
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, FileTypeExt, OpenOptionsExt};
use std::time::{Duration, Instant};

fn matches(file: &File, uuid: &str) -> io::Result<bool> {
    let mut sb = [0; 120];
    file.read_exact_at(&mut sb, 1024)?;
    Ok(sb[56..58] == [0x53, 0xef] && hex(&sb[104..120]) == uuid)
}

fn partition(uuid: &str) -> io::Result<String> {
    let start = Instant::now();
    loop {
        let mut found = None;
        for entry in fs::read_dir("/sys/class/block")? {
            let entry = entry?;
            if !entry.path().join("partition").exists() {
                continue;
            }
            let path = format!("/dev/{}", entry.file_name().to_string_lossy());
            let Ok(file) = File::open(&path) else {
                continue;
            };
            if file.metadata()?.file_type().is_block_device()
                && matches(&file, uuid).unwrap_or(false)
            {
                require(found.is_none(), "duplicate state UUID")?;
                found = Some(path);
            }
        }
        if let Some(path) = found {
            return Ok(path);
        }
        require(
            start.elapsed().as_secs() < 60,
            "state partition unavailable",
        )?;
        std::thread::sleep(Duration::from_millis(200));
    }
}

// Linux UAPI linux/fsverity.h. Enable once, then measure the descriptor on
// each boot. The kernel verifies individual data blocks when loop reads them.
fn measure(file: &File, expected: &str) -> io::Result<()> {
    #[repr(C)]
    struct Digest {
        algorithm: u16,
        size: u16,
        bytes: [u8; 32],
    }
    let mut digest = Digest {
        algorithm: 0,
        size: 32,
        bytes: [0; 32],
    };
    let fd = file.as_raw_fd();
    let read = |digest: &mut Digest| {
        // SAFETY: the header advertises the size of the live trailing buffer.
        if unsafe { libc::ioctl(fd, 0xc0046686u32 as _, digest) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };
    if let Err(err) = read(&mut digest) {
        if err.raw_os_error() != Some(libc::ENODATA) {
            return Err(err);
        }
        eprintln!("phoenix-root: building first-boot verity tree");
        // fsverity_enable_arg: version, algorithm, block size, all other
        // fields (including both optional pointers) zero.
        let mut arg = [0u32; 32];
        arg[..3].copy_from_slice(&[1, 1, 4096]);
        // SAFETY: the kernel reads a 128-byte argument without nested data.
        if unsafe { libc::ioctl(fd, 0x40806685, arg.as_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        read(&mut digest)?;
    }
    require(
        digest.algorithm == 1 && digest.size == 32 && hex(&digest.bytes) == expected,
        "Frame verity digest",
    )
}

pub fn open(spec: &str, length: u64) -> io::Result<String> {
    let state = super::state_spec::parse(spec.as_bytes())?;
    let disk = partition(state.identity)?;
    if state.prefix.is_some() {
        state.check_guard(&File::open(&disk)?)?;
        eprintln!("FRICO_STATE_V2 guard verified");
    }
    mount(
        &disk,
        "/ram",
        "ext4",
        libc::MS_NODEV | libc::MS_NOSUID,
        "errors=remount-ro",
    )?;
    #[cfg(feature = "installed-trial")]
    {
        use std::os::unix::fs::MetadataExt;
        require(
            fs::metadata("/ram")?.dev() == fs::metadata(&disk)?.rdev(),
            "trial state mount mismatch",
        )?;
    }
    let image = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/ram/frame.btrfs")?;
    let meta = image.metadata()?;
    require(meta.is_file() && meta.len() == length, "Frame image length")?;
    measure(&image, state.measurement)?;
    let ctl = File::open("/dev/loop-control")?;
    // SAFETY: LOOP_CTL_GET_FREE has no pointer argument.
    let id = unsafe { libc::ioctl(ctl.as_raw_fd(), 0x4c82, 0) };
    if id < 0 {
        return Err(io::Error::last_os_error());
    }
    let path = format!("/dev/loop{id}");
    let device = File::open(&path)?;
    // SAFETY: LOOP_SET_FD takes a live backing fd. The read-only file makes
    // the loop read-only; the kernel holds its own reference until detach.
    if unsafe { libc::ioctl(device.as_raw_fd(), 0x4c00, image.as_raw_fd()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    eprintln!("phoenix-root: persistent Frame root measured");
    Ok(path)
}

pub fn directory(path: &str) -> io::Result<()> {
    fs::create_dir_all(path)?;
    require(
        fs::symlink_metadata(path)?.is_dir(),
        "invalid state directory",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_invalid_spec_before_discovery() {
        for bad in [
            "",
            "wrong\n",
            &format!("{}\n{}\nextra", "a".repeat(32), "b".repeat(64)),
        ] {
            assert_eq!(
                open(bad, 4096).unwrap_err().to_string(),
                "invalid state specification"
            );
        }
    }
}
