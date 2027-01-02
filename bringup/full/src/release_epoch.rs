// SPDX-License-Identifier: MIT
//! Stock systemd reads the mtime, but newc and the Phoenix unpacker discard it.
use super::require;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

#[used]
static MARKER: &[u8] = b"FRICO_RELEASE_EPOCH_V1\n";

pub fn stage(private: &Path) -> io::Result<()> {
    // Only the boot's private RAM tree exists here, before merging writable state.
    let mut path = private.to_owned();
    for part in ["usr", "lib"] {
        path.push(part);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            meta => require(meta?.is_dir(), "invalid release epoch directory")?,
        }
    }
    let mut file = match File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path.join("clock-epoch"))
    {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        result => result?,
    };
    let meta = file.metadata()?;
    require(
        meta.is_file() && meta.nlink() == 1 && meta.len() == 11,
        "invalid release epoch file",
    )?;
    let mut buf = [0; 11];
    file.read_exact(&mut buf)?;
    let digits = &buf[..10];
    require(
        buf[10] == b'\n' && digits[0] != b'0' && digits.iter().all(u8::is_ascii_digit),
        "invalid release epoch",
    )?;
    let seconds = digits
        .iter()
        .fold(0u64, |n, b| n * 10 + u64::from(b - b'0'));
    file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn stage_only_a_canonical_private_epoch() {
        let root = std::env::temp_dir().join(format!("frico-epoch-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        stage(&root).unwrap();
        let lib = root.join("usr/lib");
        fs::create_dir_all(&lib).unwrap();
        let path = lib.join("clock-epoch");
        stage(&root).unwrap();
        assert!(!path.exists());
        for bad in [
            "",
            "1798848000",
            "1798848000\n\n",
            "0798848000\n",
            "+798848000\n",
        ] {
            fs::write(&path, bad).unwrap();
            assert!(stage(&root).is_err());
        }
        fs::write(&path, b"1798848000\n").unwrap();
        let mode = path.metadata().unwrap().mode();
        stage(&root).unwrap();
        let meta = path.metadata().unwrap();
        assert_eq!((meta.mtime(), meta.mtime_nsec()), (1798848000, 0));
        assert_eq!(meta.mode(), mode);
        assert_eq!(fs::read(&path).unwrap(), b"1798848000\n");
        let other = root.join("other");
        fs::hard_link(&path, &other).unwrap();
        assert!(stage(&root).is_err());
        fs::remove_file(&path).unwrap();
        symlink(&other, &path).unwrap();
        assert!(stage(&root).is_err());
        fs::remove_dir_all(&root).unwrap();
    }
}
