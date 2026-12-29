// SPDX-License-Identifier: MIT
//! Read only the trial service's small volatile result. No probe invocation.
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

fn read(path: &Path, owner: u32) -> io::Result<&'static str> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != owner || meta.mode() & 0o7777 != 0o600 || meta.nlink() != 1
    {
        return Ok("failed");
    }
    let mut bytes = Vec::new();
    file.take(10).read_to_end(&mut bytes)?;
    Ok(match bytes.as_slice() {
        b"written\n" => "written",
        b"verified\n" => "verified",
        b"" => "unavailable",
        _ => "failed",
    })
}

pub(super) fn snapshot() -> &'static str {
    match read(Path::new("/run/frico-trial-persistence"), 0) {
        Ok(value) => value,
        Err(e) if e.kind() == io::ErrorKind::NotFound => "unavailable",
        Err(_) => "failed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn exact_bounded_result_only() {
        let dir = std::env::temp_dir().join(format!("frico-persistence-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("result");
        let owner = dir.metadata().unwrap().uid();
        assert_eq!(
            read(&path, owner).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        for (text, expected) in [
            ("", "unavailable"),
            ("written\n", "written"),
            ("verified\n", "verified"),
            ("failed\n", "failed"),
            ("verified\nextra", "failed"),
        ] {
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(read(&path, owner).unwrap(), expected);
            assert_eq!(read(&path, owner).unwrap(), expected);
        }
        fs::remove_file(&path).unwrap();
        symlink("missing", &path).unwrap();
        assert!(read(&path, owner).is_err());
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
