// SPDX-License-Identifier: MIT
//! Instrumented checks for the deliberately inert synthetic lower only.

use std::ffi::CString;
use std::fs::{self, Metadata};
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::path::Path;

use crate::{Check, bounded_read};

const DATA: &[u8] = b"Frico guest compose synthetic fixture\n";
const ACCESS: &[u8] = &[
    2, 0, 0, 0, 1, 0, 7, 0, 255, 255, 255, 255, 2, 0, 5, 0, 0, 0, 0, 0, 4, 0, 4, 0, 255, 255, 255,
    255, 8, 0, 1, 0, 0, 0, 0, 0, 16, 0, 5, 0, 255, 255, 255, 255, 32, 0, 1, 0, 255, 255, 255, 255,
];
const DEFAULT: &[u8] = &[
    2, 0, 0, 0, 1, 0, 7, 0, 255, 255, 255, 255, 2, 0, 5, 0, 0, 0, 0, 0, 4, 0, 4, 0, 255, 255, 255,
    255, 8, 0, 4, 0, 0, 0, 0, 0, 16, 0, 5, 0, 255, 255, 255, 255, 32, 0, 0, 0, 255, 255, 255, 255,
];
const ZERO_CAPS: &[u8] = &[0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn metadata(path: &Path) -> Check<Metadata> {
    fs::symlink_metadata(path).map_err(|_| "fixture_metadata")
}

fn check_attr(path: &Path, name: &str, expected: &[u8]) -> Check<()> {
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| "fixture_metadata")?;
    let name = CString::new(name).map_err(|_| "fixture_metadata")?;
    let mut buffer = [0u8; 256];
    // SAFETY: path and name are NUL terminated; buffer is writable for its entire length.
    let length = unsafe {
        libc::lgetxattr(
            path.as_ptr(),
            name.as_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
        )
    };
    if usize::try_from(length).ok() != Some(expected.len()) || buffer[..expected.len()] != *expected
    {
        return Err("fixture_metadata");
    }
    Ok(())
}

pub fn verify(root: &Path) -> Check<()> {
    let usr = root.join("usr");
    let directory = usr.join("frico-fixture");
    let st = metadata(&usr)?;
    if !st.is_dir()
        || (st.mode() & 0o7777, st.uid(), st.gid()) != (0o751, 0, 0)
        || !metadata(&directory)?.is_dir()
    {
        return Err("fixture_metadata");
    }
    let data = directory.join("data");
    let st = metadata(&data)?;
    let hard = metadata(&directory.join("hard"))?;
    let link = directory.join("link");
    let link_st = metadata(&link)?;
    if !st.is_file()
        || (st.mode() & 0o7777, st.uid(), st.gid(), st.nlink()) != (0o640, 0, 0, 2)
        || !hard.is_file()
        || (st.dev(), st.ino()) != (hard.dev(), hard.ino())
        || !link_st.is_symlink()
        || link_st.mode() & 0o7777 != 0o777
        || fs::read_link(link).map_err(|_| "fixture_metadata")? != Path::new("data")
    {
        return Err("fixture_metadata");
    }
    let contents = bounded_read(data.to_str().ok_or("fixture_metadata")?, DATA.len() as u64)
        .map_err(|_| "fixture_metadata")?;
    if contents != DATA {
        return Err("fixture_metadata");
    }
    for (path, name, value) in [
        (&usr, "system.posix_acl_access", ACCESS),
        (&usr, "system.posix_acl_default", DEFAULT),
        (&usr, "user.frico", b"frico-fixture:usr\0\x01"),
        (&data, "user.frico", b"frico-fixture:data\0\x02"),
        (&data, "security.capability", ZERO_CAPS),
    ] {
        check_attr(path, name, value)?;
    }
    Ok(())
}
