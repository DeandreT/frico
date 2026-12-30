// SPDX-License-Identifier: MIT
use serde_core::de::{MapAccess, Visitor};
use std::{
    collections::BTreeMap,
    ffi::CString,
    fmt,
    fs::File,
    os::fd::{AsRawFd, FromRawFd},
    os::unix::fs::MetadataExt,
};

// Reject repeated JSON keys and journalctl's arrays (binary or repeated fields)
// without constructing a potentially enormous Value for every byte.
pub(crate) struct Row;
impl<'de> Visitor<'de> for Row {
    type Value = BTreeMap<&'de str, Option<String>>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("flat journal record")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut fields = BTreeMap::new();
        while let Some((key, value)) = map.next_entry()? {
            if fields.len() >= 24 || fields.insert(key, value).is_some() {
                return Err(serde_core::de::Error::custom("invalid journal fields"));
            }
        }
        Ok(fields)
    }
}

pub(crate) fn open_log(
    home: &File,
    name: &str,
    uid: u32,
) -> std::io::Result<(File, std::fs::Metadata)> {
    let relative = CString::new(format!("steamos/.local/share/Steam/logs/{name}"))?;
    // SAFETY: open_how consists of integer fields. Leave mode and any padding zero.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags =
        (libc::O_RDONLY | libc::O_NOCTTY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW)
            as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    // SAFETY: the directory and NUL-terminated name remain live for openat2.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            home.as_raw_fd(),
            relative.as_ptr(),
            &how,
            size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: openat2 returned a new owned descriptor.
    let file = unsafe { File::from_raw_fd(fd as i32) };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != uid || meta.nlink() != 1 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok((file, meta))
}
