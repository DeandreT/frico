// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Fixed, fail-closed options file parser for the isolated boot-probe init.

use std::ffi::CString;
use std::fs::File;
use std::io::Read;
use std::mem::MaybeUninit;
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

pub const OPTIONS_FILENAME: &str = "frico-boot-probe-options-v1";
const MAGIC: &[u8; 8] = b"FRICOBP1";
const HEADER_LEN: usize = 10;
const MAX_PROFILE_LEN: usize = 64;
const MAX_OPTIONS_BYTES: usize = HEADER_LEN + MAX_PROFILE_LEN;
const FLAG_EXT4_ROOT: u8 = 1 << 0;
const FLAG_ENABLE_XR: u8 = 1 << 1;
const KNOWN_FLAGS: u8 = FLAG_EXT4_ROOT | FLAG_ENABLE_XR;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootProbeOptions {
    pub expect_ext4_root: bool,
    pub enable_xr: bool,
    pub mock_profile: Option<String>,
}

impl BootProbeOptions {
    pub fn read_from(root: &Path) -> Result<Self, &'static str> {
        let path = root.join(OPTIONS_FILENAME);
        let bytes = read_regular_nofollow(&path, MAX_OPTIONS_BYTES)?;
        Self::parse(&bytes)
    }

    pub fn parse(raw: &[u8]) -> Result<Self, &'static str> {
        if raw.len() < HEADER_LEN || &raw[..8] != MAGIC {
            return Err("malformed_options");
        }
        let flags = raw[8];
        if flags & !KNOWN_FLAGS != 0 {
            return Err("malformed_options");
        }
        let expect_ext4_root = (flags & FLAG_EXT4_ROOT) != 0;
        let enable_xr = (flags & FLAG_ENABLE_XR) != 0;
        let profile_len = usize::from(raw[9]);
        if raw.len() != HEADER_LEN + profile_len {
            return Err("malformed_options");
        }
        let mock_profile = if enable_xr {
            if profile_len == 0 || profile_len > MAX_PROFILE_LEN {
                return Err("malformed_options");
            }
            let slice = &raw[HEADER_LEN..];
            if !slice.iter().all(|b| is_valid_profile_byte(*b)) {
                return Err("malformed_options");
            }
            let profile = std::str::from_utf8(slice).map_err(|_| "malformed_options")?;
            if profile == "." || profile == ".." || profile.contains("..") {
                return Err("malformed_options");
            }
            Some(profile.to_owned())
        } else {
            if profile_len != 0 {
                return Err("malformed_options");
            }
            None
        };
        Ok(Self {
            expect_ext4_root,
            enable_xr,
            mock_profile,
        })
    }
}

fn is_valid_profile_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

fn read_regular_nofollow(path: &Path, limit: usize) -> Result<Vec<u8>, &'static str> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| "invalid_options_file")?;
    // SAFETY: c_path is NUL-terminated; O_NOFOLLOW|O_NONBLOCK prevents symlink follow or FIFO block.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let code = std::io::Error::last_os_error().raw_os_error();
        return Err(match code {
            Some(libc::ENOENT) => "missing_options",
            Some(libc::ELOOP) => "symlink_options",
            _ => "invalid_options_file",
        });
    }
    // SAFETY: fd is a freshly opened owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fd is valid while file is alive and st is writable.
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        return Err("invalid_options_file");
    }
    // SAFETY: fstat succeeded.
    let st = unsafe { st.assume_init() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err("invalid_options_file");
    }
    if st.st_size < 0 || (st.st_size as usize) > limit {
        return Err("options_oversized");
    }
    let mut buf = Vec::with_capacity((st.st_size as usize).min(limit) + 1);
    if file.take((limit + 1) as u64).read_to_end(&mut buf).is_err() {
        return Err("invalid_options_file");
    }
    if buf.len() > limit {
        return Err("options_oversized");
    }
    Ok(buf)
}
