// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Fixed, fail-closed options file parser for the joint Steam Frame ext4 guest probe.

use std::ffi::CString;
use std::fs::File;
use std::io::Read;
use std::mem::MaybeUninit;
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

pub const OPTIONS_REL_PATH: &str = "usr/libexec/frico/frico-vm-joint-probe-options-v1";
const MAGIC: &[u8; 8] = b"FRICOJP1";
const HEADER_LEN: usize = 10;
const MAX_PROFILE_LEN: usize = 64;
const MAX_OPTIONS_BYTES: usize = HEADER_LEN + MAX_PROFILE_LEN;
const FLAG_ENABLE_XR: u8 = 1 << 0;
const FLAG_ENABLE_DRIVER_SMOKE: u8 = 1 << 1;
const KNOWN_FLAGS: u8 = FLAG_ENABLE_XR | FLAG_ENABLE_DRIVER_SMOKE;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JointProbeOptions {
    pub enable_xr: bool,
    pub enable_driver_smoke: bool,
    pub mock_profile: Option<String>,
}

impl JointProbeOptions {
    pub fn read_from(root: &Path) -> Result<Self, &'static str> {
        let path = root.join(OPTIONS_REL_PATH);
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
        let enable_xr = (flags & FLAG_ENABLE_XR) != 0;
        let enable_driver_smoke = (flags & FLAG_ENABLE_DRIVER_SMOKE) != 0;
        if enable_driver_smoke && !enable_xr {
            return Err("malformed_options");
        }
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
            enable_xr,
            enable_driver_smoke,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_root(label: &str) -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("frico-jp-opt-{label}-{}-{id}", std::process::id()));
        fs::create_dir_all(dir.join("usr/libexec/frico")).expect("create root");
        dir
    }

    #[test]
    fn parses_all_valid_option_combinations() {
        assert_eq!(
            JointProbeOptions::parse(b"FRICOJP1\x00\x00").unwrap(),
            JointProbeOptions {
                enable_xr: false,
                enable_driver_smoke: false,
                mock_profile: None,
            }
        );
        assert_eq!(
            JointProbeOptions::parse(b"FRICOJP1\x01\x0fsteam_frame_ref").unwrap(),
            JointProbeOptions {
                enable_xr: true,
                enable_driver_smoke: false,
                mock_profile: Some("steam_frame_ref".to_owned()),
            }
        );
        assert_eq!(
            JointProbeOptions::parse(b"FRICOJP1\x03\x0fsteam_frame_ref").unwrap(),
            JointProbeOptions {
                enable_xr: true,
                enable_driver_smoke: true,
                mock_profile: Some("steam_frame_ref".to_owned()),
            }
        );
    }

    #[test]
    fn rejects_malformed_flags_lengths_and_profiles() {
        for bad in [
            b"".as_slice(),
            b"FRICOBP1\x00\x00".as_slice(),
            b"FRICOJP1\x02\x00".as_slice(),     // driver without XR
            b"FRICOJP1\x04\x00".as_slice(),     // unknown flag bit
            b"FRICOJP1\x00\x01a".as_slice(),    // profile without XR
            b"FRICOJP1\x01\x00".as_slice(),     // XR without profile
            b"FRICOJP1\x01\x02a".as_slice(),    // length mismatch
            b"FRICOJP1\x01\x02..".as_slice(),   // dotdot
            b"FRICOJP1\x01\x03a/b".as_slice(),  // slash
            b"FRICOJP1\x01\x04a..b".as_slice(), // embedded dotdot
        ] {
            assert_eq!(
                JointProbeOptions::parse(bad),
                Err("malformed_options"),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn refuses_missing_symlink_and_oversized_options_files() {
        let dir = temp_root("fs");
        assert_eq!(JointProbeOptions::read_from(&dir), Err("missing_options"));

        let target = dir.join("real");
        fs::write(&target, b"FRICOJP1\x00\x00").expect("write target");
        let opt_path = dir.join(OPTIONS_REL_PATH);
        symlink(&target, &opt_path).expect("create symlink");
        assert_eq!(JointProbeOptions::read_from(&dir), Err("symlink_options"));

        fs::remove_file(&opt_path).expect("remove symlink");
        fs::write(&opt_path, vec![b'A'; MAX_OPTIONS_BYTES + 1]).expect("write oversized");
        assert_eq!(JointProbeOptions::read_from(&dir), Err("options_oversized"));

        let _ = fs::remove_dir_all(&dir);
    }
}
