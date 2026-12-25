// SPDX-License-Identifier: MIT
//! Confined system-only lower prerequisite checks for `btrfs-board` mode.
//!
//! Every read stays under fixed system directories (`usr/` or `etc/`) using
//! `openat`/`fstatat` with `O_NOFOLLOW`/`AT_SYMLINK_NOFOLLOW` so symlinks in
//! `/work/system` can never escape or pull private home data.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::Check;
use crate::board_index::{AudioUnit, BoardIndex};
use crate::board_toml::toml_matches_pico_phoenix;

const MAX_CONFIG_BYTES: usize = 256 * 1024;
const MAX_ELF_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DIR_ENTRIES: usize = 65_536;

const PIPEWIRE_SO_NAME: &str = "libpipewire-0.3.so.0.1608.0";
const PIPEWIRE_SO_PREFIX: &str = "libpipewire-0.3.so.0.";
const PIPEWIRE_SONAME: &str = "libpipewire-0.3.so.0";
const PIPEWIRE_SO_REL: &str = "usr/lib/libpipewire-0.3.so.0.1608.0";
const STOCK_SPA_ALSA_REL: &str = "usr/lib/spa-0.2/alsa/libspa-alsa.so";
const STOCK_SPA_SUPPORT_REL: &str = "usr/lib/spa-0.2/support/libspa-support.so";
const OPTIN_SPA_ALSA_REL: &str = "usr/lib/overpressure-spa-0.2/alsa/libspa-alsa.so";
const OPTIN_SPA_DIR_VALUE: &str = "/usr/lib/overpressure-spa-0.2:/usr/lib/spa-0.2";
const STANDALONE_UNIT_REL: &str = "usr/lib/systemd/user/frico-pico4-monado.service";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenOutcome<T> {
    Present(T),
    Missing,
}

fn c_name(value: &str) -> Result<CString, ()> {
    if value.is_empty() || value == "." || value == ".." || value.contains('/') {
        return Err(());
    }
    CString::new(value.as_bytes()).map_err(|_| ())
}

fn open_root_dir(root: &Path) -> Result<OwnedFd, ()> {
    let c_root = CString::new(root.as_os_str().as_bytes()).map_err(|_| ())?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    // SAFETY: `c_root` is NUL-terminated.
    let fd = unsafe { libc::open(c_root.as_ptr(), flags) };
    if fd < 0 {
        return Err(());
    }
    // SAFETY: `fd` is a newly opened descriptor owned exclusively here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn open_dir_at(parent: RawFd, name: &CStr) -> Result<OpenOutcome<OwnedFd>, ()> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `parent` is a live directory fd and `name` is NUL-terminated.
    let fd = unsafe { libc::openat(parent, name.as_ptr(), flags) };
    if fd < 0 {
        return match io::Error::last_os_error().raw_os_error() {
            Some(libc::ENOENT) => Ok(OpenOutcome::Missing),
            _ => Err(()),
        };
    }
    // SAFETY: `fd` is newly opened and owned here.
    Ok(OpenOutcome::Present(unsafe { OwnedFd::from_raw_fd(fd) }))
}

fn open_dir_confined(root: &Path, rel: &str) -> Result<OpenOutcome<OwnedFd>, ()> {
    let mut cur = open_root_dir(root)?;
    for segment in rel.split('/') {
        let seg = c_name(segment)?;
        match open_dir_at(cur.as_raw_fd(), &seg)? {
            OpenOutcome::Present(next) => cur = next,
            OpenOutcome::Missing => return Ok(OpenOutcome::Missing),
        }
    }
    Ok(OpenOutcome::Present(cur))
}

fn stat_at_nofollow(parent: RawFd, name: &CStr) -> Result<OpenOutcome<libc::stat>, ()> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `parent` is live, `name` is NUL-terminated, and `st` is writable.
    let rc = unsafe { libc::fstatat(parent, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc != 0 {
        return match io::Error::last_os_error().raw_os_error() {
            Some(libc::ENOENT) => Ok(OpenOutcome::Missing),
            _ => Err(()),
        };
    }
    Ok(OpenOutcome::Present(st))
}

fn readlink_at_confined(parent: RawFd, name: &CStr) -> Result<Vec<u8>, ()> {
    let mut buf = vec![0u8; 4096];
    // SAFETY: `parent` is live, `name` is NUL-terminated, and `buf` is writable.
    let len =
        unsafe { libc::readlinkat(parent, name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if len <= 0 || len as usize >= buf.len() {
        return Err(());
    }
    buf.truncate(len as usize);
    Ok(buf)
}

fn split_rel(rel: &str) -> Result<(Option<&str>, &str), ()> {
    if rel.is_empty() || rel.starts_with('/') || rel.ends_with('/') {
        return Err(());
    }
    Ok(match rel.rsplit_once('/') {
        Some((parent, leaf)) => (Some(parent), leaf),
        None => (None, rel),
    })
}

fn stat_rel_confined(
    root: &Path,
    rel: &str,
) -> Result<OpenOutcome<(OwnedFd, CString, libc::stat)>, ()> {
    let (parent_rel, leaf) = split_rel(rel)?;
    let parent_fd = match parent_rel {
        Some(path) => match open_dir_confined(root, path)? {
            OpenOutcome::Present(fd) => fd,
            OpenOutcome::Missing => return Ok(OpenOutcome::Missing),
        },
        None => open_root_dir(root)?,
    };
    let leaf_c = c_name(leaf)?;
    match stat_at_nofollow(parent_fd.as_raw_fd(), &leaf_c)? {
        OpenOutcome::Present(st) => Ok(OpenOutcome::Present((parent_fd, leaf_c, st))),
        OpenOutcome::Missing => Ok(OpenOutcome::Missing),
    }
}

fn open_regular_at(
    parent: RawFd,
    name: &CStr,
    max_bytes: u64,
) -> Result<OpenOutcome<(File, u64)>, ()> {
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `parent` is live and `name` is NUL-terminated.
    let fd = unsafe { libc::openat(parent, name.as_ptr(), flags) };
    if fd < 0 {
        return match io::Error::last_os_error().raw_os_error() {
            Some(libc::ENOENT) => Ok(OpenOutcome::Missing),
            _ => Err(()),
        };
    }
    // SAFETY: `fd` is newly opened and owned by `file`.
    let file = unsafe { File::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `file` is live and `st` is writable.
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return Err(());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_size < 0 {
        return Err(());
    }
    let size = st.st_size as u64;
    if size > max_bytes {
        return Err(());
    }
    Ok(OpenOutcome::Present((file, size)))
}

fn read_regular_confined(
    root: &Path,
    rel: &str,
    max_bytes: usize,
) -> Result<OpenOutcome<Vec<u8>>, ()> {
    let (parent_rel, leaf) = split_rel(rel)?;
    let parent_fd = match parent_rel {
        Some(path) => match open_dir_confined(root, path)? {
            OpenOutcome::Present(fd) => fd,
            OpenOutcome::Missing => return Ok(OpenOutcome::Missing),
        },
        None => open_root_dir(root)?,
    };
    let leaf_c = c_name(leaf)?;
    let (file, _) = match open_regular_at(parent_fd.as_raw_fd(), &leaf_c, max_bytes as u64)? {
        OpenOutcome::Present(pair) => pair,
        OpenOutcome::Missing => return Ok(OpenOutcome::Missing),
    };
    let mut data = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| ())?;
    if data.len() > max_bytes {
        return Err(());
    }
    Ok(OpenOutcome::Present(data))
}

fn read_dir_names(dir_fd: RawFd) -> Result<Vec<CString>, ()> {
    // Duplicate fd so `fdopendir`/`closedir` never closes the caller's `OwnedFd`.
    // SAFETY: `dir_fd` is a valid open directory descriptor.
    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(());
    }
    // SAFETY: `dup_fd` is owned and consumed by `fdopendir`.
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        // SAFETY: `fdopendir` failed, so `dup_fd` remains open and must be closed.
        unsafe { libc::close(dup_fd) };
        return Err(());
    }
    let mut names = Vec::new();
    let result = (|| {
        loop {
            // SAFETY: errno is thread-local; clear before `readdir` to distinguish EOF vs error.
            unsafe { *libc::__errno_location() = 0 };
            // SAFETY: `dirp` is a live `DIR*`.
            let entry = unsafe { libc::readdir(dirp) };
            if entry.is_null() {
                // SAFETY: reading thread-local errno immediately after `readdir`.
                let err = unsafe { *libc::__errno_location() };
                if err != 0 {
                    return Err(());
                }
                break;
            }
            // SAFETY: `d_name` is a NUL-terminated C string inside `entry`.
            let cname = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let bytes = cname.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            if names.len() >= MAX_DIR_ENTRIES {
                return Err(());
            }
            names.push(cname.to_owned());
        }
        Ok(())
    })();
    // SAFETY: `dirp` is non-null and closed exactly once.
    unsafe { libc::closedir(dirp) };
    result?;
    Ok(names)
}

pub(crate) fn is_aarch64_elf64(header: &[u8]) -> bool {
    if header.len() < 64 {
        return false;
    }
    let kind = u16::from_le_bytes([header[16], header[17]]);
    let machine = u16::from_le_bytes([header[18], header[19]]);
    &header[0..4] == b"\x7fELF"
        && header[4] == 2
        && header[5] == 1
        && header[6] == 1
        && (kind == 2 || kind == 3)
        && machine == 183
}

fn require_aarch64_elf64_file(root: &Path, rel: &str, code: &'static str) -> Check<()> {
    let (parent_rel, leaf) = split_rel(rel).map_err(|_| code)?;
    let parent_fd = match parent_rel {
        Some(path) => match open_dir_confined(root, path).map_err(|_| code)? {
            OpenOutcome::Present(fd) => fd,
            OpenOutcome::Missing => return Err(code),
        },
        None => open_root_dir(root).map_err(|_| code)?,
    };
    let leaf_c = c_name(leaf).map_err(|_| code)?;
    let (mut file, size) =
        match open_regular_at(parent_fd.as_raw_fd(), &leaf_c, MAX_ELF_BYTES).map_err(|_| code)? {
            OpenOutcome::Present(pair) => pair,
            OpenOutcome::Missing => return Err(code),
        };
    if size < 64 {
        return Err(code);
    }
    let mut header = [0u8; 64];
    file.read_exact(&mut header).map_err(|_| code)?;
    if !is_aarch64_elf64(&header) {
        return Err(code);
    }
    Ok(())
}

/// Confirm the first non-comment `api.alsa.*` SPA-lib mapping points to `alsa/libspa-alsa`.
pub(crate) fn conf_maps_alsa_to_stock(text: &str) -> bool {
    for raw_line in text.lines() {
        let line = strip_unquoted_hash_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        let Some(pos) = line.find("api.alsa.*") else {
            continue;
        };
        if pos > 0 {
            let prev = line.as_bytes()[pos - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'.' || prev == b'-' {
                continue;
            }
        }
        let mut rest = &line[pos + "api.alsa.*".len()..];
        if pos > 0 && line.as_bytes()[pos - 1] == b'"' {
            let Some(after_quote) = rest.strip_prefix('"') else {
                continue;
            };
            rest = after_quote;
        }
        let rest = rest.trim_start();
        let Some(after_eq) = rest.strip_prefix('=') else {
            continue;
        };
        let val = after_eq.trim_start();
        let mapped = if let Some(quoted) = val.strip_prefix('"') {
            quoted
                .strip_prefix("alsa/libspa-alsa\"")
                .is_some_and(valid_conf_delim)
        } else {
            val.strip_prefix("alsa/libspa-alsa")
                .is_some_and(valid_conf_delim)
        };
        return mapped;
    }
    false
}

fn valid_conf_delim(rest: &str) -> bool {
    match rest.as_bytes().first() {
        None => true,
        Some(b) => b.is_ascii_whitespace() || matches!(b, b',' | b'}' | b';'),
    }
}

fn strip_unquoted_hash_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'#' {
            return &line[..idx];
        }
    }
    line
}

pub(crate) fn validate_audio_dropin(text: &str) -> Check<()> {
    let mut section: Option<&str> = None;
    let mut found = 0usize;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let name = inner.trim();
            if name != "Service" {
                return Err("board_audio_prereq");
            }
            section = Some(name);
            continue;
        }
        if section != Some("Service") {
            return Err("board_audio_prereq");
        }
        let Some(rhs) = line.strip_prefix("Environment=") else {
            return Err("board_audio_prereq");
        };
        let mut env_spec = rhs.trim();
        if env_spec.len() >= 2
            && ((env_spec.starts_with('"') && env_spec.ends_with('"'))
                || (env_spec.starts_with('\'') && env_spec.ends_with('\'')))
        {
            env_spec = &env_spec[1..env_spec.len() - 1];
        }
        let Some(val) = env_spec.strip_prefix("SPA_PLUGIN_DIR=") else {
            return Err("board_audio_prereq");
        };
        if val != OPTIN_SPA_DIR_VALUE {
            return Err("board_audio_prereq");
        }
        found += 1;
    }
    if found != 1 {
        return Err("board_audio_prereq");
    }
    Ok(())
}

fn check_audio(lower: &Path, board_overlay: &Path, index: &BoardIndex<'_>) -> Check<()> {
    // 1. Validate board layer's staged patched SPA-ALSA plugin and drop-in contents.
    require_aarch64_elf64_file(board_overlay, OPTIN_SPA_ALSA_REL, "board_audio_prereq")?;
    for unit in index.audio_units() {
        let dropin_rel = unit.dropin_relpath();
        let bytes = match read_regular_confined(board_overlay, dropin_rel, 16 * 1024)
            .map_err(|_| "board_audio_prereq")?
        {
            OpenOutcome::Present(data) => data,
            OpenOutcome::Missing => return Err("board_audio_prereq"),
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| "board_audio_prereq")?;
        validate_audio_dropin(text)?;
    }

    // 2. Require exact AArch64 ELF64 PipeWire 1:1.6.8 + stock SPA plugins on `/work/system`.
    require_aarch64_elf64_file(lower, PIPEWIRE_SO_REL, "board_audio_prereq")?;
    require_aarch64_elf64_file(lower, STOCK_SPA_ALSA_REL, "board_audio_prereq")?;
    require_aarch64_elf64_file(lower, STOCK_SPA_SUPPORT_REL, "board_audio_prereq")?;

    // 3. Reject any competing `usr/lib/libpipewire-0.3.so.0.*` and verify SONAME symlink if present.
    let usr_lib = match open_dir_confined(lower, "usr/lib").map_err(|_| "board_audio_prereq")? {
        OpenOutcome::Present(fd) => fd,
        OpenOutcome::Missing => return Err("board_audio_prereq"),
    };
    for name in read_dir_names(usr_lib.as_raw_fd()).map_err(|_| "board_audio_prereq")? {
        let Ok(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with(PIPEWIRE_SO_PREFIX) && name_str != PIPEWIRE_SO_NAME {
            return Err("board_audio_prereq");
        }
        if name_str == PIPEWIRE_SONAME {
            let st = match stat_at_nofollow(usr_lib.as_raw_fd(), &name)
                .map_err(|_| "board_audio_prereq")?
            {
                OpenOutcome::Present(st) => st,
                OpenOutcome::Missing => return Err("board_audio_prereq"),
            };
            if (st.st_mode & libc::S_IFMT) != libc::S_IFLNK {
                return Err("board_audio_prereq");
            }
            let target = readlink_at_confined(usr_lib.as_raw_fd(), &name)
                .map_err(|_| "board_audio_prereq")?;
            if target.as_slice() != PIPEWIRE_SO_NAME.as_bytes() {
                return Err("board_audio_prereq");
            }
        }
    }

    // 4. Confirm stock `pipewire.conf` and `wireplumber.conf` map `api.alsa.*` to `alsa/libspa-alsa`.
    for conf_rel in [
        "usr/share/pipewire/pipewire.conf",
        "usr/share/wireplumber/wireplumber.conf",
    ] {
        let bytes = match read_regular_confined(lower, conf_rel, MAX_CONFIG_BYTES)
            .map_err(|_| "board_audio_prereq")?
        {
            OpenOutcome::Present(data) => data,
            OpenOutcome::Missing => return Err("board_audio_prereq"),
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| "board_audio_prereq")?;
        if !conf_maps_alsa_to_stock(text) {
            return Err("board_audio_prereq");
        }
    }

    // 5. Confirm every unit in `audio_units` exists as a regular file under `usr/lib/systemd/user/`
    //    and is neither masked nor overridden under `etc/systemd/user/`.
    for unit in index.audio_units() {
        let unit_rel = unit.base_unit_relpath();
        match read_regular_confined(lower, unit_rel, MAX_CONFIG_BYTES)
            .map_err(|_| "board_audio_prereq")?
        {
            OpenOutcome::Present(data) if !data.is_empty() => {}
            _ => return Err("board_audio_prereq"),
        }
        let etc_unit_rel = unit.etc_override_relpath();
        match stat_rel_confined(lower, etc_unit_rel).map_err(|_| "board_audio_prereq")? {
            OpenOutcome::Missing => {}
            OpenOutcome::Present(_) => return Err("board_audio_prereq"),
        }
    }

    // 6. Confirm pristine lower: no opt-in dir, no ALPM hook, and no `SPA_PLUGIN_DIR` drop-ins.
    for forbidden in [
        "usr/lib/overpressure-spa-0.2",
        "usr/share/libalpm/hooks/overpressure-spa-alsa.hook",
    ] {
        match stat_rel_confined(lower, forbidden).map_err(|_| "board_audio_prereq")? {
            OpenOutcome::Missing => {}
            OpenOutcome::Present(_) => return Err("board_audio_prereq"),
        }
    }
    for scan_dir in [
        "etc/systemd/user/pipewire.service.d",
        "etc/systemd/user/wireplumber.service.d",
        "etc/systemd/user/wireplumber@.service.d",
        "usr/lib/systemd/user/pipewire.service.d",
        "usr/lib/systemd/user/wireplumber.service.d",
        "usr/lib/systemd/user/wireplumber@.service.d",
        "etc/environment.d",
    ] {
        let dir_fd = match open_dir_confined(lower, scan_dir).map_err(|_| "board_audio_prereq")? {
            OpenOutcome::Present(fd) => fd,
            OpenOutcome::Missing => continue,
        };
        for name in read_dir_names(dir_fd.as_raw_fd()).map_err(|_| "board_audio_prereq")? {
            if !name.as_bytes().ends_with(b".conf") {
                continue;
            }
            let (file, _) =
                match open_regular_at(dir_fd.as_raw_fd(), &name, MAX_CONFIG_BYTES as u64)
                    .map_err(|_| "board_audio_prereq")?
                {
                    OpenOutcome::Present(pair) => pair,
                    OpenOutcome::Missing => continue,
                };
            let mut data = Vec::new();
            file.take(MAX_CONFIG_BYTES as u64 + 1)
                .read_to_end(&mut data)
                .map_err(|_| "board_audio_prereq")?;
            if data.len() > MAX_CONFIG_BYTES {
                return Err("board_audio_prereq");
            }
            if data
                .windows(b"SPA_PLUGIN_DIR".len())
                .any(|w| w == b"SPA_PLUGIN_DIR")
            {
                return Err("board_audio_prereq");
            }
        }
    }

    Ok(())
}

fn check_manager(lower: &Path) -> Check<()> {
    let dir_fd = match open_dir_confined(lower, "usr/share/steamos-manager/devices")
        .map_err(|_| "board_manager_shadow")?
    {
        OpenOutcome::Present(fd) => fd,
        OpenOutcome::Missing => return Ok(()),
    };
    for name in read_dir_names(dir_fd.as_raw_fd()).map_err(|_| "board_manager_shadow")? {
        if !name.as_bytes().ends_with(b".toml") {
            continue;
        }
        let (file, _) = match open_regular_at(dir_fd.as_raw_fd(), &name, MAX_CONFIG_BYTES as u64)
            .map_err(|_| "board_manager_shadow")?
        {
            OpenOutcome::Present(pair) => pair,
            OpenOutcome::Missing => continue,
        };
        let mut data = Vec::new();
        file.take(MAX_CONFIG_BYTES as u64 + 1)
            .read_to_end(&mut data)
            .map_err(|_| "board_manager_shadow")?;
        if data.len() > MAX_CONFIG_BYTES {
            return Err("board_manager_shadow");
        }
        let text = std::str::from_utf8(&data).map_err(|_| "board_manager_shadow")?;
        if toml_matches_pico_phoenix(text).map_err(|_| "board_manager_shadow")? {
            return Err("board_manager_shadow");
        }
    }
    Ok(())
}

pub(crate) fn standalone_unit_forbids_install(text: &str) -> Check<()> {
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if inner.trim().eq_ignore_ascii_case("install") {
                return Err("board_standalone_policy");
            }
            continue;
        }
        if let Some((key, _)) = line.split_once('=') {
            let key = key.trim();
            if key.eq_ignore_ascii_case("wantedby")
                || key.eq_ignore_ascii_case("requiredby")
                || key.eq_ignore_ascii_case("also")
                || key.eq_ignore_ascii_case("alias")
                || key.eq_ignore_ascii_case("defaultinstance")
            {
                return Err("board_standalone_policy");
            }
        }
    }
    Ok(())
}

fn check_standalone(lower: &Path, board_overlay: &Path) -> Check<()> {
    // 1. Refuse `[Install]` or activation directives in board layer's unit.
    let unit_bytes =
        match read_regular_confined(board_overlay, STANDALONE_UNIT_REL, MAX_CONFIG_BYTES)
            .map_err(|_| "board_standalone_policy")?
        {
            OpenOutcome::Present(data) => data,
            OpenOutcome::Missing => return Err("board_standalone_policy"),
        };
    let unit_text = std::str::from_utf8(&unit_bytes).map_err(|_| "board_standalone_policy")?;
    standalone_unit_forbids_install(unit_text)?;

    // 2. Refuse any pre-enabled `.wants`/`.requires` link to `frico-pico4-monado.service` on lower.
    let monado_name = CString::new("frico-pico4-monado.service").unwrap();
    for base_dir in [
        "etc/systemd/user",
        "usr/lib/systemd/user",
        "etc/systemd/system",
        "usr/lib/systemd/system",
    ] {
        let dir_fd =
            match open_dir_confined(lower, base_dir).map_err(|_| "board_standalone_policy")? {
                OpenOutcome::Present(fd) => fd,
                OpenOutcome::Missing => continue,
            };
        for name in read_dir_names(dir_fd.as_raw_fd()).map_err(|_| "board_standalone_policy")? {
            let bytes = name.as_bytes();
            if !(bytes.ends_with(b".wants") || bytes.ends_with(b".requires")) {
                continue;
            }
            let sub_fd = match open_dir_at(dir_fd.as_raw_fd(), &name)
                .map_err(|_| "board_standalone_policy")?
            {
                OpenOutcome::Present(fd) => fd,
                OpenOutcome::Missing => continue,
            };
            match stat_at_nofollow(sub_fd.as_raw_fd(), &monado_name)
                .map_err(|_| "board_standalone_policy")?
            {
                OpenOutcome::Missing => {}
                OpenOutcome::Present(_) => return Err("board_standalone_policy"),
            }
        }
    }

    // Refuse mask or override of `frico-pico4-monado.service` under `etc/systemd/user/`.
    match stat_rel_confined(lower, "etc/systemd/user/frico-pico4-monado.service")
        .map_err(|_| "board_standalone_policy")?
    {
        OpenOutcome::Missing => {}
        OpenOutcome::Present(_) => return Err("board_standalone_policy"),
    }

    // 3. Refuse `50-pico4-power-key.conf` on lower unless `pico4-powerkey.service` exists and is unmasked.
    let mut powerkey_conf_present = false;
    for conf_rel in [
        "usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf",
        "etc/systemd/logind.conf.d/50-pico4-power-key.conf",
    ] {
        match stat_rel_confined(lower, conf_rel).map_err(|_| "board_standalone_policy")? {
            OpenOutcome::Present(_) => powerkey_conf_present = true,
            OpenOutcome::Missing => {}
        }
    }
    if powerkey_conf_present {
        // An `/etc/systemd/system/pico4-powerkey.service` mask (`/dev/null` or 0-byte file)
        // disables any `/usr/lib` unit, so inspect `/etc` first.
        let etc_unit = match stat_rel_confined(lower, "etc/systemd/system/pico4-powerkey.service")
            .map_err(|_| "board_standalone_policy")?
        {
            OpenOutcome::Present((_, _, st)) => {
                if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_size <= 0 {
                    return Err("board_standalone_policy");
                }
                true
            }
            OpenOutcome::Missing => false,
        };
        if !etc_unit {
            let usr_unit =
                match stat_rel_confined(lower, "usr/lib/systemd/system/pico4-powerkey.service")
                    .map_err(|_| "board_standalone_policy")?
                {
                    OpenOutcome::Present((_, _, st)) => {
                        (st.st_mode & libc::S_IFMT) == libc::S_IFREG && st.st_size > 0
                    }
                    OpenOutcome::Missing => false,
                };
            if !usr_unit {
                return Err("board_standalone_policy");
            }
        }
    }

    Ok(())
}

pub(crate) fn check_lower_prerequisites(
    lower: &Path,
    board_overlay: &Path,
    index: &BoardIndex<'_>,
) -> Check<()> {
    let features = index.features();
    if features.audio {
        check_audio(lower, board_overlay, index)?;
    }
    if features.manager {
        check_manager(lower)?;
    }
    if features.standalone {
        check_standalone(lower, board_overlay)?;
    }
    Ok(())
}

impl AudioUnit {
    pub(crate) fn base_unit_relpath(self) -> &'static str {
        match self {
            Self::Pipewire => "usr/lib/systemd/user/pipewire.service",
            Self::Wireplumber => "usr/lib/systemd/user/wireplumber.service",
            Self::WireplumberTemplate => "usr/lib/systemd/user/wireplumber@.service",
        }
    }

    pub(crate) fn etc_override_relpath(self) -> &'static str {
        match self {
            Self::Pipewire => "etc/systemd/user/pipewire.service",
            Self::Wireplumber => "etc/systemd/user/wireplumber.service",
            Self::WireplumberTemplate => "etc/systemd/user/wireplumber@.service",
        }
    }

    pub(crate) fn dropin_relpath(self) -> &'static str {
        match self {
            Self::Pipewire => {
                "etc/systemd/user/pipewire.service.d/52-pico4-overpressure-spa-alsa.conf"
            }
            Self::Wireplumber => {
                "etc/systemd/user/wireplumber.service.d/52-pico4-overpressure-spa-alsa.conf"
            }
            Self::WireplumberTemplate => {
                "etc/systemd/user/wireplumber@.service.d/52-pico4-overpressure-spa-alsa.conf"
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "compose-init-prereqs-{label}-{}-{id}",
                std::process::id()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn elf64_aarch64(machine: u16) -> [u8; 64] {
        let mut buf = [0u8; 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&machine.to_le_bytes());
        buf
    }

    fn write_file(root: &Path, rel: &str, data: &[u8]) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    fn populate_pristine_audio_lower(root: &Path) {
        let arm64 = elf64_aarch64(183);
        write_file(root, PIPEWIRE_SO_REL, &arm64);
        write_file(root, STOCK_SPA_ALSA_REL, &arm64);
        write_file(root, STOCK_SPA_SUPPORT_REL, &arm64);
        symlink(PIPEWIRE_SO_NAME, root.join("usr/lib/libpipewire-0.3.so.0")).unwrap();
        write_file(
            root,
            "usr/share/pipewire/pipewire.conf",
            b"context.spa-libs = {\n    api.alsa.* = alsa/libspa-alsa\n}\n",
        );
        write_file(
            root,
            "usr/share/wireplumber/wireplumber.conf",
            b"context.spa-libs = {\n    \"api.alsa.*\" = \"alsa/libspa-alsa\"\n}\n",
        );
        write_file(root, "usr/lib/systemd/user/pipewire.service", b"[Unit]\n");
        write_file(
            root,
            "usr/lib/systemd/user/wireplumber.service",
            b"[Unit]\n",
        );
    }

    fn populate_audio_board_overlay(root: &Path) {
        let arm64 = elf64_aarch64(183);
        write_file(root, OPTIN_SPA_ALSA_REL, &arm64);
        let dropin = format!("[Service]\nEnvironment=SPA_PLUGIN_DIR={OPTIN_SPA_DIR_VALUE}\n");
        write_file(
            root,
            AudioUnit::Pipewire.dropin_relpath(),
            dropin.as_bytes(),
        );
        write_file(
            root,
            AudioUnit::Wireplumber.dropin_relpath(),
            dropin.as_bytes(),
        );
    }

    fn dummy_audio_index() -> BoardIndex<'static> {
        let raw: &'static [u8] = Box::leak(
            format!(
                concat!(
                    "frico-board-layer-index-v1\n",
                    "features=audio\n",
                    "audio_units=pipewire.service,wireplumber.service\n",
                    "dir\t0755\t0:0\t0\t-\tetc\n",
                    "dir\t0755\t0:0\t0\t-\tetc/systemd\n",
                    "dir\t0755\t0:0\t0\t-\tetc/systemd/user\n",
                    "dir\t0755\t0:0\t0\t-\tetc/systemd/user/pipewire.service.d\n",
                    "dir\t0755\t0:0\t0\t-\tetc/systemd/user/wireplumber.service.d\n",
                    "dir\t0755\t0:0\t0\t-\tusr\n",
                    "dir\t0755\t0:0\t0\t-\tusr/lib\n",
                    "dir\t0755\t0:0\t0\t-\tusr/lib/overpressure-spa-0.2\n",
                    "dir\t0755\t0:0\t0\t-\tusr/lib/overpressure-spa-0.2/alsa\n",
                    "file\t0644\t0:0\t1\t{sha}\tetc/systemd/user/pipewire.service.d/52-pico4-overpressure-spa-alsa.conf\n",
                    "file\t0644\t0:0\t1\t{sha}\tetc/systemd/user/wireplumber.service.d/52-pico4-overpressure-spa-alsa.conf\n",
                    "file\t0755\t0:0\t64\t{sha}\tusr/lib/overpressure-spa-0.2/alsa/libspa-alsa.so\n",
                ),
                sha = "a".repeat(64)
            )
            .into_bytes()
            .into_boxed_slice(),
        );
        let expected = crate::sha256_hex(raw);
        BoardIndex::parse(raw, &expected).unwrap()
    }

    #[test]
    fn audio_prereqs_accept_pristine_and_reject_mismatches_masks_symlinks_and_overrides() {
        let index = dummy_audio_index();
        let board = TempDir::new("audio-board");
        populate_audio_board_overlay(board.path());

        let clean = TempDir::new("audio-clean");
        populate_pristine_audio_lower(clean.path());
        assert_eq!(check_audio(clean.path(), board.path(), &index), Ok(()));

        // Competing PipeWire version (e.g. 1.4.9) is rejected.
        let competing = TempDir::new("audio-competing");
        populate_pristine_audio_lower(competing.path());
        write_file(
            competing.path(),
            "usr/lib/libpipewire-0.3.so.0.1409.0",
            &elf64_aarch64(183),
        );
        assert_eq!(
            check_audio(competing.path(), board.path(), &index),
            Err("board_audio_prereq")
        );

        // Wrong architecture ELF (x86_64 = 62) is rejected.
        let wrong_arch = TempDir::new("audio-x86");
        populate_pristine_audio_lower(wrong_arch.path());
        write_file(wrong_arch.path(), STOCK_SPA_ALSA_REL, &elf64_aarch64(62));
        assert_eq!(
            check_audio(wrong_arch.path(), board.path(), &index),
            Err("board_audio_prereq")
        );

        // Redirected PipeWire config or comment-only mapping is rejected.
        let bad_conf = TempDir::new("audio-conf");
        populate_pristine_audio_lower(bad_conf.path());
        write_file(
            bad_conf.path(),
            "usr/share/pipewire/pipewire.conf",
            b"# api.alsa.* = alsa/libspa-alsa\napi.alsa.* = other/plugin\n",
        );
        assert_eq!(
            check_audio(bad_conf.path(), board.path(), &index),
            Err("board_audio_prereq")
        );

        // Masked user unit under etc/systemd/user/ is rejected.
        let masked = TempDir::new("audio-mask");
        populate_pristine_audio_lower(masked.path());
        fs::create_dir_all(masked.path().join("etc/systemd/user")).unwrap();
        symlink(
            "/dev/null",
            masked.path().join("etc/systemd/user/pipewire.service"),
        )
        .unwrap();
        assert_eq!(
            check_audio(masked.path(), board.path(), &index),
            Err("board_audio_prereq")
        );

        // Pre-existing SPA_PLUGIN_DIR in etc/environment.d or ALPM hook is rejected.
        let env_dirty = TempDir::new("audio-env");
        populate_pristine_audio_lower(env_dirty.path());
        write_file(
            env_dirty.path(),
            "etc/environment.d/90-audio.conf",
            b"SPA_PLUGIN_DIR=/custom\n",
        );
        assert_eq!(
            check_audio(env_dirty.path(), board.path(), &index),
            Err("board_audio_prereq")
        );

        let hook_dirty = TempDir::new("audio-hook");
        populate_pristine_audio_lower(hook_dirty.path());
        write_file(
            hook_dirty.path(),
            "usr/share/libalpm/hooks/overpressure-spa-alsa.hook",
            b"[Trigger]\n",
        );
        assert_eq!(
            check_audio(hook_dirty.path(), board.path(), &index),
            Err("board_audio_prereq")
        );

        // Symlinked usr/share directory escaping outside lower is rejected.
        let escaped = TempDir::new("audio-escape");
        populate_pristine_audio_lower(escaped.path());
        let outside = TempDir::new("audio-outside");
        write_file(
            outside.path(),
            "pipewire/pipewire.conf",
            b"api.alsa.* = alsa/libspa-alsa\n",
        );
        write_file(
            outside.path(),
            "wireplumber/wireplumber.conf",
            b"api.alsa.* = alsa/libspa-alsa\n",
        );
        fs::remove_dir_all(escaped.path().join("usr/share")).unwrap();
        symlink(outside.path(), escaped.path().join("usr/share")).unwrap();
        assert_eq!(
            check_audio(escaped.path(), board.path(), &index),
            Err("board_audio_prereq")
        );

        // Tampered board-layer drop-in setting a different path is rejected.
        let bad_dropin = TempDir::new("audio-bad-dropin");
        populate_audio_board_overlay(bad_dropin.path());
        write_file(
            bad_dropin.path(),
            AudioUnit::Pipewire.dropin_relpath(),
            b"[Service]\nEnvironment=SPA_PLUGIN_DIR=/tmp/evil\n",
        );
        assert_eq!(
            check_audio(clean.path(), bad_dropin.path(), &index),
            Err("board_audio_prereq")
        );
    }

    #[test]
    fn manager_check_rejects_shadowing_and_symlink_escapes() {
        let lower = TempDir::new("mgr-shadow");
        assert_eq!(check_manager(lower.path()), Ok(()));
        write_file(
            lower.path(),
            "usr/share/steamos-manager/devices/steam-frame.toml",
            b"[[device]]\ndt.compatible = \"qcom,sm8650\"\n",
        );
        assert_eq!(check_manager(lower.path()), Ok(()));
        write_file(
            lower.path(),
            "usr/share/steamos-manager/devices/00-shadow.toml",
            b"[[device]]\ndt.compatible = \"pico,phoenix\"\n",
        );
        assert_eq!(check_manager(lower.path()), Err("board_manager_shadow"));

        // Symlinked TOML profile inside devices/ is refused without following.
        let sym = TempDir::new("mgr-sym");
        let outside = TempDir::new("mgr-outside");
        write_file(
            outside.path(),
            "ok.toml",
            b"[[device]]\ndt.compatible = \"qcom,sm8650\"\n",
        );
        fs::create_dir_all(sym.path().join("usr/share/steamos-manager/devices")).unwrap();
        symlink(
            outside.path().join("ok.toml"),
            sym.path()
                .join("usr/share/steamos-manager/devices/link.toml"),
        )
        .unwrap();
        assert_eq!(check_manager(sym.path()), Err("board_manager_shadow"));
    }

    #[test]
    fn standalone_policy_rejects_install_section_pre_enabled_links_masks_and_unsafe_power_key() {
        let board = TempDir::new("sa-board");
        write_file(
            board.path(),
            STANDALONE_UNIT_REL,
            b"[Unit]\nDescription=Test\n[Service]\nType=simple\nExecStart=/usr/libexec/frico/pico4-monado-standalone\n",
        );
        let lower = TempDir::new("sa-lower");
        assert_eq!(check_standalone(lower.path(), board.path()), Ok(()));

        // Pre-enabled .wants link on lower is refused.
        let wants = TempDir::new("sa-wants");
        fs::create_dir_all(wants.path().join("etc/systemd/user/default.target.wants")).unwrap();
        symlink(
            "/usr/lib/systemd/user/frico-pico4-monado.service",
            wants
                .path()
                .join("etc/systemd/user/default.target.wants/frico-pico4-monado.service"),
        )
        .unwrap();
        assert_eq!(
            check_standalone(wants.path(), board.path()),
            Err("board_standalone_policy")
        );

        // Mask under etc/systemd/user/ is refused.
        let masked = TempDir::new("sa-mask");
        fs::create_dir_all(masked.path().join("etc/systemd/user")).unwrap();
        symlink(
            "/dev/null",
            masked
                .path()
                .join("etc/systemd/user/frico-pico4-monado.service"),
        )
        .unwrap();
        assert_eq!(
            check_standalone(masked.path(), board.path()),
            Err("board_standalone_policy")
        );

        // 50-pico4-power-key.conf without pico4-powerkey.service is refused; with unmasked unit passes; masked unit refused.
        let pk = TempDir::new("sa-pk");
        write_file(
            pk.path(),
            "usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf",
            b"[Login]\nHandlePowerKey=ignore\n",
        );
        assert_eq!(
            check_standalone(pk.path(), board.path()),
            Err("board_standalone_policy")
        );
        write_file(
            pk.path(),
            "usr/lib/systemd/system/pico4-powerkey.service",
            b"[Unit]\nDescription=Powerkey\n",
        );
        assert_eq!(check_standalone(pk.path(), board.path()), Ok(()));
        fs::create_dir_all(pk.path().join("etc/systemd/system")).unwrap();
        symlink(
            "/dev/null",
            pk.path().join("etc/systemd/system/pico4-powerkey.service"),
        )
        .unwrap();
        assert_eq!(
            check_standalone(pk.path(), board.path()),
            Err("board_standalone_policy")
        );

        // `[Install]` section or `WantedBy=` in board layer's unit is refused.
        let bad_board = TempDir::new("sa-bad-board");
        write_file(
            bad_board.path(),
            STANDALONE_UNIT_REL,
            b"[Unit]\n[Service]\n[Install]\nWantedBy=default.target\n",
        );
        assert_eq!(
            check_standalone(lower.path(), bad_board.path()),
            Err("board_standalone_policy")
        );
    }
}
