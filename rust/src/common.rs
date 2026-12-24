// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Shared fail-closed error types, bounded JSON parsing, confined file I/O, and streaming SHA-256.

use std::collections::HashSet;
use std::env;
use std::error::Error;
use std::fmt;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat, fstat, openat, statat};
use rustix::io::{Errno, pread};
use rustix::process::geteuid;
use serde::de::{self, Deserialize, DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize as DeriveDeserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_JSON_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_MANIFEST_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_BACKUP_FILES: usize = 50_000;
pub const MAX_PATH_DEPTH: usize = 32;

const STREAM_CHUNK_BYTES: usize = 65_536;
const MAX_RELPATH_CHARS: usize = 1024;
const MAX_SEGMENT_UTF8_BYTES: usize = 255;
const MAX_PREALLOC_BYTES: u64 = 1024 * 1024;

/// Sanitized, fail-closed error type using static codes and messages only so raw paths,
/// serials, OS error strings, and untrusted JSON snippets can never leak into outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FricoError {
    code: &'static str,
    reason: &'static str,
}

impl FricoError {
    #[must_use]
    pub const fn new(code: &'static str, reason: &'static str) -> Self {
        Self { code, reason }
    }

    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    #[must_use]
    pub const fn reason(&self) -> &'static str {
        self.reason
    }
}

impl fmt::Display for FricoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SAFETY STOP [{}]: {}", self.code, self.reason)
    }
}

impl Error for FricoError {}

/// Uniform human-readable text rendering and CLI exit-code contract for domain reports.
pub trait TextRender {
    fn render_text(&self) -> String;

    fn exit_code(&self) -> u8 {
        0
    }
}

/// Verified streaming byte count and lowercase 64-character hex SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, DeriveDeserialize)]
pub struct FileDigest {
    pub bytes: u64,
    pub sha256: String,
}

fn is_forbidden_char(ch: char) -> bool {
    let cp = ch as u32;
    cp < 0x20
        || cp == 0x7F
        || matches!(
            ch,
            '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn validate_host_path_str(path: &Path) -> Result<&str, FricoError> {
    let text = path.to_str().ok_or_else(|| {
        FricoError::new("UNSAFE_PATH", "Path must be valid UTF-8 without raw bytes.")
    })?;
    if text.is_empty() {
        return Err(FricoError::new("UNSAFE_PATH", "Path must not be empty."));
    }
    if text.starts_with("//") {
        return Err(FricoError::new(
            "UNSAFE_PATH",
            "Alternate leading '//' root paths are refused.",
        ));
    }
    if text.chars().any(is_forbidden_char) {
        return Err(FricoError::new(
            "UNSAFE_PATH",
            "Path contains disallowed control, NUL, or bidirectional override characters.",
        ));
    }
    if path
        .components()
        .any(|comp| matches!(comp, Component::ParentDir))
    {
        return Err(FricoError::new(
            "UNSAFE_PATH",
            "Path traversal ('..') components are refused.",
        ));
    }
    Ok(text)
}

fn resolve_absolute_host_path(path: &Path) -> Result<PathBuf, FricoError> {
    let _ = validate_host_path_str(path)?;
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = env::current_dir().map_err(|_| {
        FricoError::new(
            "UNSAFE_PATH",
            "Unable to determine current working directory.",
        )
    })?;
    let _ = validate_host_path_str(&cwd)?;
    let joined = cwd.join(path);
    let _ = validate_host_path_str(&joined)?;
    Ok(joined)
}

fn dir_open_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK
}

fn regular_open_flags() -> OFlags {
    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK
}

fn check_private_owner(st: &Stat) -> Result<(), FricoError> {
    let expected_uid = geteuid().as_raw();
    if st.st_uid != expected_uid || (st.st_mode & 0o077) != 0 {
        return Err(FricoError::new(
            "PERMISSIONS_NOT_PRIVATE",
            "Directory or file must be owned by the current user with private owner-only permissions (0700/0600).",
        ));
    }
    Ok(())
}

fn map_open_component_error(dir_fd: BorrowedFd<'_>, segment: &str, err: Errno) -> FricoError {
    if err == Errno::LOOP {
        return FricoError::new(
            "SYMLINK_PATH_REFUSED",
            "Refusing symlink component in confined path.",
        );
    }
    if err == Errno::NOENT {
        return FricoError::new("PATH_NOT_FOUND", "Requested path does not exist.");
    }
    if let Ok(st) = statat(dir_fd, segment, AtFlags::SYMLINK_NOFOLLOW) {
        let ft = FileType::from_raw_mode(st.st_mode);
        if ft.is_symlink() {
            return FricoError::new(
                "SYMLINK_PATH_REFUSED",
                "Refusing symlink component in confined path.",
            );
        }
        if !ft.is_dir() && !ft.is_file() {
            return FricoError::new(
                "UNSAFE_FILE_TYPE",
                "Refusing special non-regular filesystem entry.",
            );
        }
    }
    if err == Errno::NOTDIR {
        return FricoError::new(
            "UNSAFE_PATH",
            "A path component is not a directory as required.",
        );
    }
    if err == Errno::ACCESS || err == Errno::PERM {
        return FricoError::new(
            "PERMISSION_DENIED",
            "Permission denied while opening confined path.",
        );
    }
    FricoError::new("UNSAFE_PATH", "Unable to safely open confined path.")
}

fn open_dir_chain_from_root(
    abs_dir: &Path,
    require_safe_ancestors: bool,
) -> Result<OwnedFd, FricoError> {
    let mut segments: Vec<&str> = Vec::new();
    for comp in abs_dir.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    FricoError::new("UNSAFE_PATH", "Directory path segment is not valid UTF-8.")
                })?;
                if s.is_empty() || s.chars().any(is_forbidden_char) {
                    return Err(FricoError::new(
                        "UNSAFE_PATH",
                        "Directory path contains an invalid segment.",
                    ));
                }
                segments.push(s);
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(FricoError::new(
                    "UNSAFE_PATH",
                    "Unsupported or traversal path component refused.",
                ));
            }
        }
    }

    if segments.is_empty() {
        return Err(FricoError::new(
            "UNSAFE_PATH",
            "Refusing filesystem root directory ('/') as an explicit operation root.",
        ));
    }

    let flags = dir_open_flags();
    let mut cur_fd = rustix::fs::open("/", flags, Mode::empty()).map_err(|_| {
        FricoError::new(
            "UNSAFE_PATH",
            "Unable to open filesystem root for confined directory walk.",
        )
    })?;

    for seg in segments {
        let next_fd = openat(&cur_fd, seg, flags, Mode::empty())
            .map_err(|err| map_open_component_error(cur_fd.as_fd(), seg, err))?;
        let st = fstat(&next_fd).map_err(|_| {
            FricoError::new(
                "UNSAFE_PATH",
                "Unable to inspect opened directory descriptor.",
            )
        })?;
        if !FileType::from_raw_mode(st.st_mode).is_dir() {
            return Err(FricoError::new(
                "UNSAFE_PATH",
                "Opened confined component is not a directory.",
            ));
        }
        if require_safe_ancestors && st.st_mode & 0o002 != 0 && st.st_mode & 0o1000 == 0 {
            return Err(FricoError::new(
                "UNSAFE_PARENT_PERMISSIONS",
                "Refusing a world-writable non-sticky directory in the path.",
            ));
        }
        cur_fd = next_fd;
    }

    Ok(cur_fd)
}

/// Strictly validate a normalized POSIX relative path (no leading/trailing slashes, backslashes,
/// NUL/control/bidi chars, `.` or `..` segments, or oversized components).
pub fn validate_posix_relpath(
    relpath: &str,
    min_depth: usize,
    code: &'static str,
) -> Result<Vec<String>, FricoError> {
    let required_min = min_depth.max(1);
    if relpath.is_empty() {
        return Err(FricoError::new(
            code,
            "Relative file path must not be empty.",
        ));
    }
    if relpath.chars().count() > MAX_RELPATH_CHARS {
        return Err(FricoError::new(
            code,
            "Relative file path exceeds bounded maximum character length.",
        ));
    }
    if relpath.starts_with('/') || relpath.ends_with('/') || relpath.contains('\\') {
        return Err(FricoError::new(
            code,
            "Refusing absolute, trailing-slash, or backslash-containing relative path.",
        ));
    }
    if relpath.chars().any(is_forbidden_char) {
        return Err(FricoError::new(
            code,
            "Relative path contains disallowed control, NUL, or bidirectional override characters.",
        ));
    }

    let raw_parts: Vec<&str> = relpath.split('/').collect();
    if raw_parts.len() < required_min || raw_parts.len() > MAX_PATH_DEPTH {
        return Err(FricoError::new(
            code,
            "Relative path nesting depth is outside allowed safety bounds.",
        ));
    }

    let mut parts = Vec::with_capacity(raw_parts.len());
    for part in raw_parts {
        if part.is_empty() || part == "." || part == ".." {
            return Err(FricoError::new(
                code,
                "Relative path contains empty or traversal component.",
            ));
        }
        if part.len() > MAX_SEGMENT_UTF8_BYTES {
            return Err(FricoError::new(
                code,
                "Relative path component exceeds 255 UTF-8 bytes.",
            ));
        }
        parts.push(part.to_owned());
    }
    Ok(parts)
}

/// Open an existing directory by walking every component from `/` with `O_NOFOLLOW | O_DIRECTORY`.
/// Rejects symlinks anywhere in the ancestor chain or leaf, traversal components, and bare `/`.
pub fn open_confined_dir(path: &Path) -> Result<OwnedFd, FricoError> {
    let abs_dir = resolve_absolute_host_path(path)?;
    open_dir_chain_from_root(&abs_dir, false)
}

/// Confine a recovery path and refuse world-writable non-sticky directories on its descriptor walk.
pub(crate) fn open_confined_dir_with_safe_ancestors(path: &Path) -> Result<OwnedFd, FricoError> {
    let abs_dir = resolve_absolute_host_path(path)?;
    open_dir_chain_from_root(&abs_dir, true)
}

/// Open a regular file read-only relative to `dir_fd`, checking its inode before any data-open.
/// When `require_private_owner` is true, enforces current-UID ownership and mode `& 0o077 == 0` on
/// `dir_fd` itself, every intermediate directory, and the target regular file.
/// When `require_single_link` is true, rejects regular files with hardlink count != 1.
pub fn open_confined_regular_ro(
    dir_fd: BorrowedFd<'_>,
    relpath: &str,
    require_private_owner: bool,
    require_single_link: bool,
) -> Result<(OwnedFd, u64), FricoError> {
    let root_st = fstat(dir_fd).map_err(|_| {
        FricoError::new(
            "UNSAFE_PATH",
            "Unable to inspect base directory descriptor.",
        )
    })?;
    if !FileType::from_raw_mode(root_st.st_mode).is_dir() {
        return Err(FricoError::new(
            "UNSAFE_PATH",
            "Base descriptor is not a directory.",
        ));
    }
    if require_private_owner {
        check_private_owner(&root_st)?;
    }

    let parts = validate_posix_relpath(relpath, 1, "UNSAFE_PATH")?;
    let (leaf, intermediates) = parts.split_last().ok_or_else(|| {
        FricoError::new("UNSAFE_PATH", "Relative file path must contain a filename.")
    })?;

    let dflags = dir_open_flags();
    let mut owned_cur: Option<OwnedFd> = None;

    for seg in intermediates {
        let cur = owned_cur.as_ref().map_or(dir_fd, OwnedFd::as_fd);
        let next_fd = openat(cur, seg.as_str(), dflags, Mode::empty())
            .map_err(|err| map_open_component_error(cur, seg, err))?;
        let st = fstat(&next_fd).map_err(|_| {
            FricoError::new(
                "UNSAFE_PATH",
                "Unable to inspect intermediate directory descriptor.",
            )
        })?;
        if !FileType::from_raw_mode(st.st_mode).is_dir() {
            return Err(FricoError::new(
                "UNSAFE_PATH",
                "Intermediate path component is not a directory.",
            ));
        }
        if require_private_owner {
            check_private_owner(&st)?;
        }
        owned_cur = Some(next_fd);
    }

    let parent = owned_cur.as_ref().map_or(dir_fd, OwnedFd::as_fd);
    let metadata_fd = openat(
        parent,
        leaf.as_str(),
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| map_open_component_error(parent, leaf, err))?;
    let st = fstat(&metadata_fd)
        .map_err(|_| FricoError::new("UNSAFE_PATH", "Unable to inspect opened file descriptor."))?;

    if FileType::from_raw_mode(st.st_mode).is_symlink() {
        return Err(map_open_component_error(parent, leaf, Errno::LOOP));
    }
    if !FileType::from_raw_mode(st.st_mode).is_file() {
        return Err(FricoError::new(
            "UNSAFE_FILE_TYPE",
            "Refusing non-regular file (directory, FIFO, socket, or device node).",
        ));
    }
    if require_single_link && st.st_nlink != 1 {
        return Err(FricoError::new(
            "UNSAFE_HARDLINK",
            "Refusing regular file with multiple hard links.",
        ));
    }
    if require_private_owner {
        check_private_owner(&st)?;
    }

    let size = u64::try_from(st.st_size).map_err(|_| {
        FricoError::new(
            "INVALID_FILE_METADATA",
            "File reported a negative byte size.",
        )
    })?;
    let file_fd = rustix::fs::open(
        format!("/proc/self/fd/{}", metadata_fd.as_raw_fd()),
        regular_open_flags(),
        Mode::empty(),
    )
    .map_err(|_| FricoError::new("UNSAFE_PATH", "Unable to read the inspected regular file."))?;
    Ok((file_fd, size))
}

fn pread_retry(fd: BorrowedFd<'_>, buf: &mut [u8], offset: u64) -> Result<usize, Errno> {
    loop {
        match pread(fd, &mut *buf, offset) {
            Ok(n) => return Ok(n),
            Err(Errno::INTR) => continue,
            Err(err) => return Err(err),
        }
    }
}

/// Stream-hash an open regular file descriptor from byte 0 using `sha2::Sha256` with fixed
/// chunk buffering and strict runtime enforcement of `max_bytes` when supplied.
pub fn hash_open_regular_fd(
    fd: BorrowedFd<'_>,
    max_bytes: Option<u64>,
) -> Result<FileDigest, FricoError> {
    let st = fstat(fd).map_err(|_| {
        FricoError::new(
            "UNSAFE_FILE_TYPE",
            "Unable to inspect file descriptor before hashing.",
        )
    })?;
    if !FileType::from_raw_mode(st.st_mode).is_file() {
        return Err(FricoError::new(
            "UNSAFE_FILE_TYPE",
            "Refusing to hash a non-regular file descriptor.",
        ));
    }
    let st_size = u64::try_from(st.st_size).map_err(|_| {
        FricoError::new(
            "INVALID_FILE_METADATA",
            "File reported a negative byte size.",
        )
    })?;
    if let Some(limit) = max_bytes
        && st_size > limit
    {
        return Err(FricoError::new(
            "FILE_SIZE_LIMIT_EXCEEDED",
            "File size exceeds configured hashing byte limit.",
        ));
    }

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut total: u64 = 0;

    loop {
        let to_read = match max_bytes {
            Some(limit) => {
                let allowed_plus_one = limit.saturating_sub(total).saturating_add(1);
                usize::try_from(allowed_plus_one)
                    .map_or(STREAM_CHUNK_BYTES, |cap| cap.min(STREAM_CHUNK_BYTES))
            }
            None => STREAM_CHUNK_BYTES,
        };
        let n = pread_retry(fd, &mut buf[..to_read], total).map_err(|_| {
            FricoError::new(
                "IO_READ_FAILED",
                "Failed reading file while computing SHA-256.",
            )
        })?;
        if n == 0 {
            break;
        }
        let next_total = total.checked_add(n as u64).ok_or_else(|| {
            FricoError::new("FILE_SIZE_LIMIT_EXCEEDED", "File byte count overflowed.")
        })?;
        if let Some(limit) = max_bytes
            && next_total > limit
        {
            return Err(FricoError::new(
                "FILE_SIZE_LIMIT_EXCEEDED",
                "File stream exceeded configured hashing byte limit.",
            ));
        }
        hasher.update(&buf[..n]);
        total = next_total;
    }

    Ok(FileDigest {
        bytes: total,
        sha256: hex::encode(hasher.finalize()),
    })
}

/// Read an open regular file descriptor from byte 0 into memory with a strict upper bound of
/// `max_bytes`, failing closed with `code` if the file is non-regular or exceeds `max_bytes`.
pub fn read_bounded_bytes(
    fd: BorrowedFd<'_>,
    max_bytes: u64,
    code: &'static str,
) -> Result<Vec<u8>, FricoError> {
    let st = fstat(fd).map_err(|_| {
        FricoError::new(
            code,
            "Unable to inspect file descriptor before bounded read.",
        )
    })?;
    if !FileType::from_raw_mode(st.st_mode).is_file() {
        return Err(FricoError::new(
            code,
            "Refusing bounded read on non-regular file descriptor.",
        ));
    }
    let st_size = u64::try_from(st.st_size)
        .map_err(|_| FricoError::new(code, "File reported a negative byte size."))?;
    if st_size > max_bytes {
        return Err(FricoError::new(
            code,
            "Input file exceeds bounded byte limit.",
        ));
    }
    let max_usize = usize::try_from(max_bytes)
        .map_err(|_| FricoError::new(code, "Configured byte limit exceeds platform capacity."))?;

    let initial_cap = usize::try_from(st_size.min(max_bytes).min(MAX_PREALLOC_BYTES)).unwrap_or(0);
    let mut out = Vec::with_capacity(initial_cap);
    let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];
    let mut offset: u64 = 0;

    loop {
        let allowed_plus_one = max_bytes.saturating_sub(offset).saturating_add(1);
        let to_read = usize::try_from(allowed_plus_one)
            .map_or(STREAM_CHUNK_BYTES, |cap| cap.min(STREAM_CHUNK_BYTES));
        let n = pread_retry(fd, &mut chunk[..to_read], offset)
            .map_err(|_| FricoError::new(code, "Failed reading bounded input file."))?;
        if n == 0 {
            break;
        }
        let next_offset = offset
            .checked_add(n as u64)
            .ok_or_else(|| FricoError::new(code, "Input byte count overflowed."))?;
        if next_offset > max_bytes || out.len().saturating_add(n) > max_usize {
            return Err(FricoError::new(
                code,
                "Input stream exceeded bounded byte limit.",
            ));
        }
        out.extend_from_slice(&chunk[..n]);
        offset = next_offset;
    }

    Ok(out)
}

struct StrictJsonValidator;

struct StrictJsonVisitor;

impl<'de> Visitor<'de> for StrictJsonVisitor {
    type Value = StrictJsonValidator;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("valid strict JSON without duplicate object keys")
    }

    fn visit_bool<E: de::Error>(self, _v: bool) -> Result<Self::Value, E> {
        Ok(StrictJsonValidator)
    }

    fn visit_i64<E: de::Error>(self, _v: i64) -> Result<Self::Value, E> {
        Ok(StrictJsonValidator)
    }

    fn visit_u64<E: de::Error>(self, _v: u64) -> Result<Self::Value, E> {
        Ok(StrictJsonValidator)
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        if !v.is_finite() {
            return Err(E::custom("non-finite JSON number"));
        }
        Ok(StrictJsonValidator)
    }

    fn visit_str<E: de::Error>(self, _v: &str) -> Result<Self::Value, E> {
        Ok(StrictJsonValidator)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(StrictJsonValidator)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<StrictJsonValidator>()?.is_some() {}
        Ok(StrictJsonValidator)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut seen: HashSet<String> = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(de::Error::custom("duplicate object key"));
            }
            let _ = map.next_value::<StrictJsonValidator>()?;
        }
        Ok(StrictJsonValidator)
    }
}

impl<'de> Deserialize<'de> for StrictJsonValidator {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictJsonVisitor)
    }
}

fn validate_strict_json_text(text: &str, code: &'static str) -> Result<(), FricoError> {
    let mut de = serde_json::Deserializer::from_str(text);
    StrictJsonValidator::deserialize(&mut de).map_err(|_| {
        FricoError::new(
            code,
            "JSON input is malformed, exceeds nesting limits, or contains duplicate object keys.",
        )
    })?;
    de.end().map_err(|_| {
        FricoError::new(
            code,
            "JSON input contains unexpected trailing data after the root value.",
        )
    })
}

/// Parse bounded UTF-8 JSON from an already-opened regular file descriptor, rejecting oversized
/// payloads, invalid UTF-8, non-finite numbers, deep nesting (>128), trailing data, and duplicate
/// object keys at any nesting depth without echoing untrusted JSON in errors.
pub fn parse_bounded_json_fd<T: DeserializeOwned>(
    fd: BorrowedFd<'_>,
    max_bytes: u64,
    code: &'static str,
) -> Result<T, FricoError> {
    let raw = read_bounded_bytes(fd, max_bytes, code)?;
    parse_strict_json(&raw, code)
}

pub(crate) fn parse_strict_json<T: DeserializeOwned>(
    raw: &[u8],
    code: &'static str,
) -> Result<T, FricoError> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| FricoError::new(code, "JSON input is not valid UTF-8."))?;
    validate_strict_json_text(text, code)?;
    serde_json::from_str::<T>(text)
        .map_err(|_| FricoError::new(code, "JSON input does not match the expected Frico schema."))
}

/// Confined read-only bounded JSON parser for a host path (refuses symlinks in parent chain or
/// leaf, traversal segments, trailing '/' or '/.', leading '//', non-regular files, oversize files,
/// and duplicate keys).
pub fn parse_bounded_json<T: DeserializeOwned>(
    path: &Path,
    max_bytes: u64,
    code: &'static str,
) -> Result<T, FricoError> {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.is_empty()
        || raw.contains(&0)
        || raw.starts_with(b"//")
        || raw.ends_with(b"/")
        || raw == b"."
        || raw == b".."
        || raw.ends_with(b"/.")
        || raw.ends_with(b"/..")
    {
        return Err(FricoError::new(
            code,
            "JSON input path is empty, invalid, or refers to a directory.",
        ));
    }
    let abs_path = resolve_absolute_host_path(path)?;
    let file_name = abs_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| {
            FricoError::new(
                code,
                "JSON input path must name a valid UTF-8 regular file.",
            )
        })?;
    let parent = abs_path.parent().ok_or_else(|| {
        FricoError::new(
            code,
            "JSON input path must reside in an explicit directory.",
        )
    })?;
    let dir_fd = open_confined_dir(parent)?;
    let (file_fd, _size) = open_confined_regular_ro(dir_fd.as_fd(), file_name, false, false)?;
    parse_bounded_json_fd(file_fd.as_fd(), max_bytes, code)
}
