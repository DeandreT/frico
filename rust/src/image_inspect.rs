// SPDX-License-Identifier: MIT
//! Bounded local image diagnostics. Reports do not authorize or audit a boot.

use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::os::fd::AsFd;
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::path::{Component, Path};

use artifact_integrity::confined::{RegularOpenError, open_dir_at, open_dir_path, open_regular_at};
use artifact_integrity::digest::Sha256Digest;
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

mod gpt;
mod headers;

const HEADER_LIMIT: u64 = 1024 * 1024;
const HASH_LIMIT: u64 = 64 * 1024 * 1024;
const REQUEST_LIMIT: u64 = 16 * 1024;
const PROTOCOL: &str = "frico.image_inspect.bridge.v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    path_hex: String,
    full_hash: bool,
}

#[derive(Serialize)]
struct Report {
    file_size_bytes: u64,
    sha256: Option<Sha256Digest>,
    inspection: Value,
}

fn lookup_error(error: Errno) -> &'static str {
    match error {
        Errno::NOENT => "MISSING",
        Errno::LOOP => "SYMLINK",
        Errno::NOTDIR => "UNSAFE_PATH",
        _ => "READ_FAILED",
    }
}

fn open_image(path: &Path) -> Result<File, &'static str> {
    let leaf = path.file_name().ok_or("UNSAFE_PATH")?;
    let mut directory = open_dir_path(Path::new(if path.is_absolute() { "/" } else { "." }))
        .map_err(lookup_error)?;
    for part in path.parent().ok_or("UNSAFE_PATH")?.components() {
        let name = match part {
            Component::RootDir | Component::CurDir => continue,
            Component::ParentDir => OsStr::new(".."),
            Component::Normal(name) => name,
            Component::Prefix(_) => return Err("UNSAFE_PATH"),
        };
        directory = open_dir_at(directory.as_fd(), name).map_err(lookup_error)?;
    }
    open_regular_at(directory.as_fd(), leaf)
        .map(File::from)
        .map_err(|err| match err {
            RegularOpenError::Os(error) => lookup_error(error),
            RegularOpenError::NotRegular => "NON_REGULAR",
        })
}

fn fingerprint(info: &Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (
        info.dev(),
        info.ino(),
        info.len(),
        info.mtime(),
        info.mtime_nsec(),
        info.ctime(),
        info.ctime_nsec(),
    )
}

fn read_error(error: &io::Error) -> &'static str {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        "CHANGED"
    } else {
        "READ_FAILED"
    }
}

fn collect(range: &Range<u64>, table: &mut Vec<u8>, offset: u64, chunk: &[u8]) {
    let start = range.start.max(offset);
    let end = range.end.min(offset + chunk.len() as u64);
    if start < end {
        table.extend_from_slice(&chunk[(start - offset) as usize..(end - offset) as usize]);
    }
}

fn inspect(path: &Path, full_hash: bool) -> Result<Report, &'static str> {
    inspect_opened(open_image(path)?, full_hash)
}

fn inspect_opened(mut file: File, full_hash: bool) -> Result<Report, &'static str> {
    let initial = file.metadata().map_err(|_| "READ_FAILED")?;
    let size = initial.len();
    if size == 0 {
        return Err("EMPTY");
    }
    let mut head = vec![0; size.min(HEADER_LIMIT) as usize];
    file.read_exact(&mut head)
        .map_err(|error| read_error(&error))?;
    let gpt = gpt::plan(&head, size);
    let range = gpt.as_ref().and_then(|plan| plan.range.as_ref());
    let mut table = Vec::new();
    if let Some(range) = range {
        collect(range, &mut table, 0, &head);
    }
    let sha256 = if full_hash || size <= HASH_LIMIT {
        let mut hasher = Sha256::new();
        hasher.update(&head);
        let mut offset = head.len() as u64;
        let mut rest = (&mut file).take(size - offset);
        let mut buffer = vec![0; 65536];
        while rest.limit() != 0 {
            let count = match rest.read(&mut buffer) {
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(read_error(&error)),
            };
            if count == 0 {
                return Err("CHANGED");
            }
            let chunk = &buffer[..count];
            hasher.update(chunk);
            if let Some(range) = range {
                collect(range, &mut table, offset, chunk);
            }
            offset += count as u64;
        }
        Some(Sha256Digest::from_bytes(hasher.finalize().into()))
    } else {
        if let Some(range) = range {
            let collected = table.len();
            let length = (range.end - range.start) as usize;
            if collected < length {
                file.seek(SeekFrom::Start(range.start + collected as u64))
                    .map_err(|_| "READ_FAILED")?;
                table.resize(length, 0);
                file.read_exact(&mut table[collected..])
                    .map_err(|error| read_error(&error))?;
            }
        }
        None
    };
    let inspection = gpt.map(|plan| plan.report(&table))
        .or_else(|| headers::arm64(&head))
        .or_else(|| headers::fdt(&head, size))
        .or_else(|| headers::android(&head, size))
        .unwrap_or_else(|| json!({
            "format": "unknown_or_compressed",
            "warnings": ["Unrecognized uncompressed header (if this is a .bz2/.xz/.zst/.img.gz recovery archive, decompress locally into a working directory before GPT/header inspection)."]
        }));
    let final_info = file.metadata().map_err(|_| "READ_FAILED")?;
    if fingerprint(&initial) != fingerprint(&final_info) {
        return Err("CHANGED");
    }
    Ok(Report {
        file_size_bytes: size,
        sha256,
        inspection,
    })
}

fn request(input: &[u8]) -> Result<Report, &'static str> {
    if input.len() as u64 > REQUEST_LIMIT {
        return Err("INVALID_REQUEST");
    }
    let req = serde_json::from_slice::<Request>(input).map_err(|_| "INVALID_REQUEST")?;
    let path = hex::decode(req.path_hex).map_err(|_| "INVALID_REQUEST")?;
    if path.is_empty() || path.contains(&0) {
        return Err("INVALID_REQUEST");
    }
    inspect(Path::new(OsStr::from_bytes(&path)), req.full_hash)
}

/// One private JSON request on stdin and one versioned response on stdout.
pub fn serve_stdio() -> u8 {
    let mut input = Vec::new();
    if io::stdin()
        .lock()
        .take(REQUEST_LIMIT + 1)
        .read_to_end(&mut input)
        .is_err()
    {
        return 70;
    }
    let (code, value) = match request(&input) {
        Ok(report) => (0, json!({"protocol": PROTOCOL, "result": report})),
        Err(code) => (2, json!({"protocol": PROTOCOL, "error": code})),
    };
    let mut out = io::stdout().lock();
    if serde_json::to_writer(&mut out, &value).is_err() || out.flush().is_err() {
        return 70;
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opened_inode_supplies_content_size_and_digest_after_path_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("artifact");
        let header = b"ANDROID!\0";
        std::fs::write(&path, header).unwrap();
        let file = open_image(&path).unwrap();
        std::fs::rename(&path, dir.path().join("moved")).unwrap();
        std::fs::write(&path, b"different").unwrap();
        let report = inspect_opened(file, false).unwrap();
        assert_eq!(report.file_size_bytes, header.len() as u64);
        assert_eq!(report.sha256, Some(Sha256Digest::of(header)));
        assert_eq!(report.inspection["format"], "android_boot_image");
    }
}
