// SPDX-License-Identifier: MIT
//! Private, two-frame host-only protocol for authoring a v1 backup from one inventory.

mod inventory;

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, BufRead, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use artifact_integrity::confined::{lstat_at, open_dir_at};
use rustix::fs::{Dir, Mode, OFlags, fchmod, fstat, fsync, mkdirat, openat};
use rustix::io::Errno;
use rustix::process::geteuid;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::common::MAX_MANIFEST_BYTES;

use super::{V1_MANIFEST_FILENAME, V1_MANIFEST_SCHEMA_VERSION, manifest::allowlisted_folders};
use inventory::{Entry, Inventory, Summary, backup_path, open_ancestors};

const PROTOCOL: &str = "frico.backup.author.bridge.v1";
const FRAME: u64 = 64 * 1024;
const INVALID: &str = "INVALID_BACKUP_AUTHOR_REQUEST";
const CHANGED: &str = "SOURCE_MODIFIED_DURING_BACKUP";
const WRITE_FAILED: &str = "DESTINATION_WRITE_FAILED";
const PRIVATE_MODES: &str = "PRIVATE_PERMISSIONS_UNSUPPORTED";
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Plan,
    Create,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Initial {
    protocol: String,
    action: Action,
    source: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    protocol: String,
    destination: Vec<u8>,
    device: u64,
    inode: u64,
    created_utc: String,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Response<'a> {
    Inventory { summary: &'a Summary },
    Written { manifest_sha256: &'a str },
    Refused { code: &'static str },
}

#[derive(Serialize)]
struct Envelope<'a> {
    protocol: &'static str,
    #[serde(flatten)]
    response: Response<'a>,
}

fn response(out: &mut impl Write, response: Response<'_>) -> Result<()> {
    serde_json::to_writer(
        &mut *out,
        &Envelope {
            protocol: PROTOCOL,
            response,
        },
    )
    .map_err(|_| INVALID)?;
    out.write_all(b"\n")
        .and_then(|()| out.flush())
        .map_err(|_| INVALID)
}

fn frame<T: DeserializeOwned>(input: &mut impl BufRead) -> Result<T> {
    let mut bytes = Vec::new();
    let size = input
        .take(FRAME + 1)
        .read_until(b'\n', &mut bytes)
        .map_err(|_| INVALID)?;
    if size as u64 > FRAME || bytes.last() != Some(&b'\n') {
        return Err(INVALID);
    }
    serde_json::from_slice(&bytes).map_err(|_| INVALID)
}

fn path(raw: Vec<u8>) -> Result<PathBuf> {
    if raw.is_empty() || raw.len() > 4096 || raw.contains(&0) {
        return Err("UNSAFE_PATH");
    }
    backup_path(Path::new(&OsString::from_vec(raw)))
}

/// Starts a worker without argv paths or inherited directory descriptors.
pub fn run(mut input: impl BufRead, mut output: impl Write) -> u8 {
    match serve(&mut input, &mut output) {
        Ok(()) => 0,
        Err(code) => {
            let _ = response(&mut output, Response::Refused { code });
            2
        }
    }
}

fn serve(input: &mut impl BufRead, output: &mut impl Write) -> Result<()> {
    let request: Initial = frame(input)?;
    if request.protocol != PROTOCOL {
        return Err(INVALID);
    }
    let inventory = Inventory::scan(&path(request.source)?)?;
    response(
        output,
        Response::Inventory {
            summary: &inventory.summary,
        },
    )?;
    if matches!(request.action, Action::Plan) {
        return Ok(());
    }
    let grant: Grant = frame(input)?;
    if grant.protocol != PROTOCOL
        || !timestamp(&grant.created_utc)
        || !input.fill_buf().map_err(|_| INVALID)?.is_empty()
    {
        return Err(INVALID);
    }
    if inventory.summary.unreadable_count != 0 {
        return Err("SOURCE_UNREADABLE");
    }
    if inventory.summary.file_count == 0 {
        return Err("EMPTY_BACKUP_SELECTION");
    }
    let dest = path(grant.destination)?;
    if dest.starts_with(&inventory.path) || inventory.path.starts_with(&dest) {
        return Err("OVERLAPPING_PATHS");
    }
    let expected = (grant.device, grant.inode);
    let root_id = inventory.root_id()?;
    let root = destination(&dest, expected, root_id)?;
    inventory.check_dirs()?;
    let digest = write_backup(&inventory, root.as_fd(), &grant.created_utc)?;
    destination(&dest, expected, root_id)?;
    response(
        output,
        Response::Written {
            manifest_sha256: &digest,
        },
    )
}

fn timestamp(value: &str) -> bool {
    let value = value.as_bytes();
    value.len() == 20
        && value.iter().enumerate().all(|(index, byte)| match index {
            4 | 7 => *byte == b'-',
            10 => *byte == b'T',
            13 | 16 => *byte == b':',
            19 => *byte == b'Z',
            _ => byte.is_ascii_digit(),
        })
}

fn destination(path: &Path, expected: (u64, u64), source: (u64, u64)) -> Result<OwnedFd> {
    let (parent, leaf) = path.parent().zip(path.file_name()).ok_or(WRITE_FAILED)?;
    let parent = open_ancestors(parent, Some(source))?;
    let st = fstat(&parent).map_err(|_| WRITE_FAILED)?;
    if st.st_uid != geteuid().as_raw() {
        return Err("UNSAFE_PARENT_OWNER");
    }
    if st.st_mode & 0o022 != 0 {
        return Err("UNSAFE_PARENT_PERMISSIONS");
    }
    let root = open_dir_at(parent.as_fd(), leaf).map_err(|_| WRITE_FAILED)?;
    let st = fstat(&root).map_err(|_| WRITE_FAILED)?;
    let named = lstat_at(parent.as_fd(), leaf).map_err(|_| WRITE_FAILED)?;
    if (st.st_dev, st.st_ino) != expected
        || (named.st_dev, named.st_ino) != expected
        || expected == source
    {
        return Err(WRITE_FAILED);
    }
    check_mode(root.as_fd(), 0o700)?;
    Ok(root)
}

fn check_mode(fd: BorrowedFd<'_>, mode: u32) -> Result<()> {
    let st = fstat(fd).map_err(|_| PRIVATE_MODES)?;
    if st.st_uid != geteuid().as_raw() || st.st_mode & 0o7777 != mode {
        return Err(PRIVATE_MODES);
    }
    Ok(())
}

fn io_code(errno: Errno) -> &'static str {
    if errno == Errno::NOSPC {
        "INSUFFICIENT_DISK_SPACE"
    } else {
        WRITE_FAILED
    }
}

fn new_dir(parent: BorrowedFd<'_>, leaf: &OsStr) -> Result<OwnedFd> {
    mkdirat(parent, leaf, Mode::from_raw_mode(0o700)).map_err(io_code)?;
    let dir = open_dir_at(parent, leaf).map_err(io_code)?;
    fchmod(&dir, Mode::from_raw_mode(0o700)).map_err(io_code)?;
    check_mode(dir.as_fd(), 0o700)?;
    Ok(dir)
}

fn new_file(parent: BorrowedFd<'_>, leaf: &OsStr) -> Result<File> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let file =
        File::from(openat(parent, leaf, flags, Mode::from_raw_mode(0o600)).map_err(io_code)?);
    fchmod(&file, Mode::from_raw_mode(0o600)).map_err(io_code)?;
    check_mode(file.as_fd(), 0o600)?;
    Ok(file)
}

fn write_error(error: &io::Error) -> &'static str {
    error
        .raw_os_error()
        .map_or(WRITE_FAILED, |raw| io_code(Errno::from_raw_os_error(raw)))
}

#[derive(Serialize)]
struct Record<'a> {
    relpath: &'a str,
    size: u64,
    sha256: String,
}

fn copy(inventory: &Inventory, entry: &Entry, mut out: File, buffer: &mut [u8]) -> Result<String> {
    let from = File::from(entry.open(inventory.root.as_fd())?);
    let size = u64::try_from(entry.stamp.size).map_err(|_| CHANGED)?;
    let mut bounded = (&from).take(size.saturating_add(1));
    let mut count = 0u64;
    let mut hash = Sha256::new();
    loop {
        let bytes = bounded.read(buffer).map_err(|_| "SOURCE_READ_FAILED")?;
        if bytes == 0 {
            break;
        }
        count += bytes as u64;
        if count > size {
            return Err(CHANGED);
        }
        hash.update(&buffer[..bytes]);
        out.write_all(&buffer[..bytes])
            .map_err(|error| write_error(&error))?;
    }
    if count != size {
        return Err("TRUNCATED_TRANSFER");
    }
    entry.check_file(&from)?;
    fsync(&out).map_err(io_code)?;
    check_mode(out.as_fd(), 0o600)?;
    Ok(hex::encode(hash.finalize()))
}

fn write_backup(inventory: &Inventory, root: BorrowedFd<'_>, created_utc: &str) -> Result<String> {
    for entry in Dir::read_from(root).map_err(io_code)? {
        if !matches!(entry.map_err(io_code)?.file_name().to_bytes(), b"." | b"..") {
            return Err(WRITE_FAILED);
        }
    }
    let payload = new_dir(root, OsStr::new("files"))?;
    let mut parents: Vec<(&str, OwnedFd)> = Vec::new();
    let mut records = Vec::with_capacity(inventory.files.len());
    let mut buffer = vec![0; 64 * 1024];
    for entry in &inventory.files {
        let (leaf, dirs) = entry.parts.split_last().ok_or(CHANGED)?;
        let keep = parents
            .iter()
            .zip(dirs)
            .take_while(|((old, _), new)| old == new)
            .count();
        while parents.len() > keep {
            fsync(&parents.pop().ok_or(WRITE_FAILED)?.1).map_err(io_code)?;
        }
        for name in &dirs[keep..] {
            let parent = parents.last().map_or(payload.as_fd(), |(_, fd)| fd.as_fd());
            parents.push((name, new_dir(parent, OsStr::new(name))?));
        }
        let dest = parents.last().map_or(payload.as_fd(), |(_, fd)| fd.as_fd());
        let output = new_file(dest, OsStr::new(leaf))?;
        records.push(Record {
            relpath: &entry.path,
            size: u64::try_from(entry.stamp.size).map_err(|_| CHANGED)?,
            sha256: copy(inventory, entry, output, &mut buffer)?,
        });
    }
    for (_, fd) in parents.into_iter().rev() {
        fsync(fd).map_err(io_code)?;
    }
    fsync(payload).map_err(io_code)?;
    // Check the recorded paths only; never enumerate the source a second time.
    for entry in &inventory.files {
        entry.open(inventory.root.as_fd())?;
    }
    inventory.check_dirs()?;
    let manifest = Manifest {
        schema_version: V1_MANIFEST_SCHEMA_VERSION,
        created_utc,
        source_kind: "offline_export_dir",
        target_identity: (),
        payload_root: "files",
        file_count: inventory.summary.file_count,
        total_bytes: inventory.summary.total_bytes,
        coverage: coverage(),
        files: records,
    };
    let mut output = ManifestWriter {
        file: new_file(root, OsStr::new(V1_MANIFEST_FILENAME))?,
        remaining: MAX_MANIFEST_BYTES,
        hash: Sha256::new(),
    };
    serde_json::to_writer_pretty(&mut output, &manifest).map_err(|error| {
        error
            .io_error_kind()
            .map_or(WRITE_FAILED, |kind| match kind {
                io::ErrorKind::StorageFull => "INSUFFICIENT_DISK_SPACE",
                io::ErrorKind::FileTooLarge => "BACKUP_MANIFEST_INVALID",
                _ => WRITE_FAILED,
            })
    })?;
    output
        .write_all(b"\n")
        .map_err(|error| write_error(&error))?;
    fsync(&output.file).map_err(io_code)?;
    fsync(root).map_err(io_code)?;
    Ok(hex::encode(output.hash.finalize()))
}

#[derive(Serialize)]
struct Manifest<'a> {
    schema_version: &'static str,
    created_utc: &'a str,
    source_kind: &'static str,
    target_identity: (),
    payload_root: &'static str,
    file_count: usize,
    total_bytes: u64,
    coverage: Value,
    files: Vec<Record<'a>>,
}

struct ManifestWriter {
    file: File,
    remaining: u64,
    hash: Sha256,
}

impl Write for ManifestWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "manifest limit",
            ));
        }
        let size = self.file.write(buf)?;
        self.hash.update(&buf[..size]);
        self.remaining -= size as u64;
        Ok(size)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn coverage() -> Value {
    json!({
        "scope": "partial_owner_shared_files_only",
        "included_folders": allowlisted_folders(),
        "included_categories": [
            "Standard Android shared media folders (DCIM, Pictures including Pictures/Screenshots, Movies, Music, Recordings)",
            "Standard document and download folders (Documents, Download, and PICO-documented lowercase download)"
        ],
        "excluded_categories": [
            "Non-standard or vendor-specific folders outside the fixed allowlist (PICO docs do not guarantee a fixed PICO-specific screenshots/recordings folder layout)",
            "Full PICO OS system/vendor/boot partitions or raw block dumps",
            "App installations, APKs, and app-private saves or data (Android/data, Android/obb, /data/data)",
            "Device settings, accounts, Wi-Fi credentials, keys, and sensor/factory calibration",
            "Stock PICO OS recovery or rollback images"
        ],
        "fixed_pico_media_layout_guaranteed": false,
        "full_os_backup": false,
        "app_save_backup": false,
        "supports_stock_os_rollback": false,
        "implies_install_readiness": false,
        "restore_method": "offline_host_export_only_for_owner_controlled_transfer"
    })
}
