// SPDX-License-Identifier: MIT
//! Inode-relative reads through a fixed, bounded, read-only debugfs sandbox.
#![allow(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{MemfdFlags, memfd_create};
use rustix::process::{Pid, PidfdFlags, Resource, Rlimit, pidfd_open, setrlimit};

use crate::fat::MAX_FILE;
use crate::vendor::Sealed;
use crate::{Error, MIB, Result, check};

const DIR_LIMIT: usize = 512 * 1024;
const STDERR_LIMIT: usize = 4096;
const REGULAR: u32 = 0o100000;
const DIRECTORY: u32 = 0o040000;

#[derive(Clone, Copy)]
struct Record {
    inode: u32,
    kind: u32,
    size: usize,
}

type Listing = BTreeMap<Vec<u8>, Record>;

#[derive(Clone, Copy)]
enum Query {
    List,
    Read,
}

fn limits(output_max: usize) -> std::io::Result<()> {
    for (resource, ceiling) in [
        (Resource::Fsize, output_max.max(STDERR_LIMIT) as u64),
        (Resource::As, 1024 * MIB),
        (Resource::Core, 0),
    ] {
        setrlimit(
            resource,
            Rlimit {
                current: Some(ceiling),
                maximum: Some(ceiling),
            },
        )?;
    }
    Ok(())
}

fn await_exit(child: &mut Child) -> Result<()> {
    let result = (|| {
        let process = pidfd_open(Pid::from_child(child), PidfdFlags::empty())?;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            check(!left.is_zero(), "Timed out reading the vendor filesystem")?;
            let timeout = Timespec {
                tv_sec: left.as_secs() as i64,
                tv_nsec: left.subsec_nanos().into(),
            };
            let mut wait = [PollFd::new(&process, PollFlags::IN)];
            match poll(&mut wait, Some(&timeout)) {
                Ok(1) if wait[0].revents().contains(PollFlags::IN) => break,
                Err(rustix::io::Errno::INTR) => continue,
                _ => return Err(Error("Sandboxed vendor filesystem reader did not finish")),
            }
        }
        check(
            child.wait()?.success(),
            "Sandboxed vendor filesystem reader refused",
        )
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn bounded_bytes(file: &File, limit: usize) -> Result<Vec<u8>> {
    let length = file.metadata()?.len();
    check(
        length <= limit as u64,
        "Sandboxed vendor filesystem output exceeds its bound",
    )?;
    let mut out = vec![0; length as usize];
    file.read_exact_at(&mut out, 0)?;
    Ok(out)
}

fn run(image: &Sealed, query: Query, inode: u32, limit: usize) -> Result<Vec<u8>> {
    check(inode >= 2, "Invalid vendor filesystem inode")?;
    let action = match query {
        Query::List => "ls -p",
        Query::Read => "cat",
    };
    let request = format!("{action} <{inode}>");
    let out = File::from(memfd_create("vendor-read", MemfdFlags::CLOEXEC)?);
    let err = File::from(memfd_create("vendor-status", MemfdFlags::CLOEXEC)?);
    let mut tool = Command::new("/usr/bin/bwrap");
    tool.args([
        "--unshare-all",
        "--die-with-parent",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib",
        "/lib64",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--setenv",
        "LC_ALL",
        "C",
        "--chdir",
        "/",
        "--",
        "/usr/bin/debugfs",
        "-R",
        &request,
        "/proc/self/fd/0",
    ])
    .env_clear()
    .current_dir("/")
    .stdin(Stdio::from(image.file().try_clone()?))
    .stdout(Stdio::from(out.try_clone()?))
    .stderr(Stdio::from(err.try_clone()?));
    // SAFETY: this closure only makes async-signal-safe setrlimit syscalls, uses no locks or
    // heap allocations, and captures only the fixed numeric output ceiling.
    unsafe {
        tool.pre_exec(move || limits(limit));
    }
    let mut child = tool
        .spawn()
        .map_err(|_| Error("Could not start the sandboxed vendor filesystem reader"))?;
    await_exit(&mut child)?;
    let diagnostics = bounded_bytes(&err, STDERR_LIMIT)?;
    let banner = diagnostics.strip_suffix(b"\n").unwrap_or(&diagnostics);
    check(
        banner.starts_with(b"debugfs ") && !banner.contains(&b'\n'),
        "Sandboxed vendor filesystem read failed",
    )?;
    bounded_bytes(&out, limit)
}

fn number(bytes: &[u8], radix: u32, limit: usize) -> Result<u32> {
    check(
        !bytes.is_empty() && bytes.len() <= limit && bytes.iter().all(u8::is_ascii_digit),
        "Malformed vendor inode listing",
    )?;
    let text = std::str::from_utf8(bytes).map_err(|_| Error("Malformed vendor inode listing"))?;
    u32::from_str_radix(text, radix).map_err(|_| Error("Malformed vendor inode listing"))
}

fn parse_listing(bytes: &[u8]) -> Result<Listing> {
    let mut entries = Listing::new();
    for row in bytes.split(|&b| b == b'\n').filter(|row| !row.is_empty()) {
        let mut iter = row.split(|&b| b == b'/');
        let fields: [Option<&[u8]>; 8] = std::array::from_fn(|_| iter.next());
        let [
            Some(b""),
            Some(inode),
            Some(mode),
            Some(_uid),
            Some(_gid),
            Some(name),
            Some(size),
            Some(b""),
        ] = fields
        else {
            return Err(Error("Malformed vendor inode listing"));
        };
        check(
            iter.next().is_none() && !name.is_empty() && name.len() <= 255 && !name.contains(&0),
            "Malformed vendor inode name",
        )?;
        if matches!(name, b"." | b"..") {
            continue;
        }
        let entry = Record {
            inode: number(inode, 10, 10)?,
            kind: number(mode, 8, 7)? & 0o170000,
            size: if size.is_empty() {
                0
            } else {
                number(size, 10, 10)? as usize
            },
        };
        check(
            entries.len() < 4096 && entries.insert(name.to_vec(), entry).is_none(),
            "Conflicting or oversized vendor inode listing",
        )?;
    }
    Ok(entries)
}

pub(crate) struct Ext4 {
    image: Sealed,
    cache: BTreeMap<u32, Listing>,
}

impl Ext4 {
    pub fn open(image: Sealed) -> Result<Self> {
        image.check_ext4_header()?;
        Ok(Self {
            image,
            cache: BTreeMap::new(),
        })
    }

    fn entries(&mut self, inode: u32) -> Result<&Listing> {
        if let std::collections::btree_map::Entry::Vacant(slot) = self.cache.entry(inode) {
            slot.insert(parse_listing(&run(
                &self.image,
                Query::List,
                inode,
                DIR_LIMIT,
            )?)?);
        }
        self.cache
            .get(&inode)
            .ok_or(Error("Could not read vendor directory"))
    }

    fn find(&mut self, path: &str) -> Result<Option<Record>> {
        let mut entry = Record {
            inode: 2,
            kind: DIRECTORY,
            size: 0,
        };
        for part in path.split('/') {
            check(
                entry.kind == DIRECTORY,
                "Unsafe vendor path crosses a non-directory",
            )?;
            let Some(found) = self.entries(entry.inode)?.get(part.as_bytes()) else {
                return Ok(None);
            };
            entry = *found;
        }
        Ok(Some(entry))
    }

    pub fn listing(&mut self, path: &str) -> Result<Vec<Vec<u8>>> {
        let entry = self
            .find(path)?
            .filter(|entry| entry.kind == DIRECTORY)
            .ok_or(Error("Required vendor directory missing or unsafe"))?;
        Ok(self.entries(entry.inode)?.keys().cloned().collect())
    }

    pub fn optional(&mut self, path: &str) -> Result<Option<Vec<u8>>> {
        let Some(entry) = self.find(path)? else {
            return Ok(None);
        };
        check(
            entry.kind == REGULAR && (1..=MAX_FILE).contains(&entry.size),
            "Required vendor file is unsafe or oversized",
        )?;
        let data = run(&self.image, Query::Read, entry.inode, entry.size)?;
        check(data.len() == entry.size, "Short vendor inode read")?;
        Ok(Some(data))
    }

    pub fn read(&mut self, path: &str) -> Result<Vec<u8>> {
        self.optional(path)?
            .ok_or(Error("Required vendor file missing"))
    }
}
