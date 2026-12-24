// SPDX-License-Identifier: MIT

use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Seek, Write, pipe},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

use crate::process::{Process, TERM_GRACE};

pub const MAX_CAPTURE: u64 = 512 * 1024;

pub fn read_frame(path: &Path) -> Result<Vec<u8>, &'static str> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "capture_size")?;
    let before = file.metadata().map_err(|_| "capture_size")?;
    if !before.is_file() || before.len() == 0 {
        return Err("capture_size");
    }
    if before.len() > MAX_CAPTURE {
        return Err("screenshot_too_large");
    }
    let mut bytes = Vec::with_capacity(before.len() as usize);
    (&file)
        .take(MAX_CAPTURE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "capture_size")?;
    let after = file.metadata().map_err(|_| "capture_size")?;
    if bytes.len() as u64 > MAX_CAPTURE {
        return Err("screenshot_too_large");
    }
    if bytes.len() as u64 != before.len()
        || after.len() != before.len()
        || (
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
        ) != (
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec(),
        )
    {
        return Err("capture_size");
    }
    Ok(bytes)
}

pub fn hash_frame(mut command: Command, directory: &Path, bytes: &[u8]) -> io::Result<String> {
    // Hash and serialize the same snapshot, without a blocking stdin pipe
    // or giving the applet another name to reopen.
    let path = directory.join("capture-snapshot");
    let mut snapshot = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    fs::remove_file(path)?;
    snapshot.write_all(bytes)?;
    snapshot.rewind()?;
    let (reader, writer) = pipe()?;
    command.stdin(snapshot).stdout(writer).stderr(Stdio::null());
    let mut child = Process::spawn(&mut command)?;
    drop(command);
    if child.wait_bounded(Duration::from_secs(5), TERM_GRACE)? != 0 {
        return Err(io::Error::other("checksum command"));
    }
    let mut line = String::new();
    reader.take(129).read_to_string(&mut line)?;
    let digest = line.split_ascii_whitespace().next().unwrap_or("");
    if line.len() > 128
        || digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(io::Error::other("checksum output"));
    }
    Ok(digest.into())
}

pub fn write_frame(out: &mut impl Write, bytes: &[u8], digest: &str) -> io::Result<()> {
    const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    writeln!(
        out,
        "FRICO_PNG_SIZE={}\nFRICO_PNG_SHA256={digest}\nFRICO_PNG_BEGIN",
        bytes.len()
    )?;
    for row in bytes.chunks(57) {
        let mut line = [0; 77];
        let mut end = 0;
        for triple in row.chunks(3) {
            let a = triple[0];
            let b = triple.get(1).copied().unwrap_or(0);
            let c = triple.get(2).copied().unwrap_or(0);
            line[end..end + 4].copy_from_slice(&[
                BASE64[(a >> 2) as usize],
                BASE64[(((a & 3) << 4) | (b >> 4)) as usize],
                if triple.len() > 1 {
                    BASE64[(((b & 15) << 2) | (c >> 6)) as usize]
                } else {
                    b'='
                },
                if triple.len() > 2 {
                    BASE64[(c & 63) as usize]
                } else {
                    b'='
                },
            ]);
            end += 4;
        }
        line[end] = b'\n';
        out.write_all(&line[..=end])?;
    }
    writeln!(out, "FRICO_PNG_END")
}
