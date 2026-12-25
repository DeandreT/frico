// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Guest `ok` and `fail` smoke probe implementations.

use std::ffi::CStr;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::command::{CommandError, Reply, run_fixed};

const OK_TOTAL_DEADLINE: Duration = Duration::from_secs(20);
const QUERY_DEADLINE: Duration = Duration::from_secs(5);
const GETCONF_LIMIT: usize = 256;
const VERSION_LIMIT: usize = 4096;
const COMM_LIMIT: usize = 256;
const OS_RELEASE_LIMIT: usize = 16 * 1024;
const MAX_HASH_FILE_BYTES: u64 = 64 * 1024 * 1024;

pub const DELIBERATE_FAIL_EXIT_CODE: u8 = 42;

const CRITICAL_MEMBERS: [(&str, &str); 3] = [
    ("FRICO_SF_SYSTEMD_SHA256", "/usr/lib/systemd/systemd"),
    (
        "FRICO_SF_LIBSYSTEMD_SHA256",
        "/usr/lib/libsystemd.so.0.40.0",
    ),
    ("FRICO_SF_LIBC_SHA256", "/usr/lib/libc.so.6"),
];

pub fn write_fail<W: Write>(out: &mut W) -> io::Result<()> {
    writeln!(out, "FRICO_SF_FAIL_SERVICE_RAN=1")?;
    writeln!(
        out,
        "FRICO_SF_FAIL_SERVICE_INTENDED_RC={DELIBERATE_FAIL_EXIT_CODE}"
    )?;
    out.flush()
}

pub fn run_ok<W: Write>(out: &mut W) -> io::Result<()> {
    let deadline = Instant::now() + OK_TOTAL_DEADLINE;
    let uname = read_uname();
    let pagesize = read_pagesize();
    let long_bit = usize::BITS;
    let pid1_comm = read_pid1_comm(Path::new("/proc/1/comm"));
    let pid1_exe = read_pid1_exe(Path::new("/proc/1/exe"));
    let (os_id, os_codename) = read_os_release(Path::new("/etc/os-release"));
    let member_hashes = [
        hash_regular_file(Path::new(CRITICAL_MEMBERS[0].1)).unwrap_or_default(),
        hash_regular_file(Path::new(CRITICAL_MEMBERS[1].1)).unwrap_or_default(),
        hash_regular_file(Path::new(CRITICAL_MEMBERS[2].1)).unwrap_or_default(),
    ];

    write_ok(
        out,
        &OkFacts {
            uname_s: uname.0,
            uname_m: uname.1,
            uname_r: uname.2,
            pagesize,
            long_bit,
            pid1_comm,
            pid1_exe,
            os_id,
            os_codename,
            member_hashes,
        },
        |program, args, limit| {
            run_fixed(
                program,
                args,
                limit,
                deadline.min(Instant::now() + QUERY_DEADLINE),
            )
        },
    )
}

#[derive(Debug)]
struct OkFacts {
    uname_s: String,
    uname_m: String,
    uname_r: String,
    pagesize: Option<usize>,
    long_bit: u32,
    pid1_comm: String,
    pid1_exe: String,
    os_id: String,
    os_codename: String,
    member_hashes: [String; 3],
}

fn write_ok<W, F>(out: &mut W, facts: &OkFacts, mut exec: F) -> io::Result<()>
where
    W: Write,
    F: FnMut(&str, &[&str], usize) -> Result<Reply, CommandError>,
{
    let glibc_conf = exec("/usr/bin/getconf", &["GNU_LIBC_VERSION"], GETCONF_LIMIT)
        .ok()
        .and_then(|reply| parse_first_printable_line(&reply, 128))
        .unwrap_or_default();

    let bash_version = exec("/usr/bin/bash", &["--version"], VERSION_LIMIT)
        .ok()
        .and_then(|reply| parse_bash_version(&reply))
        .unwrap_or_default();

    let systemctl_version = exec("/usr/bin/systemctl", &["--version"], VERSION_LIMIT)
        .ok()
        .and_then(|reply| parse_first_printable_line(&reply, 256))
        .unwrap_or_default();

    writeln!(out, "FRICO_SF_OK_SERVICE_START=1")?;
    writeln!(out, "FRICO_SF_UNAME_S={}", facts.uname_s)?;
    writeln!(out, "FRICO_SF_UNAME_M={}", facts.uname_m)?;
    writeln!(out, "FRICO_SF_UNAME_R={}", facts.uname_r)?;
    match facts.pagesize {
        Some(size) => writeln!(out, "FRICO_SF_PAGESIZE={size}")?,
        None => writeln!(out, "FRICO_SF_PAGESIZE=")?,
    }
    writeln!(out, "FRICO_SF_LONG_BIT={}", facts.long_bit)?;
    writeln!(out, "FRICO_SF_GLIBC_CONF={glibc_conf}")?;
    writeln!(out, "FRICO_SF_BASH_VERSION={bash_version}")?;
    writeln!(out, "FRICO_SF_PID1_COMM={}", facts.pid1_comm)?;
    writeln!(out, "FRICO_SF_PID1_EXE={}", facts.pid1_exe)?;
    writeln!(out, "FRICO_SF_OS_ID={}", facts.os_id)?;
    writeln!(out, "FRICO_SF_OS_CODENAME={}", facts.os_codename)?;
    writeln!(out, "FRICO_SF_SYSTEMCTL_VERSION={systemctl_version}")?;
    for ((field, _), digest) in CRITICAL_MEMBERS.iter().zip(facts.member_hashes.iter()) {
        writeln!(out, "{field}={digest}")?;
    }
    writeln!(out, "FRICO_SF_OK_SERVICE_RAN=1")?;
    out.flush()
}

fn read_uname() -> (String, String, String) {
    // SAFETY: `libc::utsname` is a plain-old-data C struct of byte arrays, valid when zeroed.
    let mut info: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid writable `libc::utsname` pointer.
    if unsafe { libc::uname(&mut info) } != 0 {
        return (String::new(), String::new(), String::new());
    }
    (
        c_field(&info.sysname),
        c_field(&info.machine),
        c_field(&info.release),
    )
}

fn c_field(buf: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&ch| ch != 0)
        .map(|&ch| ch as u8)
        .collect();
    if bytes.is_empty() {
        return String::new();
    }
    let mut nul_terminated = bytes;
    nul_terminated.push(0);
    let Ok(cstr) = CStr::from_bytes_with_nul(&nul_terminated) else {
        return String::new();
    };
    cstr.to_str()
        .ok()
        .and_then(|s| sanitize_single_line(s, 128))
        .unwrap_or_default()
}

fn read_pagesize() -> Option<usize> {
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no memory preconditions.
    let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(raw).ok().filter(|&size| size > 0)
}

fn read_bounded_file(path: &Path, limit: usize, nofollow: bool) -> io::Result<Vec<u8>> {
    let mut flags = libc::O_NONBLOCK | libc::O_CLOEXEC;
    if nofollow {
        flags |= libc::O_NOFOLLOW;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "input exceeds cap",
        ));
    }
    Ok(bytes)
}

fn read_pid1_comm(path: &Path) -> String {
    read_bounded_file(path, COMM_LIMIT, true)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|text| text.lines().next().map(str::to_owned))
        .and_then(|line| sanitize_single_line(&line, 128))
        .unwrap_or_default()
}

fn read_pid1_exe(path: &Path) -> String {
    fs::read_link(path)
        .ok()
        .and_then(|target| target.to_str().map(str::to_owned))
        .and_then(|text| sanitize_single_line(&text, 256))
        .unwrap_or_default()
}

fn read_os_release(path: &Path) -> (String, String) {
    // `/etc/os-release` is legitimately a symlink to `../usr/lib/os-release`.
    let Ok(bytes) = read_bounded_file(path, OS_RELEASE_LIMIT, false) else {
        return (String::new(), String::new());
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return (String::new(), String::new());
    };
    parse_os_release(&text)
}

fn parse_os_release(text: &str) -> (String, String) {
    let mut os_id = String::new();
    let mut os_codename = String::new();
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(value) = line.strip_prefix("ID=") {
            os_id = sanitize_single_line(value, 128).unwrap_or_default();
        } else if let Some(value) = line.strip_prefix("VERSION_CODENAME=") {
            os_codename = sanitize_single_line(value, 128).unwrap_or_default();
        }
    }
    (os_id, os_codename)
}

fn parse_first_printable_line(reply: &Reply, max_len: usize) -> Option<String> {
    if reply.code != 0 {
        return None;
    }
    let text = std::str::from_utf8(&reply.bytes).ok()?;
    let first = text.split('\n').next()?;
    sanitize_single_line(first.trim_end_matches('\r'), max_len)
}

pub fn parse_bash_version(reply: &Reply) -> Option<String> {
    if reply.code != 0 {
        return None;
    }
    let text = std::str::from_utf8(&reply.bytes).ok()?;
    let first = text.split('\n').next()?.trim_end_matches('\r');
    let rest = first.strip_prefix("GNU bash, version ")?;
    let token = rest.split_ascii_whitespace().next()?;
    if token.is_empty() || token.len() > 64 {
        return None;
    }
    let bytes = token.as_bytes();
    if !bytes[0].is_ascii_digit() {
        return None;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'(' | b')'))
    {
        return None;
    }
    Some(token.to_owned())
}

fn sanitize_single_line(value: &str, max_len: usize) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.len() > max_len {
        return None;
    }
    if !trimmed.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return None;
    }
    Some(trimmed.to_owned())
}

pub fn hash_regular_file(path: &Path) -> Option<String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_HASH_FILE_BYTES {
        return None;
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(size) => {
                total = total.checked_add(size as u64)?;
                if total > MAX_HASH_FILE_BYTES {
                    return None;
                }
                hasher.update(&buf[..size]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(encode_hex_lower(&hasher.finalize()))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "frico-sf-probe-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn parses_exact_bash_version_token_only() {
        let reply = Reply {
            code: 0,
            bytes: b"GNU bash, version 5.3.3(1)-release (aarch64-unknown-linux-gnu)\nCopyright (C) 2025 Free Software Foundation, Inc.\n".to_vec(),
        };
        assert_eq!(
            parse_bash_version(&reply).as_deref(),
            Some("5.3.3(1)-release")
        );

        for bad in [
            Reply {
                code: 1,
                bytes: b"GNU bash, version 5.3.3(1)-release\n".to_vec(),
            },
            Reply {
                code: 0,
                bytes: b"not bash 5.3.3\n".to_vec(),
            },
            Reply {
                code: 0,
                bytes: b"GNU bash, version $(id)\n".to_vec(),
            },
            Reply {
                code: 0,
                bytes: b"GNU bash, version \n".to_vec(),
            },
            Reply {
                code: 0,
                bytes: b"GNU bash, version 5.3.3;evil\n".to_vec(),
            },
        ] {
            assert_eq!(parse_bash_version(&bad), None);
        }
    }

    #[test]
    fn parses_os_release_through_symlink_and_hashes_regular_files_only() {
        let dir = temp_dir("fs");
        let real_os = dir.join("usr-os-release");
        fs::write(
            &real_os,
            "NAME=\"SteamOS\"\nID=steamos\nVERSION_CODENAME=holo\n",
        )
        .expect("write os-release");
        let link_os = dir.join("etc-os-release");
        symlink(&real_os, &link_os).expect("symlink os-release");
        assert_eq!(
            read_os_release(&link_os),
            ("steamos".to_owned(), "holo".to_owned())
        );

        let payload = dir.join("member.bin");
        fs::write(&payload, b"abc").expect("write member");
        assert_eq!(
            hash_regular_file(&payload).as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        let payload_link = dir.join("member-link");
        symlink(&payload, &payload_link).expect("symlink member");
        assert_eq!(hash_regular_file(&payload_link), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn emits_all_ok_and_fail_contract_markers() {
        let mut ok_buf = Vec::new();
        let facts = OkFacts {
            uname_s: "Linux".to_owned(),
            uname_m: "aarch64".to_owned(),
            uname_r: "6.12.117+deb13-arm64".to_owned(),
            pagesize: Some(4096),
            long_bit: 64,
            pid1_comm: "systemd".to_owned(),
            pid1_exe: "/usr/lib/systemd/systemd".to_owned(),
            os_id: "steamos".to_owned(),
            os_codename: "holo".to_owned(),
            member_hashes: ["a".repeat(64), "b".repeat(64), "c".repeat(64)],
        };
        let mut seen = Vec::new();
        write_ok(&mut ok_buf, &facts, |program, args, _| {
            seen.push((
                program.to_owned(),
                args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            ));
            match (program, args) {
                ("/usr/bin/getconf", ["GNU_LIBC_VERSION"]) => Ok(Reply {
                    code: 0,
                    bytes: b"glibc 2.42\n".to_vec(),
                }),
                ("/usr/bin/bash", ["--version"]) => Ok(Reply {
                    code: 0,
                    bytes: b"GNU bash, version 5.3.3(1)-release (aarch64-unknown-linux-gnu)\n"
                        .to_vec(),
                }),
                ("/usr/bin/systemctl", ["--version"]) => Ok(Reply {
                    code: 0,
                    bytes: b"systemd 257 (257.7-2.2-arch)\n+PAM +SECCOMP\n".to_vec(),
                }),
                _ => Err(CommandError::Spawn),
            }
        })
        .expect("write ok");

        assert_eq!(
            seen,
            vec![
                (
                    "/usr/bin/getconf".to_owned(),
                    vec!["GNU_LIBC_VERSION".to_owned()]
                ),
                ("/usr/bin/bash".to_owned(), vec!["--version".to_owned()]),
                (
                    "/usr/bin/systemctl".to_owned(),
                    vec!["--version".to_owned()]
                ),
            ]
        );
        let ok_text = String::from_utf8(ok_buf).expect("utf8");
        let lines: Vec<&str> = ok_text.lines().collect();
        assert_eq!(lines[0], "FRICO_SF_OK_SERVICE_START=1");
        assert!(lines.contains(&"FRICO_SF_GLIBC_CONF=glibc 2.42"));
        assert!(lines.contains(&"FRICO_SF_BASH_VERSION=5.3.3(1)-release"));
        assert!(lines.contains(&"FRICO_SF_SYSTEMCTL_VERSION=systemd 257 (257.7-2.2-arch)"));
        assert!(lines.contains(&"FRICO_SF_OK_SERVICE_RAN=1"));

        let mut fail_buf = Vec::new();
        write_fail(&mut fail_buf).expect("write fail");
        assert_eq!(
            String::from_utf8(fail_buf).expect("utf8"),
            "FRICO_SF_FAIL_SERVICE_RAN=1\nFRICO_SF_FAIL_SERVICE_INTENDED_RC=42\n"
        );
    }
}
