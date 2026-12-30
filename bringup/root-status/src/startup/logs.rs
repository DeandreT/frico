// SPDX-License-Identifier: MIT
use super::{node, steamvr};
use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileExt, MetadataExt};

const WINDOW: usize = 64 * 1024;

// SteamVR can request the same repair via steam-health-check --repair-now.
// Both launch-time provisioning and recovery can enter the same routine.
pub(super) fn steam_health(text: &str) -> Option<u16> {
    let path_between = |prefix: &str, suffix: &str| {
        text.strip_prefix(prefix)
            .and_then(|s| s.strip_suffix(suffix))
            .is_some_and(|path| path.starts_with('/') && path.len() > 1 && !path.contains('\''))
    };
    if text == "Failed to find .install-complete sentinel file, repairing..."
        || path_between("Backing up precious Steam files to ", "...")
    {
        Some(5)
    } else if path_between("Attempting to reset unpacked '", "'")
        || path_between(
            "Failed to reset unpacked installation '",
            "'! This is a huge problem!",
        )
    {
        Some(6)
    } else {
        None
    }
}

// Only fixed events and a bounded VR_Init code survive projection.
pub(super) fn marker(source: &str, text: &str) -> Option<u16> {
    let s = text.trim_end();
    if s.contains("No space left on device") || s.contains("ENOSPC") {
        return Some(1);
    }
    if source == "steam" {
        return [
            ("XOpenDisplay failed", 2),
            ("unable to open display", 3),
            ("glXChooseVisual failed", 4),
            ("Repairing Steam", 5),
            ("Extracting Steam", 6),
            ("Unpacking Steam", 6),
        ]
        .into_iter()
        .find_map(|(body, n)| s.contains(body).then_some(n));
    }
    if s.contains("FATAL ERROR: Expecting only to run on either SM8650 or SM8250 but got platform ")
    {
        return Some(7);
    }
    if let Some((_, error)) = s.split_once("VR_Init error, exiting: ") {
        let code = error
            .strip_suffix(')')?
            .rsplit_once(" (")?
            .1
            .parse::<u16>()
            .ok()?;
        return (1..=999).contains(&code).then_some(1000 + code);
    }
    if source == "vrcompositor" {
        if s.ends_with("Direct mode: enabled") {
            return Some(8);
        }
        if s.find("Direct mode surface: 0x")
            .is_some_and(|i| steamvr::surface(&s[i..]))
        {
            return Some(9);
        }
        if s.find("HMD swapchain mode:")
            .is_some_and(|i| steamvr::swapchain(&s[i..]))
        {
            return Some(10);
        }
        if s.ends_with("No direct mode display!") {
            return Some(11);
        }
        if s.ends_with("CHmdWindowVulkanWSI: Failed to create direct mode surface") {
            return Some(12);
        }
        if s.contains("failed to wait for present") {
            return Some(13);
        }
    }
    [
        ("Startup Complete", 14),
        ("ASSERT", 15),
        ("Failed to start the controller stream", 16),
        ("Failed to load driver", 17),
        ("Unable to connect to pipe", 18),
        ("Permission denied", 19),
        ("Hmd Not Found (108)", 1108),
        ("Shared IPC Compositor Invalid Connect Response (307)", 1307),
    ]
    .into_iter()
    .find_map(|(body, n)| s.contains(body).then_some(n))
}

fn scan(data: &[u8], source: &str, events: &mut Vec<u16>) {
    for line in data.split(|&b| b == b'\n') {
        if line.len() <= 4096
            && !line.contains(&0)
            && let Ok(s) = std::str::from_utf8(line)
            && let Some(code) = marker(source, s)
            && events.last() != Some(&code)
        {
            events.push(code);
        }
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

pub(super) fn file(home: &File, name: &str, source: &str, uid: u32) -> Option<String> {
    let (file, meta) = open_log(home, name, uid).ok()?;
    let age = meta.modified().ok()?.elapsed().ok().map_or_else(
        || "?".into(),
        |v| v.as_secs().min(u32::MAX as u64).to_string(),
    );
    let len = meta.len();
    let cut = len > (2 * WINDOW) as u64;
    let mut events = Vec::new();
    if cut {
        let mut buf = vec![0; WINDOW];
        file.read_exact_at(&mut buf, 0).ok()?;
        if let Some(end) = buf.iter().rposition(|b| *b == b'\n') {
            scan(&buf[..end], source, &mut events);
        }
        file.read_exact_at(&mut buf, len - WINDOW as u64).ok()?;
        if let Some(start) = buf.iter().position(|b| *b == b'\n') {
            scan(&buf[start + 1..], source, &mut events);
        }
    } else {
        let mut buf = vec![0; len as usize];
        file.read_exact_at(&mut buf, 0).ok()?;
        scan(&buf, source, &mut events);
    }
    let mut out = format!("{age}/{}", u8::from(cut) + 2 * u8::from(events.len() > 6));
    if events.len() > 6 {
        events.drain(3..events.len() - 3);
    }
    for event in events {
        out.push_str(&format!("/{event}"));
    }
    Some(out)
}

pub(super) fn sample() -> String {
    let home = File::open("/home").ok();
    let mut out = String::new();
    for prefix in ["card", "renderD"] {
        if let Some(path) =
            node(prefix).and_then(|p| CString::new(p.as_os_str().as_encoded_bytes()).ok())
        {
            for mode in [libc::R_OK, libc::W_OK] {
                // SAFETY: access only; the device node is never opened.
                out.push(if unsafe { libc::access(path.as_ptr(), mode) } == 0 {
                    '1'
                } else {
                    '0'
                });
            }
        } else {
            out.push_str("??");
        }
    }
    for (name, source) in [
        ("vrstartup.txt", "vrstartup"),
        ("vrstartup.previous.txt", "vrstartup"),
        ("vrserver.txt", "vrserver"),
        ("vrserver.previous.txt", "vrserver"),
        ("vrcompositor.txt", "vrcompositor"),
        ("vrcompositor.previous.txt", "vrcompositor"),
        ("steam_output.log", "steam"),
    ] {
        out.push(' ');
        out.push_str(
            home.as_ref()
                .and_then(|h| file(h, name, source, 1000))
                .as_deref()
                .unwrap_or("?"),
        );
    }
    out
}
