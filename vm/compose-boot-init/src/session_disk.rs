// SPDX-License-Identifier: MIT

use std::{
    fs::{File, OpenOptions, symlink_metadata},
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
    time::{Duration, Instant},
};

use compose_boot_init::{Check, bounded_read, is_hex, read_marker};

use crate::pins::Pins;

pub const ENABLED: bool = cfg!(feature = "session-disk");
const POLICY: &str = "foss-compose-user-xr-audio-disk-v1";
const FLAG: &str = "/boot-session-disk";
const CMDLINE: &[u8] = b"console=ttyAMA0,115200 rdinit=/init panic=-1 loglevel=4\n";
const FAIL: &str = "session_disk_nonce";
const CHALLENGE: &str = "FRICO_SESSION_DISK_CHALLENGE ";
const LINE_BYTES: usize = CHALLENGE.len() + 32 + 1;
const TIMEOUT: Duration = Duration::from_secs(15);
const INITRD_START: u64 = 0x6000_0000;
const INITRD_LIMIT: u64 = INITRD_START + 512 * 1024 * 1024;
const CHOSEN: &str = "/sys/firmware/devicetree/base/chosen";

pub fn verify_profile() -> Check {
    let marked = read_marker(Path::new(FLAG), (0, 0), POLICY, "session_disk_profile")?;
    if marked != ENABLED {
        return Err("session_disk_profile");
    }
    if ENABLED
        && (!matches!(
            symlink_metadata("/boot-nonce"),
            Err(error) if error.kind() == io::ErrorKind::NotFound
        ) || bounded_read("/proc/cmdline", 1024).map_err(|_| "session_disk_cmdline")?
            != CMDLINE)
    {
        return Err("session_disk_profile");
    }
    Ok(())
}

struct SerialMode {
    file: File,
    saved: libc::termios,
}

impl SerialMode {
    fn new() -> Check<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_NONBLOCK)
            .open("/dev/ttyAMA0")
            .map_err(|_| FAIL)?;
        let fd = file.as_raw_fd();
        // SAFETY: tcgetattr initializes the termios value on success.
        let mut saved = std::mem::MaybeUninit::<libc::termios>::uninit();
        if unsafe { libc::tcgetattr(fd, saved.as_mut_ptr()) } != 0 {
            return Err(FAIL);
        }
        // SAFETY: the call succeeded and both termios values are valid.
        let saved = unsafe { saved.assume_init() };
        let mut raw = saved;
        unsafe { libc::cfmakeraw(&mut raw) };
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &raw) } != 0 {
            return Err(FAIL);
        }
        Ok(Self { file, saved })
    }
}

impl Drop for SerialMode {
    fn drop(&mut self) {
        // SAFETY: the owned file is open and saved is valid from tcgetattr.
        unsafe { libc::tcsetattr(self.file.as_raw_fd(), libc::TCSAFLUSH, &self.saved) };
    }
}

fn parse_nonce(raw: &[u8]) -> Check<&str> {
    std::str::from_utf8(raw)
        .ok()
        .and_then(|line| line.strip_prefix(CHALLENGE))
        .and_then(|nonce| nonce.strip_suffix('\n'))
        .filter(|nonce| is_hex(nonce, 32))
        .ok_or(FAIL)
}

fn chosen_address(field: &str) -> Check<u64> {
    let raw = bounded_read(&format!("{CHOSEN}/{field}"), 8).map_err(|_| "session_disk_layout")?;
    match raw.as_slice() {
        [a, b, c, d] => Ok(u64::from(u32::from_be_bytes([*a, *b, *c, *d]))),
        [a, b, c, d, e, f, g, h] => Ok(u64::from_be_bytes([*a, *b, *c, *d, *e, *f, *g, *h])),
        _ => Err("session_disk_layout"),
    }
}

pub fn receive_nonce(pins: &Pins<'_>, negative: bool) -> Check<String> {
    let start = chosen_address("linux,initrd-start")?;
    let end = chosen_address("linux,initrd-end")?;
    if start != INITRD_START || end <= start || end > INITRD_LIMIT {
        return Err("session_disk_layout");
    }
    let mut serial = SerialMode::new()?;
    let mode = if negative { "no-wireplumber" } else { "routed" };
    {
        let mut output = io::stdout().lock();
        writeln!(output, "FRICO_SESSION_DISK_LAYOUT {start:08x} {end:08x}").map_err(|_| FAIL)?;
        writeln!(
            output,
            "FRICO_SESSION_DISK_READY {POLICY} {mode} {} {}",
            pins.volume, pins.witness
        )
        .and_then(|()| output.flush())
        .map_err(|_| FAIL)?;
    }
    let deadline = Instant::now() + TIMEOUT;
    let mut line = [0; LINE_BYTES + 1];
    let mut used = 0;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(FAIL);
        }
        let mut poll = libc::pollfd {
            fd: serial.file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout = (deadline - now).as_millis().max(1) as i32;
        // SAFETY: poll points to one initialized record while the file is open.
        if unsafe { libc::poll(&mut poll, 1, timeout) } != 1 || poll.revents != libc::POLLIN {
            return Err(FAIL);
        }
        let size = serial.file.read(&mut line[used..]).map_err(|_| FAIL)?;
        used += size;
        if size == 0 || used > LINE_BYTES {
            return Err(FAIL);
        }
        if line[..used].contains(&b'\n') {
            return parse_nonce(&line[..used]).map(str::to_owned);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_one_exact_challenge_and_refuses_other_input() {
        let nonce = "0123456789abcdef0123456789abcdef";
        let valid = format!("{CHALLENGE}{nonce}\n");
        assert_eq!(parse_nonce(valid.as_bytes()), Ok(nonce));
        for invalid in [
            String::new(),
            format!("{nonce}\n"),
            format!("{CHALLENGE}{nonce}"),
            format!("{CHALLENGE}{}\n", nonce.to_uppercase()),
            format!("{CHALLENGE}{nonce}\r\n"),
            format!("{valid}{valid}"),
        ] {
            assert_eq!(parse_nonce(invalid.as_bytes()), Err(FAIL));
        }
    }
}
