// SPDX-License-Identifier: MIT
//! Optional steamos-side client. Only the driver touches the radio or the bond record.
use std::io;
use std::os::fd::FromRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixDatagram;
use std::process::ExitCode;
use std::time::{Duration, Instant};

const SOCKET: &str = "/run/user/1000/pico4-station";
const WAIT: Duration = Duration::from_secs(5);
const HANDS: [&str; 2] = ["left", "right"];

fn invalid() -> io::Error {
    io::Error::other("station unavailable or unexpected response")
}

fn identity() -> io::Result<(u64, u64)> {
    let m = std::fs::symlink_metadata(SOCKET)?;
    if !m.file_type().is_socket() || m.uid() != 1000 || m.mode() & 0o777 != 0o600 {
        return Err(invalid());
    }
    Ok((m.dev(), m.ino()))
}

fn request(id: (u64, u64), text: &str) -> io::Result<UnixDatagram> {
    // SAFETY: no pointers; transfer the new fd once. Use the packet-oriented
    // connect/send/recv methods so each reply retains its message boundary.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let socket = unsafe { UnixDatagram::from_raw_fd(fd) };
    socket.set_write_timeout(Some(WAIT))?;
    socket.connect(SOCKET)?;
    if identity()? != id || socket.send(text.as_bytes())? != text.len() {
        return Err(invalid());
    }
    Ok(socket)
}

fn packet(socket: &UnixDatagram, until: Instant) -> io::Result<String> {
    socket.set_read_timeout(Some(until.saturating_duration_since(Instant::now())))?;
    let mut buf = [0; 96]; // driver formats into char[96], including its terminator
    let n = socket.recv(&mut buf)?;
    if n == 0 || n == buf.len() {
        return Err(invalid());
    }
    Ok(std::str::from_utf8(&buf[..n])
        .map_err(|_| invalid())?
        .to_owned())
}

fn serial(s: &str) -> bool {
    (1..=17).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
}

fn status(text: &str) -> io::Result<[&'static str; 2]> {
    let (left, right) = text.split_once('\n').ok_or_else(invalid)?;
    let mut states = ["unknown"; 2];
    for (i, line) in [left, right].into_iter().enumerate() {
        let (hand, state) = line.split_once(' ').ok_or_else(invalid)?;
        if hand != HANDS[i] {
            return Err(invalid());
        }
        states[i] = match state {
            "disconnected" => "unknown",
            "disconnected paired" => "away",
            s if s.strip_prefix("connected ").is_some_and(serial) => "connected",
            _ => return Err(invalid()),
        };
    }
    Ok(states)
}

fn follow(i: usize, mut read: impl FnMut() -> io::Result<String>) -> io::Result<&'static str> {
    let mut listening = false;
    loop {
        let line = read()?;
        if line.ends_with(" (pairing not stopped)") {
            return Ok("stop-failed");
        }
        let fields: Vec<_> = line.split(' ').collect();
        match fields.as_slice() {
            ["pairing", h] if *h == HANDS[i] && !listening => listening = true,
            ["connected", h, s] if listening && *h == HANDS[1 - i] && serial(s) => continue,
            ["paired", h, s] if listening && *h == HANDS[i] && serial(s) => return Ok("paired"),
            ["timeout", h] if listening && *h == HANDS[i] => return Ok("timeout"),
            ["busy", h] if *h == HANDS[i] => return Ok("busy"),
            ["refused", h] if *h == HANDS[i] => return Ok("refused"),
            ["noreply", h] if *h == HANDS[i] => return Ok("noreply"),
            _ => return Err(invalid()),
        }
    }
}

fn run(op: &str) -> io::Result<String> {
    // SAFETY: getuid has no preconditions.
    if unsafe { libc::getuid() } != 1000 {
        return Err(invalid());
    }
    let id = identity()?;
    let observe = || status(&packet(&request(id, "status")?, Instant::now() + WAIT)?);
    let states = observe()?;
    if op == "status" {
        return Ok(states.join(" "));
    }
    let i = HANDS.iter().position(|&h| h == op).ok_or_else(invalid)?;
    // A fresh home cannot tell a sleeping stock bond from a missing hand.
    if states[i] != "unknown" {
        return Ok(states[i].into());
    }
    std::thread::sleep(Duration::from_secs(20));
    let current = observe()?[i];
    if current != "unknown" {
        return Ok(current.into());
    }
    let socket = request(id, &format!("pair {op} 60"))?;
    let until = Instant::now() + Duration::from_secs(65);
    Ok(follow(i, || packet(&socket, until))?.into())
}

fn main() -> ExitCode {
    let op = std::env::args().nth(1).unwrap_or_default();
    match run(&op) {
        Ok(result) => {
            println!("{result}");
            ExitCode::SUCCESS
        }
        Err(_) => {
            println!("unavailable");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stock_reconnect_and_sleep_are_protected() {
        assert_eq!(
            status("left connected fixture\nright disconnected paired").unwrap(),
            ["connected", "away"]
        );
        assert_eq!(
            status("left disconnected\nright disconnected").unwrap(),
            ["unknown"; 2]
        );
        for s in [
            "left disconnected\nright disconnected pair",
            "right disconnected\nleft disconnected",
            "left connected \nright disconnected",
        ] {
            assert!(status(s).is_err());
        }
    }

    #[test]
    fn only_the_requested_hand_can_finish() {
        let check = |s: &str| {
            let mut lines = s.lines();
            follow(0, || lines.next().map(String::from).ok_or_else(invalid))
        };
        assert_eq!(
            check("pairing left\nconnected right fixture\npaired left fixture").unwrap(),
            "paired"
        );
        assert_eq!(
            check("pairing left\npaired left fixture (pairing not stopped)").unwrap(),
            "stop-failed"
        );
        for s in ["busy", "refused", "noreply"] {
            assert_eq!(check(&format!("{s} left")).unwrap(), s);
        }
        assert_eq!(check("pairing left\ntimeout left").unwrap(), "timeout");
        for s in [
            "paired left fixture",
            "pairing left\npaired right fixture",
            "pairing left",
            "error request",
        ] {
            assert!(check(s).is_err());
        }
    }
}
