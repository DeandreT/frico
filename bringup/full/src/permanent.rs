// SPDX-License-Identifier: MIT
//! One pre-storage checkpoint. No background input reader survives it.
use std::ffi::CStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::Duration;

#[used]
pub static MARKER: [u8; 26] = *b"FRICO_PERMANENT_RETURN_V1\n";
pub type Request = Box<dyn FnOnce() -> io::Error>;

const DOWN: u16 = 114;
const UP: u16 = 115;
const POWER: u16 = 116;
const KEYS: [(&str, [u16; 4], u16); 3] = [
    ("gpio-keys", [0x19, 1, 1, 0x100], DOWN),
    ("pm8941_resin", [0; 4], UP),
    ("pm8941_pwrkey", [0; 4], POWER),
];

fn require(ok: bool) -> io::Result<()> {
    ok.then_some(())
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

// Linux asm-generic evdev ABI (ARM64). Return only initialized bytes.
fn query<const N: usize>(file: &File, nr: u32) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    let op = 0x80004500 | ((N as u32) << 16) | nr;
    // SAFETY: fixed read ioctls with a live buffer of the encoded size.
    let n = unsafe { libc::ioctl(file.as_raw_fd(), op as _, bytes.as_mut_ptr()) };
    require(if nr == 2 { n == 0 } else { n == N as i32 })?;
    Ok(bytes)
}

fn bit(code: u16) -> [u8; 96] {
    let mut bits = [0; 96];
    bits[usize::from(code / 8)] = 1 << (code % 8);
    bits
}

struct Key {
    state: File,
    events: File,
    code: u16,
}

fn discover() -> io::Result<Vec<Key>> {
    let mut keys = Vec::new();
    for item in fs::read_dir("/sys/class/input")? {
        let item = item?;
        if !item.file_name().as_encoded_bytes().starts_with(b"event") {
            continue;
        }
        let name = fs::read_to_string(item.path().join("device/name"))?;
        let Some(&(_, ids, code)) = KEYS.iter().find(|k| Some(k.0) == name.strip_suffix('\n'))
        else {
            continue;
        };
        require(!keys.iter().any(|k: &Key| k.code == code))?;
        let path = Path::new("/dev/input").join(item.file_name());
        let open = || {
            File::options()
                .read(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
                .open(&path)
        };
        // Open state first: gpio-keys samples on first open. EVIOCGKEY
        // flushes that client's key queue, so use a separate event client.
        let state = open()?;
        let events = open()?;
        let dev = fs::read_to_string(item.path().join("dev"))?;
        for fd in [&state, &events] {
            let id = fd.metadata()?.rdev();
            require(dev == format!("13:{}\n", libc::minor(id)) && libc::major(id) == 13)?;
            require(
                query::<8>(fd, 2)? == ids.map(u16::to_ne_bytes).concat()[..]
                    && query(fd, 0x21)? == bit(code),
            )?;
        }
        let clock = libc::CLOCK_MONOTONIC;
        // SAFETY: EVIOCSCLOCKID takes a pointer to a live clock ID.
        require(unsafe { libc::ioctl(events.as_raw_fd(), 0x400445a0 as _, &clock) } == 0)?;
        keys.push(Key {
            state,
            events,
            code,
        });
    }
    require(keys.len() == KEYS.len())?;
    Ok(keys)
}

fn now() -> io::Result<u64> {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: writable timespec, same clock selected on the input files.
    require(unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) } == 0)?;
    Ok(t.tv_sec as u64 * 1_000_000 + t.tv_nsec as u64 / 1000)
}

#[derive(Default)]
struct Sample {
    held: Option<u16>,
    edge: Option<(u16, bool, u64)>,
}

impl Sample {
    fn event(&mut self, code: u16, raw: &[u8]) -> io::Result<()> {
        let kind = u16::from_ne_bytes(raw[16..18].try_into().unwrap());
        let key = u16::from_ne_bytes(raw[18..20].try_into().unwrap());
        if kind == 0 && key == 0 {
            return Ok(()); // SYN_REPORT only; SYN_DROPPED cancels.
        }
        let value = i32::from_ne_bytes(raw[20..24].try_into().unwrap());
        require(
            kind == 1
                && key == code
                && key != POWER
                && matches!(value, 0 | 1)
                && self.edge.is_none(),
        )?;
        let sec = u64::from_ne_bytes(raw[..8].try_into().unwrap());
        let us = u64::from_ne_bytes(raw[8..16].try_into().unwrap());
        require(us < 1_000_000 && sec < u64::MAX / 1_000_000)?;
        self.edge = Some((code, value == 1, sec * 1_000_000 + us));
        Ok(())
    }
}

fn sample(keys: &mut [Key]) -> io::Result<Sample> {
    let mut result = Sample::default();
    for key in keys {
        let bits = query::<96>(&key.state, 0x18)?;
        if bits != [0; 96] {
            require(bits == bit(key.code) && key.code != POWER && result.held.is_none())?;
            result.held = Some(key.code);
        }
        let mut buf = [0; 24 * 16];
        match key.events.read(&mut buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
            Err(e) => return Err(e),
            Ok(n) => {
                require(n != 0 && n < buf.len() && n % 24 == 0)?;
                for raw in buf[..n].chunks_exact(24) {
                    result.event(key.code, raw)?;
                }
            }
        }
    }
    Ok(result)
}

const CYAN: &str = "0 255 255";
const MAGENTA: &str = "255 0 255";
const WHITE: &str = "255 255 255";

fn show(led: &Path, color: &str, touched: &mut bool) -> io::Result<()> {
    let read = |name| fs::read_to_string(led.join(name));
    let max = read("max_brightness")?;
    let max = max.trim();
    require(
        read("multi_index")?.trim() == "red green blue"
            && matches!(max, "255" | "511")
            && read("trigger")?
                .split_ascii_whitespace()
                .any(|x| x == "[none]"),
    )?;
    let color = color.replace("255", max);
    *touched = true;
    fs::write(led.join("multi_intensity"), format!("{color}\n"))?;
    fs::write(led.join("brightness"), format!("{max}\n"))?;
    require(read("brightness")?.trim() == max && read("multi_intensity")?.trim() == color)
}

fn clear(led: &Path) -> io::Result<()> {
    fs::write(led.join("brightness"), "0\n")?;
    require(fs::read_to_string(led.join("brightness"))?.trim() == "0")
}

// Microseconds on CLOCK_MONOTONIC. Only an initial Down can enter the loop.
fn gesture(
    mut read: impl FnMut() -> io::Result<Sample>,
    mut clock: impl FnMut() -> io::Result<u64>,
    mut pause: impl FnMut(),
    mut prompt: impl FnMut(&str) -> io::Result<()>,
) -> io::Result<u64> {
    let first = read()?;
    require(first.held == Some(DOWN) && first.edge.is_none())?;
    let mut since = clock()?;
    let deadline = since + 12_000_000;
    let mut last = since;
    // Every transition must agree with both the event and the snapshot.
    for (held, minimum, color) in [
        (Some(DOWN), 800_000, Some(CYAN)),
        (None, 300_000, Some(MAGENTA)),
        (Some(UP), 800_000, Some(WHITE)),
        (None, 300_000, None),
    ] {
        let mut shown = None;
        loop {
            pause();
            let s = read()?;
            let t = clock()?;
            require(t < deadline && t - last <= 150_000)?;
            last = t;
            if let Some((key, pressed, stamp)) = s.edge {
                let after = shown.ok_or(io::ErrorKind::InvalidData)?;
                require(stamp > after && stamp <= t && t - stamp <= 150_000)?;
                require(match held {
                    Some(code) => !pressed && key == code && s.held.is_none(),
                    None => pressed && key == UP && s.held == Some(UP),
                })?;
                since = t;
                break;
            }
            require(s.held == held)?;
            if shown.is_none() && t - since >= minimum {
                let Some(color) = color else {
                    return Ok(deadline);
                };
                prompt(color)?;
                shown = Some(clock()?);
            }
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

fn released(keys: &mut [Key], deadline: u64) -> io::Result<()> {
    let s = sample(keys)?;
    require(s.held.is_none() && s.edge.is_none() && now()? < deadline)
}

pub fn checkpoint(
    led: &Path,
    allowed: fn() -> bool,
    restart: fn(&CStr) -> io::Error,
) -> Option<Request> {
    if !allowed() {
        return None;
    }
    let mut keys = discover().ok()?;
    let mut touched = false;
    let result = gesture(
        || sample(&mut keys),
        now,
        || std::thread::sleep(Duration::from_millis(20)),
        |color| show(led, color, &mut touched),
    );
    if touched {
        clear(led).ok()?;
    }
    let deadline = result.ok()?;
    released(&mut keys, deadline).ok()?;
    Some(request(
        move || allowed() && discover().is_ok() && released(&mut keys, deadline).is_ok(),
        restart,
    ))
}

fn request(ready: impl FnOnce() -> bool + 'static, restart: fn(&CStr) -> io::Error) -> Request {
    Box::new(move || {
        if !ready() {
            return io::Error::other("permanent return cancelled at shutdown");
        }
        restart(c"bootloader")
    })
}

#[cfg(test)]
mod tests;
