// SPDX-License-Identifier: MIT
//! Read-only X11 core protocol probe inside the guest. Only gates readiness;
//! the host evaluates the independent Gamescope PNG.
use std::{
    io::{self, Read, Write},
    os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixStream},
    },
    time::Duration,
};

fn check(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other("unexpected X11 reply"))
    }
}
fn word(b: &[u8], n: usize) -> u32 {
    u32::from_le_bytes(b[n..n + 4].try_into().unwrap())
}
fn reply(
    s: &mut (impl Read + Write),
    op: u8,
    arg: u8,
    words: &[u32],
    seq: u16,
) -> io::Result<Vec<u8>> {
    s.write_all(&[op, arg, 1 + words.len() as u8, 0])?;
    for w in words {
        s.write_all(&w.to_le_bytes())?;
    }
    let mut b = vec![0; 32];
    s.read_exact(&mut b)?;
    check(b[0] == 1 && b[2..4] == seq.to_le_bytes())?;
    let len = word(&b, 4) as usize * 4;
    check(len <= 640 * 240 * 4)?;
    b.resize(32 + len, 0);
    s.read_exact(&mut b[32..])?;
    Ok(b)
}

pub fn ready(display: &str, challenge: Option<[u32; 2]>) -> io::Result<bool> {
    check(crate::wire::is_valid_display(display))?;
    let name = format!("/tmp/.X11-unix/X{}", &display[1..]);
    let address = SocketAddr::from_abstract_name(name.as_bytes())?;
    let mut s = UnixStream::connect_addr(&address).or_else(|_| UnixStream::connect(name))?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    s.set_write_timeout(Some(Duration::from_secs(2)))?;
    inspect_chart(&mut s, challenge)
}

#[cfg(test)]
fn inspect(s: impl Read + Write) -> io::Result<bool> {
    inspect_chart(s, None)
}

fn inspect_chart(mut s: impl Read + Write, challenge: Option<[u32; 2]>) -> io::Result<bool> {
    s.write_all(&[b'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0])?;
    let mut setup = [0; 8];
    s.read_exact(&mut setup)?;
    check(setup[0] == 1)?;
    let mut info = vec![0; usize::from(u16::from_le_bytes([setup[6], setup[7]])) * 4];
    s.read_exact(&mut info)?;
    check(info.len() >= 32 && info[22] == 0)?;
    let window = word(&reply(&mut s, 43, 0, &[], 1)?, 8);
    if window <= 1 {
        return Ok(false);
    }
    let attrs = reply(&mut s, 3, 0, &[window], 2)?;
    if attrs[26] != 2 || attrs[27] != 0 {
        return Ok(false);
    }
    let geom = reply(&mut s, 14, 0, &[window], 3)?;
    if word(&geom, 16) != 640 | (240 << 16) || !matches!(geom[1], 24 | 32) {
        return Ok(false);
    }
    // WM_NAME (39), STRING (31), zero offset, at most 64 bytes.
    let name = reply(&mut s, 20, 0, &[window, 39, 31, 0, 16], 4)?;
    if name[1] != 8
        || word(&name, 8) != 31
        || word(&name, 12) != 0
        || word(&name, 16) != 6
        || name.get(32..38) != Some(b"Monado")
    {
        return Ok(false);
    }
    let image = reply(&mut s, 73, 2, &[window, 0, 640 | (240 << 16), u32::MAX], 5)?;
    check(
        image[1] == geom[1]
            && word(&image, 8) == word(&attrs, 8)
            && image.len() == 32 + 640 * 240 * 4,
    )?;
    // Stock Xwayland depth 24 or 32, little-endian BGRX. Check both backgrounds
    // and the four orientation markers in each 8x4 grid.
    for eye in 0..2 {
        let matches = |x: usize, y: usize, rgb: [bool; 3]| {
            let p = 32 + 4 * (640 * y + 320 * eye + x);
            rgb.iter().enumerate().all(|(i, on)| {
                if *on {
                    image[p + 2 - i] >= 150
                } else {
                    image[p + 2 - i] <= 70
                }
            })
        };
        for y in [32, 206] {
            for x in [48, 160, 272] {
                if !matches(x, y, [eye == 0, eye == 1, false]) {
                    return Ok(false);
                }
            }
        }
        // Wait for this phase's cells, not just the invariant corner markers.
        if let Some(words) = challenge {
            for index in 0..32 {
                let bit = words[eye] & (1 << index) != 0;
                let rgb = if eye == 0 {
                    [false, bit, true]
                } else {
                    [true, !bit, bit]
                };
                if !matches(90 + 20 * (index % 8), 75 + 30 * (index / 8), rgb) {
                    return Ok(false);
                }
            }
            continue;
        }
        for (x, y, bit) in [
            (90, 75, true),
            (230, 75, false),
            (90, 165, false),
            (230, 165, false),
        ] {
            let color = if eye == 0 {
                [false, bit, true]
            } else {
                [true, !bit, bit]
            };
            if !matches(x, y, color) {
                return Ok(false);
            }
        }
    }
    Ok(word(&reply(&mut s, 43, 0, &[], 6)?, 8) == window)
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Transcript(io::Cursor<Vec<u8>>);
    impl Read for Transcript {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }
    impl Write for Transcript {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    fn record(seq: u16, extra: usize) -> Vec<u8> {
        let mut b = vec![0; 32 + extra];
        b[0] = 1;
        b[2..4].copy_from_slice(&seq.to_le_bytes());
        b[4..8].copy_from_slice(&((extra / 4) as u32).to_le_bytes());
        b
    }
    fn fixture() -> Vec<u8> {
        let mut data = vec![0; 40];
        data[0] = 1;
        data[6] = 8;
        let mut focus = record(1, 0);
        focus[8] = 42;
        data.extend(focus);
        let mut attrs = record(2, 12);
        attrs[26] = 2;
        attrs[8] = 33;
        data.extend(attrs);
        let mut geometry = record(3, 0);
        geometry[1] = 24;
        geometry[16..20].copy_from_slice(&[128, 2, 240, 0]);
        data.extend(geometry);
        let mut title = record(4, 8);
        title[1] = 8;
        title[8] = 31;
        title[16] = 6;
        title[32..38].copy_from_slice(b"Monado");
        data.extend(title);
        let mut image = record(5, 640 * 240 * 4);
        image[1] = 24;
        image[8] = 33;
        for (n, pixel) in image[32..].chunks_exact_mut(4).enumerate() {
            let (x, y) = (n % 320, n / 640);
            let right = n % 640 >= 320;
            let bgr = if (80..240).contains(&x) && (60..180).contains(&y) {
                match (right, x < 100 && y < 90) {
                    (false, true) => [255, 255, 0],
                    (false, false) => [255, 0, 0],
                    (true, true) => [255, 0, 255],
                    (true, false) => [0, 255, 255],
                }
            } else if right {
                [0, 255, 0]
            } else {
                [0, 0, 255]
            };
            pixel[..3].copy_from_slice(&bgr);
        }
        data.extend(image);
        let mut last = record(6, 0);
        last[8] = 42;
        data.extend(last);
        data
    }
    #[test]
    fn focused_mapped_monado_window_with_both_eyes() {
        let data = fixture();
        let run = |bytes| inspect(Transcript(io::Cursor::new(bytes))).unwrap_or(false);
        assert!(run(data.clone()));
        // Map state, override redirect, title, right marker, final focus.
        for offset in [
            72 + 26,
            72 + 27,
            116 + 32 + 32,
            188 + 32 + (75 * 640 + 410) * 4,
            data.len() - 24,
        ] {
            let mut wrong = data.clone();
            wrong[offset] ^= 255;
            assert!(!run(wrong));
        }
    }
}
