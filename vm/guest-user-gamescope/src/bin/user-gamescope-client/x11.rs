// SPDX-License-Identifier: MIT
//! Small, bounded X11 subset for one fixed test window on a guest Unix socket.

use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    time::Duration,
};

use super::{DISPLAY_HEIGHT, DISPLAY_WIDTH, KEYCODE};

const SOCKET_TIMEOUT: Duration = Duration::from_secs(120);
const SETUP_LIMIT: usize = 32 * 1024;
const PENDING_LIMIT: usize = 64;
type Packet = [u8; 32];

pub(super) fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn le16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

pub(super) fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

pub(super) fn display_number(value: &str) -> io::Result<u8> {
    let digits = value
        .strip_prefix(':')
        .ok_or(invalid("not a local display"))?;
    let digits = digits.strip_suffix(".0").unwrap_or(digits);
    if digits.is_empty() || digits.len() > 2 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("invalid display number"));
    }
    digits.parse().map_err(io::Error::other)
}

pub(super) struct Setup {
    pub base: u32,
    pub root: u32,
}

impl Setup {
    fn read(connection: &mut UnixStream) -> io::Result<Self> {
        // Xwayland is reachable only inside the isolated guest.
        connection.write_all(&[b'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0])?;
        let mut header = [0; 8];
        connection.read_exact(&mut header)?;
        let length = 4 * usize::from(le16(&header[6..8]));
        if header[0] != 1 || le16(&header[2..4]) != 11 || !(32..=SETUP_LIMIT).contains(&length) {
            return Err(invalid("X11 setup refused"));
        }
        let mut body = vec![0; length];
        connection.read_exact(&mut body)?;
        Self::parse(&body).ok_or(invalid("unexpected Xwayland screen"))
    }

    fn parse(body: &[u8]) -> Option<Self> {
        let fixed = body.get(..32)?;
        let base = le32(&fixed[4..8]);
        let mask = le32(&fixed[8..12]);
        if base == 0
            || base & mask != 0
            || mask & 3 != 3
            || fixed[20] != 1
            || KEYCODE < fixed[26]
            || KEYCODE > fixed[27]
        {
            return None;
        }
        let vendor_bytes = usize::from(le16(&fixed[16..18])).next_multiple_of(4);
        let screen = body.get(32 + vendor_bytes + 8 * usize::from(fixed[21])..)?;
        let root = le32(screen.get(..4)?);
        let size = screen.get(20..24)?;
        if root == 0 || le16(size) != DISPLAY_WIDTH || le16(&size[2..]) != DISPLAY_HEIGHT {
            return None;
        }
        let visual = le32(screen.get(32..36)?);
        let depths = *screen.get(39)?;
        let mut remaining = screen.get(40..)?;
        for _ in 0..depths {
            let count = usize::from(le16(remaining.get(2..4)?));
            let visuals = remaining.get(8..8 + count * 24)?;
            if visuals.chunks_exact(24).any(|entry| {
                le32(entry) == visual && entry[4] == 4 // TrueColor
                    && le32(&entry[8..12]) == 0xff0000
                    && le32(&entry[12..16]) == 0x00ff00
                    && le32(&entry[16..20]) == 0x0000ff
            }) {
                return Some(Self { base, root });
            }
            remaining = remaining.get(8 + count * 24..)?;
        }
        None
    }
}

pub(super) struct Connection {
    socket: UnixStream,
    pub setup: Setup,
    sequence: u16,
    pending: VecDeque<Packet>,
}

impl Connection {
    pub fn open(display: u8) -> io::Result<Self> {
        let mut socket = UnixStream::connect(format!("/tmp/.X11-unix/X{display}"))?;
        socket.set_read_timeout(Some(SOCKET_TIMEOUT))?;
        socket.set_write_timeout(Some(SOCKET_TIMEOUT))?;
        let setup = Setup::read(&mut socket)?;
        Ok(Self {
            socket,
            setup,
            sequence: 0,
            pending: VecDeque::new(),
        })
    }

    pub fn write(&mut self, opcode: u8, detail: u8, body: &[u8]) -> io::Result<()> {
        debug_assert!(body.len() <= 36 && body.len().is_multiple_of(4));
        let length = ((body.len() + 4) / 4) as u16;
        let mut request = [0; 40];
        request[0] = opcode;
        request[1] = detail;
        request[2..4].copy_from_slice(&length.to_le_bytes());
        request[4..4 + body.len()].copy_from_slice(body);
        self.socket.write_all(&request[..4 + body.len()])?;
        self.sequence = self.sequence.wrapping_add(1);
        Ok(())
    }

    fn packet(&mut self) -> io::Result<Packet> {
        let mut bytes = [0; 32];
        self.socket.read_exact(&mut bytes)?;
        if bytes[0] == 0 || bytes[0] & 127 == 35 || (bytes[0] == 1 && le32(&bytes[4..8]) != 0) {
            return Err(invalid("unexpected X11 packet"));
        }
        Ok(bytes)
    }

    pub fn reply(&mut self, opcode: u8, detail: u8, body: &[u8]) -> io::Result<Packet> {
        self.write(opcode, detail, body)?;
        for _ in 0..PENDING_LIMIT {
            let packet = self.packet()?;
            if packet[0] == 1 {
                return if self.sequence == le16(&packet[2..4]) {
                    Ok(packet)
                } else {
                    Err(invalid("X11 reply sequence"))
                };
            }
            if self.pending.len() == PENDING_LIMIT {
                break;
            }
            self.pending.push_back(packet);
        }
        Err(invalid("X11 event queue limit"))
    }

    pub fn event(&mut self) -> io::Result<Packet> {
        if let Some(packet) = self.pending.pop_front() {
            return Ok(packet);
        }
        let packet = self.packet()?;
        if packet[0] == 1 {
            return Err(invalid("unsolicited X11 reply"));
        }
        Ok(packet)
    }

    pub fn focus(&mut self) -> io::Result<u32> {
        let reply = self.reply(43, 0, &[])?;
        Ok(le32(&reply[8..12]))
    }

    pub fn fill(&mut self, window: u32, gc: u32, rgb: u32, rect: [u16; 4]) -> io::Result<()> {
        let mut change = [0; 12];
        change[..4].copy_from_slice(&gc.to_le_bytes());
        change[4..8].copy_from_slice(&(1u32 << 2).to_le_bytes()); // GCForeground
        change[8..12].copy_from_slice(&rgb.to_le_bytes());
        self.write(56, 0, &change)?;

        let mut fill = [0; 16];
        fill[..4].copy_from_slice(&window.to_le_bytes());
        fill[4..8].copy_from_slice(&gc.to_le_bytes());
        for (field, value) in fill[8..].chunks_exact_mut(2).zip(rect) {
            field.copy_from_slice(&value.to_le_bytes());
        }
        self.write(70, 0, &fill)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_local_display_syntax() {
        assert_eq!(display_number(":0").unwrap(), 0);
        assert_eq!(display_number(":13.0").unwrap(), 13);
        for value in ["", "localhost:0", "/tmp/:0", ":1.1", ":100", ":-1"] {
            assert!(display_number(value).is_err());
        }
    }

    #[test]
    fn setup_requires_the_fixed_screen_and_visual() {
        let mut data = [0; 104];
        data[4..8].copy_from_slice(&0x0020_0000u32.to_le_bytes());
        data[8..12].copy_from_slice(&0x000f_ffffu32.to_le_bytes());
        data[20] = 1;
        data[26] = 8;
        data[27] = 255;
        data[32] = 1;
        data[52..54].copy_from_slice(&DISPLAY_WIDTH.to_le_bytes());
        data[54..56].copy_from_slice(&DISPLAY_HEIGHT.to_le_bytes());
        data[64] = 7;
        data[71] = 1;
        data[74] = 1;
        data[80] = 7;
        data[84] = 4;
        data[88..92].copy_from_slice(&0xff0000u32.to_le_bytes());
        data[92..96].copy_from_slice(&0x00ff00u32.to_le_bytes());
        data[96..100].copy_from_slice(&0x0000ffu32.to_le_bytes());
        assert!(Setup::parse(&data).is_some());
        assert!(Setup::parse(&data[..103]).is_none());
        data[55] = 2;
        assert!(Setup::parse(&data).is_none());
    }
}
