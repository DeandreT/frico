// SPDX-License-Identifier: MIT AND Unlicense
// Frico simulation support: MIT. Ported pico4-fan exchanges: Unlicense.
//! GD32 subset from overpressure/packages a78867170d00, pico4-fan.
use std::io;
use std::time::Duration;

/// Begin a fresh exchange, then poll without blocking. `wait` advances the
/// monotonic clock. `finish` releases resources after each successful begin.
pub trait Link {
    fn begin(&mut self, request: [u8; 6]) -> io::Result<()>;
    fn receive(&mut self, buf: &mut [u8; 64]) -> io::Result<usize>;
    fn elapsed(&self) -> Duration;
    fn wait(&mut self, duration: Duration);
    fn finish(&mut self) {}
}

pub(super) struct Fan<'a, L>(pub &'a mut L);

#[derive(PartialEq)]
enum Error {
    Asleep,
    Timeout,
    Io,
}

const SET: u8 = 0x0e;
const RPM: u8 = 0x10;
const WAKE: u8 = 0x05;

impl<L: Link> Fan<'_, L> {
    fn transaction(&mut self, cmd: u8, value: u8) -> Result<u16, Error> {
        self.0
            .begin([0xa0, cmd, 0, value, 0, 0xa0 ^ cmd ^ value])
            .map_err(|_| Error::Io)?;
        let result = self.reply(cmd);
        self.0.finish();
        result
    }

    fn reply(&mut self, cmd: u8) -> Result<u16, Error> {
        let start = self.0.elapsed();
        let mut window = [0; 4];
        let mut only_f1 = true;
        let mut received = false;
        // Bound both elapsed time and work, including a continuously noisy link.
        for _ in 0..100 {
            self.0.wait(Duration::from_millis(1));
            if self.0.elapsed().saturating_sub(start) > Duration::from_millis(100) {
                break;
            }
            let mut buf = [0; 64];
            let n = match self.0.receive(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(_) => return Err(Error::Io),
            };
            for &byte in &buf[..n] {
                received = true;
                only_f1 &= byte == 0xf1;
                if cmd != RPM && byte == 0x79 {
                    return Ok(0);
                }
                window.rotate_left(1);
                window[3] = byte;
                let [marker, lo, hi, xor] = window;
                if cmd == RPM && marker == 0x79 && marker ^ lo ^ hi == xor {
                    return Ok(u16::from_le_bytes([lo, hi]));
                }
            }
        }
        Err(if received && only_f1 {
            Error::Asleep
        } else {
            Error::Timeout
        })
    }

    fn send(&mut self, cmd: u8, value: u8) -> Option<u16> {
        match self.transaction(cmd, value) {
            Err(Error::Asleep) => {
                // F1-only is distinct from silence. The pinned wake writes
                // brightness, even when the initial request was for RPM.
                for _ in 0..50 {
                    match self.transaction(WAKE, 63) {
                        Ok(_) => return self.transaction(cmd, value).ok(),
                        Err(Error::Io) => break,
                        Err(_) => self.0.wait(Duration::from_millis(10)),
                    }
                }
                None
            }
            result => result.ok(),
        }
    }

    pub fn set(&mut self, duty: u8) -> bool {
        self.send(SET, duty).is_some()
    }

    pub fn rpm(&mut self) -> Option<u16> {
        self.send(RPM, 0)
    }
}
