// SPDX-License-Identifier: MIT
//! QEMU wire fixture only. Publish a late reading from inside the selected
//! I/O operation. The real monitor must power off while the caller is stuck.
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Deref;
use std::path::Path;
use std::time::Duration;

pub enum Io {
    Disk(File),
    Wire(File),
}

impl Deref for Io {
    type Target = File;
    fn deref(&self) -> &File {
        match self {
            Self::Disk(file) | Self::Wire(file) => file,
        }
    }
}

impl Io {
    fn file_mut(&mut self) -> &mut File {
        match self {
            Self::Disk(file) | Self::Wire(file) => file,
        }
    }
}

fn inject(phase: &str) -> io::Result<()> {
    if Path::new(phase).exists() {
        fs::rename(phase, "/battery")?;
        if matches!(phase, "/zero" | "/write" | "/verify") {
            std::thread::sleep(Duration::from_secs(15));
            return Err(io::Error::other("missed emergency"));
        }
    }
    Ok(())
}

impl Read for Io {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file_mut().read(buf)
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Wire(port) => {
                match buf.len() {
                    33 => inject("/greeting")?,
                    1 => inject("/ack")?,
                    _ => (),
                }
                port.read_exact(buf)
            }
            Self::Disk(file) => {
                file.read_exact(buf)?;
                inject("/verify")
            }
        }
    }
}

impl Write for Io {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Wire(port) => port.write(buf),
            Self::Disk(file) => {
                let n = file.write(buf)?;
                if n > 0 {
                    super::fan_fixture::during_write();
                    inject(if buf[0] == 0 && buf.iter().all(|&x| x == 0) {
                        "/zero"
                    } else {
                        "/write"
                    })?;
                }
                Ok(n)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file_mut().flush()
    }
}

impl Seek for Io {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.file_mut().seek(pos)
    }
}

pub fn emergency() {
    if super::fan_fixture::emergency() {
        return;
    }
    if Path::new("/battery").exists() {
        let _ = File::options()
            .write(true)
            .open("/dev/ttyAMA0")
            .and_then(|mut tty| tty.write_all(b"EMERGENCY\n"));
    }
}
