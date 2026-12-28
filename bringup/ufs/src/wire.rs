// SPDX-License-Identifier: MIT
use super::inventory::invalid;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use rand::{RngCore, rngs::OsRng};
use rsa::{Oaep, RsaPublicKey, traits::PublicKeyParts};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
pub(super) const CHUNK: usize = 1024 * 1024;

// V2 limits outstanding bytes across all record boundaries, including headers.
pub(super) const WINDOW: usize = 64 * 1024;

pub(super) struct Transport<W, R, const REPORT: bool> {
    pub(super) out: W,
    pub(super) input: R,
    pub(super) credit: Option<usize>,
}

impl<W: Write, R: Read + AsRawFd, const REPORT: bool> Write for Transport<W, R, REPORT> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let Some(left) = &mut self.credit else {
            return self.out.write(data);
        };
        if *left == 0 {
            self.out.flush()?;
            let mut poll = libc::pollfd {
                fd: self.input.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll receives one live descriptor entry for this call.
            let ready = unsafe { libc::poll(&mut poll, 1, 15_000) };
            // Keep the original four-image helper's generic rejection.
            if REPORT && ready < 0 {
                return Err(io::Error::last_os_error());
            }
            if REPORT && ready == 0 {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if ready != 1 {
                return Err(invalid());
            }
            let mut ack = [0];
            self.input.read_exact(&mut ack)?;
            if ack != [0x06] {
                return Err(invalid());
            }
            *left = WINDOW;
        }
        let n = self.out.write(&data[..data.len().min(*left)])?;
        *left -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

// A fresh session key per invocation. Each authenticated record has an implicit
// sequence number; the host requires the final record before publishing files.
pub(super) fn records(
    mut out: impl Write,
    recipient: &RsaPublicKey,
) -> io::Result<impl FnMut(&[u8]) -> io::Result<()>> {
    if recipient.n().bits() != 3072 {
        return Err(invalid());
    }
    let mut key = [0; 32];
    OsRng.try_fill_bytes(&mut key).map_err(|_| invalid())?;
    let wrapped = recipient
        .encrypt(&mut OsRng, Oaep::new::<Sha256>(), &key)
        .map_err(|_| invalid())?;
    out.write_all(b"FRICO_UFS_V1\n")?;
    out.write_all(&wrapped)?;
    let cipher = Aes256Gcm::new(&key.into());
    let mut seq = 0u64;
    Ok(move |data: &[u8]| -> io::Result<()> {
        let mut nonce = Nonce::default();
        nonce[4..].copy_from_slice(&seq.to_be_bytes());
        seq += 1;
        let record = cipher.encrypt(&nonce, data).map_err(|_| invalid())?;
        out.write_all(&(record.len() as u32).to_be_bytes())?;
        out.write_all(&record)
    })
}

pub(super) fn image(
    mut source: impl Read,
    mut remaining: u64,
    buf: &mut [u8],
    send: &mut impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut digest = Sha256::new();
    while remaining > 0 {
        let chunk = &mut buf[..remaining.min(CHUNK as u64) as usize];
        source.read_exact(chunk)?;
        digest.update(&*chunk);
        send(chunk)?;
        remaining -= chunk.len() as u64;
    }
    send(&digest.finalize())
}
