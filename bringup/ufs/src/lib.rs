// SPDX-License-Identifier: MIT
//! One fixed-role preservation operation. No command or transport setup.
use rsa::RsaPublicKey;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::path::Path;

mod inventory;
mod quiet;
mod source;
mod wire;

const SECTORS: u64 = 222_432_912;

/// Emit one paced, full userdata stream from quiet Phoenix RAM PID 1.
/// `expected` is the independently trusted complete canonical geometry.
/// The caller owns the raw port, write deadline, watchdog and battery guard.
/// Supplied handles drop on return. Success means local emission and flush
/// only; any greeting and terminal receipt belong outside this operation.
pub fn preserve(
    out: impl Write,
    input: impl Read + AsRawFd,
    expected: &[u8],
    recipient: &RsaPublicKey,
) -> io::Result<()> {
    quiet::check()?;
    let scan = || inventory::inventory(Path::new("/sys"));
    let rows = scan()?;
    quiet::holders(&rows)?;
    source::session(out, input, expected, recipient, &rows, scan)
}

#[cfg(test)]
mod tests_core;
