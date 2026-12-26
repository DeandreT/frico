// SPDX-License-Identifier: MIT
use std::io::{self, Write};

pub(crate) fn bind<W: Write>(
    open: impl FnOnce() -> io::Result<W>,
    allowed: impl FnOnce() -> bool,
    controller: &[u8],
) -> io::Result<bool> {
    let file = open()?;
    if !allowed() {
        return Ok(false);
    }
    write_once(file, controller)?;
    Ok(true)
}

pub(super) fn write_once(mut file: impl Write, data: &[u8]) -> io::Result<()> {
    if file.write(data)? != data.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}
