// SPDX-License-Identifier: MIT
//! QEMU-only equivalents of the two device operations in stock-recovery-init.
use super::*;

pub(super) fn claim(row: &Partition) -> io::Result<File> {
    require(row.role == "userdata", "stock userdata only")?;
    let file = open_checked(row, File::options().read(true).write(true))?;
    require(
        open_checked(row, File::options().read(true))
            .err()
            .and_then(|e| e.raw_os_error())
            == Some(libc::EBUSY),
        "missing exclusive claim",
    )?;
    println!("STOCK exclusive claim");
    Ok(file)
}

pub(super) fn invalidate(file: &File) -> io::Result<()> {
    target::invalidate(file)?;
    println!("STOCK BLKFLSBUF complete");
    Ok(())
}
