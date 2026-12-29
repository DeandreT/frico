// SPDX-License-Identifier: MIT
//! Single-purpose stock-selected recovery. No installer dispatcher.
include!("../ram.rs");
#[allow(dead_code)]
#[path = "../../../install/src/plan.rs"]
mod plan;
#[allow(dead_code)]
#[path = "../../../install/src/protocol.rs"]
mod protocol;
#[path = "../stock_recovery.rs"]
mod recovery;
#[path = "../../../install/src/stock_return.rs"]
mod stock_return;
#[allow(dead_code)]
#[path = "../../../install/src/whole_return.rs"]
mod whole_return;
use recovery::Request;

const PLAN: &str = "/stock.plan";
const PLAN_SIZE: u64 = 1 << 20;
const KEY_PATH: &str = "/stock.key";
const MARKER: &[u8] = b"FRICO_PHOENIX_STOCK_RECOVERY_V1\n";

mod recovery_io {
    use super::*;
    use std::os::fd::AsRawFd;

    pub fn claim(row: &inventory::Partition) -> io::Result<File> {
        inventory::open_checked(row, File::options().read(true).write(true))
    }

    pub fn invalidate(file: &File) -> io::Result<()> {
        // SAFETY: BLKFLSBUF on the exclusive, synced userdata descriptor.
        if unsafe { libc::ioctl(file.as_raw_fd(), 0x1261, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
