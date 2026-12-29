// SPDX-License-Identifier: MIT
//! A single operation fixed by the locally prepared RAM image.
include!("../ram.rs");
#[path = "../../../install/src/final_boot.rs"]
mod final_boot;
#[path = "../paired_recovery.rs"]
mod paired_recovery;
#[allow(dead_code)]
#[path = "../../../install/src/plan.rs"]
mod plan;
#[path = "../../../install/src/protocol.rs"]
mod protocol;
#[path = "../../../install/src/whole_return.rs"]
mod whole_return;
use paired_recovery::Request;

const PLAN: &str = "/paired.plan";
const PLAN_SIZE: u64 = 1 << 20;
const KEY_PATH: &str = "/paired.key";
const MARKER: &[u8] = b"FRICO_PHOENIX_PAIRED_RECOVERY_V1\n";

mod paired_io {
    use super::*;
    use std::os::fd::AsRawFd;

    pub fn claim(row: &inventory::Partition) -> io::Result<File> {
        inventory::open_checked(row, File::options().read(true).write(true))
    }

    pub fn invalidate(file: &File) -> io::Result<()> {
        // SAFETY: BLKFLSBUF on a synced exclusive descriptor.
        if unsafe { libc::ioctl(file.as_raw_fd(), 0x1261, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    // Detect intervening writes (including through a parent device) while
    // verifying final eligibility. RAM isolation owns the reopen intervals.
    pub fn revision(live: &session_source::Inventory) -> io::Result<Vec<u8>> {
        let mut revision = Vec::new();
        for disk in live.links.keys() {
            let stat = fs::read_to_string(Path::new("/sys/class/block").join(disk).join("stat"))?;
            let fields = stat
                .split_whitespace()
                .map(str::parse::<u64>)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| inventory::invalid())?;
            require(fields.len() >= 11, "short disk statistics")?;
            for i in [4, 6, 11, 13] {
                if let Some(value) = fields.get(i) {
                    revision.extend(value.to_le_bytes());
                }
            }
        }
        Ok(revision)
    }
}
