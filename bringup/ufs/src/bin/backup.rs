// SPDX-License-Identifier: MIT
//! Dedicated RAM backup PID 1.
include!("../ram.rs");
use capture::Request;

const PLAN: &str = "/backup.plan";
const KEY_PATH: &str = "/usr/lib/frico/ufs-recipient.der";
const PLAN_SIZE: u64 = 176;
const MARKER: &[u8] = b"FRICO_PHOENIX_BACKUP_INIT_V1\n";
