// SPDX-License-Identifier: MIT
//! Measurement only. No payload or backup dispatcher.
include!("../ram.rs");
#[path = "../measurement.rs"]
mod measurement;
use measurement::Request;

const PLAN: &str = "/measure.plan";
const KEY_PATH: &str = "/usr/lib/frico/ufs-recipient.der";
const PLAN_SIZE: u64 = 224;
const MARKER: &[u8] = b"FRICO_PHOENIX_MEASURE_INIT_V1\n";
