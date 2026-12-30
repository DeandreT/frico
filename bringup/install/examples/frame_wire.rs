// SPDX-License-Identifier: MIT
//! Generated local socket pair or opt-in QEMU bulk fixture only.
#[cfg(all(feature = "wire-fixture", target_arch = "aarch64"))]
#[path = "frame_wire/bulk.rs"]
mod bulk;
#[cfg(all(feature = "wire-fixture", target_arch = "aarch64"))]
use bulk::mount;
#[cfg(not(feature = "guest-fixture"))]
fn main() {
    eprintln!("frame_wire requires guest-fixture");
    std::process::exit(2);
}

#[cfg(feature = "guest-fixture")]
#[path = "frame_wire/fixture.rs"]
mod fixture;
#[cfg(feature = "guest-fixture")]
#[allow(dead_code)]
#[path = "../../ufs/src/inventory.rs"]
mod inventory;
#[cfg(feature = "guest-fixture")]
#[allow(dead_code)]
#[path = "../src/plan.rs"]
mod plan;
#[cfg(feature = "guest-fixture")]
#[path = "../src/protocol.rs"]
mod protocol;
#[cfg(feature = "guest-fixture")]
#[path = "frame_wire/reader.rs"]
mod reader;

#[cfg(feature = "guest-fixture")]
fn require(ok: bool, why: &'static str) -> std::io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(std::io::Error::other(why))
    }
}

#[cfg(feature = "guest-fixture")]
fn main() -> std::io::Result<()> {
    #[cfg(all(feature = "wire-fixture", target_arch = "aarch64"))]
    if std::env::args().nth(1).as_deref() == Some("bulk-guest") {
        return bulk::run();
    }
    fixture::run()
}
