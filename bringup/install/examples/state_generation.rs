// SPDX-License-Identifier: MIT
//! Generated, offline mount fixture only. Never linked into PID 1 or the installer.
#[cfg(feature = "guest-fixture")]
#[allow(dead_code)] // The receiver also uses inspection and cold verification.
#[path = "../src/state_generation.rs"]
mod generation;
#[cfg(feature = "guest-fixture")]
#[allow(dead_code)]
#[path = "../../full/src/state_spec.rs"]
mod state_spec;

#[cfg(feature = "guest-fixture")]
fn main() -> std::io::Result<()> {
    use std::io::{self, Read};
    use std::path::Path;

    let mut raw = Vec::new();
    io::stdin().take(257).read_to_end(&mut raw)?;
    let spec = state_spec::parse(&raw)?;
    if spec.prefix.is_none() || std::env::args_os().len() != 1 {
        return Err(io::Error::other("expected guarded fixture on stdin"));
    }
    // The guarded parser requires exactly 64 lowercase hex digits.
    let mut digest = [0; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&spec.measurement[2 * i..2 * i + 2], 16).unwrap();
    }
    generation::prepare(Path::new("."), generation::Measurement(digest))
}

#[cfg(not(feature = "guest-fixture"))]
fn main() {
    panic!("requires generated guest fixture");
}
