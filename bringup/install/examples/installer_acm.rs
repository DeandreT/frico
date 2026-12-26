// SPDX-License-Identifier: MIT
//! Guest-only ACM session. The destination is a bounded in-memory cursor.
#[allow(dead_code)]
#[path = "../../ufs/src/inventory.rs"]
mod inventory;
#[allow(dead_code)]
#[path = "../src/plan.rs"]
mod plan;
#[path = "../src/protocol.rs"]
mod protocol;
#[allow(dead_code)]
#[path = "../../full/src/transport.rs"]
mod transport;

use std::fs;
use std::io::{self, Cursor, Write};
use std::process::Command;
use std::time::Instant;

fn require(ok: bool, reason: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(reason))
    }
}

fn mount(src: &str, dst: &str, kind: &str, flags: libc::c_ulong, opts: &str) -> io::Result<()> {
    require(
        kind == "configfs" && flags == libc::MS_NODEV && opts.is_empty(),
        "configfs only",
    )?;
    require(
        Command::new("/busybox")
            .args(["mount", "-t", kind, "-o", "nodev", src, dst])
            .status()?
            .success(),
        "mount configfs",
    )
}

fn main() -> io::Result<()> {
    require(
        fs::read("/sys/firmware/devicetree/base/compatible")?.starts_with(b"linux,dummy-virt\0")
            && fs::canonicalize("/sys/class/udc/dummy_udc.0")?
                .starts_with("/sys/devices/platform/dummy_udc.0")
            && fs::canonicalize("/sys/devices/platform/dummy_hcd.0/driver")?.ends_with("dummy_hcd"),
        "guest dummy controller required",
    )?;
    let raw = fs::read("/install.plan")?;
    let plan = plan::Plan::parse(&raw)?;
    let key = fs::read("/install.key")?
        .try_into()
        .map_err(|_| io::Error::other("key"))?;
    let length = 3 * plan::BLOCK + 4096;
    require(!plan.boot && plan.bytes == length as u64, "fixture extent")?;
    let mut sink = Cursor::new(vec![0x5a; length + 4096]);
    let mut port = transport::gadget(Instant::now())?;
    let mut fault = port.try_clone()?;
    let mode = fs::read_to_string("/case")?;
    let result = protocol::session(&mut port, &key, &raw, |stream| {
        plan.deliver(&mut sink, |_, chunk| stream.read_exact(chunk))?;
        plan.verify(&mut sink)?;
        require(sink.get_ref()[length..].iter().all(|b| *b == 0x5a), "guard")?;
        if mode == "receipt" {
            // Simulate a damaged result instead of sending a valid receipt.
            fault.write_all(&[0; 32])?;
            return Err(io::Error::other("injected bad receipt"));
        }
        Ok(())
    });
    match mode.as_str() {
        "cut" => {
            require(
                result.is_err_and(|e| e.kind() == io::ErrorKind::UnexpectedEof),
                "expected inactivity",
            )?;
            let end = 2 * plan::BLOCK;
            require(
                sink.position() == end as u64
                    && sink.get_ref()[plan::BLOCK..end].iter().all(|b| *b == 0)
                    && sink.get_ref()[end..].iter().all(|b| *b == 0x5a),
                "partial destination",
            )?;
            eprintln!("ACM stopped at verified prefix");
        }
        "receipt" => {
            require(
                result.is_err_and(|e| e.to_string() == "injected bad receipt"),
                "expected receipt fault",
            )?;
            eprintln!("ACM injected invalid receipt after readback");
        }
        _ => {
            result?;
            eprintln!("ACM verified RAM sink and received ACK");
        }
    }
    Ok(())
}
