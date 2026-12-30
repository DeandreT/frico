// SPDX-License-Identifier: MIT
//! Only the generated initramfs in frame_bulk_guest.py invokes this mode.
use crate::fixture::{binding, copy_file, hex};
use crate::plan::{BLOCK, hash};
use crate::reader::{Expected, Frame, MAX};
use crate::{protocol, require};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

#[allow(dead_code)]
#[path = "../../../full/src/transport.rs"]
mod transport;

// Only raw_tty is shared. No gadget or mount operation in this example.
pub(super) fn mount(_: &str, _: &str, _: &str, _: libc::c_ulong, _: &str) -> io::Result<()> {
    Err(io::Error::other("unsupported fixture operation"))
}

const FILE: &str = "/scratch/generated";
const COUNT: usize = (MAX / BLOCK as u64) as usize;

fn receive(frame: &Frame<'_>, wire: &mut dyn Read) -> io::Result<()> {
    let mut payload = wire.take(MAX);
    let mut sink = File::create_new(FILE)?;
    copy_file(frame.reader(&mut payload), &mut sink, MAX)?;
    let bytes = MAX - payload.limit();
    require(bytes == MAX, "omitted payload")?;
    sink.sync_all()?;
    drop(sink);
    let mut check = File::open(FILE)?;
    require(check.metadata()?.len() == MAX, "generated length")?;
    let mut digest = Sha256::new();
    let readback = io::copy(&mut check, &mut digest)?;
    let actual = digest.finalize();
    require(
        readback == MAX && actual[..] == frame.expected.sha256,
        "generated readback",
    )?;
    eprintln!("FRAME_BULK chunks={COUNT} payload={bytes} readback={readback} sha256={actual:x}");
    Ok(())
}

pub(super) fn run() -> io::Result<()> {
    require(
        fs::read("/sys/firmware/devicetree/base/compatible")?.starts_with(b"linux,dummy-virt\0")
            && fs::read_to_string("/sys/block/vda/serial")?.trim() == "FRICO-FRAME-BULK"
            && fs::metadata("/scratch")?.dev() == fs::metadata("/dev/vda")?.rdev(),
        "generated QEMU guest required",
    )?;
    let mut raw = Vec::new();
    File::open("/frame.plan")?
        .take(83_000)
        .read_to_end(&mut raw)?;
    let expected = Expected {
        size: MAX,
        sha256: hex("ce0f5b62bd1dfa3f915c4079a5cee5d5933c71c6fa11f9c5be935604f11c53f6"),
        measurement: hex("a0d97e2c3a4792ed69cec5ff94e7a990485c9fff46474f25ba1a546b16e6bbb3"),
    };
    let frame = Frame::parse(&raw, expected, hash(b"fixture geometry"), &binding())?;
    require(
        hash(&raw[65..65 + 32 * COUNT])
            == hex("ec637d3cd2d12333fc2b992c5ea34acd70905325cb9731c03c54cdbc81bae9ff"),
        "dense ordered chunk table",
    )?;
    let mut tty = transport::raw_tty("/dev/hvc0")?;
    tty.write_all(b"READY\n")?;
    protocol::session(&mut tty, &hash(b"Frame wire fixture only"), &raw, |wire| {
        receive(&frame, wire)
    })?;
    tty.write_all(b"ACKED\n")?;
    // SAFETY: live guest virtconsole descriptor.
    require(
        unsafe { libc::tcdrain(tty.as_raw_fd()) } == 0,
        "guest drain",
    )
}
