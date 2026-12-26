// SPDX-License-Identifier: MIT
//! Read-only verifier for one sealed native QEMU boot. No image output or path arguments.

use rustix::fs::{SealFlags, fcntl_get_seals};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::io::{self, Read};
#[allow(dead_code)]
#[path = "../../../rust/artifact-integrity/src/elf.rs"]
mod elf;
mod inspect;
mod serial;

const PAGE: usize = 4096;
const KERNEL: usize = 80_967_688;
const MAX_RD: usize = 16_416_768;
const DT: usize = 1 << 20;
const MAX_BOOT: usize = PAGE + KERNEL.next_multiple_of(PAGE) + MAX_RD + DT;
const ARGS: &[u8] = include_bytes!("../args.txt");
const RAW: &str = "e8b4ccc6cb3581c77aeeea477f77ce7dcfe0f1e71645bfabe62c3d77f3736745";
const _: () = assert!(
    0x4400_0000 + KERNEL.next_multiple_of(PAGE) == 0x48d3_8000
        && 0x43ff_f000 + MAX_BOOT == 0x49de_0000
        && MAX_BOOT <= 96 << 20
);
// Fixed 768 MiB virt dumpdtb: PL011 at 0x9000000, /psci method hvc.
const VIRT: &str = "450755e6e03c93ddf3fa037d8363335887da25ea33aacb328815caaa6841e01d";

fn digest(data: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(64);
    for byte in Sha256::digest(data) {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

fn padded(field: &[u8], value: &[u8]) -> bool {
    field
        .strip_prefix(value)
        .is_some_and(|tail| tail.iter().all(|&b| b == 0))
}

fn part<'a>(rest: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
    let (span, next) = rest.split_at_checked(size.next_multiple_of(PAGE))?;
    *rest = next;
    span[size..]
        .iter()
        .all(|&b| b == 0)
        .then_some(&span[..size])
}

fn verify(data: &[u8], kernel_pin: &str, rd_pin: &str, dt_pin: &str) -> Option<String> {
    let (h, mut rest) = data.split_at_checked(PAGE)?;
    let word = |i: usize| u32::from_le_bytes(h[i..i + 4].try_into().unwrap()) as usize;
    let rd = word(16);
    if &h[..8] != b"ANDROID!"
        || word(8) != KERNEL
        || word(12) != 0x4400_0000
        || !(1..=MAX_RD).contains(&rd)
        || word(20) != 0x5500_0000
        || !padded(&h[24..36], b"")
        || word(36) != PAGE
        || word(40) != 2
        || word(44) != 0
        || !padded(&h[48..64], b"native-virt")
        || !padded(&h[64..576], ARGS.strip_suffix(b"\n")?)
        || !padded(&h[596..1644], b"")
        || word(1644) != 1660
        || word(1648) != DT
        || !padded(&h[1652..], &0x5700_0000_u64.to_le_bytes())
    {
        return None;
    }
    let kernel = part(&mut rest, KERNEL)?;
    let initrd = part(&mut rest, rd)?;
    let dt = part(&mut rest, DT)?;
    // The trailing components may occupy only the future BSS, never live kernel bytes.
    if !rest.is_empty()
        || 0x43ff_f000 + data.len() > 0x49de_0000
        || kernel[8..16] != [0; 8]
        || kernel[16..24] != 0x05de_0000_u64.to_le_bytes()
        || kernel[24..32] != 10_u64.to_le_bytes()
        || &kernel[56..60] != b"ARM\x64"
        || !initrd.starts_with(&[0x1f, 0x8b, 8])
        || !dt.starts_with(&0xd00d_feed_u32.to_be_bytes())
        || digest(kernel) != kernel_pin
        || digest(initrd) != rd_pin
        || digest(dt) != dt_pin
    {
        return None;
    }
    let mut id = Sha1::new();
    for section in [kernel, initrd, &[], &[], dt] {
        id.update(section);
        id.update((section.len() as u32).to_le_bytes());
    }
    (h[576..596] == id.finalize()[..]).then(|| digest(data))
}

fn check() -> Option<String> {
    let mut args = std::env::args().skip(1);
    let rd = args.next()?;
    let input = io::stdin();
    if rd == "elf" && args.next().is_none() {
        let mut data = Vec::new();
        input.take((32 << 20) + 1).read_to_end(&mut data).ok()?;
        return inspect::inspect(&data);
    }
    if rd == "serial" {
        let size = args.next()?.parse().ok()?;
        let nonce = args.next()?;
        if args.next().is_some() {
            return None;
        }
        let mut text = String::new();
        input.take((1 << 20) + 1).read_to_string(&mut text).ok()?;
        return serial::verify(&text, size, &nonce);
    }
    let seals = SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL;
    if args.next().is_some() || rd.len() != 64 || !fcntl_get_seals(&input).ok()?.contains(seals) {
        return None;
    }
    let mut data = Vec::with_capacity(MAX_BOOT + 1);
    input
        .take(MAX_BOOT as u64 + 1)
        .read_to_end(&mut data)
        .ok()?;
    verify(&data, RAW, &rd, VIRT)
}

fn main() {
    match check() {
        Some(pin) => println!("{pin}"),
        None => {
            eprintln!("invalid native Android evidence");
            std::process::exit(1)
        }
    }
}

#[cfg(test)]
mod tests;
