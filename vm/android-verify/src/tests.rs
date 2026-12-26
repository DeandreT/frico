// SPDX-License-Identifier: MIT
use super::*;

#[test]
fn synthetic_v2() {
    // Fixed nonbootable test vector; never written to disk.
    let rd = PAGE + 1;
    let start = PAGE + KERNEL.next_multiple_of(PAGE);
    let dt = start + PAGE * 2;
    let mut bytes = vec![0; dt + DT];
    bytes[..8].copy_from_slice(b"ANDROID!");
    for (i, v) in [
        (8, KERNEL),
        (12, 0x44000000),
        (16, rd),
        (20, 0x55000000),
        (36, PAGE),
        (40, 2),
        (1644, 1660),
        (1648, DT),
        (1652, 0x57000000),
    ] {
        bytes[i..i + 4].copy_from_slice(&(v as u32).to_le_bytes());
    }
    bytes[48..59].copy_from_slice(b"native-virt");
    bytes[64..63 + ARGS.len()].copy_from_slice(&ARGS[..ARGS.len() - 1]);
    bytes[PAGE + 16..PAGE + 24].copy_from_slice(&0x9990000_u64.to_le_bytes());
    bytes[PAGE + 24] = 10;
    bytes[PAGE + 56..PAGE + 60].copy_from_slice(b"ARM\x64");
    bytes[start..start + 3].copy_from_slice(&[31, 139, 8]);
    bytes[dt..dt + 4].copy_from_slice(&0xd00d_feed_u32.to_be_bytes());
    let kernel = &bytes[PAGE..PAGE + KERNEL];
    let ramdisk = &bytes[start..start + rd];
    let (k, r, d) = (digest(kernel), digest(ramdisk), digest(&bytes[dt..]));
    let id = Sha1::new()
        .chain_update(kernel)
        .chain_update((KERNEL as u32).to_le_bytes())
        .chain_update(ramdisk)
        .chain_update((rd as u32).to_le_bytes())
        .chain_update([0; 8])
        .chain_update(&bytes[dt..])
        .chain_update((DT as u32).to_le_bytes())
        .finalize();
    bytes[576..596].copy_from_slice(&id);
    let valid = |b: &[u8]| verify(b, &k, &r, &d).is_some();
    assert!(valid(&bytes));
    assert!(verify(&bytes, RAW, &r, VIRT).is_none());
    assert!(!valid(&bytes[..bytes.len() - 1]));
    for i in [
        0,
        8,
        12,
        16,
        20,
        24,
        32,
        36,
        40,
        44,
        48,
        64,
        575,
        576,
        596,
        608,
        1632,
        1644,
        1648,
        1652,
        1659,
        1660,
        4095,
        PAGE + 8,
        PAGE + 16,
        PAGE + 24,
        PAGE + 56,
        PAGE + 80,
        start - 1,
        start + 5,
        dt - 1,
        dt + 5,
    ] {
        bytes[i] ^= 1;
        assert!(!valid(&bytes), "offset {i}");
        bytes[i] ^= 1;
    }
    bytes.push(0);
    assert!(!valid(&bytes));
}

#[test]
fn handoff() {
    let log = format!(
        r#"U-Boot 2026.10 (Oct 05 2026 - 21:37:34 +0000)
relocaddr   = 0x000000006f47b000
stdout-path = "/pl011@9000000"
method = "hvc"
=> bootm 43fff000 43fff000 40000000
## Booting Android Image at 0x43fff000 ...
Kernel load addr 0x44000000 size 138803 KiB
Kernel command line: {}RAM disk load addr 0x55000000 size 5 KiB
   Booting using the fdt blob at 0x40000000
   XIP Kernel Image to 44000000
   Loading Ramdisk to 6d200000, end 6d201001 ... OK
   Loading Device Tree to 000000006d100000, end 000000006d1fffff ... OK
Starting kernel ...
FRICO_NATIVE_BOOTSTRAP_START=1
FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT=1
FRICO_VM_HANDSHAKE_READY
FRICO_VM_HANDSHAKE_PONG=test
FRICO_NATIVE_ANDROID=test 6d200000 6d201001
FRICO_NATIVE_USER_WITNESS=checked-by-native
FRICO_VM_RESULT=PASS
FRICO_NATIVE_REPORT_COMPLETE=1
FRICO_NATIVE_SHUTDOWN_REQUEST=1
reboot: Power down
"#,
        include_str!("../args.txt")
    );
    let valid = |s: &str| serial::verify(s, 4097, "test").is_some();
    assert!(valid(&log.replace('\n', "\r\n")));
    for line in log.lines() {
        assert!(!valid(&log.replace(line, "")));
        assert!(!valid(&format!("{log}{line}\n")));
    }
    for (from, to) in [
        ("XIP Kernel Image to 44000000", "XIP Kernel Image"),
        (
            "XIP Kernel Image to 44000000",
            "XIP Kernel Image to 44001000",
        ),
        ("   XIP", "  XIP"),
        ("   XIP", "Moving Image from 44000000 to 44200000\n   XIP"),
        ("   XIP", "   Loading Kernel Image to 44000000\n   XIP"),
        ("XIP", "Loading"),
        ("loglevel=4", "loglevel=7"),
        ("6d1fffff", "6d200000"),
        ("6f47b000", "6d201000"),
        ("6d100000", "5f100000"),
        ("6d201001", "6d201002"),
        ("ANDROID=test", "ANDROID=other"),
        ("PONG=test", "PONG=other"),
        ("hvc", "smc"),
        ("pl011", "other"),
        (
            "READY\nFRICO_VM_HANDSHAKE_PONG=test",
            "PONG=test\nFRICO_VM_HANDSHAKE_READY",
        ),
    ] {
        assert!(!valid(&log.replace(from, to)));
    }
}
