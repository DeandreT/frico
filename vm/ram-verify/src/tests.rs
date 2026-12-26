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
    bytes[PAGE + 16..PAGE + 24].copy_from_slice(&0x5de0000_u64.to_le_bytes());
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
Kernel load addr 0x44000000 size 79071 KiB
Kernel command line: {}RAM disk load addr 0x55000000 size 1980 KiB
   Booting using the fdt blob at 0x40000000
   XIP Kernel Image to 44000000
   Loading Ramdisk to 6d12b000, end 6d319dd7 ... OK
   Loading Device Tree to 000000006d028000, end 000000006d12afff ... OK
Starting kernel ...
RAM_INIT=tmpfs noblock 6d12b000 6d319dd7
RAM_MANAGER=systemd pid=1 init.scope ram-manager.service tmpfs noblock
FRICO_VM_HANDSHAKE_READY
RAM_SERVICE=0123456789abcdef0123456789abcdef uid=1000 gid=1000 ppid=1 cgroup2=ram-service.service noblock
reboot: Power down
"#,
        include_str!("../args.txt")
    );
    // Observed #361 relocation geometry only; #381 arguments and proofs.
    let nonce = "0123456789abcdef0123456789abcdef";
    let size = 0x6d31_9dd7 - 0x6d12_b000;
    let valid = |s: &str| serial::verify(s, size, nonce).is_some();
    assert_eq!(
        serial::verify(&log.replace('\n', "\r\n"), size, nonce).as_deref(),
        Some("loader=0x6f47b000 initrd=0x6d12b000..0x6d319dd7 dt=0x6d028000..0x6d12b000")
    );
    assert!(serial::verify(&log, size - 1, nonce).is_none());
    assert!(serial::verify(&log, size, "ffffffffffffffffffffffffffffffff").is_none());
    let relocated = |dt: usize| {
        let rd = dt + 0x103000;
        log.replace("6d028000", &format!("{dt:08x}"))
            .replace("6d12afff", &format!("{:08x}", rd - 1))
            .replace("6d12b000", &format!("{rd:08x}"))
            .replace("6d319dd7", &format!("{:08x}", rd + size))
    };
    let synthetic = relocated(0x6c00_0000);
    assert!(valid(&synthetic));
    let reset = "\x1b[!p\x1b]104\x07\x1b[?7h";
    let manager = "RAM_MANAGER=systemd pid=1 init.scope ram-manager.service tmpfs noblock";
    let ready = "FRICO_VM_HANDSHAKE_READY";
    let framed = synthetic.replace(manager, &format!("{reset}\n{manager}"));
    for ending in ["\n", "\r\n"] {
        let accepts = |s: &str| valid(&s.replace('\n', ending));
        assert!(accepts(&framed));
        for bad in [
            synthetic.replace(manager, &format!("{reset}{manager}")),
            framed.replace(manager, &format!("{manager}\n{manager}")),
            framed.replace("pid=1 init.scope", "pid=1\ninit.scope"),
            framed.replace("pid=1 init.scope", "pid=2 init.scope"),
            framed.replace(
                &format!("{manager}\n{ready}"),
                &format!("{ready}\n{manager}"),
            ),
        ] {
            assert!(!accepts(&bad));
        }
    }
    for dt in [0x5fff_f000, 0x6d02_8001, 0x6f40_0000] {
        assert!(!valid(&relocated(dt)));
    }
    assert!(!valid(&log.replace(
        "RAM_INIT=tmpfs noblock 6d12b000",
        "RAM_INIT=tmpfs noblock 6d200000"
    )));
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
        ("6d12afff", "6d12b000"), // overlap
        ("6d12afff", "6d129fff"), // gap
        ("6d028000", "6d02b000"), // stale 1 MiB rule
        ("6d028000", "6d027000"), // excess padding
        ("6f47b000", "6f47a000"),
        ("6d319dd7", "6d319dd8"),
        ("blob at 0x40000000", "blob at 0x40001000"),
        ("SERVICE=0", "SERVICE=1"),
        ("uid=1000", "uid=0"),
        ("gid=1000", "gid=0"),
        ("noblock", "block"),
        ("init.scope", "user.slice"),
        ("ram-service.service", "ram-manager.service"),
        ("hvc", "smc"),
        ("pl011", "other"),
        ("READY\nRAM_SERVICE=", "READY\nRAM_ERROR\nRAM_SERVICE="),
    ] {
        assert!(!valid(&log.replace(from, to)));
    }
}
