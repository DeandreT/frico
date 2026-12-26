// SPDX-License-Identifier: MIT
//! Require unique observations across the whole capture, in causal order.

use super::{ARGS, DT, KERNEL, MAX_RD, PAGE};

// U-Boot 5508406582f6: lib/Kconfig SYS_FDT_PAD, boot/image-fdt.c
// boot_relocate_fdt(). Only the live allocation grows; its printed end
// is inclusive, unlike boot_ramdisk_high()'s exclusive initrd end.
const LIVE_DT: usize = DT + 0x3000;

fn hex(s: &str, width: usize) -> Option<usize> {
    if s.len() != width || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    usize::from_str_radix(s, 16).ok()
}

fn relocation(line: &str, kind: &str, width: usize) -> Option<(usize, usize)> {
    let (start, end) = line
        .strip_prefix(&format!("   Loading {kind} to "))?
        .strip_suffix(" ... OK")?
        .split_once(", end ")?;
    Some((hex(start, width)?, hex(end, width)?))
}

pub(super) fn verify(text: &str, size: usize, nonce: &str) -> Option<String> {
    if nonce.len() != 32
        || !nonce.bytes().all(|b| b.is_ascii_hexdigit())
        || text.len() > 1 << 20
        || !(1..=MAX_RD).contains(&size)
        || [
            "Moving Image",
            "Loading Kernel Image",
            "Uncompressing Kernel Image",
            "Kernel panic",
            "Kernel extra command line",
            "RAM_ERROR",
            "FRICO_VM_HANDSHAKE_ERROR",
            "FRICO_VM_RESULT=FAIL",
        ]
        .iter()
        .any(|s| text.contains(s))
    {
        return None;
    }
    let mut cursor = 0;
    let mut row = |label: &str| {
        let mut matches = text.lines().enumerate().filter(|(_, s)| s.contains(label));
        let (i, s) = matches.next()?;
        if i < cursor || matches.next().is_some() || s.matches(label).count() != 1 {
            return None;
        }
        cursor = i + 1;
        Some(s)
    };
    macro_rules! exact {
        ($label:expr,$expected:expr) => {
            if row($label)? != $expected {
                return None;
            }
        };
    }
    exact!(
        "U-Boot 2026.",
        "U-Boot 2026.10 (Oct 05 2026 - 21:37:34 +0000)"
    );
    let loader = hex(row("relocaddr")?.strip_prefix("relocaddr   = 0x")?, 16)?;
    exact!("stdout-path =", "stdout-path = \"/pl011@9000000\"");
    exact!("method =", "method = \"hvc\"");
    exact!("=> bootm", "=> bootm 43fff000 43fff000 40000000");
    exact!(
        "## Booting Android",
        "## Booting Android Image at 0x43fff000 ..."
    );
    exact!(
        "Kernel load addr",
        format!(
            "Kernel load addr 0x44000000 size {} KiB",
            KERNEL.div_ceil(1024)
        )
    );
    exact!(
        "Kernel command line:",
        format!(
            "Kernel command line: {}",
            std::str::from_utf8(ARGS.strip_suffix(b"\n")?).ok()?
        )
    );
    exact!(
        "RAM disk load addr",
        format!(
            "RAM disk load addr 0x55000000 size {} KiB",
            size.div_ceil(1024)
        )
    );
    exact!(
        "Booting using the fdt blob",
        "   Booting using the fdt blob at 0x40000000"
    );
    exact!("XIP Kernel Image", "   XIP Kernel Image to 44000000");
    let (rd, end) = relocation(row("Loading Ramdisk to")?, "Ramdisk", 8)?;
    let (dt, last) = relocation(row("Loading Device Tree to")?, "Device Tree", 16)?;
    if !(0x6000_0000 <= dt
        && dt.checked_add(LIVE_DT)? == rd
        && last.checked_add(1)? == rd
        && rd.is_multiple_of(PAGE)
        && dt.is_multiple_of(PAGE)
        && rd.checked_add(size)? == end
        && end <= loader
        && loader == 0x6f47_b000)
    {
        return None;
    }
    exact!("Starting kernel", "Starting kernel ...");
    exact!(
        "RAM_INIT=",
        format!("RAM_INIT=tmpfs noblock {rd:08x} {end:08x}")
    );
    exact!(
        "RAM_MANAGER=",
        "RAM_MANAGER=systemd pid=1 init.scope ram-manager.service tmpfs noblock"
    );
    exact!("FRICO_VM_HANDSHAKE_READY", "FRICO_VM_HANDSHAKE_READY");
    exact!(
        "RAM_SERVICE=",
        format!("RAM_SERVICE={nonce} uid=1000 gid=1000 ppid=1 cgroup2=ram-service.service noblock")
    );
    row("reboot: Power down")?.strip_suffix("reboot: Power down")?;
    Some(format!(
        "loader={loader:#x} initrd={rd:#x}..{end:#x} dt={dt:#x}..{:#x}",
        last + 1
    ))
}
