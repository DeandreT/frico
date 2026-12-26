// SPDX-License-Identifier: MIT
//! Compare live guest properties; informational printk is suppressed at loglevel=4.

use crate::payload::read_bounded;

const ARGS: &[u8] = include_bytes!("../../android-verify/args.txt");

fn arguments(dt: &[u8], proc: &[u8]) -> bool {
    dt.strip_suffix(b"\0") == ARGS.strip_suffix(b"\n") && proc == ARGS
}

fn dt(key: &str) -> Option<Vec<u8>> {
    read_bounded(&format!("/sys/firmware/devicetree/base/{key}"), 512).ok()
}

fn address(key: &str) -> Option<u64> {
    Some(u64::from_be_bytes(dt(key)?.try_into().ok()?))
}

pub fn witness() -> Option<(u64, u64)> {
    let start = address("chosen/linux,initrd-start")?;
    let end = address("chosen/linux,initrd-end")?;
    (arguments(
        &dt("chosen/bootargs")?,
        &read_bounded("/proc/cmdline", 512).ok()?,
    ) && dt("chosen/stdout-path")? == b"/pl011@9000000\0"
        && dt("pl011@9000000/compatible")? == b"arm,pl011\0arm,primecell\0"
        && dt("psci/method")? == b"hvc\0"
        && read_bounded("/sys/class/tty/console/active", 64).ok()? == b"ttyAMA0\n"
        && start >= 0x6000_0000
        && start.is_multiple_of(4096)
        && start < end
        && end <= 0x7000_0000
        && end - start <= 16 << 20)
        .then_some((start, end))
}

#[test]
fn exact_representations() {
    let mut dt = ARGS.to_vec();
    *dt.last_mut().unwrap() = 0;
    assert!(arguments(&dt, ARGS));
    assert!(!arguments(ARGS, ARGS));
    assert!(!arguments(&dt, &ARGS[..ARGS.len() - 1]));
    dt[0] ^= 1;
    assert!(!arguments(&dt, ARGS));
}
