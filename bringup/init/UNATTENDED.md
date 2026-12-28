# Diskless unattended shutdown comparison

This opt-in example tests a possible diagnostic interval while neither
ordinary OS should mount changing userdata. It cannot select a boot image
or protect a transition. No physical binary links this example.

From `bringup/init`, use the [offline build prerequisites](README.md#offline-build),
an empty private `WORK` directory and an audited, unpacked ARM64 `Image`
with PL011, PSCI, timestamps and embedded configuration. The runner checks
that block storage, modules, IPv4 and bridging are disabled. It uses the
existing `virt` command with no disks, NICs, USB or host shares. Only a
temporary generated initramfs and QEMU's device tree accompany the kernel.

```bash
RUSTFLAGS="-Zthreads=4 -Clink-arg=-fuse-ld=mold" \
  cargo +nightly nextest run --offline --locked --example unattended \
  --target-dir "$WORK/target"
RUSTFLAGS="-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static" \
  cargo +nightly build --offline --locked --example unattended --release \
  --target aarch64-unknown-linux-musl --target-dir "$WORK/target"
python3 -B unattended_guest.py --kernel "$VIRT_ARM64_IMAGE" --work-dir "$WORK" \
  --fixture "$WORK/target/aarch64-unknown-linux-musl/release/examples/unattended"
```

After checking PID 1, RAM root, the virtual board and fixture input, the
supervisor starts one two-second `CLOCK_BOOTTIME` window before spawning
the worker. It samples every 10 ms and never waits for the worker to exit.
The worker emits synthetic reports without a responding host, parks during
reporting or discovery, or delivers a typed test event. These stalls model
missing progress; they exercise no USB driver or command parser.

An ordinary reboot event leaves the deadline in force. Only an explicit
permitted return before expiry requests `RESTART2("bootloader")`. One
control injects a returned call and requires poweroff without a plain
restart. Native tests check expiry priority, clock failure and call order.

The runner measures from the guest start reading to the kernel terminal
message, which follows the request. It allows 2–3 seconds for expiry and
up to 1.5 seconds for explicit return or injected failure. These are
fixture thresholds on an unsuspended VM, not real-time guarantees.
Independently, QMP must report exactly one guest shutdown, or guest reset
with the exact kernel restart argument for successful return. QEMU must
exit cleanly within 45 host seconds per case. Panic, a host kill or a
console line alone cannot pass.

Early startup, a stalled scheduler, kernel or poweroff path can defeat a
userspace deadline. A virtual reset establishes no PMIC write or loader
entry. This comparison says nothing about ordinary boot selection,
torn boot, unattended charge-triggered startup, battery protection,
physical poweroff or whether either OS can safely start.
