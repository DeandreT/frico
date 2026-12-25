<!-- SPDX-License-Identifier: MIT -->
# Guest XR bootstrap and supervisor

`guest-xr` is built on the host from this offline lockfile as one static ARM64
binary with two fixed roles selected strictly by PID:

1. **PID 1 bootstrap (`init.rs`, ARM64 root-only in QEMU `virt` initramfs):**
   replaces the former BusyBox shell `/init` with no shell runtime or fallback.
   It verifies initramfs root and QEMU `virt` Device Tree compatibility before
   mounting `/sys`, `/proc`, `/dev`, and `/run` (`noexec` where applicable),
   waits up to 8 s for `/dev/nvme0n1`, enforces read-only block access and
   mounts `/sysroot` `ext4` `ro,noload`, checks real `/sysroot` mountpoints and
   executable `/usr/lib/systemd/systemd`, mounts the executable 224 MiB
   `/run/frico-native-xr` tmpfs, stages only the fixed allowlisted `/payload`
   and `/units` files (reclaiming source RAM pages as each file copies),
   verifies `/proc/self/mountinfo`, moves `/dev`, `/proc`, `/sys`, and `/run`
   into `/sysroot`, purges remaining old-root initramfs entries on `root_dev`,
   and hands PID 1 directly to `/usr/lib/systemd/systemd` targeting
   `frico-guest-xr.target`. Any bootstrap failure emits
   `FRICO_GUEST_XR_BOOT_FAILED` and powers off (only after QEMU `virt`
   verification).
2. **Unprivileged systemd supervisor (`main.rs`, non-PID-1 ordinary UID):**
   runs from `/run/frico-native-xr/bin/guest-xr` under systemd
   `DynamicUser=yes` and requires its mode-0700 runtime directory, the pinned
   ARM64 kernel, and the existing root and payload mount/checksum checks before
   launching any fixture or renderer.

It needs no Rust toolchain, shell, BusyBox, or dynamic loader in the initramfs.
The host diagnostic remains [`frico_vm.guest_xr`](../GUEST_XR.md); neither role
accepts caller-chosen commands or alternate modes.

Each case uses a private directory and a cleared, allowlisted environment.
Monado gets an idle FIFO and must publish its own Unix socket while its
verified executable is still alive. The supervisor checks process exit
before accepting readiness, bounds clients with TERM and KILL, and reaps
each direct child. It keeps the group leader waitable while signaling its
group so the group ID cannot be reused. Systemd still owns the service
cgroup and catches any process outside those groups. Successful loader
debug logs contribute only to the runtime-mapping proof; the console
exposes the existing bounded JSON, stderr and service-log records.

The production `unsafe` calls are the Linux interfaces that `std` does
not expose here: UID/PID-1 boot verification (`statfs`, `mount`, `ioctl`
`BLKROSET`/`BLKROGET`, `chroot`, `sync`, `reboot`), directory-descriptor
cleanup (`fcntl`, `fdopendir`, `readdir`, `closedir`, `fstatat`, `openat`,
`fstat`, `unlinkat`), kernel identity queries, private temporary directory and
FIFO creation, signal registration, non-reaping child status, and group
signals. Each call documents its pointer or process ownership assumptions.
Signal handlers only set an atomic flag; cleanup runs in ordinary Rust control
flow.

## Offline synthetic checks

Run as a non-root user. Use a private `WORK` outside the repository and the
installed pinned nightly, `mold`, and `cargo-nextest`:

```sh
export TMPDIR="$WORK"
export RUSTFLAGS="-Zthreads=4 -Clink-arg=-fuse-ld=mold"
manifest=vm/guest-xr/Cargo.toml
cargo +nightly build --offline --locked --manifest-path "$manifest" \
  --target-dir "$WORK/host" --jobs 4 --example lifecycle-fixture
GUEST_XR_FIXTURE="$WORK/host/debug/examples/lifecycle-fixture" \
  cargo +nightly nextest run --offline --locked --manifest-path "$manifest" \
  --target-dir "$WORK/host" --build-jobs 4
```

For ARM64 user-mode QEMU use `--target aarch64-unknown-linux-musl` and
`RUSTFLAGS="-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static"`.
Build the fixture example and compile the tests and production binary with
that target. Run the ARM64 test ELF with the installed `qemu-aarch64`,
setting `GUEST_XR_FIXTURE` to the ARM64 fixture and
`GUEST_XR_FIXTURE_RUNNER=/usr/bin/qemu-aarch64` for nested fixture execs.
This exercises real process lifecycles without attaching a disk.

The fixture can emit a console matrix for the unchanged Python host
validator. With `PYTHONPATH=vm:xr/driver`, run
`python3 vm/guest-xr/tests/check_console.py prepare "$WORK/matrix"`
in a new, existing private directory, set `GUEST_XR_MATRIX="$WORK/matrix"`
for the Rust test run, then call the same script with `check`.
The synthetic exit and log evidence does not qualify rendering or an
actual systemd guest boot.
