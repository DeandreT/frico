<!-- SPDX-License-Identifier: MIT -->
# Visible XR guest supervisor

`guest-xr-visible` is a single locked, static ARM64 Rust executable that
replaces the five visible-XR guest shell scripts (`init`, `gamescope`,
`display`, `monado`, and `wire`) for [`frico_vm.guest_xr_visible`](../GUEST_XR_VISIBLE.md).
It builds offline on the host from its pinned lockfile and is staged in the
initramfs at `/init`, `/guest-run`, and `/target/opt/xr-run` without requiring
shell orchestration or a dynamic loader inside the guest.

## Roles and isolation

- **PID 1 (`/init`):** Refuses non-ARM64, non-root, or non-PID-1 execution.
  Sets up bounded `devtmpfs`, `proc`, `sysfs`, `tmpfs`, read-only NVMe `ext4`,
  and read-only `/xr` `overlay` mounts via Linux `mount(2)`. Verifies absence
  of `/dev/dri` and `/dev/kvm`, empty swap, no active links or IPv4/IPv6
  addresses via `AF_NETLINK` `NETLINK_ROUTE`, kernel release `7.2.0-pico4`,
  and `/dev/udmabuf` policy `0:992:0660`. Drops privileges (`setgroups([992])`,
  `setgid(992)`, `setuid(12345)`) before executing `/guest-run` and chroots
  into `/xr` before executing `/opt/xr-run`. Enforces capture ordering,
  continued submission checks, clean worker shutdown, lingering-process
  checks, `CLIENT` packet transfer, and final `reboot(LINUX_REBOOT_CMD_POWER_OFF)`.
- **Gamescope worker (`/guest-run`):** Runs unprivileged (`12345:992`, zero
  capabilities) as a Linux child subreaper. Verifies read-write `/dev/udmabuf`
  and `/check.sha256` with streaming in-process SHA-256, launches stock
  Gamescope with Lavapipe and `/guest-run display`, verifies live renderer
  mapping and log selection, captures bounded baseline and visible PNGs via
  `gamescopectl`, streams canonical `FRICO_VISIBLE_*` packets, and reaps
  Gamescope and adopted descendants cleanly.
- **Display helper (`/guest-run display`):** Validates `DISPLAY`, runs the
  neutral stock `xlogo` window for the baseline capture, terminates it cleanly
  on `baseline-taken`, and exits on `stop`.
- **Monado chroot worker (`/opt/xr-run <display>`):** Runs unprivileged inside
  `/xr` as a Linux child subreaper. Verifies device isolation and
  `/opt/xr-sha256`, launches stock `monado-service` over an idle FIFO and the
  compiled stereo client, verifies live Lavapipe/OpenXR/Vulkan mappings and
  XCB initialization, runs `/usr/bin/python3 -I -B /opt/xr-inspect.py` under a
  14-second timeout, waits for client completion, and reaps both processes
  cleanly.

## Offline build and synthetic checks

Use the installed nightly Rust toolchain, cached locked dependencies,
`aarch64-unknown-linux-musl`, `mold` for native host tests, and `rust-lld`
for static ARM64 builds in an existing private `WORK` directory outside the
repository:

```sh
manifest=vm/guest-xr-visible/Cargo.toml
triple=aarch64-unknown-linux-musl
export RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true TMPDIR="$WORK"
export RUSTFLAGS="-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static"
cargo +nightly build --offline --locked --manifest-path "$manifest" \
  --target "$triple" --target-dir "$WORK/arm" --release --bin guest-xr-visible
```

Build `--example lifecycle-fixture` into the matching debug target directory
and run `cargo +nightly nextest run --offline --locked --manifest-path "$manifest"`
with `FRICO_VISIBLE_FIXTURE` pointing at the debug example. For ARM64 user-mode
QEMU tests also set `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER=/usr/bin/qemu-aarch64`
and `FRICO_VISIBLE_FIXTURE_RUNNER=/usr/bin/qemu-aarch64`. To verify serial
framing against the unchanged host evaluator, run
`PYTHONPATH=vm python3 vm/guest-xr-visible/tests/check_console.py prepare "$SERIAL"`,
pass `FRICO_VISIBLE_SERIAL_FIXTURE="$SERIAL"` to nextest, then run `check`.
