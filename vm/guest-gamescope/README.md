# Gamescope guest binaries

This package provides both locked static ARM64 binaries for the [offline
software frame check](../GUEST_GAMESCOPE.md):

- `guest-gamescope-init`: PID 1 (`/init`). Mounts guest virtual filesystems,
  sets the hostname, verifies no GPU, KVM, swap, active network link, or
  configured IP address is present via Linux `NETLINK_ROUTE`, applies stock
  `/dev/udmabuf` ownership and mode, isolates `/run/gfx` and `/tmp/.X11-unix`,
  verifies the unprivileged identity, drops credentials and supplementary
  groups before supervising `/guest-run`, drains adopted orphans, emits the
  `FRICO_*` receipts, and powers off the guest.
- `guest-gamescope`: default `/guest-run` supervisor. Clears the renderer
  environment, verifies installed fixture members, checks that the pinned
  Xwayland and `xlogo` belong to the running Gamescope session, and emits the
  bounded screenshot receipt.
`xlogo` must descend from Gamescope. Xwayland can also be a direct child
adopted by the supervisor, provided it retains Gamescope's private process
group and still passes the executable and unprivileged identity checks.
Ownership checks use Linux's `/proc/<pid>/task/<tid>/children` lists.
The host still independently verifies the PNG and shutdown.

Both binaries use the same waitable process-group machinery as
[`guest-xr`](../guest-xr/README.md), and reap orphaned descendants cleanly.
None of the XR entry points or override scripts are changed.

## Offline build and synthetic tests

Use the installed nightly Rust toolchain, cached locked `libc`,
`aarch64-unknown-linux-musl`, `mold` for the host test link, and `rust-lld`
for the cross link. Use an existing private `WORK` outside the checkout.

```sh
manifest=vm/guest-gamescope/Cargo.toml
triple=aarch64-unknown-linux-musl
export RUSTUP_AUTO_INSTALL=0 TMPDIR="$WORK"
export RUSTFLAGS="-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static"
cargo +nightly build --offline --locked --manifest-path "$manifest" \
  --target "$triple" --target-dir "$WORK/arm" --release --bin guest-gamescope --bin guest-gamescope-init
GUEST_RUN="$WORK/arm/$triple/release/guest-gamescope"
```

For lifecycle tests, build `--example lifecycle-fixture` without `--release`
into the matching target directory, then run `cargo +nightly nextest run
--offline --locked --manifest-path "$manifest"` with that same target.
Set `FRICO_GAMESCOPE_FIXTURE` to the resulting debug example. Native tests
use `RUSTFLAGS="-Zthreads=4 -Clink-arg=-fuse-ld=mold"` and a separate target
directory. For ARM64 tests also set `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER`
and `FRICO_GAMESCOPE_FIXTURE_RUNNER` to the installed `qemu-aarch64`.
The synthetic tests exercise process ownership and evidence without a
kernel image, graphics packages, or hardware. They do not qualify rendering.

For a host/ARM64 serial parity check, use the installed Pillow and a fresh
private `SERIAL` directory. Run
`PYTHONPATH=vm python3 vm/guest-gamescope/tests/check_console.py prepare "$SERIAL"`,
set `FRICO_GAMESCOPE_SERIAL_FIXTURE="$SERIAL"` for nextest, then run the same
script with `check`. The fixture uses a synthetic PNG and checks the ARM64
encoder against the unchanged host evaluator.
