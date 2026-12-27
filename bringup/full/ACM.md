# Diskless full-root ACM check

Both USB ends run in the same ARM64 QEMU `virt` guest. Use private
scratch storage and the [full-root build environment](README.md#prepare).
No host serial device, USB controller, network, system service, disk
image or physical board participates in the default cases.

Use existing verified offline inputs:

- `KERNEL`: the [Debian ARM64 kernel and static BusyBox](virtual-seat.md#inputs)
  package tree, version `6.12.117+deb13-arm64`, including matching `.ko.xz`
  modules. The assembler copies selected modules into the initramfs. Only
  guest BusyBox loads them.
- `RUNTIME`: an extracted ARM64 Python 3.12 runtime with `usr/bin/python3.12`,
  the shared interpreter, loader, libc, libm, libz and standard library under
  `usr/lib`. Use a clean runtime without user packages or account data.
- `WORK`: an absolute private directory. Use a fresh target directory.

```bash
umask 077
export CARGO_TARGET_DIR="$WORK/acm-target"
export RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Ctarget-feature=+crt-static -Crelocation-model=static'
build=(--locked --offline --release --target aarch64-unknown-linux-musl)
cargo +nightly build --manifest-path bringup/full/Cargo.toml "${build[@]}" --example acm
cargo +nightly build --manifest-path bringup/root-status/Cargo.toml "${build[@]}"
python3 -B bringup/full/acm_guest.py --work "$WORK" --kernel "$KERNEL" \
  --runtime "$RUNTIME" --release "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release"
```

The separate Rust example checks QEMU and dummy controller ancestry,
then calls the production ACM greeting and root receiver directly.
Production board selection stays unchanged. The guest derives the direct
port from the single-port `dummy_hcd` root hub and calls `open_root` during
enumeration. It checks the [documented tty match](README.md#transfer)
against the opened descriptor's sysfs path and USB parent attributes,
substituting the guest port. This checks the add-event match expressions
without running udev or granting permissions. It checks configuration and DTR and observes
the CDC control-line request in guest usbmon. The normal Python `feed`
function sends a gzip stream containing 2 MiB of synthetic binary data.
The receiver decompresses into zram, checks length and SHA-256, syncs,
sets the device read-only and acknowledges. The example independently
reads the zram contents back, closes the gadget port and execs the real
root-status binary. `client.services` uses a fresh challenge on the
same open host descriptor. Service state can be unknown: the fixture
has no systemd or Frame session.

Use `--handoff` for just the successful blocking transfer and services query.

### Combined trial

Follow the [UFS guest build and runtime instructions](../ufs/README.md).
Replace `--ufs` with `--combined` for one 2 MiB synthetic root
and a disposable in-memory recipient. The guest calls `transfer.main` with
two normally spaced login samples, all seven probes, paced capture and
explicit challenged return. It checks Linux tty exclusivity, command order,
window credits, every image byte, geometry, manifest and private digest.
Initial STATUS discovery can repeat while the responder takes over the
tty. The fixture prints every request and requires a single send for each
subsequent step, including the fresh status check and bootloader challenge.

BusyBox stands in for PID 1. A guest-only `systemctl` reports `degraded`
and unbinds the dummy gadget only on the bootloader reboot argument. The
production responder uses its QEMU tty option. Missing session services
exercise incomplete observations (exit 1); the separate command record
and USB removal establish delivery and detach. This does not exercise a
real systemd session, physical partitions, reset or subsequent boot.

### Default cases

The default cases cover a blocking descriptor, a delayed nonblocking open,
a malformed gzip header that stops the consumer early, a valid gzip
with the wrong root digest, and a configured port left unopened.
The digest control cuts the host wait short after checking for acceptance;
the idle case exercises the receiver's actual inactivity timeout.

The feeder reads at most 256 KiB at a time and retries partial writes.
For example, a 4,070,503,608-byte **compressed stream** takes 15,527
full reads and a 193,720-byte tail with regular-file reads. The packed
`root.spec` instead describes the aligned, decompressed image. The
receiver tracks that length in 64 bits and checks the entire digest;
gzip's 32-bit trailer size wraps modulo 4 GiB. The fixture does not
measure retail controller behavior.

## Full-size read-only source

For an authorized frozen 5 GiB Btrfs root, add
`--full "$ROOT_GZ" "$ROOT_SHA256"` to the assembler command. Use the
matching feeder, selector and client revision. The pin file contains the
decompressed SHA-256. Keep the private work directory on the same
reflink-capable filesystem as the stream.

This case uses 7680 MiB and one read-only virtio source disk. Only the
temporary clone gets sector padding. A guest pipe stops at the original
file length and reports source progress under backpressure. The receiver
still gets every payload byte through ACM. After the production digest
check it mounts zram read-only with log replay disabled. The sender checks
the services reply, mount flags, disk size and a systemd ELF header without
starting anything from the image.

The outer guest limit is 95 minutes. Protocol inactivity limits stay
unchanged. Guest elapsed times include emulation and concurrent storage,
USB, decompression and hashing work. They do not predict board transfer
time or system startup.

The [installer ACM check](../install/GUEST.md#diskless-linux-acm-session)
uses the same guest with a separate authenticated receiver and sender.
Run it separately from the full-root check.
