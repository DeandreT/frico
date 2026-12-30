# Measured candidate and writable state

This generated ARM64 check combines the [offline volume](offline/README.md)
and [writable migration](STATE-GENERATION.md). It needs the same public
Debian kernel, BusyBox and host tools as the offline volume check, plus
`unshare -Ur` for root-owned fixture files. Use an absolute private `$WORK`.

```sh
RUSTFLAGS='-Zthreads=4 -Clinker=mold -Clinker-flavor=ld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/install/Cargo.toml \
  --locked --offline --release --features guest-fixture --example offline_guest \
  --target aarch64-unknown-linux-musl --target-dir "$WORK/target"
PYTHONPATH=vm:bringup/full python3 -B bringup/install/offline_guest.py \
  --generation --kernel "$KERNEL" --work "$WORK" \
  --helper "$WORK/target/aarch64-unknown-linux-musl/release/examples/offline_guest"
```

The host populates ext4 with small stand-ins for both roots. The trusted
fixture supplies the candidate length (little-endian u64) and Linux
fs-verity measurement (32 bytes) separately from the original guarded
specification. Only fixture setup enables verity. `Volume::migrate` takes
the trusted length and `Measurement`, with no caller-selected paths.
It checks the original and candidate on the read-only handoff and again
on the writable mount before calling `prepare`. Both files must be regular,
single-link, the specified length and already measured by the kernel.
The measurement names both `frame-<hex>.btrfs` and `state-<hex>`.

Each phase starts a new QEMU process. A missing file, symlink, hard link,
wrong length, wrong measurement or absent verity tree must fail admission.
The guest reopens the published home, writes a user record as effective
UID 1000, refuses to replace the generation and reads both trees again.
The original user record must retain its old contents.

The host compares the GPTs, guard, partition tail and sibling LUNs after
each exit. Rejected admission,
destination conflict and cold readback must leave the entire disk unchanged.
Detached checks compare original files and the changed user record and
run `e2fsck -fn` on just the filesystem.

The check inspects both state trees on ext4. It does not stage a file,
authenticate a transport, select a boot root or start Steam. The synthetic
home includes supported Steam aliases and a FIFO. Cold readback checks
the original Chromium coordination links, their absence from the copy
and the exact OpenXR selection in both homes, without resolving the
runtime. See the [link policy](STATE-GENERATION.md). No compatibility
claim extends to arbitrary user homes or to a running installation.
