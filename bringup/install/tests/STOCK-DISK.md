# Stock-selected recovery on six generated ARM64 UFS LUNs

`stock_disk_guest.py` runs one successful return with original boot. It
hashes six complete generated GPT disks before changing userdata. The host
adds a file to a copy of the guarded ext4 image with `debugfs`, checks it
with `e2fsck` and reads the file back. It saves a separate checkpoint
through the preservation writer before placing the 64 MiB used prefix
over the original userdata tail. No installer or Android boot runs.

1. A read-only QEMU boot measures the six-LUN layout and userdata. The host
   checks the protected observation against the selected checkpoint, stage
   and original capture with `stock_recovery.operation`.
2. A fresh boot runs `stock_recovery::Request` and the stock return engine.
   Only the userdata LUN has a writable backend. The guest checks the quiet
   environment, holders, device identities and sizes. A second exclusive
   open must fail with `EBUSY` while the write descriptor is live. After
   `sync_all` and `BLKFLSBUF`, the engine closes that descriptor, reopens
   userdata read-only and verifies its complete digest before the authenticated
   result and ACK.
3. After QEMU exits and the host closes the backend descriptors, the host
   compares all six whole-file SHA-256 hashes to the pre-staging values.
   This includes both GPT regions, boot padding, companions and the sixth
   witness. It also compares userdata byte for byte with the original.

The [guest harness](RETURN-DISK.md) uses QEMU virt PCI UFS, a simulated
fan, guest battery inputs and virtio serial. It checks raw sysfs placement
and disk sequences each boot and maps disk names by LUN for generated
geometry. Actual opens retain the kernel node and device number. The guest
uses the same checked open and Linux ioctl as the dedicated binary through
test wrappers. It substitutes guest startup and scaled capacity for the
physical PID 1 entry point. This case cannot qualify Phoenix discovery,
USB ACM, hardware cache durability, power loss or Android decryption.

Use the [guest prerequisites and absolute `PYTHONPATH`](RETURN-READER.md),
the Debian `6.12.117+deb13-arm64` kernel tree with modules and static
BusyBox, and private scratch. From the repository root:

```sh
export TMPDIR="$WORK"
RUSTFLAGS='-Zthreads=2 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/ufs/Cargo.toml --locked --offline \
  --target-dir "$WORK/target" --target aarch64-unknown-linux-musl \
  --release --example return_disk --features stock-recovery
python3 -B bringup/install/stock_disk_guest.py --kernel "$KERNEL" \
  --helper "$WORK/target/aarch64-unknown-linux-musl/release/examples/return_disk"
```
