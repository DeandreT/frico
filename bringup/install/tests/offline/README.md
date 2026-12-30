# Offline guarded ext4 guest

Use the [six-LUN Debian kernel and BusyBox](../../GUEST.md) with the
matching crc32c_generic, crc16, mbcache, jbd2 and ext4 modules. Supply an
absolute private scratch directory. The host needs QEMU, sfdisk with
4 KiB sector support and e2fsprogs. From the repository root:

```sh
RUSTFLAGS='-Zthreads=4 -Clinker=mold -Clinker-flavor=ld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/install/Cargo.toml \
  --locked --offline --release --example offline_guest \
  --target aarch64-unknown-linux-musl --target-dir "$WORK/target"
PYTHONPATH=vm:bringup/full python3 -B bringup/install/offline_guest.py \
  --kernel "$KERNEL" --work "$WORK" \
  --helper "$WORK/target/aarch64-unknown-linux-musl/release/examples/offline_guest"
```

The host generates all disks. The 9 MiB prefix includes a final 4 KiB
guard. A 64 KiB pattern stands in for the original Btrfs file. Only the
seed boot enables fs-verity, after checking that admission refuses the
unmeasured file. The exercise creates `/probe`, then reopens the volume.
The host compares the file contents with `debugfs`, checks detached ext4
with `e2fsck -fn` and compares the surrounding disk bytes and sibling LUNs.
For the interruption it kills QEMU after the file and directory sync,
requires the ext4 recovery flag and compares `/frame.btrfs`, `/home/keep`,
`/upper/keep` and `/probe` on a detached copy before journal replay.
A fresh guest must refuse the dirty disk without changing any byte.
Only a separate copy undergoes journal replay. The host checks that copy
with `e2fsck -fn` and compares the same files plus the synchronized
`/interrupted` witness. This does not test physical power loss.

The initramfs execs a single PID 1 after loading modules. There are no
other userspace tasks, device managers, hotplug actions or alternate
controllers. A checked exclusive block open ends before the normal mount;
the gap is safe only under this isolation. The guest checks the mounted
device number before opening files, uses `ro,noload` for initial inspection
and readback, and measures the existing root without enabling it. A file
operation error still goes through sync and ordinary unmount. A failed
handoff does not imply rollback.

A receiver would need its own trusted controller inventory, geometry,
guarded state specification and original size, and equivalent isolation.
This fixture assumes a known generated filesystem. Its clean-state checks
do not certify arbitrary ext4 metadata, and a verity measurement alone
does not read every data block. No installer or update protocol uses it.
