# Read-only comparison from a fresh ARM64 boot

Use the [six-LUN guest prerequisites](../GUEST.md), the paired offline
`FRICO_RS_BIN`, Python 3.12+ with `cryptography`, the boot image tools,
e2fsprogs and a private absolute `WORK` directory. `KERNEL` is the
extracted Debian ARM64 kernel, modules and BusyBox tree. From the repo root:

```bash
export PYTHONPATH="$PWD/bringup/install:$PWD/bringup/ufs:$PWD/bringup/full:$PWD/bringup/root-status:$PWD/vm:$PWD/native/src:$PWD/system/src:$PWD/board:$PWD/src"
export TMPDIR="$WORK"
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --locked --offline --release --example return_reader \
  --manifest-path bringup/install/Cargo.toml --target-dir "$WORK/target" \
  --target aarch64-unknown-linux-musl
python3 -B bringup/install/return_reader_guest.py --work "$WORK" --kernel "$KERNEL" \
  --helper "$WORK/target/aarch64-unknown-linux-musl/release/examples/return_reader"
```

Setup passes decoded generated records to the backup writers, creates a
guarded pair and uses `debugfs` to change the ext4 state. A separate
operation pin binds the surviving range, capture pins, installation record
and fictional target witness. The final install digest models a retained
successful installation. No transfer or delivery receipt is generated.
Setup and the process that constructs each disk state exit before inspection.

Each QEMU boot runs the same reader without expected hashes or a case label.
Read-only raw backends hold six GPT disks. The reader checks the QEMU
controller, concrete SCSI LUNs and partition extents, using LUN-relative
disk names for generated geometry. It opens each partition read-only,
sets the guest partition read-only flag if needed and checks descriptor
access and block flags before and after measurement. No target is mounted.
The host checks distinct boot IDs, guest shutdown and complete closed-file
hashes including both GPTs.

A fresh host process checks the two manifests, geometry, measured pair,
installation digest, target witness and complete paired boot with padding
and companions. The backup verifier uses a scaled capacity. The last
4 MiB and 1 MiB records retain the physical remainders of 1,908,736 and
860,160 bytes. Only whole original equality, including the released page
and tail, means complete bytes. The recognized interrupted case requires
the exact restored 8 MiB, surviving used body, armed page and original
tail. Other evidence conflicts stop classification as unknown.

This assumes private stable records and a trusted local console. The
sixth LUN witness is copyable. The comparison cannot prove same-headset
identity, recovery entry, power-loss behavior, delivery, Android key
availability or startup. No result authorizes a boot write.

## Authenticated delivery across boots on the same disks

Use the prerequisites and environment above, including the matching ext4,
crc32c_generic, crc16, mbcache and jbd2 modules. Build both examples in
the same target directory:

```bash
RUSTFLAGS='-Zthreads=2 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --locked --offline --release --example return_reader \
  --example same_disk --manifest-path bringup/install/Cargo.toml \
  --target-dir "$WORK/target" --target aarch64-unknown-linux-musl
python3 -B bringup/install/same_disk_guest.py --work "$WORK" --kernel "$KERNEL" \
  --helper "$WORK/target/aarch64-unknown-linux-musl/release/examples/same_disk"
```

Each series owns six fresh GPT files. The host retains final installation
completion only after the normal authenticated feeder, target readback,
acknowledgment, shutdown and closed boot comparison. A temporary guest
checks the pair, mounts the generated ext4 state, writes a 12 MiB file,
syncs and unmounts. The next read-only boot measures changes on both sides
of the planned cut. The operation record binds the used state, surviving
range, target, install record and original capture pins.

Only the test receiver uses an ordinary userdata installation chunk table
to deliver captured bytes. Boot stays read-only during recovery. One series
completes with acknowledgment. The other stops before the next data chunk
after 4 MiB of payload and 4 MiB of local zeros. The receiver syncs, drops
cached pages and checks the cut before shutdown. This controlled stop has
no protocol acknowledgment and does not simulate sudden power loss.

After fresh recognition, detached negative controls change saved evidence
or measurements without changing the live disks. A new receiver rechecks
the interrupted bytes and replays from zero. Both completion paths verify
the reopened body with exclusion still armed, accounting for the withheld
original page in memory. They write that page last and reopen for full
comparison. Replay injects a broken pipe on the verified reply. The final
read-only boot measures the same disks independently of delivery status.
The generated paired boot is never executed. These fixtures supply no
production userdata restore or boot authorization.
