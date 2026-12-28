# Generated ARM64 recovery comparison

`return_disk_guest.py` creates one fresh six-LUN set per case. Its only
inputs are the extracted guest kernel tree, the `return_disk` example
and a case name. Use private scratch on a filesystem supporting the
generated GPT fixtures. Never substitute existing media. The host
opens the six fixed single-link files in its temporary directory, checks
their identities and passes descriptors to QEMU. Only the selected
partition's disk can have a writable backend. The detached checks cover
both GPT regions, the other disks, the three companions and a random
sixth-LUN witness. The witness is copyable and independent of MSR1.

## Build and detached controls

Use the [six-LUN prerequisites and absolute Python paths](RETURN-READER.md),
including `FRICO_RS_BIN`, the Debian `6.12.117+deb13-arm64` tree, BusyBox,
matching ext4 modules, boot tools and a private `WORK` directory.
Run from the repository root.

```bash
export TMPDIR="$WORK"
RUSTFLAGS='-Zthreads=2 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/ufs/Cargo.toml \
  --target-dir "$WORK/target" --target aarch64-unknown-linux-musl \
  --locked --offline --release --example return_disk
cargo +nightly nextest run --manifest-path bringup/ufs/Cargo.toml \
  --target-dir "$WORK/target" --locked --offline --release --example return_disk \
  -E 'test(=target::tests::concrete_placement)'
python3 -B -m unittest -v test_return_disk_guest
```

The native controls exercise a permuted raw inventory, invalid links and
extent, generated disk identity, GPT damage, changed companion and witness,
symlink refusal and per-phase descriptor modes. They do not run the VM.

## Cold comparison

```bash
python3 -B bringup/install/return_disk_guest.py --kernel "$KERNEL" \
  --helper "$WORK/target/aarch64-unknown-linux-musl/release/examples/return_disk" \
  --case success
```

Each phase execs the guest as PID 1. The guest checks QEMU virt and the
unique PCI UFS controller. It keeps the raw SCSI placement, partition
nodes, device numbers, disk sequence and extents stable within each boot.
Generated geometry names `sda` through `sdf` always mean LUNs zero
through five; Linux letters may differ on the next boot. The console,
simulated fan UART and virtio data connection are separate. Battery
checks run immediately, every five seconds and on normal completion.
The independent reset watchdog and host process timeout bound blocked
operations. The measurement transport and return contact deadlines remain
in force.

- Stage the 67,108,864-byte guarded ext4 prefix and install paired boot
  through separate authenticated operations. Retain the boot receipt after
  shutdown and padded backing equality. Mount, write a 12 MiB witness,
  sync and unmount on a third boot.
- On fresh read-only media use `measurement::Request` and a fresh recipient.
  Require the exact request and protected MSR1 response to match all eight
  detached hashes, changes on both sides of the cut and the original
  69,017,600-byte tail.
- Prepare the complete return before launch. Use `Return::session`, then
  a read-only `Operation::classify` boot with separate full partition
  hashes. Final boot uses a new key and `Operation::transfer`. Reclassify
  after poweroff. Compare against saved images independently after each
  write. Only the generated host oracle holds complete scaled data in RAM.

Run individual fault cases on new disks. `cut` stops the receiver after
one transmitted chunk and one locally generated zero chunk. Check the
exact surviving bytes and armed page. `tail` changes the final byte after
successful delivery. Both require cold refusal and a rejected final
transfer with unchanged boot. `data-loss` and `boot-loss` fail the verified
reply write and require independent equality without claiming receipt or
retrying. `data-loss` stops before final boot. `battery` stalls first
contact with read-only backends and injects a hot reading, then checks
cold equality with the used state. The separate [native sequence](FINAL-BOOT.md)
distinguishes failed acknowledgment sends from discarded acknowledgments.

## What the claims cover

The guest probes a conflicting exclusive open for each partition. It
holds immutable references during return and rechecks inventory and
holders. The mutable partition is synced, invalidated with `BLKFLSBUF`,
closed without retaining a duplicate, then opened and checked anew.
Each open owns a distinct claim. Exclusive ownership ends at last close.
The intervening custody assumption depends on the private VM, no other
userspace and no competing host writer. Disk sequence tracks incarnation,
not arbitrary edits. Neither an ioctl nor a cold read proves power-loss
durability. This fixture supplies no physical dispatch, real battery or
fan qualification, USB timing, independent recovery entry, full-capacity
timing, restart authority, Android decryption or boot guarantee.
