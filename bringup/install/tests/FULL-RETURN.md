# Full-capacity generated recovery

`full_return_guest.py` accepts only the extracted ARM64 kernel tree and
the `full_return_disk` example. Use the private [six-LUN setup](RETURN-DISK.md)
with an absolute owner-only `TMPDIR`, a matching offline verifier, Btrfs
tools, e2fsprogs and 4 KiB sector support in `sfdisk`. The kernel and
helper are trusted executables. Never provide a disk or preserved image.

## Review and small controls

Use the [absolute Python module paths](RETURN-READER.md) from the repo root.
The following steps do not start QEMU or generate full-size userdata.

```bash
RUSTFLAGS='-Zthreads=2 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/ufs/Cargo.toml \
  --locked --offline --release --target-dir "$WORK/target" \
  --target aarch64-unknown-linux-musl --example full_return_disk --example return_disk
cargo +nightly nextest run --manifest-path bringup/ufs/Cargo.toml \
  --locked --offline --release --target-dir "$WORK/target" \
  --example full_return_disk -E 'test(=target::tests::concrete_placement)'
python3 -B -m unittest -v test_full_return_guest
```

The profiles share PID 1 and the exclusive block adapter. The full build
fixes userdata at 113,885,650,944 bytes and boot at 100,663,296 bytes.
Raw SCSI links may permute on each boot. The adapter verifies the concrete
nodes and lengths before using LUN-relative geometry. The controls reject
wrong links and short extents. Small host files exercise all eight hash
boundaries, truncation, tail damage and the final boot padding byte.

## Sizing and time limits

Budget for complete allocation of the original, staging image and target
plus GPT, boot, companions, temporary inputs and filesystem metadata. Allow
at least 326 GiB for these files even on sparse storage. Check available
data and metadata space again before launching. There is no reflink or
compression requirement. Read traffic is much larger than peak file space:
the host hashes protected disks across boots and reads overlapping ranges
independently. Host userdata buffers are at most 4 MiB per comparison.
The existing final protocol buffers the entire 96 MiB boot before commit.

The [earlier guarded transfer](https://github.com/DeandreT/frico/issues/978)
used NVMe. UFS timing must be measured separately. The host reports data
chunk placement, maximum writable waits and individual long reads, including
contact waits. A 511-chunk zero run covers 2,044 MiB; draining that in
180 seconds requires about 11.36 MiB/s without buffering. The original has
a 4 KiB marker every GiB, a nonzero final reserved page and an entirely
nonzero 69,017,600-byte tail. Zero chunks are still written by the receiver.

The 7,200-second protected observation window needs at least 15.1 MiB/s
of logical reads, plus SHA-256 work over roughly three times the extent.
The return engine performs two such used-state scans, exclusion readback,
body delivery and readback, then page-last release and final readback.
The guest watchdog allows six 7,200-second intervals plus startup margin
for that operation, two for staging, cold reads and final boot, and one
otherwise. The host kill timer follows the guest watchdog. These are outer
bounds. The 30-second fresh contacts, 180-second writable waits, individual
7,200-second scan/receipt waits and protected exchange deadlines still
apply. A cold guest has no feeder, so its exit wait covers both full reads.

## One comparison

```bash
python3 -u -B bringup/install/full_return_guest.py --kernel "$KERNEL" \
  --helper "$WORK/target/aarch64-unknown-linux-musl/release/examples/full_return_disk"
```

The host creates offline synthetic backup files and manifests, a generated
Btrfs seed, guarded ext4 via `storage.prepare`, and a synthetic paired boot
image. The generated boot image is a payload, never the running kernel.
Neither the generated originals nor their manifests establish a capture
receipt. Both recovery planners verify the saved files against their pins.

Authenticated staging and paired installation precede a mounted 256 MiB
write, sync and unmount. A fresh read-only guest runs the protected #1071
exchange. Detached checks bind the whole partition, layout, superblock,
prefix, first 8 MiB, remaining filesystem, guard and tail to the exact
request and verify changes on both sides of the cut. The sixth witness,
GPT regions, backing identities and companions remain separate checks.

After whole-userdata return, compare the detached target to the saved
original, then require a fresh read-only `Paired` classification before
the separate boot operation with a new key. Require its receipt, detached
equality and a fresh `Original` classification with all partition hashes.
A disconnect or missing receipt stops the sequence. Never infer unchanged
media or retry permission from failure. Exclusive claims end at last close;
private VM custody covers the reopen intervals. The comparison makes no
physical dispatch, durability, real battery, USB or Android startup claim.
