# Optional Blood consumers

The workspace pins Blood 0.0.27. With its matching standard store, Git
and Clang on x86-64 Linux, start in `blood/` with a writable, executable
`TMPDIR` outside the checkout. A fresh package cache needs network access
once for `blood pkg fetch`: frozen checks require the provenance receipt
for the locked [Vesicle package](frico/seat/package.blood), even when
working on PRESENT2. Keep the same cache for the offline commands.

```bash
set -eu
work=$(mktemp -d "$TMPDIR/frico.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export BLOOD_DB="$work/store"
blood pkg fetch
export BLOOD_OFFLINE=1
blood --frozen check
blood --frozen lint
blood --frozen test --engine vm
blood --frozen test --engine native
blood --frozen test --engine vm --seeds 128
```

## Phoenix v2 permanent boot pair

Use `bootpair` on closed local files from the same permanent repack.
It prints only `permanent archive: N entries` on success. A refusal exits
nonzero without a count. It never writes archive members to disk.

```bash
blood --frozen build bootpair.main -o "$work/bootpair"
"$work/bootpair" /path/to/boot.img /path/to/initramfs.gz
# Also compare a supplied Frame root against root.spec and state.spec:
"$work/bootpair" /path/to/boot.img /path/to/initramfs.gz /path/to/frame.btrfs
# Also compare the closed state image and its exact sidecar:
"$work/bootpair" /path/to/boot.img /path/to/initramfs.gz /path/to/frame.btrfs \
    /path/to/state.ext4 /path/to/state.spec
# Also stream the stored Frame file through debugfs on Linux:
"$work/bootpair" --stored /path/to/boot.img /path/to/initramfs.gz \
    /path/to/frame.btrfs /path/to/state.ext4 /path/to/state.spec
```

`frico.permanent.boot_layout` reads the little-endian Android v2 layout
written by [`pack.wrap_boot`](../bringup/full/pack.py). It checks Phoenix
load addresses, the 1,660-byte header, no second stage or recovery DTBO,
and nonempty kernel, ramdisk and DTB sections in that order. Each section
starts on a 4,096-byte page; the padded DTB must end at EOF. The reader
also requires the producer's exact command line, empty board and OS fields,
and zero reserved bytes and page padding. These checks are stricter than
[`provision.embedded`](../bringup/full/provision.py).

`frico.permanent.check_pair` compares the embedded gzip bytes with the
entire companion before expanding that same slice and running the
[permanent inventory checks](#permanent-initramfs-inventory). Recompressing
identical contents can break the pairing. The host command buffers both
regular files (UTF-8 paths, 96 MiB each) and up to 512 MiB of expanded
data. The file ceiling says nothing about a particular partition's size.

Without a third argument, `bootpair` checks both records' formats but
cannot tell whether either digest matches a root. With a root, it uses
`frico.permanent.inspect_frame` to obtain both bindings from that same
archive. It opens one regular file, rejects a final symlink and checks
the exact length. Each read supplies up to 1 MiB to both the whole-file
SHA-256 and the fs-verity calculation. EOF and both digests must match
before the command prints the count. Keep writers closed throughout.
The comparison cannot authenticate a set of files replaced together.

Only the five-file form checks state files. It requires regular files
and rejects final-component symlinks on all five paths. Parent directories
can still resolve through symlinks. The sidecar (at most 256 bytes) must
match the canonical guarded record in the embedded archive byte for byte.
The state file must have exactly the recorded prefix length. The reader
checks two regions on one descriptor before any optional stored read:

- The primary 1,024-byte ext4 superblock at byte 1,024. It requires the
  magic, dynamic revision, group zero, a matching nonzero UUID, 4 KiB
  blocks, first data block zero and the read-only-compatible `verity`
  feature. The block count must cover exactly the prefix minus the guard.
  Only `INCOMPAT_64BIT` activates the high count word and the descriptor
  width check (a power of two from 64 through 1,024 bytes).
- The last 4,096 bytes, all ASCII `G`.

Without `--stored`, the five-file check stops at metadata and the supplied
root. It cannot establish whether `/frame.btrfs` exists inside ext4.

With `--stored`, use a trusted `debugfs` from e2fsprogs on `PATH` and keep
the files and directories stable. This mode rejects `?` anywhere in the
state image path before launching `debugfs`: libext2fs treats it as an
I/O option delimiter and could open a different image. The metadata-only
check still reads the literal path. `bootpair` runs `debugfs -R 'cat /frame.btrfs'`
once, read-only, on the supplied state image. It checks the image's file
identity before and after the child reopens the path. This assumes closed
files; it does not provide a snapshot against concurrent writers.

The checker reads the child's stdout directly, ignores caller stdin and
discards child diagnostics. It carries a partial 4 KiB block across pipe
reads and uses the same `FrameDigest` as the supplied root. Each source
must independently match the exact `root.spec` length and whole-file
SHA-256 and the `state.spec` fs-verity measurement. Success requires EOF
and a zero child exit status. A 30-second stall on a read or waiting for
exit fails the check. No full-size copy is needed.

This verifies the bytes returned by the trusted extractor. It does not
validate the entire filesystem, check space or partition capacity, or
replace `e2fsck` and the independent production
[`provision.inspect`](../bringup/full/provision.py) checks.

The Android ID is opaque. The check cannot verify signatures, validate
kernel or DTB contents, inspect a device or establish bootability. Keep
all production checks in place.

For an independent generated comparison, use Python 3.12+, `mkbootimg`,
`unpack_bootimg` and GNU cpio. The runner uses disposable dummy sections.

```bash
PYTHONPATH=../vm:../native/src:../system/src:../board:../src \
    python3 -B ../bringup/full/compare_bootpair.py "$work/bootpair"
# Also needs mkfs.ext4, e2fsck, dumpe2fs and debugfs from e2fsprogs.
PYTHONPATH=../vm:../native/src:../system/src:../board:../src \
    python3 -B ../bringup/full/compare_state_image.py "$work/bootpair"
```

## Permanent initramfs inventory

`permanentcheck` reads gzip bytes on stdin and writes a JSON inventory
on success. Keep that output local: it contains every member name. An
input error returns nonzero without an inventory. No files are extracted.

```bash
blood --frozen build permanentcheck.main -o "$work/permanentcheck"
# Generated comparison with the Python producer and reader (Python 3.12+)
PYTHONPATH=../vm:../native/src:../system/src:../board:../src \
    python3 -B ../bringup/full/compare_permanent.py "$work/permanentcheck"
# Guarded state comparison also needs nightly Rust via rustup and mold.
PYTHONPATH=../vm:../native/src:../system/src:../board:../src \
    python3 -B ../bringup/full/compare_state.py "$work/permanentcheck"
# For an existing input: "$work/permanentcheck" <initramfs.gz
```

`frico.permanent.inventory` takes the expanded bytes of one `070701`
archive from the [permanent packer](../bringup/full/pack.py). It returns
`members` in archive order, each with a UTF-8 `name`, numeric `mode` and
payload `length` in bytes. `end` is the offset after the four-byte-aligned
trailer and must equal the expanded length. This producer adds no outer
block padding. Multiple gzip members may encode the one archive.

The adapter buffers up to 512 MiB each of compressed and expanded input.
Vesicle limits ordinary entries to 65,536 and names to 4,096 bytes each
and 16 MiB total, including terminators. Paths must be unique, relative
and free of empty, `.` and `..` components. Vesicle also checks hex
fields, zero checksums and internal padding that the Python inventory
reader skips.

The checker requires a regular `0755` init of at most 4 MiB with the
guard and permanent markers and no installed-trial marker. It checks
the exact `permanent-return.spec` bytes and requires that file, `board.ext4`,
`state.spec` and `root.spec` to be nonempty regular `0400` files. The
state specification is limited to 256 bytes. Trial and display specs,
trial status paths and the update service without its helper are refused.

`frico.permanent.parse_guarded` accepts only the canonical `FRICO_STATE_V2`
record required by permanent PID 1. It checks the 32-digit identity and
64-digit measurement as lowercase hex, exact LF framing, the fixed guard
digest field and canonical decimal geometry. The prefix spans 8 KiB to
1 TiB inclusive in 4 KiB steps. The guard occupies its final 4 KiB.
The inventory omits all parsed fields.

The [Python producer](../bringup/full/state_spec.py) and
[Rust reader](../bringup/full/src/state_spec.rs) also handle legacy
two-line records. Rust allows uppercase legacy hex; Python accepts more
line separators, including bare CR. Neither legacy form carries a prefix.

`frico.permanent.parse_root` follows the exact [packer](../bringup/full/pack.py)
and [provisioning](../bringup/full/provision.py) representation: four
LF-terminated lines with `btrfs`, canonical decimal byte length, 64
lowercase hexadecimal SHA-256 digits and `5`. Length must be a positive
multiple of 4,096 up to 6 GiB inclusive. Permanent PID 1 requires Btrfs
and this geometry. Its general parser can read other subvolume IDs;
the permanent producer always writes subvolume 5.

The `root.spec` digest covers all bytes of the supplied file. Installed
PID 1 uses the separate `state.spec` fs-verity measurement when opening
the stored root. Like [`storage.verity_digest`](../bringup/full/storage.py),
`frico.permanent.Verity` computes Linux fs-verity v1 for nonempty aligned
input with SHA-256, no salt and 4 KiB blocks. Each tree block holds up
to 128 digests, with zero padding for incomplete groups. A single leaf
is already the tree root. The measurement hashes the 256-byte descriptor
containing the file size and tree root. Only one pending block per level
is needed.

This offline calculation uses Blood's experimental standard library.
It neither enables nor queries kernel enforcement on the supplied file.
It cannot verify filesystem structure or installed media. The five-file
guard check covers only the supplied file. Keep the existing ELF,
partition, guard, integrity and boot checks.

## Seat archive inventory

`seatcheck` takes the same three closed files as
[`seat_archive.py`](../bringup/full/seat_archive.py). It writes one JSON
object on success. `base` and `guest` each contain `members` in archive
order (UTF-8 `name` and numeric `mode`) and `end`, the byte offset just
after the four-byte-aligned trailer relative to that archive. On failure
it exits nonzero without an inventory. It never extracts members.

```bash
blood --frozen build seatcheck.main -o "$work/seatcheck"
# Generated comparison: Python 3.12+ and GNU cpio
PYTHONPATH=../vm:../native/src:../system/src:../board:../src \
    python3 -B ../bringup/full/compare_seat.py "$work/seatcheck"
# For existing inputs: "$work/seatcheck" base.gz guest.cpio ram
```

The adapter reads regular files at UTF-8 paths and expands the gzip base.
It holds the inputs in memory and limits each file and the expansion to
512 MiB. The pure `frico.seat.verify(base, guest, image)` takes byte slices.
It checks the whole expanded base, the exact zero fill to the next 512-byte
boundary (none if aligned), the whole guest and EOF. The base must end at
its trailer. The guest may include zero padding after its trailer, as in
the [GNU cpio recipe](../bringup/full/seat-xlib.md#prepare-the-seat).

Vesicle reads both `070701` archives. Each permits 65,536 ordinary entries,
16 MiB of names in total and 4,096 bytes per name including the single
terminator. Frico rejects absolute names, `..` components and exact
duplicates within each archive. It does no path or Unicode normalization.
Base `init` and guest `guest-start` and `busybox` must have exactly mode
`0100755`; the guest cannot contain `init`. Other names can occur in both.

`frico.seat.Error.Archive` retains the side and Vesicle error. Vesicle
checks every hex field, the zero checksum and internal zero padding,
including bytes the Python reader skips. The comparison expects stricter
refusals there. The size and count ceilings also limit this optional
checker. The existing Python verification and boot workflow stay unchanged.

## PRESENT2 claims in Blood

`frico.present` is an optional, standard-library-only decoder (`caps: []`).
Use `decode` on the two claims after the request ID in a
[PRESENT2 reply](../bringup/root-status/README.md#optional-present2-polling-evidence).
It accepts at most 1,024 bytes, with one space between claims and no newline.
`project` accepts one already-read little-endian `u64`. Both paths validate
observed prefixes with the same rules.

```blood
let c = frico.present.decode("observed/time/wait-zero/?/?/?/?/?/? missing")?
let assert .Observed(p) = c.first
assert p.first_wait() == .Entered
assert p.budget() == .Time
assert c.replacement == .Missing
assert frico.present.project(0xa280040000000005) == c.first
```

`invalid` is a legitimate claim. Malformed text fails with `frico.present.Error`.
`Unknown`, `Empty` and `Expired` preserve `unknown`, `unknown/unknown` and
`unknown/time` respectively. `encode` writes canonical claim text. A discarded
prefix cannot recover its original bits.

The slots record claim order only. Entry without return leaves the outcome
unknown. Window milestones describe credited caller CPU thresholds; they do
not establish elapsed time, presentation success or shared intervals.

### Offline comparison

Continue in the same shell with Python 3.11+, nightly Rust via rustup and mold.

```bash
blood --frozen build parity.main -o "$work/parity"
python3 -B ../bringup/root-status/compare_present.py "$work/parity"
```

The separate `parity` consumer uses standard I/O for generated cases.
The [runner](../bringup/root-status/compare_present.py) compiles the constants
and pure projection functions from [poll.rs](../bringup/root-status/src/present/poll.rs)
in scratch. It compares word projections, then checks text acceptance,
canonical output, first calls, budgets and windows against
[the Python decoder](../bringup/root-status/status_observations.py).
The corpus samples bit mutations and malformed payloads. It does not cover
every word, capture files, transport deadlines, a guest or hardware.
