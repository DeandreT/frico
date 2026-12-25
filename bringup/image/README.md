# Phoenix diagnostics boot image — offline only

`bootimg.py` packs and verifies a fresh Android v2 container using Frico's
audited PICO 4 Phoenix kernel bundle and the approved static diagnostics
`/init`. The tool operates on local files. Its layout report does not establish
physical RAM availability, loader compatibility, device readiness, or
authorization to boot an image.

## Pack and read back

Run the owner CLI with Python 3.12 or later on Linux from the Frico checkout.
Use system Python with an importable `libfdt` binding and keep the checkout's
`bringup/kernel/phoenix_kernel.py`, `diagnostic.config`, and `board/frico_board`
package available for the kernel audit. The audit does not build the kernel.

Set `FRICO_BOOT_IMAGE_BIN` to the absolute path of the **prebuilt, trusted,
paired Linux host executable** named `boot-image`. An installation can instead
provide the paired executable as `bin/boot-image` under Python's `sys.prefix`.
The pairing check rejects symlinks and untrusted executables or directories.
The CLI neither searches `PATH` for the engine nor builds it on demand.
The engine is a host tool; it does not belong in a device image or the ARM64
musl device-tools distribution.

Use the existing [audited kernel bundle](../kernel/README.md#handoff), which
contains exactly `Image`, `Image.gz`, `sm8250-pico4-phoenix.dtb`, `config`, and
`artifacts.json`. Pass the production init with the expected lowercase SHA-256
from its separate approved handoff.
`$private` must be an existing caller-owned directory with mode `0700`,
outside the checkout, named by its absolute physical path. The output image
and optional extraction directory must each be fresh.

```sh
export FRICO_BOOT_IMAGE_BIN=/absolute/trusted/path/boot-image

python3 -B bringup/image/bootimg.py pack \
  --kernel-bundle "$kernel_bundle" --init "$production_init" \
  --init-sha256 "$production_init_sha256" --output "$private/boot.img"

python3 -B bringup/image/bootimg.py verify \
  --kernel-bundle "$kernel_bundle" --init "$production_init" \
  --init-sha256 "$production_init_sha256" --boot-image "$private/boot.img" \
  --extract-to "$private/readback"
```

Both commands emit JSON on success. The Python CLI runs the pinned kernel audit
on an opened bundle directory. It sends the four checked SHA-256s and local
paths to the paired engine through bounded anonymous stdin. The CLI does not
accept an externally supplied audit receipt; `artifacts.json` is a build record,
not proof of audit. Rust matches each of the four hashes to its own bounded
reads and uses those exact bytes. It verifies that `Image.gz` expands to exactly
`Image`, checks the supplied config and DTB again, and checks the init hash, static ELF64 LE
AArch64 load segments and entry, and the production marker. An ELF with the
QEMU fixture marker is rejected even if its supplied hash matches. Trust
depends on receiving the kernel bundle and expected init digest from the
known, approved handoffs. Self-consistency checks do not independently prove
origin or replace source and configuration review.

By default the kernel section is raw `Image`, matching the locally
confirmed stock v2 encoding. To compare the community gzip convention, use
`--kernel-format gzip` on **both** commands. A gzip kernel requires an
external decompressor and staging behavior this tool cannot establish.
Neither encoding copies stock payload, arguments, metadata, or signature.
`verify --extract-to` writes `Image`, `initramfs.cpio.gz`, and the sole
Phoenix DTB from the verified container. Gzip mode additionally writes the
stored `Image.gz`; `Image` is then its checked decompression. The production
init requests poweroff on the wrong DT or missing required battery readings,
before USB gadget setup. Its initial diagnostic profile lacks safe battery
readings.

Inputs are descriptor-read, nonempty regular files with no symlinks in their
paths. The image is written and read back before being published atomically
as a private `0600` file. An existing file, symlink, or directory at the
destination is never replaced. Extraction uses a newly created private
directory and regular files only; it does not expand the archive on the host
or create its device nodes.

## Container and numeric layout

The format follows the [AOSP boot image v2
header](https://source.android.com/docs/core/architecture/bootloader/boot-image-header#boot-image-header-version-2)
and [AOSP `mkbootimg`](https://android.googlesource.com/platform/system/tools/mkbootimg/+/refs/heads/main/mkbootimg.py).
The 1,660-byte little-endian header occupies the first 4,096-byte page,
followed by the kernel, gzip ramdisk, and one v17 DTB, each padded with
zeros to a 4,096-byte boundary. Second-stage and recovery-DTBO fields, OS
version, and extra command-line fields are zero. There is no appended DTB,
trailer, partition fill, stock data, or signature. The legacy v2 image ID is
calculated as AOSP does; SHA-256 is used for exact byte checks and reporting.
The 96 MiB full-file ceiling comes from the observed stock image length and
is a conservative tool limit, not a claim about devices or partitions.

The gzip ramdisk contains deterministic newc with zero mtimes, root:root,
and exactly these entries:

- `/init`: approved static, non-interpreted AArch64 ELF, mode `0755`;
- `/dev`, `/proc`, `/sys`: directories, mode `0755`;
- `/dev/console`: character device `5:1`, mode `0600`;
- `/dev/null`: character device `1:3`, mode `0666`.

There is no shell, firmware, module, disk root, or virtual fixture in the
ramdisk. The header command line defaults to `rdinit=/init debugfs=off loglevel=7`.
It must contain exactly one `rdinit=/init` and one `debugfs=off`, with at most
one `loglevel=0` through `loglevel=8`. Tokens are separated by an ASCII space
and the field is limited to 511 bytes plus a terminating NUL. DT `/chosen`
boot arguments and built-in `CONFIG_CMDLINE` may be empty and cannot set
`debugfs`; `CONFIG_CMDLINE_FORCE` and `CONFIG_CMDLINE_EXTEND` are rejected.

The pinned SPMI driver requires debugfs to compile, so the kernel config
must enable `CONFIG_DEBUG_FS=y` with `CONFIG_DEBUG_FS_ALLOW_NONE=y`.
Unrestricted or API-only debugfs access is rejected. The tool checks the
packaged arguments and supplied inputs. A physical bootloader may add or
replace options, and its actual command line and RAM handoff remain unverified.

With no `--layout`, the program uses an **offline synthetic address model**:
kernel base `0x02000000` plus the Image's `text_offset`, ramdisk
`0x12200000`, DTB `0x12600000`, and no legacy tags. Its synthetic window is
`[0x02000000, 0x13000000)`. The JSON report lists conflicts with DT memory
when present, without representing the synthetic values as physical RAM.

`--layout path.json` supplies a numeric reference for arithmetic validation.
Its only fields are `page_size` (4096), `kernel_addr`, `ramdisk_addr`,
`tags_addr` (zero if unused), `dtb_addr`, `window_start`, and `window_size`.
Numbers can be JSON integers or `"0x..."` strings. The window is a
caller-supplied constraint; the tool does not discover it. Use the same
reference for pack and verify. Addresses conflicting with the ARM64
alignment, section intervals, declared window, DT RAM banks or known static
DT reservations are rejected. The declared window does not establish RAM.
`dtb_ram_coverage` is `unknown` with no populated banks, `covered` when the
described banks contain the required ranges, and `conflicting` if any range
is outside or crosses a gap. Coverage includes the full 2 MiB DTB mapping
interval, reported separately from the DTB bytes. The report counts known
static DT reservations, lists collisions separately, and counts unresolved
dynamic allocations. It never treats an unresolved allocation as a known
address. The synthetic image works for file-format tests independent of
physical address evidence.

The arithmetic follows the public [Linux ARM64 Image boot
requirements](https://docs.kernel.org/arch/arm64/booting.html) for effective
kernel size, 2 MiB-aligned base, DTB alignment and size, and the joint
kernel/initramfs window. The kernel interval includes BSS and the larger
of the ARM64 `image_size`, PE `SizeOfImage` when present, or stored kernel
length; the DTB check includes the 2 MiB mapping granules for reservations.
Input caps are 96 MiB for each kernel representation, 256 MiB for effective
kernel memory, and 2 MiB each for init, DTB, and config. The compressed and
decompressed ramdisk have separate bounded limits derived from the init cap.

## Compare separately supplied handoff ranges

Add `--handoff-evidence "$ranges_json"` to `verify` without `--extract-to`.
This is a read-only comparison for already available, sanitized evidence.
It does not collect evidence or set container addresses. The image is still
verified against its original synthetic or supplied `--layout` values.

The JSON file must contain exactly these five fields. Use integer byte
addresses and `[start, end)` ranges with exclusive ends. The file is limited
to 16 KiB and each range list to 128 entries. No fields for paths, identifiers,
or raw DT data are accepted.

- `kernel_addr`: claimed runtime address of the uncompressed ARM64 Image.
  The tool derives the footprint including BSS from the audited Image
  and accounts for PE `SizeOfImage` when present.
- `ramdisk_span`: runtime range of the gzip initramfs, whose length must
  equal the verified archive length. The comparison checks its full 4 KiB
  page interval.
- `dtb_span`: runtime range of the final DTB, which may differ in size
  from the packaged DTB. The comparison checks the full 2 MiB mapping interval.
- `ram_banks`: nonempty list of supplied usable physical banks. Adjacent
  banks may supply continuous coverage; gaps cannot.
- `reserved_ranges`: exclusion ranges from the handoff evidence, with no
  ambiguous overlaps. An empty list is an explicit claim of no additional
  exclusions. If the source cannot distinguish unavailable memory from
  reservations belonging to the boot payloads themselves, the evidence is
  insufficient for a non-conflicting comparison.

Contradictory ranges or malformed, ambiguous, or incomplete input fail
verification. A successful comparison only means the supplied address
ranges meet the numeric checks and do not overlap each other or the known
exclusions. It does not establish the provenance of the evidence, final DTB
or initramfs contents in RAM, dynamic reservation placement, memory
attributes, loader support, or authorization. Both layout reports keep
`physical_handoff_verified` false. The evidence filename and raw range
lists are omitted from the report.

### Optional final DTB consistency check (`--handoff-dtb`)

Add `--handoff-dtb "$final_dtb"` alongside `--handoff-evidence "$ranges_json"`
on read-only `verify` without `--extract-to`. When `--handoff-dtb` is omitted,
the JSON-only comparison and report format are unchanged. `--handoff-dtb` is
refused on `pack`, with `--extract-to`, or without `--handoff-evidence`.

The file must be a readable, non-symlinked, bounded regular v17 FDT (`40` bytes
to `2 MiB`). The engine parses it with the shared FDT decoder and checks a
conservative subset rather than guessing loader behavior:

- Exact file byte length and declared FDT `totalsize` must equal the length of
  `dtb_span`.
- Root `compatible` (`pico,phoenix` and `qcom,sm8250`), non-overlay structure
  (no `__fixups__`, `__local_fixups__`, or `fragment@*`), root `#address-cells`
  and `#size-cells` in `{1, 2}`, and explicitly disabled UFS controller and PHY
  safeguards are retained.
- `/chosen` is required with no child nodes and only `linux,initrd-start`,
  `linux,initrd-end`, and optional `bootargs`. `linux,initrd-start` and
  `linux,initrd-end` must use matching 4-byte or 8-byte big-endian widths and
  match `ramdisk_span` and the verified gzip ramdisk length. When `bootargs` is
  present and non-empty, it must contain only unique approved diagnostic tokens
  (`rdinit=/init`, `debugfs=off`, and optional `loglevel=0..8`). Other `/chosen`
  properties (such as `linux,usable-memory-range`, `linux,elfcorehdr`,
  `stdout-path`, `bootconfig`, or `linux,uefi-*`) are refused.
- At least one active depth-1 `device_type = "memory"` node must supply
  populated, non-zero, non-overlapping `reg` banks with no `size == 0`
  placeholders, `linux,usable-memory`, `hotpluggable`, or address-translation
  properties. The normalized final RAM banks must equal `ram_banks` and
  contiguously cover the kernel footprint and 2 MiB base, the 4 KiB ramdisk
  page span, and the 2 MiB early DTB mapping without crossing gaps.
- When `/reserved-memory` is present, it must be active with an empty identity
  `ranges` property matching root cell widths and no remapping or nested
  children. Active static `reg` children and `/memreserve/` entries must equal
  `reserved_ranges` after coalescing, retain every active static exclusion from
  the packaged DTB, and never overlap any boot footprint or mapped padding
  (including ambiguous payload-owned reservations). Active dynamic children
  declaring `size` without `reg` are validated and counted separately in
  `handoff_comparison.final_dtb.dynamic_reservations` without assuming a
  resolved address.

When `--handoff-dtb` succeeds, `handoff_comparison.kind` is
`"caller-supplied-final-dtb-consistency"` and `handoff_comparison.final_dtb`
records bounded counts only with `consistency_only: true` and
`physical_handoff_verified: false`. Raw paths, DT property contents, and raw
range lists are omitted. Passing this check establishes internal consistency
between caller-supplied files only—not authentic device provenance, loader
behavior, dynamic reservation placement, or boot authorization.

## Offline tests

Use installed AOSP `unpack_bootimg` and `mkbootimg` for the independent container
checks. A missing tool or incompatible pairing fails the selected tests.
For the Python and Makefile suites, use the same explicit prebuilt host pairing
and system Python with `libfdt`:

```sh
export FRICO_BOOT_IMAGE_BIN=/absolute/trusted/path/boot-image
python3 -B -m unittest discover -s bringup/image -v
make test-bringup PYTHON=python3
```

For the host package's synthetic tests, use the locked workspace and a local
build directory outside the checkout. Nextest pairs the freshly built test
executable with the wrapper for this test run. `FRICO_BOOT_IMAGE_TEST_PYTHON`
can select the test Python when it differs from `python3`; this synthetic lane
does not require its interpreter to have `libfdt`.

```sh
cargo +nightly nextest run --manifest-path rust/Cargo.toml --offline --locked \
  --package boot-image --target-dir "$host_test_target"
```

The tests use generated, nonbootable inputs. They compare exact raw and gzip
image and JSON vectors against the independent implementation retained at
[#93](https://github.com/DeandreT/frico/commit/d57b6cd9c6ce8e71d58289c516332fb6e0b88159),
and use AOSP tools to rebuild both images byte-for-byte. The system-Python
suite also checks real kernel-audit refusals. No suite boots an image,
executes an extracted init, or claims a physical handoff.
