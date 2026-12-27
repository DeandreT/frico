# Phoenix diagnostics boot image

`bootimg.py` packs and verifies a fresh Android v2 container using Frico's
audited PICO 4 Phoenix kernel bundle and the approved static diagnostics
`/init`. The tool operates on local files. Its layout report does not establish
physical RAM availability or loader compatibility.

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
Neither encoding copies stock payloads, arguments or signatures.
`verify --extract-to` writes `Image`, `initramfs.cpio.gz`, and the sole
Phoenix DTB from the verified container. Gzip mode additionally writes the
stored `Image.gz`; `Image` is then its checked decompression. The selected
[production init](../init/README.md) determines the USB and shutdown behavior.

## Temporary boot on the standard PICO 4

For an experimental Fastboot image, add `--phoenix-stock-header` to **both**
commands above. Keep the default raw ARM64 Image, gzip initramfs and single
Phoenix DTB. Use a physical init built for this board. Pass the resulting
whole container to the bootloader's standard temporary boot command:

```sh
fastboot -s "$serial" boot "$private/boot.img"
```

The profile uses the [A8110 Android v2 header convention](https://docs.overpressure.org/phoenix/docs/internals/recovery/#the-stock-kernel-as-found):
4 KiB pages, kernel `0x8000`, ramdisk `0x01000000`, tags `0x100` and
DTB `0x01f00000`. The unused second-stage size and address are zero as in
AOSP `mkbootimg`. These fields overlap if interpreted as literal load
addresses for the Phoenix Image. The experiment depends on the bootloader
selecting and placing the kernel, ramdisk and DTB. The `phoenix-stock-header`
report therefore gives the encoded fields and DT counts without inventing
load intervals. `--layout` remains a separate arithmetic model.

`offline_only` describes the host checks. Record download, boot command
response, board-specific PID 1 output and return to Android separately.
An engineering loader has [rejected `boot` after download](https://docs.overpressure.org/phoenix/docs/internals/recovery/#booting);
the retail loader's response can differ. The command does not request a flash.

Inputs are descriptor-read, nonempty regular files with no symlinks in their
paths. The image is written and read back before being published atomically
as a private `0600` file. An existing file, symlink, or directory at the
destination is never replaced. Extraction uses a newly created private
directory and regular files only; it does not expand the archive on the host
or create its device nodes.

### Bootloader-return trial

Use this separate offline command only for the [trial kernel](../kernel/README.md#bootloader-trial)
and [physical trial init](../init/README.md#opt-in-bootloader-trial). Obtain the
SHA-256 pins for `artifacts.json` and the static ELF from the builder.
Use an existing private output directory and a fresh filename.

```sh
python3 -IB bringup/image/bootloader_trial.py \
  --bundle "$trial_bundle" --record-sha256 "$record_pin" \
  --init "$trial_init" --init-sha256 "$init_pin" \
  --output "$private/bootloader-trial.img"
```

The trial audit checks the embedded config, Phoenix identity, storage
exclusion, PM8150 reboot mode and power key. The packager requires the
physical trial marker, excludes guest and production init markers, and
uses a raw Image, gzip newc and one DTB. It compares the Android v2 bytes
with a reconstruction by `/usr/bin/unpack_bootimg` and `/usr/bin/mkbootimg`
before publishing. The ordinary packager still rejects this flavor.

Only after the complete `FRICO_TRIAL PID1 board=phoenix pid=1 udc=configured return=bootloader`
line, the same raw read/write ACM connection accepts `FRICO_PID1_REBOOT_BOOTLOADER`
followed by one LF. A restart request cannot establish Fastboot entry.
If written to `boot`, the trial persists and could run again. Preserve the
whole matching stock boot image and an independent way to reach the menu.
This file supplies neither recovery DTBO nor OEM verification metadata.

### Private Fastboot receipts

For one ordinary, unsparsed `flash boot` operation, have the operator capture
the client's merged stdout and stderr as bytes in order. Before deciding how
to recover, pass those bytes and the **client's** exit status (`None` if lost)
to the offline parser. On timeout use the partial output and `timed_out=True`.
Keep the JSON in the private operator record and discard the raw output.

```python
from dataclasses import asdict
import json
from fastboot_receipt import parse

receipt = parse(output, client_status, timed_out=timed_out)
private_record.write(json.dumps(asdict(receipt)) + "\n")
private_record.flush()
```

Compare `stage` with `last_ack`: a write refusal after a download ACK differs
from a refused download. A recognized write authorization refusal after the
download ACK yields `remote_failed` with `remote_reason` set to
`flash_authorization_required`. Stop there. The receipt omits the device's
trailing text and redacts unfamiliar messages. `accepted` requires both ordered
ACKs, completion and exit zero. It
confirms neither installed bytes nor startup. Preserve Fastboot on uncertain
results; never replay automatically. See the [stock guide](../../docs/pico4-stock-restore.md).

### Smaller transfer and recovery comparison

For a smaller alternative, keep the raw image and use a fresh output path.
Add `--kernel-format gzip --phoenix-stock-header` to pack and verify.
Compare the extracted `Image`, `initramfs.cpio.gz` and DTB with the raw
candidate. The loader still needs to decompress the kernel and place its
full footprint. Compression cannot fix an unsupported `boot` command.

For a read-only comparison with a local A8110 recovery reference:

```sh
python3 -IB bringup/image/recovery_fit.py "$recovery_reference" "$candidate"
```

Use a whole Android v2 recovery file with its AVB footer and a temporary
diagnostic or [full-system](../full/README.md) image. The tool checks the
section IDs and offsets, decodes the candidate kernel, then projects the
reference `recovery_dtbo` between the candidate ramdisk and its own DTB.
Offsets are file positions in bytes. Negative `bytes_before_original_vbmeta`
means the proposed body crosses the original metadata location.
`bytes_after_reserving_metadata_pages` budgets page-rounded metadata of the
observed size plus a footer page. Neither figure establishes installed
partition size, overlay compatibility or signature acceptance. OEM signatures
cover the original content. The tool creates no replacement image.

[Overpressure's one-start experiment](https://docs.overpressure.org/phoenix/docs/internals/kernel/#a-one-shot-test-boot)
writes `recovery`, replacing the rescue environment. With an empty bootloader
message it selects recovery once via a reboot reason. In that environment
[`fastboot reboot recovery` can instead persist `boot-recovery` in `misc`](https://docs.overpressure.org/phoenix/docs/internals/installed-system/).
A normal reboot may then return to recovery. A diagnostic has no rescue menu
or automatic recovery deadline. Check the actual loader, partition and boot
selection state separately. Android startup does not restore rescue contents;
an OTA reference is not a device backup. [Installed boot restoration](../install/RESTORE.md)
addresses `boot`, not `recovery` or `misc`.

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
replace options. The [physical RAM startup](../../docs/pico4-stock-restore.md#ram-startup-and-interrupted-root-transfer)
did not measure the final command line or memory placement.

With neither header option, the program uses an **offline synthetic address model**:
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
- Root `compatible` must be exactly `pico,phoenix`, `qcom,sm8250` in that
  order. If present, `pico4,compatible` must match that list, and `model`
  and `pico4,model` must each be exactly `PICO 4 (phoenix)`. Each string
  requires its terminating NUL. [Pinned Linux](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/of/fdt.c#L1287-L1333)
  replaces live root properties from their backups before PSCI matching,
  even when the primary values are correct. A downstream root identity
  remains unsupported even with correct backups.
- Non-overlay structure
  (no `__fixups__`, `__local_fixups__`, or `fragment@*`), root `#address-cells`
  and `#size-cells` both `2`, and explicitly disabled UFS controller and PHY
  safeguards are retained.
- Only this comparison requires both the packaged and final trees to retain
  the shutdown declarations from the pinned
  [SM8250 include](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/arch/arm64/boot/dts/qcom/sm8250.dtsi)
  and [Phoenix board](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/arch/arm64/boot/dts/qcom/sm8250-pico4-phoenix.dts).
  `/psci` must declare `arm,psci-1.0` with method `smc`. The SoC `simple-bus`
  must retain its cell widths, identity mapping and `qcom,pshold` restart
  child with the original single four-byte resource. Both nodes and their
  ancestors must have absent, `ok` or `okay` status. Competing PSCI or
  PS_HOLD declarations are rejected even when disabled. This checks tree
  contents only; it cannot confirm driver registration or physical power-off.
- The packaged audit and final comparison require an enabled `/soc@0/usb@a6f8800`
  with exactly `"qcom,sm8250-dwc3", "qcom,dwc3"` in that order. The pinned
  [legacy driver](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/usb/dwc3/dwc3-qcom-legacy.c#L916-L929)
  matches the fallback to populate the controller child. Both checks require
  the empty boolean `qcom,select-utmi-as-pipe-clk;` on that wrapper. The driver
  [selects UTMI before registering the child](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/usb/dwc3/dwc3-qcom-legacy.c#L787-L796)
  because the diagnostic disables the SuperSpeed PHY. These declarations
  cannot establish USB probe or enumeration.
- `--handoff-dtb` also requires the wrapper's only `snps,dwc3` child to be
  the enabled `usb@a600000`, with exactly that compatible. Even a disabled
  sibling with that fallback can match first during legacy child lookup.
  The controller must declare `peripheral` mode and `high-speed`, without
  `usb-role-switch` or `ports`. Its sole `usb2-phy` reference must be one
  cell resolving uniquely to the enabled `/soc@0/phy@88e3000` with
  `#phy-cells = <0>` and exactly `"qcom,sm8250-usb-hs-phy",
  "qcom,usb-snps-hs-7nm-phy"` in order. Consistent phandle renumbering is
  allowed; collisions and conflicting `linux,phandle` aliases are refused.
- The final tree must retain the packaged audit's 14 CPU/GPU TSENS and three
  PMIC die sensor mappings. Phandles may change consistently. The verifier
  checks enabled provider paths and ancestors, compatible lists, sensor cell
  widths and TSENS counts. Each required sensor must have exactly one
  enabled zone with the expected name and a single sensor reference.
  [Linux uses the first active match](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/thermal/thermal_of.c#L96-L173);
  verification rejects competing enabled claims in any order. Disabled
  extras and zones for other sensors remain allowed. Direct trips
  must supply type, temperature and hysteresis, including exactly one enabled
  critical trip above zero and at most 110 °C (TSENS) or 145 °C (PMIC).
  Each PMIC alarm's sole `thermal` input must resolve uniquely to its own
  enabled `adc@3100` (ADC5) and die channel 6 with 1:1 prescaling. The
  verifier identifies the channel by `reg` and rejects competing enabled
  claims, including those under a different channel name.
  These declarations cannot establish live readings, ADC operation, cooling
  or hardware protection. The check does not change PID 1's safety limits.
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
  resolved address. [Phoenix Linux processes header reservations after
  dynamic allocation](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/of/fdt.c#L495-L517).
  The final-DTB comparison refuses a whole aligned placement that could touch
  a `/memreserve/` byte in RAM outside the [first `reg` tuple of each active
  static child](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/of/of_reserved_mem.c#L152-L178).
  If a `no-map` span overlaps an earlier ordinary first tuple, Linux can
  [decline the whole span](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/of/of_reserved_mem.c#L125-L136).
  The check gives that span no early protection. All tuples still count
  toward the evidence comparison. The check considers
  each `alloc-ranges` window separately (all RAM if absent), without relying
  on allocation order or other early allocations to prevent a collision.
  Omitted alignment defaults to 64 bytes. A window ending at memblock's
  special limit value `1` is treated as unrestricted. Excessive interval
  comparisons fail closed.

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

### Opt-in whole-image check (Linux x86-64, QEMU `virt` only)

Run the offline controls with `python3 -B -m unittest discover -s bringup/image
-p test_virt_boot.py`. They use synthetic messages and local pipes. For a
separately authorized guest run, use an offline sandbox with `/proc`, the
installed `/usr/bin/qemu-system-aarch64` (11.1.4) and the two read-only inputs:

```sh
python3 -IB bringup/image/virt_boot.py --loader /inputs/u-boot.bin --image /inputs/boot.img
```

The runner requires the independently reviewed raw v2 container (81,403,904
bytes, SHA-256 `a41306c37dee96adde4e0e84064eef18e0bf427314380d2a1aad3814844d7004`).
Neither pin is a CLI option. Use the
production packer and verifier with `--layout` containing
`{"page_size":4096,"kernel_addr":"0x42000000","ramdisk_addr":"0x54000000","tags_addr":0,"dtb_addr":"0x55000000","window_start":"0x40000000","window_size":"0x40000000"}`.
This assumes zero text offset and reserves through `0x47de0000` for kernel
and BSS. The sealed image starts at `0x60000000` and must end by `0x65000000`.
The sealed BIOS receives only fixed serial observations and
`bootm 60000000 60000000 40000000`. QEMU supplies the last address (PL011
stdout and PSCI/HVC); the packaged Phoenix DTB stays unused. Both loader
and kernel must report `rdinit=/init debugfs=off loglevel=7`. Require distinct
high RAM relocations, production `incompatible_board` without USB or telemetry,
one guest shutdown over QMP and clean exit within 90 seconds. This exercises
foreign-board refusal only. It cannot qualify physical placement or return.

#### Reference loader recipe

Verify SHA-256 **and** the adjacent `.sig` with independently trusted keys
before either extraction. Use the unmodified [U-Boot v2026.10 release](https://git.u-boot-project.org/u-boot/u-boot/-/releases/v2026.10/downloads/u-boot-2026.10.tar.bz2)
(signed tag `5508406582f6f7120dce0c4b3059819a41788db2`,
`3f856da3cbbc93af51ff95fde18588a348b4a26723b01d9841e999d988481015`,
signer `F3CEA8743D60E0192F9B4C7A2BE2A0F50ABFE40A`) and
[Arch AArch64 binutils 2.47-1](https://geo.mirror.pkgbuild.com/extra/os/x86_64/aarch64-linux-gnu-binutils-2.47-1-x86_64.pkg.tar.zst)
(`db7e7e0829ff5c97b2d5e746dc1218d4ac8e11229b9eeae7b667b48be1260170`,
signer `8E1992167465DB5FB045557CB02854ED753E0F1F`). In a clean offline
sandbox mount the stripped source at `/source` and extracted tool directories
`usr/bin` and `usr/aarch64-linux-gnu` under `/tools`, read-only. Use private
`/tmp`, `/work/home` and empty `/work/out`, Clang 23.1.7, Make 4.4.1 and
OpenSSL 3.5.10. The verified Bash recipe from `/source` was:

```bash
set -e
umask 077
ulimit -v 3000000
export PATH=/tools/usr/bin:/usr/bin HOME=/work/home TMPDIR=/tmp LC_ALL=C TZ=UTC
export SOURCE_DATE_EPOCH=1791236254 PYTHONDONTWRITEBYTECODE=1 PKG_CONFIG_PATH=/usr/lib/openssl-3/pkgconfig
args=(O=/work/out CROSS_COMPILE=aarch64-linux-gnu- HOSTCC=clang
  "CC=clang --target=aarch64-linux-gnu -mno-outline-atomics"
  HOSTCFLAGS=-I/usr/include/openssl-3 HOSTLDFLAGS=-L/usr/lib/openssl-3)
make "${args[@]}" qemu_arm64_defconfig
scripts/config --file /work/out/.config --enable ANDROID_BOOT_IMAGE
make "${args[@]}" olddefconfig
echo 'd9bb2f8d2db3b9c4a63ae04a5b6a38203e51938cfeb8bb1761c79b18475efc15  /work/out/.config' | sha256sum -c -
make -j4 "${args[@]}" u-boot.bin
echo 'f349b0c977d4aa683d260ad5a875be2971293e6a5642d4a3a8d64082db920e14  /work/out/u-boot.bin' | sha256sum -c -
```
