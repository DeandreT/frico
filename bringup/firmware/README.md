<!-- SPDX-License-Identifier: MIT -->
# Private PICO 4 firmware staging

`stage.py` reads an owner-approved, local PICO OS 5.13.8 `phoenix_ovs` A8110 full BLOCK OTA. Both modes require the expected target and version and check the ZIP structure, OTA metadata, and CRC of every ZIP member. Choose exactly one verification scope:

- `--expected-sha256`: Verify the complete ZIP against an independently recorded SHA-256. A checksum calculated from the input being checked is not an independent reference.
- `--expected-component-set {b10102,b10113}`: Explicitly select a published global component set. The ZIP must match that set's archive length, and the uncompressed modem and Bluetooth images and reconstructed raw vendor image must match their exact sizes and SHA-256 values before any FAT or ext4 inspection. Bluetooth is verified even when it is not staged. Every vendor block must be supplied by a `new` range or an explicit `zero` range.

The component size and SHA-256 facts are from the [Overpressure Phoenix public firmware catalog](https://github.com/overpressure/phoenix/blob/169450331e82f1b1ace576a5bbea493fa1e5df18/tooling/stock/firmware.json). Component verification does not independently verify the complete ZIP or its other contents. Neither mode establishes manufacturer authenticity, physical edition, rollback readiness, or release eligibility.

Run under an unprivileged Linux account with the trusted prebuilt `firmware-image` ELF, libbrotli (`libbrotlidec.so.1`), bubblewrap with user namespaces, and e2fsprogs `debugfs` (`/usr/bin/debugfs`). The Python launcher uses the standard paired-engine mechanism: a trusted absolute `FRICO_FIRMWARE_IMAGE_BIN` with basename `firmware-image`, or the installed `sys.prefix/bin/firmware-image`. It does not build or search `PATH`. The native stage consumer uses the same engine for bounded MDT inspection.

Allow about 2 GiB of memory headroom. Vendor reconstruction uses anonymous memory, and `debugfs` reads the sealed image in a network-isolated sandbox. The OTA must be an owner-readable regular file on a supported local filesystem.

```bash
python3 -B /path/to/frico/bringup/firmware/stage.py inventory \
  --ota /private/stock.zip --expected-target phoenix_ovs --expected-version 5.13.8 \
  --expected-sha256 "$EXPECTED_SHA256"

python3 -B /path/to/frico/bringup/firmware/stage.py stage \
  --ota /private/stock.zip --expected-target phoenix_ovs --expected-version 5.13.8 \
  --expected-sha256 "$EXPECTED_SHA256" --output /private/new-firmware-root

python3 -B /path/to/frico/bringup/firmware/stage.py inventory \
  --ota /private/stock.zip --expected-target phoenix_ovs --expected-version 5.13.8 \
  --expected-component-set b10113
```

`inventory` validates the same selected payloads in memory without writing an output. `stage` accepts either verification option and requires a new, absolute destination outside the checkout, under an existing owner-controlled directory. It creates `0700` directories, `0600` files, and an aggregate `firmware-manifest.json` with no source paths or digests. Component mode identifies its narrower verification scope in the CLI's JSON output; the on-disk manifest format is unchanged. Pass `--bluetooth` only when the test needs the QCA6390 Bluetooth UART.

An authorized workflow running under the same account can recheck the private stage without writing a second tree:

```bash
python3 -B /path/to/frico/bringup/firmware/stage.py compare \
  --ota /private/stock.zip --expected-target phoenix_ovs --expected-version 5.13.8 \
  --expected-sha256 "$EXPECTED_SHA256" --firmware-stage /private/new-firmware-root
```

Use either verification scope above and the original Bluetooth selection. Keep the stage
idle in its private location. `compare` requires Linux `openat2`, rejects links, nested
mounts, unexpected entries and changed ownership or modes, and compares every selected
byte and the canonical manifest against a fresh in-memory extraction. It prints only
the aggregate summary on success or a generic refusal. It never repairs or installs files.
Pass the stage root, including its manifest, to the [native `compare-base` gate](../../native/firmware-stage.md)
to check structure and conflicts with the selected base and overlays.

## Optional stock head tracker inventory

`stock_tracker.py` checks only the global 5.13.8 b10102 full OTA. Use the
same trusted Rust engine as above, Python 3.11+, `/usr/bin/brotli`, and
an existing private local scratch directory outside the checkout with
14 GiB free. Supply local checkouts of
[Phoenix](https://github.com/overpressure/phoenix/tree/169450331e82f1b1ace576a5bbea493fa1e5df18)
and [Overpressure](https://github.com/overpressure/overpressure/tree/a02545a41a1c06eed9cf39d11200d30c3414ed14).
The checker pins the catalog, selection lists and standalone filesystem
readers by SHA-256. Keep the source stationary.

```bash
python3 -B bringup/firmware/stock_tracker.py --ota "$OTA" --scratch "$WORK" \
  --phoenix "$PHOENIX" --overpressure "$OVERPRESSURE"
```

The Rust component inventory runs on a private copy. The additional check
matches modem, DSP and reconstructed vendor and system images to Phoenix's
exact lengths and SHA-256 values before the stock tracker walk. It follows
the [stock selection](https://github.com/overpressure/phoenix/blob/169450331e82f1b1ace576a5bbea493fa1e5df18/tooling/stock/assets.py#L258-L301),
including the CDSP domain map, process shells, Bionic dependencies, tracker,
exposure, listener and depth mesh assets. It checks regular files and
directories without following links, compares names, FAT start clusters or
ext4 inode numbers, lengths and file SHA-256 values across two reads, and
prints only aggregate file counts on success. File hashes check repeatability;
the published partition pins establish identity. Keep diagnostics local.

Temporary copies are removed on exit. Nothing is mounted, installed or
executed from the OTA. This check does not validate per-unit calibration,
host services or tracking performance. It leaves the default Basalt path
unchanged.

### Separate private tracker assembly

For offline integration checks, use the same inputs and tools with a new
absolute output path under a private, owner-only local directory outside the
checkout. The parent also holds the temporary reconstruction. Keep the
output and its manifest private. Use the result only after a successful exit.

```bash
python3 -B bringup/firmware/assemble_tracker.py --ota "$OTA" \
  --phoenix "$PHOENIX" --overpressure "$OVERPRESSURE" --output "$OUTPUT"
```

The first inventory pass streams selected files into `root/`. The second
compares every staged byte with the source image. The sibling `manifest.json`
(`frico.stock_tracker.v1`) records `build` and a sorted `files` array with
root-relative `path`, integer `mode`, `size` and `sha256`. Its hashes are
private. Existing destinations are refused.

The tree follows [Phoenix's runtime layout](https://github.com/overpressure/phoenix/blob/169450331e82f1b1ace576a5bbea493fa1e5df18/tooling/stock/stockfiles.py#L53-L73).
`usr/lib/firmware` holds the CDSP image, segments and domain map. Compare
overlapping files with baseline firmware separately; never overwrite it.
`usr/lib/pico4-stock-slam` holds the Bionic `system` and `vendor` trees.
The DSP subtree is physical at `vendor/dsp/cdsp` for offline checks.
Directories, the bootstrap linker and the vendor listener use 0755; other
files use 0644. The pinned selection requires no links. The checker refuses
source symlinks and leaves `system/lib64/libandroid.so`, `pico4/`, calibration,
mounts and services to separate integration. It does not install or start anything.

## Runtime image

For a private runtime image, preserve the paths under `usr/lib/firmware`,
`usr/share/qcom/pico4/sensors` and `usr/share/qcom/pico4-audio`. Keep the manifest
with the stage. Make `/lib/firmware` resolve to the firmware tree at request time,
including any early root where built-in Wi-Fi or SLPI probes before the real root
mounts. Adreno requests firmware on DRM open. See the [adaptation layer](../../target/docs/pico4-adaptation-layer.md)
for post-mount driver and DSP startup.

The allowlist reads the Qualcomm modem FAT16 and the vendor v4 transfer-list/Brotli ext4 payload. It verifies the selected FAT chains and Qualcomm split load segments. It stages Adreno SQE/GMU and the Phoenix ZAP, ADSP/SLPI/CDSP, vendor sensor configuration, and the WSA8810/ADSP audio inputs at Frico's existing paths. The raw stock Wi-Fi board payload is `board.bin` (ath11k API 1); `board-2.bin` uses an API 2 container with indexed board records and is not produced. The panel driver and display configuration come from the pinned kernel and DTB.

The per-unit SLPI registry, camera/IMU/lens calibration, optional audio profile, and runtime P4AC export are separate inputs. The tool does not read device state, mount filesystems, run vendor binaries, or write to the headset or source OTA. Keep the staged tree private; its vendor payloads retain their original terms. Frico's staging code is MIT-licensed.

Offline synthetic tests also require the `brotli` CLI and `mkfs.ext4`, plus the paired native and DSP executables for the consumer handoffs:

```bash
python3 -B -m unittest discover -s /path/to/frico/bringup/firmware -v
```
