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
