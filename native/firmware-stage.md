# Check a private PICO 4 firmware stage

`frico_native compare-base` can check an already-created [private firmware stage](../bringup/firmware/README.md) beside a verified PICO 4 bundle and a prepared offline ARM64 base.

The `--firmware-stage` check also requires the trusted prebuilt `firmware-image`
for MDT and driver compatibility checks. Set `FRICO_FIRMWARE_IMAGE_BIN` to its absolute path (the
file must be named `firmware-image`), or use the paired
`sys.prefix/bin/firmware-image`. The direct entrypoint uses this pairing
without searching `PATH` or building the executable.

```bash
PYTHONPATH=native/src python3 -B -m frico_native compare-base \
  --bundle /private/native-bundle \
  --base-dir /private/prepared-base \
  --firmware-stage /private/new-firmware-root \
  --format json
```

Use the `stage` output for PICO OS `5.13.8` `phoenix_ovs`, not an OTA ZIP or an
`inventory` result. Keep it separate from the bundle and base and outside
the checkout, host system directories, and user home trees. The command
checks path confinement and separation before inspecting any contents. Use an
absolute stage path; none of the three paths may use a leading `//`, `..`, or
symlink components. The command then verifies the native bundle with production
pins, refuses incomplete or conflicting base reviews, and checks the private
stage in place. It never copies the stage, overlays the base, or puts firmware
into an image.

The gate requires the Adreno `qcom/` microcode pair and DT-specific ZAP, DSP
headers and their split siblings when required, SLPI sensor configuration, ADSP
AVS/CAPI and WSA8810 ACDB inputs, and the QCA6390 Wi-Fi files. Bluetooth may be
omitted; if staged, both UART firmware files are required. A staging destination
already present in the base or an overlay is a conflict; a shared directory is
fine. The stage manifest's aggregate counts are checked against the files
present. They cannot authenticate the firmware or detect arbitrary changes to
opaque files of the same size.

Only `compare-base --firmware-stage` checks these Phoenix `7.2-15` driver limits:

- Adreno 650 SQE needs at least eight bytes. The driver [skips the first word](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/gpu/drm/msm/adreno/adreno_gpu.c#L651-L657)
  and [requires at least `0x095`](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/gpu/drm/msm/adreno/a6xx_gpu.c#L1293-L1301)
  in the low 12 bits of the little-endian word at byte offset four.
- QCA6390 API 1 `board.bin` must have ELF magic and fit the [256 KiB board buffer](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/net/wireless/ath/ath11k/core.c#L219-L225).
  [QMI limits the transfer](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/net/wireless/ath/ath11k/qmi.c#L2437-L2448)
  to the smaller of the file and buffer sizes. Frico refuses an oversized file because
  the driver would send only its prefix. This check cannot establish board authenticity.

For default post-mount [kernel lookup](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/base/firmware_loader/main.c#L472-L478),
the gate checks base and overlay names, including in-root aliases, without reading
competing payloads. It refuses uncompressed alternatives under `/lib/firmware/`
in `updates/<release>/`, `updates/` and `<release>/` for staged kernel requests,
including required split segments. The release comes from the verified kernel pin.
Compressed siblings and legacy flat Adreno names do not outrank the staged names.

In those locations and the ordinary QCA6390 directory, `firmware-2.bin` and
`board-2.bin` make selection ambiguous. The gate refuses both without assuming
the driver would find [embedded images](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/net/wireless/ath/ath11k/fw.c#L107-L122)
or a [matching board record](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/net/wireless/ath/ath11k/core.c#L1849-L1899).
This check does not cover custom search paths or requests before the real root mounts.
The separate owner-run `stage.py compare` still checks exact extraction bytes independently.

With `--firmware-stage`, exit `0` means the offline gate passed and `2` means it
was refused or found a blocker. Read `firmware_stage.errors` in the comparison
report or the CLI error for invalid inputs. Without the flag, comparison exit
codes and output are unchanged. The stage does not supply per-unit registry,
MACs or factory calibration, or the runtime P4AC export. Passing does not verify
device operation, headset boot, or SteamVR readiness.
