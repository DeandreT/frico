# Check a private PICO 4 firmware stage

`frico_native compare-base` can check an already-created [private firmware stage](../bringup/firmware/README.md) beside a verified PICO 4 bundle and a prepared offline ARM64 base.

The `--firmware-stage` check also requires the trusted prebuilt `firmware-image`
for MDT inspection. Set `FRICO_FIRMWARE_IMAGE_BIN` to its absolute path (the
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

With `--firmware-stage`, exit `0` means the offline gate passed and `2` means it
was refused or found a blocker. Read `firmware_stage.errors` in the comparison
report or the CLI error for invalid inputs. Without the flag, comparison exit
codes and output are unchanged. The stage does not supply per-unit registry,
MACs or factory calibration, or the runtime P4AC export. Passing does not verify
device operation, headset boot, or SteamVR readiness.
