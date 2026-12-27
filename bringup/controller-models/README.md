# PICO 4 controller tracking models

Create a private full-root overlay from an authorized local PICO OS 5.13.8
global b10102 or b10113 full OTA. Reuse the same `OTA` and
`--expected-component-set` as [firmware staging](../firmware/README.md).
Use the pinned
[Phoenix source tree](https://github.com/overpressure/phoenix/tree/169450331e82f1b1ace576a5bbea493fa1e5df18)
as `PHOENIX`. On Arch Linux the tool uses Python 3.15, unzip, Brotli,
bubblewrap with user namespaces and debugfs. Allow 6 GiB free in an existing
private directory outside the checkout.

```bash
python3.15 -IB bringup/controller-models/stage.py \
  --ota "$OTA" --expected-component-set b10102 \
  --phoenix "$PHOENIX" --output "$PRIVATE/controllers"
```

For b10113, pass `--expected-component-set b10113` or omit the option as before.
The tool checks the reconstructed system partition's size and SHA-256 against
the selected [Phoenix catalog entry](https://github.com/overpressure/phoenix/blob/169450331e82f1b1ace576a5bbea493fa1e5df18/tooling/stock/firmware.json)
before reading three libraries as data. It never retries with the other build.
It runs the pinned upstream `tooling/controllers` extractors under their
original terms. This verifies the selected image, not the complete OTA.
Keep the resulting vendor data and any images containing it private.

Add `--overlay "$PRIVATE/controllers"` alongside
`--overlay bringup/tracking/overlay` in the [full-root packer](../full/README.md).
Only `usr/share/qcom/pico4/calibration/controllers/` contains new files:

- `led-models.json`: 20 nominal XYZ positions in metres and 20 unit normals
  per hand. Preserve the extractor's order: Monado reads the hand arrays
  before the `normals` object.
- `lever-arm.json`: left and right type-1 aim-frame XYZ offsets in metres.
- `aim-to-grip.json`: aim-relative position in metres and orientation in
  WXYZ order for each hand. Without this transform Monado uses aim as grip.

These are family defaults. Monado also needs the [headset camera link](../tracking/README.md)
at the sibling `pvr` path and reads individual controller records from the
station. The overlay creates no mount, link or startup service.
