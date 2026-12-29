# PICO 4 controller calibration and private render models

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
The calibration output adds files only under `usr/share/qcom/pico4/calibration/controllers/`:

- `led-models.json`: 20 nominal XYZ positions in metres and 20 unit normals
  per hand. Preserve the extractor's order: Monado reads the hand arrays
  before the `normals` object.
- `lever-arm.json`: left and right type-1 aim-frame XYZ offsets in metres.
- `aim-to-grip.json`: aim-relative position in metres and orientation in
  WXYZ order for each hand. Without this transform Monado uses aim as grip.

These are family defaults. Monado also needs the [headset camera link](../tracking/README.md)
at the sibling `pvr` path and reads individual controller records from the
station. The overlay creates no mount, link or startup service.

## Visible controllers on physical b10102 assemblies

Add `--render-output "$PRIVATE/render-models"` to the b10102 command above.
Use two new sibling directories outside the checkout. Without the flag the
command produces calibration alone. The [physical assembly](../full/ASSEMBLY.md)
passes the second directory as its own `--overlay` to the private packer.
Never add either output to the open bundle, session templates or repository.
The stock data and converted files remain proprietary.

After verifying the system image, the stage reads the two bodies and idle
textures from `/system/pre_resource/data/misc/user/controller/Neo3Phx`.
It uses the pinned Phoenix [converter](https://github.com/overpressure/phoenix/blob/169450331e82f1b1ace576a5bbea493fa1e5df18/tooling/controllers/controllermodel.py)
with the same image's grip transforms, LED geometry and lever arms. This
checks alignment and produces metre-scale meshes in the aim frame, materials,
textures, status and pose components. Missing stock inputs or broken component
references stop staging before either layer is published.

The driver requests `{monado}pico4_controller_left` and
`{monado}pico4_controller_right`. Check both matching directories under
`/usr/share/steamvr-monado/resources/rendermodels/` in the effective root.
The packer maps private directories to `0755` and data to `0644` for
`steamos`. Check for shadowing by the writable upper and for the active
`monado` driver registration. Readable files alone cannot establish live
SteamVR loading, valid hand poses or whether setup draws the controllers.
