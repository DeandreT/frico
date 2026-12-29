# PICO Controls in the SteamVR dashboard

On a Phoenix build with this layer, let the regular SteamVR session
start. Leave Valve's setup and login in place. **With neither hand
connected, tap Volume Down, point your head at PICO Controls and tap
Volume Up.** Once a controller connects, use left Menu or right Home to
toggle the dashboard, point and squeeze the trigger. The volume keys
return to their normal function. Close the dashboard to resume setup.

This requires the [headset and controller bindings](../../../xr/driver/FIRST_USE.md),
valid pointing, a running compositor and a dashboard that shows third-party
tabs. If setup suppresses the dashboard or hides the tab, the controls
are unavailable at that step. The tab never opens itself, replaces
Steam login, takes a Steam app identity or grabs keys.

## Controllers

Wake both controllers first. Allow at least 20 seconds for ordinary
reconnection. Select **Controllers** for a fresh snapshot. Go back and
open it again to refresh. A connected hand or an **away** hand with a
remembered bond cannot be paired here. **Unknown can mean a sleeping
bond**, especially with a fresh home. Check power and batteries first.

Only if you know a hand is missing, choose **Pair Left** or **Pair Right**.
Read the warning. Listening can erase a sleeping bond even on timeout.
Confirm that exact hand. The [station client](../../root-status/src/bin/pico-station.rs)
checks again, allows another 20 seconds to reconnect and rechecks before
asking the driver to listen for up to 60 seconds. After the 25-second
prompt, hold **Trigger + Home** on the selected hand for six seconds.
The timer is guidance, not a radio acknowledgment. Wait for the result.
An opposite-hand connection cannot complete pairing. The panel shows
the driver's result separately from the next status. If stopping fails
or the outcome is unknown, do not start another attempt while listening
may still be active.

## Lens IPD

Choose **Lens IPD** to measure the current separation. Adjust the proposed
target in 0.5 mm steps from 58 to 72 mm. **Review** shows the intended
move. Below 62 mm, accept the nose-pressure warning separately or go back.
Keep fingers clear. Only **Move Lenses** requests motion. Removing the
headset may be necessary if uncomfortable. Closing the tab discards a
pending confirmation; it cannot undo an accepted action.

The panel rechecks the original reading before sending `set` and asks
for another measurement afterward, including on tool failure. A near stop
can differ from the target. A missing readback or tool error leaves the
move unconfirmed. Check the lenses before considering another move. The
[packaged lens tool](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-xr/pico4-lens)
holds the fan/driver UART lock per transaction. One panel instance and
one operation at a time are allowed. Do not use another motor client
concurrently.

## Maintenance (optional)

**Only enable this on a working permanent Frico boot. Never enable it
for an Android-selected temporary trial.** The panel cannot verify what
the device will boot next. The standard build below omits Maintenance.
For a future permanent installation, pass `--permanent-maintenance`
after the build directory argument to `build.sh`. This adds the panel and
[login1 backend](MAINTENANCE.md) to that new overlay only.

Save your work. Choose **Maintenance → Restart to Fastboot** to check
availability. **Cancel**, switching tabs or closing the dashboard before
confirmation declines the request. Only **Yes, Restart** authorizes the
worker to proceed. It checks again; the earlier check reserves nothing.
After confirmation you cannot cancel, and the tab offers no second attempt
in that dashboard process.

**Request accepted** acknowledges the request only. Unsaved work can be
lost and the device may restart normally. A failed request can still
leave Fastboot selected for a later restart. If the outcome is uncertain,
the restart may already be in progress. Do not retry. A displayed selection
is the last observation; another caller can change it.

## Assemble a new overlay

Use the [full Phoenix assembly](../../full/ASSEMBLY.md), including the
approved driver, session paths and remapping, persistent user home,
controller rules and the `pico4-xr` package's `/usr/bin/pico4-lens`.
The stock image needs `/usr/bin/python3` with ctypes, `libvulkan.so.1`,
Turnip and `/opt/steamvr/bin/linuxarm64/libopenvr_api.so`. The driver
owns the station socket. This layer stages only the Rust `pico-station`
client in its own directory and uses the existing `steamos` group access
to `ttyHS1`. It needs neither a status service nor additional permissions.
The standalone `pico4-station` SPI utility is never used.

From the repository root use a new absolute work directory, nightly Rust
with `rust-src` and its bundled vendor tree, the ARM64 musl target, Zig
and the locked offline Cargo dependencies. Append to `common` before packing:

```bash
bash bringup/controllers/controls/build.sh "$WORK/pico-controls"
common+=(--overlay "$WORK/pico-controls/overlay")
```

`steamvr.service` wants the user unit. It attaches as a background client
only after the service starts and submits two Vulkan textures. The
[upstream overlay notes](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4_overlay.hpp#L5-L10)
describe a shutdown crash with raw and file overlays. The Linux C tables
and event layout are pinned to [OpenVR](https://github.com/ValveSoftware/openvr/blob/ff87f683f41fe26cc9353dd9d9d7028357fd8e1a/headers/openvr_capi.h)
`IVROverlay_028` and `IVRCompositor_028`. No Valve code ships here.

For generated controls run `python3 -B -m unittest discover -s
bringup/controllers/controls -p 'test_*.py'`. These use fake commands
and input events. They cannot establish optical aim, headset visibility,
real pairing, motor travel or live compositor compatibility.
