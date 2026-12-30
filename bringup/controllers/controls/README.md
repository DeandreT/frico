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

## Steam Update (permanent installations)

With `--permanent-maintenance` and both [client update overlays](../../full/STORAGE.md#manual-request-on-a-permanent-phoenix-boot),
choose **PICO Controls → Steam Update**. Save your work and connect power.
Restarting Steam can interrupt setup. If the network time marker is missing
or unreadable, the panel warns that the update may fail. You can cancel
and return later or choose **Restart Steam** now. Closing the tab before
confirmation cancels. No button combination or Steam account sign-in is
required. The dashboard must be accessible and Steam must be running
with a provisioned persistent home.

After confirmation the user service handles one request. Return to the
same Controls session to see the result. **Steam restart requested** means
to check Steam for progress. Only Steam can tell you whether an update was
installed. Cleanup can fail after Steam accepts the restart. If the result
is uncertain, check Steam and do not repeat the request.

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

### Optional native initialization evidence

For a separate diagnostic build only, append `--observe-init` to the
`build.sh` command above. This pairs the diagnostic dashboard with the
`observe-init` library feature. The ordinary and permanent-maintenance
builds leave it off. The user unit, permissions, recovery and shutdown
order stay the same. No additional OpenVR client starts.

Use only complete `PICO_INIT_V1` messages from the controls user unit's
existing journal stream. Each dashboard process makes one attempt, with
at most eight short records on stderr. Group locally by boot and service
invocation; if attribution is ambiguous, leave it unknown. Never join
attempts, export journal metadata or include other log text. A new `begin`
starts fresh. Missing, duplicate, truncated or out-of-order stages cannot
establish a complete result. Retain earlier completed stages separately
if a call never returns. Log loss is possible.

Read the fields in order:

1. `begin` precedes background initialization. `compositor=ready` means the
   dashboard obtained `FnTable:IVRCompositor_028` with both extension methods.
   `unavailable` and `missing-method` distinguish the table and method checks.
2. `instance-list`, then `instance`; `device-list`, then `device`. The
   dashboard calls each [required extension method](https://github.com/ValveSoftware/openvr/blob/ff87f683f41fe26cc9353dd9d9d7028357fd8e1a/headers/openvr.h#L3704-L3712)
   once with its existing 4096-byte capacity. `bytes` is the reported length
   including NUL. Zero is `absent`; one terminated byte is `empty`.
   `valid` counts space-separated Vulkan names. `oversize`, `bad-length`
   (including missing or early NUL) and `bad-token` invalidate the list;
   ignore `tokens` for invalid or absent lists. The diagnostic pre-fills
   the output buffer with a non-text sentinel to detect unwritten bytes
   and restores trailing padding before the ordinary parser runs.
   Creation reports `ok`, `unsupported` for `VK_ERROR_EXTENSION_NOT_PRESENT`,
   or `failed` for other Vulkan errors. Syntax alone cannot prove support.
   Loader, enumeration, Qualcomm selection or graphics-queue failures
   can end the sequence early.
3. After the device creation result, the optional
   [IVRSystem_023 output query](https://github.com/ValveSoftware/openvr/blob/ff87f683f41fe26cc9353dd9d9d7028357fd8e1a/headers/openvr.h#L2321-L2342)
   compares against `adapters` enumerated on that same instance. `selected`
   matches the first Qualcomm adapter, `other` matches another entry,
   `unmatched` matches none, `unknown` means zero, and `unavailable` means
   no callback or uncertain instance requirements. No handle leaves the
   process. The result never changes selection. This extra synchronous
   call and journal writes can affect timing.
4. `end=opened`, `end=open-failed` or `end=init-failed` describes only
   opening the dashboard. A missing diagnostic export uses ordinary open
   with `observation=unavailable`. An open alone cannot certify any missing
   measurement. Conversely a later panel failure can follow successful
   Vulkan creation.

These observations cover the dashboard's C tables and chosen device.
Proton uses an unprefixed C++ interface, size probes and every eligible
adapter. Startup survival, texture submission, presentation, visibility
and Windows VR each need independent evidence.

The generated Rust tests substitute a disconnected Vulkan dispatch at
the loader boundary. Run `cargo +nightly nextest run --locked --offline
--lib --features observe-init` here, and omit the feature for the ordinary
entry point. The Python suite above checks staging, table forwarding,
attempt boundaries and shutdown with generated inputs.
