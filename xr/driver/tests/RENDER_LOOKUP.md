# PICO render lookup through the public background client

This opt-in arm checks what the selected ARM64 SteamVR runtime returns
for the production PICO driver. It never submits a frame. A successful
lookup cannot establish drawing, physical visibility, optical tracking,
action delivery or controller presentation during Valve setup.

## Consumer controls

Use the [pinned public C header](../OPENVR_LIFECYCLE.md#optional-valve-arm64-host-check-private-guest-only)
in `$SDK`. Build the host control in a private work directory:

```bash
tests=xr/driver/tests
clang -std=gnu11 -O2 -Wall -Wextra -Werror -isystem "$SDK" \
  "$tests/render_lookup_control.c" -o "$work/control"
"$work/control"
```

The control supplies function-table responses in memory. It exercises
nonsequential indices, role loss, identity errors, unsupported interfaces,
asynchronous success, missing components, bad geometry and texture results,
timeouts and Quit while a model is outstanding. It checks releases and
acknowledgment. Its output is synthetic, including any `LOOKUP` lines.
Never stage the control in a guest.

## Separate offline observation

Use one fresh [fixed-clock raw-hand guest](RAW_HANDS.md), with the
no-daemon passive wrapper, verified recovery and early background dispatch.
Keep the stopped QMP checks, no NIC, read-only matched Frame root, fresh
home, inert motor, synthetic station and SSC transport, and the original
selector, driver and session. Use the ordinary external `monado` registration
and normal profile and remapping. No alternate device, action manifest,
role override, direct file load, compositor, Steam login or second observer.

Use an independently verified, owner-local [render overlay](../../../bringup/controller-models/README.md)
matching the physical selection. Preserve its paths below
`usr/share/steamvr-monado/resources/rendermodels/` with searchable directories
and readable files for UID 1000. Verify the complete inventory against the
independent source pins before packing. Include all model files with their
absolute guest paths in the strict guest checksum list alongside the full
raw manifest. Keep all private inputs and logs local. With explicit owner
authorization, a private copy may come from a retained package opened
read-only. Verify the package and inventories against independent pins,
then copy only the unchanged model files. Check the copy's paths, modes
and digests against the original render layer. Leave sealed originals
untouched and never attach a physical kit to the guest.

Build only the replacement observer for this arm using the raw recipe's
ARM64 compiler and SDK:

```bash
"${cc[@]}" -DFRICO_RENDER_LOOKUP "$tests/raw_hands.c" -ldl -o "$run/raw_hands"
```

Pin that executable in place of the original observer. Verify the matched
client, loader, server and #472 plugin mappings. Keep the healthy HMD/200
gate, 250 ms lead, full 18 s raw observation and existing host and guest
deadlines. A slow API call costs real sample coverage. Do not relax timing,
retry a launch or qualify an interrupted or provisional trace.

## Read the results

Between 4.5 and 5.8 seconds from the scheduled epoch the observer requires
distinct left and right role indices, reverse roles, controller class and
connected, valid `Running_OK` poses. It checks the actual `pico_controller`
type, handed PICO 4 model numbers and `{monado}pico4_controller_left` and
`{monado}pico4_controller_right` properties. It passes the returned strings
to `IVRRenderModels_006`. Identity errors stop lookup. An unavailable table
leaves resource resolution unknown.

For each index read `whole`, `whole-texture`, `body-name`, `body` and
`body-texture` separately. The body locator comes from the component API.
The complete mesh and animated body are independent routes. The observer
checks nonempty geometry and texture results, frees each texture immediately
and releases its model before advancing or shutting down. It alternates
hands after raw samples, retries only `Loading` for up to one second per
load and stops on role or pose loss or at 10 seconds. These limits bound
polling; a blocked runtime call remains subject to the outer deadlines.

`error=100` on failure means `Loading` expired, `-1` means no diffuse
texture ID, and `0` on failure means a missing or unusable returned value.
Other load errors are the public API codes. A lookup failure returns 9
after an otherwise complete observation. Preserve the per-stage evidence
even when the run cannot qualify. Require both hands to succeed, the
original raw coverage and lifecycle verdicts, no compositor request or
launch, passive idle exit, `FINISH 0`, poweroff and clean QEMU exit.
`LOOKUP client complete` alone is insufficient.
