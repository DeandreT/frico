# PICO Controls in the SteamVR dashboard

## First use

Once SteamVR starts, check the horizontal dashboard strip below Steam
setup. Hover over the **PICO / CONTROLS** icon to identify **PICO Controls**.
If the strip is missing, use the shortcut below that matches whether
a controller is connected. This can bring the setup panel back into view.
Let it settle before selecting anything.

- **With either controller connected**, tap **left Menu or right Home**
  once and release. Avoid holding or double-pressing it.
- **With neither controller connected**, tap **Volume Down** for the strip,
  aim with your head and tap **Volume Up** to select. Once either hand
  connects, the [headset shortcuts](../../../system/sensors/README.md#selecting-before-pairing)
  stop and the keys return to normal volume handling.

Move one controller at a time. Setup illustrations can stay still. A model
that follows your hand doesn't prove you can select anything. Check that
the pointer follows your aim, then hover over a button for a highlight or
label. Squeeze and release the pointing hand's trigger to select (`LeftClick`).
To request a handoff (`SwitchLaserHand`), aim the other controller at empty
space, squeeze and release its trigger, then check which hand points.

The guided tour can hide the strip. If the grip lesson stalls, the
[default PICO grip](../../../xr/tests/fixtures/overpressure-2026.12.6/pico4_vrcompositor_bindings.json)
sends a middle click (`MiddleClick`) instead of activating Frame's quick
mouse. Choose **Skip** if the tour offers it. Skipping moves past the
lesson; it doesn't fix pointing. If the strip appears but **PICO Controls**
is missing, the tab is unavailable at that step. If the tab opens but
**Steam Update** is missing, check the [installation requirements](#steam-update-permanent-installations).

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

### Controller model check

Choose **Controllers → Model Check** even if station status is unavailable.
The page refreshes once a second while open. Read the runtime version and
the **Dashboard now** and **Drawing controllers** answers together. Each
row names the hand first, then the selected render model. For example,
**Left: Monado PICO 4 Right** would indicate a swapped model.

Opening the dashboard can change SteamVR's answer. Choose **Check Hidden**
and close the dashboard within 30 seconds using the [shortcut](#first-use).
Wait three seconds, then reopen PICO Controls. Switching tabs alone won't
work. The page keeps one sample for up to a minute, with its age. It checks
that the dashboard reports hidden for a second and is still hidden after
the read. If setup keeps it open, the sample stays unavailable. **Back**
discards the check. Nothing is logged or saved.

The check uses the public [OpenVR 2.18.4 C tables](https://github.com/ValveSoftware/openvr/blob/89a78f2224fae83a99334ee87609be92daed17f1/headers/openvr_capi.h).
It resolves `/user/hand/left` and `/user/hand/right` through `IVRInput_012`,
checks the connected controller's `Prop_RenderModelName_String` through
`IVRSystem_026` and queries the `body` component with `IVRRenderModels_006`
in the default controller mode. **Other** means a name outside the fixed
list. **Unknown** includes missing interfaces, ambiguous hands and failed
reads. Only recognized models get a body query.

**Body flag** reports the component's `IsVisible` bit. SteamVR's drawing
answer covers controllers over the application. Neither proves the wearer
can see a model. `IVROverlay_029` reports dashboard visibility, which
cannot identify the setup screen or a particular lesson. Compare these
answers with what you saw in each state.

## Lens IPD

Choose **Lens IPD** to measure the current separation. Adjust the proposed
target in 0.5 mm steps from 58 to 72 mm. **Review** shows the intended
move. Below 62 mm, accept the nose-pressure warning separately or go back.
Keep fingers clear. Only **Move Lenses** requests motion. Removing the
headset may be necessary if uncomfortable. Closing the tab discards a
pending confirmation; it cannot undo an accepted action.

The panel takes one fresh reading before sending `set`. It allows up to
[0.02 mm of measurement jitter](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4_hmd.c#L1040-L1044)
only if the reading stays on the same side of the 62 mm warning boundary
and the target still requires movement in the confirmed direction. A larger
change or an unavailable or expired reading blocks the move.

Shutdown blocks `set` only if the panel detects it during the preflight
check. Once the panel dispatches `set`, shutdown cannot guarantee
cancellation, even while the tool waits for the shared UART lock.
The dashboard stops rendering during shutdown, so you may never see
the stopping message.

The panel never retries automatically. After dispatch it asks for another
measurement, including on tool failure. A near stop
can differ from the target. A missing readback or tool error leaves the
move unconfirmed. Check the lenses before considering another move. The
[packaged lens tool](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-xr/pico4-lens)
holds the fan/driver UART lock per transaction. One panel instance and
one operation at a time are allowed. Do not use another motor client
concurrently.

## Wi-Fi on a permanent installation

Open **PICO Controls → Wi-Fi** with the usual head aim and Volume Up
or controller trigger. This needs the SteamVR dashboard, but no Steam
login, desktop or Steam keyboard. The permanent options below include
Wi-Fi. Ordinary and initialization-only builds omit it.

If disconnected, choose a visible WPA2-Personal network. **Refresh**
requests a scan. Check the exact name, including case. The panel accepts
printable ASCII names without leading or trailing spaces. Hidden names,
open, enterprise and WPA3-only networks are unsupported.

Enter 8–63 printable ASCII characters. **ABC** changes case, **#+=**
opens punctuation, **Space** adds one space and **Delete** removes the
last character. **Review** shows the network again. **Cancel** or hiding
the tab discards entry. A matching saved WPA-PSK profile skips entry.
Only **Connect** requests activation. Leaving afterward does not undo it.

NetworkManager saves a new profile after activation and manages future
autoconnection. Controls cannot replace a saved password or switch away
from an active link. **Connected** confirms Wi-Fi only. Check status
again if the result is uncertain; Controls blocks further attempts in
that dashboard process. Connecting never starts Steam.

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

## Setup Report (future permanent builds)

The existing #1475 installation does not include this viewer. A future
permanent build needs both this version of Controls and the optional
[local report command](../../root-status/report/README.md). You can use
it only while SteamVR makes the PICO Controls tab accessible.

Choose **Maintenance → Setup Report → Current** or **Previous**. The panel
reads visible journal tails for the current boot or the previous retained
boot. Missing boots can be skipped. **RAUC Status Errors** lists failed
slot lookups (A or B) and boot-state errors. A status query alone can
produce these. **Install Failed** requires a separate failure marker.
Atomupd also distinguishes fetch failures. Both sources show rejections
and progress separately. Markers may span retries and cannot establish
an update outcome or explain setup error (2). Compositor SIGXCPU
candidates may lack verification.

When the command supplies manager history, choose **Current → Manager**.
**Trigger unknown** means the report cannot tell what started the check.
**Offered** means an update
was available; **No offer** means the check explicitly found none.

Check and apply history have separate coverage. **Apply Started** on the OS
line appears only after Steam records an apply start, an internal OS offer
and Steam client no-offer skip, and the OS apply start marker. Its final
outcome stays unknown; it never confirms download, installation, success,
failure or error (2). **Partial** alone cannot establish an apply attempt:
history may be truncated, exceed the read limit or change during the read.
**Unknown** means there is no reliable result for that field. Checks cannot
confirm installation. Neither history is tied to a known boot or setup dialog.
Switching pages reuses the same read.

Choose **Current → Fan** for a snapshot when the report supports it.
**Table** follows the temperature curve. **Hold** keeps the previous
setting. **Boost** indicates heat protection; **Failsafe** means the
daemon lacks a usable temperature mean. Compare the requested target
with the last acknowledged duty and reported RPM. Incomplete readings
can coexist with an old mean. Reopen **Current** to refresh.

From **Current**, choose **Steam+Audio** (or **History + Audio**) for undated Steam client
history, the current default mixer level and mute flag, and Steam's volume
handler setting. Manifest and download failures appear separately from
progress. History may span boots. The mixer value is a scalar;
it cannot establish audibility or whether a key worked.

**Partial** means evidence may be missing. **Unavailable** can mean
limited access, a missing tool or a failed read. **No data** means no
usable rows were found. Cancel or hide the tab to discard the read.
The viewer saves nothing and requests neither restart.

## Steam Update (permanent installations)

**Try Again** retries setup. **Help** returns to setup. Neither requests
the Frico Steam client updater. To check for a Steam client
update separately, save your work, connect power and choose **PICO Controls
→ Steam Update → Restart Steam** once. This can interrupt setup. If network
time is unconfirmed, the update may fail. Choose **Cancel** to wait.
Closing the tab before confirmation cancels the request.
**Restart Steam** requests a restart of the Steam client alone.

On permanent Frame 0.5.11, **Steam Update** checks the user service first.
If Steam failed, check your connection, then choose **Start Steam** once.
Cancel or hide the tab before confirming to leave Steam alone. A stopped
client stays stopped. If Steam is running, the usual **Restart Steam**
confirmation remains available.

**Start Steam** checks the failed state and provisioned home again. It asks
the user manager to start the regular service without replacing another job.
Normal health, repair and update checks still run. **Start request accepted**
does not confirm that Steam is ready. Check Steam for progress. If busy,
wait for the current operation. If the start fails, wait before trying again.
The manager can retain the previous failure when it limits starts. Controls
only reports **Start rate limited** when the manager confirms that reason.
If the outcome is uncertain, do not repeat the request. Connecting to a
network does not trigger this action.

For headset recovery, **Maintenance → Restart to Fastboot** checks availability.
Only **Yes, Restart** authorizes the headset restart request.

Return to the same Controls session for the result. **Steam restart
requested** only means Steam was asked to restart. Check Steam for progress
and installation. Cleanup can fail after Steam accepts the request.
If the outcome is uncertain, **do not repeat it**.

The Steam Update page requires `--permanent-maintenance` and both
[client update overlays](../../full/STORAGE.md#manual-request-on-a-permanent-phoenix-boot).
Restart requires a running client with a provisioned persistent home. No Steam account
sign-in is required.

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

### Optional startup CPU evidence

For a **future permanent engineering installation only**, append
`--observe-startup-cpu` to the Controls build command above **instead of**
`--permanent-maintenance`. This includes Maintenance with the same boot
safety requirements. Include the [local report command](../../root-status/report/README.md)
to expose **Maintenance → Setup Report → Startup CPU**. The page reads
the [session summary](../../xcpu-observer/README.md#permanent-engineering-session)
directly. No terminal, journal search or action at startup is needed.
If the dashboard becomes available before sampling finishes, reopen the
page after a minute. If SteamVR never reaches the dashboard the wearer
cannot retrieve this result there. There is no previous-boot copy.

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

### Optional early RTC evidence

For a **future permanent engineering installation only**, pair the
[early init sample](../../full/PERMANENT-RETURN.md#optional-early-rtc-observation)
with `--observe-rtc` after the Controls build directory argument. This is a
separate Maintenance profile with the same boot safety requirements. Select
`--observe-startup-cpu` instead for the existing CPU page. Include the
[local report command](../../root-status/report/README.md) to expose Setup
Report. The RTC page reads only the current boot's volatile file, without a
journal query. It cannot recover an earlier boot.

1. Open **Maintenance → Setup Report**. Record a trusted independent UTC
   reading L immediately before selecting **Early RTC**, then U as soon as
   the page appears. Include the reference clock's uncertainty in L and U.
2. The page freezes boottime at opening. **Back → Early RTC** refreshes it
   against the same early sample. For displayed age A to B milliseconds,
   the sample UTC interval is **L minus B through U minus A**, using the
   same units. Age includes suspend and allows for millisecond rounding.
   Widen the interval for possible boottime drift over long delays.
3. Compare RTC seconds (allow one second for resolution) and Linux realtime
   milliseconds separately with this interval. `HCTOSYS 1` records kernel
   selection at startup. Zero does not explain why it was not selected.
   An unsupported driver or unavailable sample gives no usable comparison.

These observations cannot establish synchronization, timezone, accuracy or
retention by themselves. To investigate retention, repeat on the same unit
across a known powered-off interval. Compare the counter change with the
elapsed independent UTC bounds between samples, including both running
portions. A restart alone does not test powered-off retention.
