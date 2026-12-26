# Windows x64 OpenXR through Wine and FEX

This opt-in engineering fixture runs `winxr.exe` in a diskless ARM64 guest.
The application imports the desktop Khronos Windows loader. Its private
runtime manifest selects `fricoxr.dll`, which negotiates OpenXR 1.0 and
uses Wine's Unix library interface to call the Linux x86-64 Khronos loader.
That loader selects the matching Monado IPC client. Stock ARM64 Monado
runs the simulated HMD and null compositor with Lavapipe.

The bridge is specific to this fixture. Valve's
[WineOpenXR](https://github.com/ValveSoftware/Proton/tree/proton_11.0/wineopenxr)
expects SteamVR registry initialization and Proton Wine support. This
implementation uses stock Wine 11.23 and generates typed entry points
from Khronos headers. It limits extensions to `XR_MND_headless` and
`XR_KHR_vulkan_enable` when advertised. The latter depends on the exact
[Wine Vulkan object layout](https://github.com/wine-mirror/wine/blob/wine-11.23/include/wine/vulkan_driver.h)
and Wine's translation between Win32 and FD external resources.
Keep it confined to the pinned runtime and original trusted client.

## Offline inputs

Follow [FEX OpenXR](../GUEST_FEX_OPENXR.md) for `INPUTS`, `ARM`,
`RUNTIME`, the matching `FRICO_RS_BIN` and a fresh absolute `WORK`
directory outside the checkout. Also supply:

* `WINE`: the directory containing the deterministic
  [Wine desktop layer](../guest-wine-desktop/README.md) built with
  the corrected Vulkan host thunk.
* `WINDOWS_INPUTS`: a separate private directory containing Khronos'
  [OpenXR.Loader.1.1.65.nupkg](https://github.com/KhronosGroup/OpenXR-SDK-Source/releases/download/release-1.1.65/OpenXR.Loader.1.1.65.nupkg).
  The runner checks both the package and the x64 desktop DLL against
  fixed SHA-256 digests before use. Retain upstream notices.
* Host GCC, mold, x86-64 MinGW GCC, Wine 11.23 development headers and
  import libraries, Vulkan headers and the Linux OpenXR loader development
  library. Build tools run offline. Only the guest executes the test binaries.

From `vm/`, run the parser controls with
`python3 -B -m unittest discover -s tests -p test_guest_wine_openxr.py`.
For an authorized guest run:

```sh
python3 -B -m frico_vm.guest_wine_openxr \
  --inputs "$INPUTS" --arm "$ARM" --runtime "$RUNTIME" \
  --wine "$WINE" --windows-inputs "$WINDOWS_INPUTS" --work "$WORK"
```

The first launch sets `HKLM\SOFTWARE\Khronos\OpenXR\1\ActiveRuntime`
in the disposable Wine prefix. The Linux loader uses the guest's
`/etc/openxr/1/active_runtime.json` independently. Before the service
starts, enumeration must work and `xrCreateInstance` must return
`XR_ERROR_RUNTIME_FAILURE`. The same executable then runs headless and
with Vulkan against one service. The observer checks live mappings and
matches the shared Monado device and inode between each client and the
service while that client is connected. Each connection can have a
different inode. The application checks the runtime identity,
API layer count, simulated system, tracking flags, VIEW relative to LOCAL
and both stereo views. The graphics check compares every pixel in each
64×64 eye image before release and submits projection layers using the
predicted display times. A successful `xrEndFrame` establishes acceptance
by the runtime. This check cannot establish what a user sees on a display,
physical tracking, hardware acceleration or game compatibility.

## Changing stereo output through the ARM64 compositor

`guest_wine_visible` uses the same Windows loader, pinned bridge, service
absence control and simulated HMD. It replaces the null compositor with
stock ARM64 Monado XCB. Only Monado has the guest X11 display in the XR
root. The outer root owns Xwayland, Gamescope and `gamescopectl screenshot`.
The Windows client cannot supply a screenshot to the host evaluator.

Add the 95 display packages and BusyBox in `DISPLAY_INPUTS`, Pillow and
the offline supervisor dependencies described in
[visible translated OpenXR](../GUEST_FEX_VISIBLE.md). Use the same
absolute input directories as above and separate private `WORK`. Run
from `vm/`:

```sh
python3 -B -m frico_vm.guest_wine_visible \
  --inputs "$INPUTS" --arm "$ARM" --runtime "$RUNTIME" \
  --display "$DISPLAY_INPUTS" --wine "$WINE" \
  --windows-inputs "$WINDOWS_INPUTS" --work "$WORK"
```

The diskless four-CPU TCG guest uses 4096 MiB and a 760-second outer
deadline. The runner checks the exact Wine archive digest before it
prefixes the layer's files with `/xr/`. The `wine-visible` feature gives
Wine a sticky guest `/tmp` and a 768 MiB `/run` for its fresh prefix.
The guest-only SHM renewal helper allows 440 seconds of inactivity during
prefix setup. The worker waits for the service socket and Lavapipe mapping
before launching the graphics client. It requests a default rate of 3 Hz
and a 200 ms minimum application budget from Monado. The client yields
120 ms between submissions. These settings accommodate software rendering;
they do not measure refresh rate or change any deployed runtime.

The host generates two 8×4 patterns per eye, retaining the orientation
markers and requiring at least eight changed cells per eye. The client
locates VIEW in LOCAL and both eyes in LOCAL and VIEW at the predicted
display time. It checks valid poses and a change in head orientation,
uploads one 256×192 sRGB image per eye and checks every byte by separate
Vulkan readback. A LOCAL projection uses the top 80 rows for the red and
green surrounds. Left-only and right-only VIEW quads use the padded
240×96 charts below them. This exercises layered composition with a
head-relative chart; it does not measure world-locked registration.

Gamescope first captures a neutral XLogo baseline. For each challenge the
observer checks the focused Monado window's grid, the live Wine/FEX and
ARM64 graphics mappings, and shared IPC. PID 1 requests one distinct
Gamescope PNG per phase. It permits the switch only after the first
transfer and continued submissions, then requires at least eight new
submissions before the second observation. The host independently checks
both PNGs using the [same 72-region and whole-eye rules](../GUEST_FEX_VISIBLE.md#evidence).
No retry selects a better image.

Each `progress` entry gives the observation, request, image-complete and
post-image submission counters. `switch` counts submissions with the
first pattern. `rotation_mdeg` measures the largest sampled angular change
from the first rendered head orientation. `skipped` counts frames for
which OpenXR requested no rendering; `monado_log_lines` counts matching
service messages, not lost frames. The observer requires clean client
exit, Wine server drainage, Monado exit, accepted Gamescope termination,
reaping and poweroff. A capture cannot identify the exact displayed frame
or establish physical scanout.

Run the offline image controls with
`python3 -B -m unittest tests.test_guest_wine_visible`. For the native
tests use the [supervisor setup](../guest-xr-visible/README.md) with
`--features wine-visible` on both the lifecycle example and nextest.
