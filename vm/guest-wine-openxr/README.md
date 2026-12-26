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
