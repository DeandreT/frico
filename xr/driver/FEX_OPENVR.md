# Linux x86-64 OpenVR on the ARM64 SteamVR server

The Steam Frame 0.3.0 recovery supplies both sides of the client/server
boundary in `/opt/steamvr`. For the 2.17.10 build the Linux application can
stay x86-64 through the loader and client. FEX translates that process.
The server runs separately as AArch64.

```mermaid
flowchart LR
    subgraph FEX
        A[Linux x86-64 app] --> B[linux64/libopenvr_api.so]
        B --> C[linux64/vrclient.so]
    end
    C -->|SteamVR IPC| D[linuxarm64/vrserver]
    D --> E[Simulated HMD and WinMR controllers]
```

## Runtime selection

`steamvr_first_init.sh` seeds `~/.config/openvr/openvrpaths.vrpath`.
The [public loader](https://github.com/ValveSoftware/openvr/blob/ff87f683f41fe26cc9353dd9d9d7028357fd8e1a/src/openvr_api_public.cpp#L111-L170)
selects the runtime's `bin/linux64/vrclient.so` and asks `VRClientCoreFactory`
for `IVRClientCore_003`. The application uses the public API. It needs
no custom OpenVR thunk. The unqualified `bin/vrclient.so` is i386;
`bin/linuxarm64/vrclient.so` serves native applications. Keep each loader
and its dependencies in the corresponding architecture.

`/usr/share/deckard/select_steamvr.sh` uses `steamvr path --ignore-pending`
with `/opt/steamvr` as fallback. `/usr/bin/steamvr` also knows the Steam
apps `250820` (`SteamVR`) and `330050` (`MainSteamVR`) under
`~/.local/share/Steam/steamapps/common`, with `appmanifest_<id>.acf`
in `~/.steam/steam/steamapps`. These are application IDs. The recovery
does not establish a particular user's installed depot manifests.

The [stock FEX launch chain](../../bringup/steam-play/README.md#what-the-frame-release-supplies)
expects `FEX-Emu/fex-compat-tool` and `SteamLinuxRuntime_4/run` under
`~/.steam/steam/steamapps/common`. The bootstrap supplies a separate
`steamrt64/libopenvr_api.so`. This test uses the runtime's own loader and
standalone FEX. The approved recovery and bootstrap lack those managed
tools, a Proton installation and an application `openvr_api.dll`.
`bin/vrclient_x64.dll` alone cannot exercise Proton's OpenVR integration.

## Windows x64: where the loader hands off

The same [observer](tests/fex_openvr.c) can import Valve's public
[Windows loader](https://github.com/ValveSoftware/openvr/tree/ff87f683f41fe26cc9353dd9d9d7028357fd8e1a/bin/win64).
Use the matching `openvr_capi.h` below. Keep the DLL beside the executable
in a private directory. The SDK header defines `bool` on Windows, so use
C17 with MinGW.

```sh
echo "ab29257e8e75f8364047ff0a948c44c24f545547d50f4f29688b18fc990b91da  $SDK/openvr_api.dll" | sha256sum -c -
x86_64-w64-mingw32-gcc -std=gnu17 -O2 -Wall -Wextra -Werror -isystem "$SDK" \
  xr/driver/tests/fex_openvr.c "$SDK/openvr_api.dll" -o "$SDK/probe.exe"
```

The [PE loader](https://github.com/ValveSoftware/openvr/blob/ff87f683f41fe26cc9353dd9d9d7028357fd8e1a/src/openvr_api_public.cpp#L111-L170)
looks for `bin\vrclient_x64.dll` in a **Windows** runtime. It calls
`VRClientCoreFactory("IVRClientCore_003", ...)`. It cannot load the
Linux ELF client directly. The Linux supplement supplies dependencies
for that ELF client; it contains no Windows-to-Linux bridge.
The recovery inventory identifies a PE32+ `bin/vrclient_x64.dll`.
Its filename and machine type do not establish that it is Proton's
bridge or that it has a matching Unix module.

### Reproducing loader failures

Use a disposable offline ARM64 guest with the [Wine console fixture's
runtime](../../vm/frico_vm/guest_fex_wine.py) and a fresh prefix. Stage
`/probe.exe` and `/openvr_api.dll` together. Create the empty guard file
`/run/frico-openvr-guest` inside the guest. Use the fixture's UID 1000,
`FEX_ROOTFS=/rootfs`, `WINEPREFIX=/tmp/home/prefix` and initialized
Wine prefix. Run `/usr/bin/FEX /usr/bin/wine /probe.exe` in place of
the console challenge. Wait for `/usr/bin/FEX /usr/bin/wineserver -w`
after each invocation. These checks need no Steam session or server.

* Without a Windows path registry or overrides, expect error 110
  (`Init_PathRegistryNotFound`). `VR_OVERRIDE` alone can locate the
  runtime for `VR_GetRuntimePath` but leaves config and log paths
  unresolved for `VR_InitInternal`.
* Create an empty `drive_c/vrclient/bin` under the prefix and set
  `VR_OVERRIDE`, `VR_CONFIG_PATH` and `VR_LOG_PATH` to `C:\vrclient`
  for this invocation only. The [path resolver](https://github.com/ValveSoftware/openvr/blob/ff87f683f41fe26cc9353dd9d9d7028357fd8e1a/src/vrcore/vrpathregistry_public.cpp#L355-L440)
  now has every requested path. Expect error 102 (`Init_VRClientDLLNotFound`).
  Both controls must return application exit code 3. Neither reaches IPC.

### Proton prerequisites

In [Proton 11](https://github.com/ValveSoftware/Proton/blob/e78e12322b45bb31e95420a98d41e9aa13c2c07f/proton#L357-L399),
the launcher translates the Linux path registry into a Windows one
pointing at `C:\vrclient` and passes the Linux runtime in
`PROTON_VR_RUNTIME`. Proton supplies a [paired PE and Unix module](https://github.com/ValveSoftware/Proton/blob/e78e12322b45bb31e95420a98d41e9aa13c2c07f/vrclient_x64/Makefile.in#L1-L10).
The [Steam helper](https://github.com/ValveSoftware/Proton/blob/e78e12322b45bb31e95420a98d41e9aa13c2c07f/steam_helper/steam.c#L931-L991)
queues VR initialization on its Steam game-process path. The ordinary
[factory](https://github.com/ValveSoftware/Proton/blob/e78e12322b45bb31e95420a98d41e9aa13c2c07f/vrclient_x64/vrclient_main.c#L197-L281)
checks the resulting Wine VR state and Vulkan extensions. Setting the
runtime path alone does not initialize them.

The [Unix setup](https://github.com/ValveSoftware/Proton/blob/e78e12322b45bb31e95420a98d41e9aa13c2c07f/vrclient_x64/unixlib.cpp#L180-L322)
loads `bin/linux64/vrclient.so`, initializes a background client and
queries `IVRCompositor_028` for Vulkan extensions. Even a tracking-only
application needs that setup on this path. An interface query alone
does not prove presentation. [Proton 9](https://github.com/ValveSoftware/Proton/blob/2c620c0fd7c2c424f6bd91898602bdc4d4260468/vrclient_x64/unixlib.cpp#L45-L112)
instead requires five `__wine_get_*` Vulkan handle helpers that the
pinned Arch Wine 11.23 `winevulkan.so` does not export.

For a positive check use an authorized matching Proton environment with
real launcher initialization. Require both bridge modules, the Linux
client and the simulated server in live mappings, then verify the same
observer outputs as on Linux. Keep Pulse available through server exit.
Do not set synthetic Steam IDs or seed Wine VR readiness by hand.

## Private server-only fixture

Use a **new** [server-only guest](FRAME_KMS.md#inputs) and the
[pinned simulated controller build and C header](OPENVR_LIFECYCLE.md#optional-valve-arm64-host-check-private-guest-only).
Use only the fixture provider and its resources, session settings, Basalt
libraries and original Frame providers. No physical driver, sensor
overlay, swapchain layer or Steam session is required. Prepare the inputs
through `reap`, omitting the ARM observer and leaving `probe` absent.
Keep the unpacked recovery root in `$ROOT` for linking. The boot uses the
matching read-only Btrfs image. Use separate private `$WORK` and `$I`
directories and absolute paths. Never stage into a running system.

Extract `FEX` and `FEXServer` to `$TOOLS` from the verified ARMv8.2
2612.1 Noble package in [the FEX fixture](../../vm/frico_vm/guest_fex.py).
Use a trusted Arch x86-64 host with package-verified glibc 2.44, libgcc,
libstdc++, libx11, libxcb, libxau, libxdmcp, libglvnd 1.7.1 and
util-linux-libs 2.42.4. The helper copies local libraries by SONAME to
private guest roots. Do not distribute the staging tree.

From the repository root:

```bash
umask 077
tests=xr/driver/tests
echo "c268bdef60bbeac7e53d264eac11c84e65ec92cd3e265f30592b701e424de481  $SDK/openvr_capi.h" | sha256sum -c -
cc -O2 -Wall -Wextra -Werror -isystem "$SDK" "$tests/fex_openvr.c" \
  -L"$ROOT/opt/steamvr/bin/linux64" -lopenvr_api \
  -Wl,-rpath,/opt/steamvr/bin/linux64 -o "$WORK/app"
bash "$tests/stage_fex_openvr.sh" "$I" "$TOOLS" "$WORK/app"
python3 -IB "$I/transport/guest.py" "$I" "$WORK/serial" --server-only
```

Use the Cortex-A76 CPU model from the FEX checks. QEMU `max` can fail
before the application reports its runtime path. Keep this choice local
to the translated guest. The helper also checks the exact server command
line in its private session copy. A short process name can change during
startup and leave the server waiting for an observer that never runs.

The negative launch withholds the x86 GL, EGL, GLX, GLdispatch and UUID
libraries. Require loader error 102 and wait for the private FEXServer
to exit naturally before the positive launch through `frico-fex`. Switching
`FEX_ROOTFS` while the earlier server remains alive can repeat error 102
even with the complete root. The positive root includes those providers in addition to the
X11 and C runtime closure. These five SONAMEs are also needed when
preparing a private Linux OpenVR root from the minimal Wine desktop layer.
For persistent state, use the [signed package supplement](../../bringup/steam-play/PERSISTENT.md#optional-linux-x86-64-openvr-dependencies)
instead of staging the test roots. It includes the loader's glibc compatibility objects.
Never substitute ARM64 libraries or change the system GL configuration.

Check `APP live` for simultaneous FEX, application, loader, client and
server driver mappings. The background application requests
`FnTable:IVRSystem_023` and `FnTable:IVRInput_010`, checks the runtime
version, projection tangents, render size, eye separation, moving head,
role-specific grip positions and distinct hand sources. Legacy state
reads and pressed/touched samples are separate: an idle controller can
return valid state without any button transitions. Require normal observer
and server exit, `FRAME-SERVER-CONTROL-PASS` and `FRAME finish 0`.
This exercises tracking and stereo geometry only. It never requests a
compositor or submits textures and does not qualify a display or hardware.

## Inside the x86 Steam Linux Runtime 4 container

Use the same Linux observer with Valve's standalone
[experimental emulator descriptor](../../bringup/steam-play/STEAMRT4.md#run-an-x86-64-probe-with-local-fex).
This is a developer launch. It does not exercise Steam's managed tool
selection. The guest runs no Steam client, game or VR compositor.

```mermaid
flowchart LR
    subgraph ARM64 guest
        S[Native vrserver] --> D[Simulated devices]
        S --> P[PipeWire Pulse]
        subgraph SteamRT 4 mount namespace
            A[x86-64 observer under FEX] --> L[Valve Linux loader]
            L --> C[Valve Linux vrclient]
        end
        C -->|OpenVR IPC| S
    end
```

Start with **fresh** [server-only inputs](FRAME_KMS.md#inputs), including
`reap`, the simulated provider, its resources and the software graphics
libraries. Omit the swapchain layer and `$I/probe`. Compile `$WORK/app`
and verify the two FEX tools as above. Stop before `stage_fex_openvr.sh`:
the container supplies the x86 userspace. Save the `emulator_v0` JSON
from the linked recipe verbatim as `$WORK/emulator.json`.

On a UID 1000 build account, in private storage with absolute paths:

```bash
set -eu
umask 077
test "$(id -u)" = 1000
install -d -m755 "$I/board/run" "$I/board/usr/bin"
install -m755 "$TOOLS/FEX" "$TOOLS/FEXServer" "$I/board/usr/bin/"
install -m755 "$WORK/app" "$I/board/run/fex-openvr"
install -m644 "$WORK/emulator.json" "$I/board/run/emulator.json"
(
    cd "$WORK"
    archive=SteamLinuxRuntime_4.tar.xz
    curl -fSLO "https://repo.steampowered.com/steamrt4/images/4.0.20261110.268882/$archive"
    echo "44ac1a893aab6d8b602e08f36e857c1aaae268a7842731683b09db83dc627f24  $archive" | sha256sum -c -
    mkdir home
    tar -xJf "$archive" -C home
    test ! -e "$I/home.ext4"
    mkfs.ext4 -q -d home "$I/home.ext4" 4G
)
python3 -IB xr/driver/tests/frame_kms_guest.py "$I" "$WORK/steamrt.log" --steamrt-openvr
```

Use only an empty guest home populated with the verified runtime. QEMU
uses a temporary snapshot of `home.ext4` on virtio block. The recovery
stays read-only. The guest switches root so Linux can create the user
namespace normally. Inside pressure-vessel the probe checks the runtime
identity, Bash digest, UID and mount namespace. The outer FEX server uses
Frame's `fex-mesa` provider; inside the container `FEX_ROOTFS` is empty.

Wait for `APP init=121` and `CONTROL_EXIT=3` before starting the native
server. Container startup can exceed the server's idle timeout. The
session and probe use the disposable home to signal readiness and the
server PID. The second launch uses the same executable and container.
Check `LIVE` and `MAP` for the translated process, loader and client,
and compare the inner namespace with `OUTER`. The server must map the
simulated driver in the outer namespace. Require the application checks
above, `INNER_EXIT=0`, `RUNTIME_EXIT=0`, Pulse cleanup, graceful server
exit and `FRAME-SERVER-CONTROL-PASS`. A mixed-provider glibc warning can
occur during setup. This probe does not exercise GL rendering or submit
frames. Retire the temporary inputs and guest log after review.

### Phoenix controller actions in SteamRT 4

Use a fresh private SteamRT home and the same `kernel`, `busybox`, `reap`,
read-only `rootfs-A`, FEX tools and `emulator.json` as above. Use the
[packaged PICO provider, profiles and session routes](PICO_SERVER.md#prepare-two-independent-boots)
under `$I/board`, including the approved `frame-pico` driver. Leave out the
WinMR fixture, display layers, `extra` and `lvp.json`. This mode uses Xvfb
without a GPU. With the same pinned C and PICO headers:

```bash
tests=xr/driver/tests
cc -O2 -Wall -Wextra -Werror -DFRICO_PICO_ACTIONS -isystem "$SDK" \
  "$tests/fex_openvr.c" -L"$ROOT/opt/steamvr/bin/linux64" -lopenvr_api \
  -Wl,-rpath,/opt/steamvr/bin/linux64 -o "$I/board/run/fex-openvr"
zig cc -target aarch64-linux-gnu.2.39 -O2 -shared -fPIC -I"$SDK/pico4-monado" \
  "$tests/pico_game_sensors.c" -o "$I/board/run/sensors.so"
python3 -IB "$tests/frame_kms_guest.py" "$I" "$WORK/pico.log" --steamrt-pico
```

The 19.2 MHz guest supplies sensor discovery and synthetic station connections
to the native server. The sensor shim alternates left X and right A with
separate idle intervals and distinct trigger levels. Only the background
application reads Valve actions. Its explicit `pico_controller` binding
requires both digital and analog origins to resolve to the expected hand
source and role index. Each side must release back to idle.

Require the same missing-server control, live namespace and mapping checks,
application and server shutdown evidence as above, plus `PICO-SERVER-SENSORS`
and `FRAME-PICO-ACTIONS-PASS`. This does not test automatic remapping, a
game's own bindings, tracking, physical hardware or presentation.

### Inert PICO output check

For a separate disposable PICO guest, add `-DFRICO_PICO_HAPTICS` alongside
`-DFRICO_PICO_ACTIONS` when compiling the Linux x86-64 observer and run
`--steamrt-pico-haptics` instead of `--steamrt-pico`. Never deploy this
observer or the sensor shim. The launcher extends only the guest copies
of the manifest and binding. It binds one vibration action to both hands
and leaves a second vibration action unbound.

The observer requires the guest marker, independent live process and
sensor mapping checks for its PID, and successful input checks before
calling `IVRInput_010::TriggerHapticVibrationAction`. It restricts each
request to a hand source. The synthetic `pico4_station_motor` logs its
arguments and returns `-ENODEV` without sending anything.

Require `FRAME-PICO-HAPTICS-PASS` in addition to the input and shutdown
checks. After server exit the entire callback record must contain exactly
two calls from the observed server PID: left level 127 for 125 ms and right
level 191 for 62 ms. The unbound control must produce no extra call.
This measures routing to the station boundary only.

### Hand-specific actions in SteamRT 4

Use another fresh container guest for this test. The ordinary
`frame-controller-fixture` keeps both hands idle. For changing input,
build `frame-action-fixture` with the same [pinned source recipe](OPENVR_LIFECYCLE.md#optional-valve-arm64-host-check-private-guest-only)
and a separate work directory and output. Put only that fixture at
`$I/board/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so`.
Compile the Linux application above with `-DFRICO_WMR_ACTIONS`, stage it
as `fex-openvr` and use `--steamrt-actions` instead of `--steamrt-openvr`.
Both guest modes check their own driver digest.

The simulated devices alternate idle, left grip, idle and right grip on
a shared monotonic clock. The active hand also moves its trigger. The
test manifest binds the same boolean and scalar actions to both hands.
The translated application restricts each read to a hand and resolves
the active origins to the corresponding controller roles. Check the
`ACTION` lines for separate press and release edges and trigger levels
of 0.375 on the left and 0.875 on the right. The opposite hand stays
idle. Require `FRAME-ACTIONS-PASS` as well as the container and shutdown
checks above. The grip edge and trigger update can arrive in different
samples. Check the trigger level during the hold.

Keep legacy `GetControllerState` results separate. Its pressed and
touched masks stayed zero even with working `IVRInput` actions. The
simulated profile also lacks `/input/application_menu` for automatic
remapping. The explicit grip and trigger bindings do not depend on that
path. This check does not cover physical bindings, dashboard input,
compositor output or a game.

## Checking a packed persistent root

Use separate fresh desktop-only and supplemented pairs. Verify each
pair with `provision.py` before boot, including `--wine-openvr` for the
supplemented pair. Run only on disposable copies of `state.ext4`.
Do **not** run `stage_fex_openvr.sh` here: it supplies its own FEX and
libraries, which would invalidate the packer check.

Use the server-only transport above with the Debian `ext4` and `loop`
modules in addition to the normal module set. Attach only the copied
state file as writable virtual NVMe. In the guest mount it at `/state`,
attach `/state/frame.btrfs` to a read-only loop device and mount Btrfs
read-only at `/base`. Use the simulated driver tree and `/base` as lower
directories, `/state/upper` and `/state/work` as the OverlayFS upper and
work directories, and temporary `/run`, `/tmp` and home. The simulated
tree must not supply `/rootfs`, FEX or the Linux launcher. Keep the
board layer out of the guest.

Launch the same `fex_openvr.c` executable from `/run` via the installed
`/usr/local/bin/frico-fex`. The desktop-only control can fail on a
missing glibc compatibility object before the API can report error 102.
For the supplemented root check the live mappings above and all eight
SONAMEs under `/rootfs/usr/lib`. Write and sync a fresh marker under
`/var/lib` and boot a second guest process on that same disposable state.
Require the marker, unchanged libraries and fresh application observations.
Record application shutdown, FEXServer drainage and the server wait status
separately. A successful observer cannot establish a clean server exit.
