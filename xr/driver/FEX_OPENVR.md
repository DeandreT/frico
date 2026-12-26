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
