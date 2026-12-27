# Windowless Windows x64 probe on ARM64 Proton

For cold-boot file and registry checks see [persistent preferences](PERSISTENCE.md).
For a VM-only Windows controller check see [gamepad input](GAMEPAD.md).
For default Windows playback see [virtual stereo output](STEREO.md).
For Windows input and source mute see [virtual mono capture](MONO.md).

For installation in native Steam, see [local ARM64 Proton](LOCAL.md).
The developer check below runs outside the client.

For graphical checks see [Windows OpenTTD](OPENTTD.md),
[D3D11 presentation](D3D11.md) and [D3D12 readback and presentation](D3D12.md).

This offline developer check uses the complete
[UMU-Proton 11.0-2e ARM64 release](https://github.com/Open-Wine-Components/umu-proton/releases/tag/UMU-Proton-11.0-2e)
with Valve's [ARM64 Steam Linux Runtime 4](../STEAMRT4.md#check-the-native-container).
Valve's [Proton 11.0-3 release](https://github.com/ValveSoftware/Proton/releases/tag/proton-11.0-3)
has source and no standalone binary asset. Its [ARM64 manifest](https://github.com/ValveSoftware/Proton/blob/proton-11.0-3/toolmanifest_arm64.vdf)
and this package both require runtime 4185400. Do not use x86 Steam
under FEX to select an ARM64 tool. See [Valve's ARM64 instructions](https://github.com/ValveSoftware/Proton/blob/proton-11.0-3/README.md#arm64-builds).

## Private staging

Use a fresh private directory on executable storage as UID 1000. Set
`src` to the absolute path of this directory in the source tree. Stage
the verified ARM64 runtime archive from the linked instructions and
[Valve's Windows x64 loader](../../../xr/driver/FEX_OPENVR.md#windows-x64-where-the-loader-hands-off)
as `openvr_api.dll`. On the connected staging machine:

```bash
set -eu
umask 077
tool=UMU-Proton-11.0-2e-aarch64
base=https://github.com/Open-Wine-Components/umu-proton/releases/download/UMU-Proton-11.0-2e
curl -fSLO "$base/$tool.tar.gz"
curl -fSLO "$base/$tool.sha512sum"
sha256sum -c - <<EOF
ba50374a2c0a6898074e1481f51802e2cfb3b617d1a9c40fe8a56dfc88da690e  $tool.tar.gz
bd9519080dfbd676035e70d839e01d743ea8bc6db2422f262ccc2d989daa6be5  $tool.sha512sum
f917d8660eec07f2ce436df68f34cfb054bb4fd90bffd19f675d1e4a0412fe34  SteamLinuxRuntime_4-arm64.tar.xz
ab29257e8e75f8364047ff0a948c44c24f545547d50f4f29688b18fc990b91da  openvr_api.dll
EOF
sha512sum -c "$tool.sha512sum"
mkdir home
(umask 022
 tar --no-same-owner -xf "$tool.tar.gz" -C home
 tar --no-same-owner -xf SteamLinuxRuntime_4-arm64.tar.xz -C home)
test ! -e home.ext4
mkfs.ext4 -q -d home home.ext4 8G
printf '%s\n' 'LIBRARY kernel32.dll' EXPORTS CreateFileW CloseHandle WriteFile \
    ExitProcess LoadLibraryW GetProcAddress Sleep GetEnvironmentVariableA >k.def
llvm-dlltool -m i386:x86-64 -d k.def -l x64.lib
clang --target=x86_64-windows-gnu -O2 -Wall -Werror -ffreestanding \
    -c "$src/windowless.c" -o x64.obj
lld-link /entry:start /subsystem:windows /nodefaultlib x64.obj x64.lib /out:x64.exe
```

Use a disposable offline [Frame guest](../../../xr/driver/FRAME_KMS.md#inputs)
with the Debian ARM64 kernel, Cortex-A76, 4 vCPUs, 6 GiB RAM, read-only
recovery, RAM upper and a virtio block snapshot of `home.ext4` mounted
on `/home/steamos`. Use `switch_root` as in the [Linux container check](../../../xr/driver/FEX_OPENVR.md#inside-the-x86-steam-linux-runtime-4-container).
Use the guest's Xvfb, Xauth, Openbox and software Mesa libraries. Mount
devpts and tmpfs `/dev/shm`; give `/dev/shm` and `/tmp/.X11-unix` mode
1777. Leave networking off except loopback. Do not start Steam, an
existing X session or a VR server.

Stage `check.sh` as `/run/check` (0755), `openvr_api.dll` and `x64.exe`
in `/run` and create the empty `/run/frico-proton-guest` guard. Run
`dbus-run-session -- /run/check` as the stock `steamos` user with a
clean environment, private `XDG_RUNTIME_DIR=/run/user/1000`, fresh home
and no Steam IDs. Bound the entire guest externally. Never reuse a
prefix or point this check at a profile. Retire the snapshot, logs,
packages and staging after review.

```mermaid
flowchart LR
    A[Proton getcompatpath] --> B[Fresh prefix and server drain]
    B --> C[Proton runinprefix]
    C --> D[x64 PE via ARM64EC FEX]
    D --> E[Valve Windows loader]
    E --> F[Proton VR bridge]
    F --> G[Missing Wine VR state]
    D --> H[Challenge file and exit 37]
    H --> I[Wait for prefix drain]
```

## What the result means

`PROTONFIXES_DISABLE=1` disables per-title fixes for the no-ID launch.
The client path points to an absent directory. `getcompatpath` creates
the prefix and resolves the executable. The check waits for its server
to drain before passing the translated Windows path to Proton's
[runinprefix verb](https://github.com/Open-Wine-Components/umu-proton/blob/3240600a809a8cac7c3ffc90f883f977c4eec75d/proton#L2426-L2445).
This uses the package's Wine directly through Proton in the initialized
prefix. It skips the `steam.exe` wrapper. The PE creates `C:\result.txt`
exclusively and complements each decimal digit of the challenge. Exit
37 is intentional. The wait after launch uses the same package's ARM64
wineserver and the exact prefix. Expect `Passive drain`. If a session
remains after 30 seconds, the script requests a clean session end via
`wineboot -e -s` and checks again. `PROTON-X64-PASS` requires all stages,
including the missing-data-path control and the expected VR failure.

The [stock D3D12 wrapper check](D3D12.md#stock-wrapper-and-passive-shutdown)
verifies `waitforexitandrun` with a GUI client and passive shutdown.
Its pre-launch wait does not cover shutdown. With the windowless
probe the wrapper returned 37 and reached the bridge, but
Explorer, services and wineserver remained after `wineboot -e -s`
returned and the second wait expired. Treat a guest timeout or a forced
stop as failure. A headless console can also stall starting Explorer;
the windowless check uses an authenticated guest display and verifies
`XOpenDisplay` inside the container. It does not qualify GL or Vulkan.

During bootstrap the [launcher](https://github.com/Open-Wine-Components/umu-proton/blob/3240600a809a8cac7c3ffc90f883f977c4eec75d/proton#L482-L527)
translates the guest OpenVR path registry into the prefix. The public
loader attempts background initialization. After that call the probe
opens the bridge explicitly to inspect its factory and keep the modules
mapped. Require the loader, ARM64EC FEX, PE and Unix bridge in the
same process **and** the bridge's missing-key diagnostic. OpenVR 105
(`Init_InterfaceNotFound`) is the observed boundary.

The [helper](https://github.com/Open-Wine-Components/umu-proton/blob/3240600a809a8cac7c3ffc90f883f977c4eec75d/steam_helper/steam.c#L931-L987)
starts VR setup on its Steam game-process path. Without that setup the
[factory](https://github.com/Open-Wine-Components/umu-proton/blob/3240600a809a8cac7c3ffc90f883f977c4eec75d/vrclient_x64/vrclient_main.c#L197-L210)
stops before the [Unix side](https://github.com/Open-Wine-Components/umu-proton/blob/3240600a809a8cac7c3ffc90f883f977c4eec75d/vrclient_x64/unixlib.cpp#L180-L310)
can use `bin/linuxarm64/vrclient.so`. A positive check needs a separately
authorized native Steam-managed launch with its matching Proton tool,
real VR initialization, working Vulkan extension queries and a live
SteamVR session. Verify native client mappings, server IPC and application
poses independently. Never seed Wine VR state or supply invented IDs.
