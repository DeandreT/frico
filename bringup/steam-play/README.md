# Steam Frame: local play and optional translation

## First local Library launch on Phoenix

1. Once Steam setup is complete, open **Library** in the headset. Choose a
   title you already own. If needed, use **Install** to install it on the
   headset. If Steam offers a choice of devices, select the headset. A
   stream from another PC leaves local launch unverified.
2. Keep Steam's default compatibility selection. Choose **Play** and
   let Steam finish any downloads or first-run setup. An installed title
   may still need [runtime or translation tools](STEAMRT4.md#which-tools-steam-needs).
3. Look for the title's own main menu. Move the selection and check that
   it responds. A change in Steam's button or a splash screen alone doesn't
   establish that the title is usable. There's no need to start a game.
4. Use the title's own **Quit** or equivalent, then check that **Play**
   returns in the Library. This confirms a launch to the menu and a return
   to Steam for that title only.

If local play is unavailable, Steam returns to **Play** before the menu
appears, the menu doesn't respond, or **Play** stays unavailable after
quitting, note the last step reached, whether downloads finished and what
appeared in the headset. Include only short, non-sensitive error text.
Leave out account details, secrets, raw logs and saves. These symptoms
alone don't identify the tool or the cause.

## Optional local translation

Keep the Steam-managed runtime when it is installed. This overlay adds a
separate Wine choice for Windows executables and a direct Linux x86-64
entry point for engineering shortcuts. It contains no Valve files and
does not install Proton, register an app, or set a default tool.

For the official Linux path, see [Steam Linux Runtime 4 on Phoenix](STEAMRT4.md).
You can check Valve's native container without a Steam account or a game.

For Windows games, start with Steam's own Proton selection. To offer an
additional local tool on a persistent installation, see
[ARM64 UMU-Proton discovery](proton/LOCAL.md). This works independently
of the standalone Wine and DXVK options below.

## What the Frame release supplies

* `/usr/share/deckard/RUNSTEAM.sh` starts the **native ARM64** client.
  Its `FEX-Emu/fex-compat-tool run --` invocation asks Scout's `run.sh`
  for library search paths. If the tool is absent, the script supplies
  paths itself. Client startup alone says nothing about game translation.
* The stock `/usr/bin/FEXBash` shows a Linux launch chain. Under
  `/home/steamos/.steam` it runs `sdkarm64/steam-launch-wrapper --`,
  `binarm64/reaper SteamLaunch --`, `steam/steamapps/common/FEX-Emu/fex-compat-tool
  waitforexitandrun --`, then `steam/steamapps/common/SteamLinuxRuntime_4/run`
  in development mode for its shell. The bootstrap inspected here contains
  the first two programs. The latter two installations are absent.
  `/usr/share/guestos/fex-mesa` is not the FEX interpreter.
* Steam's compatibility manager uses platform declarations, per-app tool
  mappings, installed tools and tool dependencies. The ARM64 client contains
  diagnostics for appinfo mappings, mapping priorities, target filtering and
  adding an FEX dependency. The shipped user `steam.service` sets
  `STEAM_COMPAT_TOOL_MAPPINGS=546560 100 steamrt4-any` for one app.
  Leave this setting and the client's mapping database alone.
* For Windows, Steam Play selects a Windows-to-Linux tool such as Proton.
  The client expands `%verb%` in a version-2 tool manifest and passes
  per-app state via `STEAM_COMPAT_DATA_PATH`. See Valve's
  [registration template](https://github.com/ValveSoftware/Proton/blob/proton_10.0/compatibilitytool.vdf.template)
  and [runtime manifest](https://github.com/ValveSoftware/Proton/blob/proton_10.0/toolmanifest_runtime.vdf).
  The exact managed tool, its installed dependency chain and the entitlements
  available for a given title require that library's client/appinfo state.
  The recovery image cannot establish those choices.

## Opt in

For **persistent Phoenix media**, follow the
[state installation recipe](PERSISTENT.md). This installs both the desktop
layer and these launchers on the state volume. Skip the separate overlay
option below in that case.

Use a private ARM64 image with the [Wine desktop layer](../../vm/guest-wine-desktop/README.md)
and its matching native libraries. The overlay expects `/usr/bin/FEX`,
`/rootfs` and `/usr/bin/frico-wine` from that layer; it does not unpack
the layer or change `/usr/bin/FEXBash`. Keep writable `/tmp` and a private
home for `steamos` (1000:1000). Start inside the user's local Xwayland
session with the display and X authority inherited.

Pass `--overlay bringup/steam-play/overlay` to the
[full-root packer](../full/README.md) when building the image. The
ARM64 client lists `/usr/local/share/steam/compatibilitytools.d` among
its local tool search locations. Restart the client after adding a tool.
For an individual Windows entry, look under **Properties → Compatibility**
and explicitly select **Frico Wine (FEX, experimental)** if offered.
Leave Steam-managed games on their normal settings otherwise.
For a Linux x86-64 shortcut on the Frico runtime, the native executable
is `/usr/local/bin/frico-fex` and its first argument is the absolute path
of the Linux program. Do not wrap an already translated command.

The custom tool handles `run` and `waitforexitandrun`. The latter waits
for the existing prefix's Wine server before starting the program. A
user-owned, writable compatibility data directory must exist. The tool
uses its own `frico-wine` subdirectory and never selects the conventional
Proton `pfx` or an inherited `WINEPREFIX`. Removing the overlay leaves
that state in place. Do not use this with applications that require
Proton-specific services, Steam SDK integration or a complete Steam Linux
Runtime. The Linux entry is limited to the dependencies in the supplied
x86-64 filesystem.

For a Linux OpenVR application, the Valve x86-64 client also needs
`libGL.so.1`, `libEGL.so.1`, `libGLX.so.0`, `libGLdispatch.so.0` and
`libuuid.so.1` in the translated root. The minimal Wine desktop layer
omits them. Add the [optional persistent supplement](PERSISTENT.md#optional-linux-x86-64-openvr-dependencies)
when preparing fresh state. See the [private FEX OpenVR check](../../xr/driver/FEX_OPENVR.md)
for the separate application root and simulated server procedure.

## Account-free engineering check

Build both versions of the same probe in a private staging directory:

```sh
cc -Os -Wall -Werror -o "$STAGE/linux probe" bringup/steam-play/probe.c
x86_64-w64-mingw32-gcc -Os -Wall -Werror -o "$STAGE/windows probe.exe" bringup/steam-play/probe.c
install -m755 bringup/steam-play/check-launch "$STAGE/check-launch"
```

Use an x86-64 Linux build host and a compatible guest glibc. In a disposable
guest expose the three files together, with the original Frame client's
`~/.steam/sdkarm64` and `~/.steam/binarm64` links pointing to `linuxarm64`
and `steamrtarm64` respectively. Run `check-launch` as `steamos` inside
an isolated X session with the stock service's
`STEAM_LAUNCH_WRAPPER_AUDIO_NAMESPACE=0`. For a headless CLI check use
Xvfb with a local numeric display and a Cortex-A76 or equivalent FEX-capable
CPU. The check creates fresh state beneath the guest home. Require both
probe markers: the shipped wrapper pair can return zero even when the
child exits with a nonzero status. Discard the guest after the check.

This exercises the shipped ELF launch wrappers and the explicit CLI
contract. It does not perform client login, library selection, downloads,
entitlement checks, or gameplay. A successful CLI run cannot establish
that a signed-in client displayed or chose the local tool.
