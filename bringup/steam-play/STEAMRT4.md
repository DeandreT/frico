# Steam Linux Runtime 4 on Phoenix

Valve publishes two [standalone runtime archives](https://repo.steampowered.com/steamrt4/images/).
Use the ARM64 archive to check container startup. For an x86 Linux game,
Steam needs a translator and an x86 userspace even on a working ARM64 host.

## Check the native container

Use a private offline [full Frame guest](../full/README.md) with the pinned
Phoenix kernel, a disposable writable home and the stock `steamos` user.
Keep the recovery lower read-only. No Steam process, display, account,
game, Wine overlay or device passthrough is needed. Pressure-vessel exposes
host files to the program it runs. Use only trusted inputs.

On a connected staging machine, in an empty directory, fetch Valve's
[versioned release](https://repo.steampowered.com/steamrt4/images/4.0.20261110.268882/)
and check the archive against its published SHA-256:

```sh
set -eu
archive=SteamLinuxRuntime_4-arm64.tar.xz
curl -fSLO "https://repo.steampowered.com/steamrt4/images/4.0.20261110.268882/$archive"
echo "f917d8660eec07f2ce436df68f34cfb054bb4fd90bffd19f675d1e4a0412fe34  $archive" | sha256sum -c -
```

Stage that archive in the guest, outside the Steam library. As `steamos`
in a fresh private directory under `$HOME`, with the archive in that
directory, run:

```sh
set -eu
test "$(id -u)" = 1000
test -w "$XDG_RUNTIME_DIR"
bwrap --ro-bind / / --unshare-user --unshare-pid --proc /proc --dev /dev /usr/bin/id
tar -xJf SteamLinuxRuntime_4-arm64.tar.xz
cd SteamLinuxRuntime_4-arm64
pressure-vessel/bin/pv-verify
./_v2-entry-point --verb=waitforexitandrun -- /usr/bin/sh -ec '
  . /usr/lib/os-release
  test "$ID:$VERSION_ID:$(id -u)" = steamrt:4:1000
  test "$VARIANT_ID" = com.valvesoftware.steamruntime.platform-arm64-steamrt4
  test "$(readlink /proc/self/ns/mnt)" != "$1"
  test -r /run/host/usr/lib/os-release
  printf "%s %s uid=%s\n" "$VARIANT_ID" "$BUILD_ID" "$(id -u)"
' probe "$(readlink /proc/self/ns/mnt)"
```

`pv-verify` checks the runtime and depot manifests. The last command uses
the verb from Valve's version 2 tool interface. Expect the ARM64 platform
name, build `4.0.20261110.268882` and `uid=1000` in a different mount
namespace. `./run -- /usr/bin/sh` is the standalone shell entry point.
The bundled `steam-runtime-check-requirements` can exit 71 asking for
x86-64, CMPXCHG16B and SSE3 on native ARM64. That result alone cannot
diagnose a namespace failure.

### If startup fails

* Check `id`, `/proc/sys/user/max_user_namespaces` and the `bwrap` result.
  The pinned kernel enables user, PID, IPC, UTS and network namespaces,
  seccomp filters, tmpfs and shared memory. The Frame root ships non-setuid
  bubblewrap. A working unprivileged user namespace and permission to create
  mounts inside it matter more than the kernel config alone. Keep security
  policy intact and inspect denials if the test fails.
* Full boot moves `/dev`, `/proc`, `/sys` and `/run` into the new root.
  Check `/dev/pts`, `/dev/shm`, writable `/tmp` and a private
  `XDG_RUNTIME_DIR` (`/run/user/1000`). Use the normal user environment
  with `HOME=/home/steamos` and `/usr/bin` on `PATH`.
* Use an executable filesystem with space for extraction and the runtime's
  writable `var` tree. The persistent `/home` bind supports `nosuid,nodev`;
  `noexec` would prevent launching the tools. Do not use root to work
  around a failed check.

## Which tools Steam needs

The archives' SteamPipe manifests identify different apps and depots:

* `SteamLinuxRuntime_4-arm64.tar.xz`: app `4185400`, depot `4185401`,
  `aarch64-linux-gnu` platform.
* `SteamLinuxRuntime_4.tar.xz`: [Steam Linux Runtime 4.0](https://github.com/ValveSoftware/steam-runtime)
  app `4183110`, depot `4183111`, `x86_64-linux-gnu` and `i386-linux-gnu`
  platform. It includes both x86 and ARM64 pressure-vessel executables.

The x86 archive's `_v2-entry-point` can select `pressure-vessel-arm64`
when `STEAM_COMPAT_MACHINE_ARCHITECTURE` is `aarch64-linux-gnu` and
`STEAM_COMPAT_EMULATOR` and `STEAM_COMPAT_GRAPHICS_PROVIDER` point to
existing descriptors. The native helper can start the container machinery;
it cannot translate x86 code. Frame supplies an x86/i386 graphics descriptor
at `/usr/share/guestos/fex-mesa/graphics_provider.json`.

To distinguish integrity from execution, the x86 archive has its own
`pressure-vessel-arm64/bin/pv-verify`. It can verify both manifests on
Phoenix. Without emulator configuration, running the x86 archive's
`./_v2-entry-point --verb=waitforexitandrun -- /usr/bin/true` directly
selects the x86-64 `pressure-vessel/bin/pressure-vessel-wrap` and stops
with `Exec format error` (126) before `true` runs. Installing the native
runtime alongside it does not select a translator.

The [FEX emulator descriptor](https://github.com/FEX-Emu/FEX/blob/main/Source/Steam/emulator.json)
names the portable interpreter, server manager and supported architectures.
The [compatibility tool](https://github.com/FEX-Emu/FEX/blob/main/Source/Steam/CompatTool.cpp)
prepares configuration and executes its own `usr/bin/FEX`.
Let Steam supply the matching tools, translation root, environment and
per-title selection. Do not rename a standalone archive into `steamapps`,
create app manifests or substitute a local interpreter for a managed tool.

The [Frame launch scripts](README.md#what-the-frame-release-supplies)
distinguish client startup from game startup. After a client update,
`~/.steam/sdkarm64/steam-launch-wrapper` and `~/.steam/binarm64/reaper`
can be present along with the client's own `steamrt3c` under
`steamrtarm64/pv-runtime` before either game tool is installed.
For the stock `FEXBash` path, check these executables relative to
`~/.steam/steam/steamapps/common/`:

* `FEX-Emu/fex-compat-tool` and `FEX-Emu/usr/bin/FEXBash`
* `SteamLinuxRuntime_4/run`

`FEXBash` sets `STEAM_COMPAT_DATA_PATH` under `$XDG_RUNTIME_DIR/fex-tmp/`.
It can print a missing directory and exit **zero** before launching anything.
`RUNSTEAM.sh` can also supply fallback Scout search paths without FEX.
Only a Steam-provisioned launch can establish the actual tool choice for
a particular library. The shell check covers neither translation nor
game graphics, controller support or a signed-in launch.
