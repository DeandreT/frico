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

### Inspect the supplied Linux launch files offline

With Python 3.14 and its standard Zstandard support, point this optional
reader at the same trusted, quiescent, unpacked Frame base used for
[repair staging](../steam-repair/README.md). Use an absolute physical path.
The reader streams the pinned client archive without extracting or running
anything. It never opens a user home or a Steam library.

```sh
python3 -IB bringup/full/linux_launch.py --profile 0.5.11 --base-root "$FRAME_ROOT"
```

Omit `--profile` for 0.3.0. The official 0.5.11 image and its PICO
CV-excluded derivative use the same launch inputs. `RUNSTEAM.sh` and
`steam.tar.zst` changed since 0.3.0, so select their pins together.
The host `FEXBash` script and the graphics descriptor retain their pins.

Read the JSON fields. `bootstrap_aarch64_0755` maps the aliases that
`RUNSTEAM.sh` creates under `~/.steam` to regular little-endian ELF64
AArch64 files relative to the client root. Repair supplies
`linuxarm64/steam-launch-wrapper` and `steamrtarm64/reaper` from
`steam.tar.zst`. Matching basenames in x86 directories cannot satisfy
these checks. The base supplies `/usr/bin/FEXBash`, a launcher script.
`not_in_bootstrap` lists the three managed paths above relative to the
client root. Their absence from this archive is expected. The host script
checks the managed directories and invokes the separate FEX tool, runtime
and shell. Let Steam provision those dependencies after login. The Scout
fallback in `RUNSTEAM.sh` only supplies library search paths.

With both ARM64 directories present, `sdkarm64` points to `linuxarm64`
and `binarm64` to `steamrtarm64`. The 0.5.11 launcher can use the other
directory if one is missing. The reader checks both preferred targets in
the supplied archive. It cannot establish which aliases exist after a
client update.

`provider_layout` checks the pinned `graphics_provider_v0` descriptor
under `/usr/share/guestos/fex-mesa`. Its `./` root makes `/usr/lib`
(x86-64) and `/usr/lib32` (i386) relative to that tree. The reader checks
each fallback directory, its `dri` and `gconv` subdirectories, and the
corresponding Freedreno ICD path and ELF architecture. On 0.5.11 it also
pins `freedreno_icd.x86_64.json` and `freedreno_icd.x86.json` and their
respective `libvulkan_freedreno.so` files in `/usr/lib` and `/usr/lib32`.
This verifies the provider files without selecting an ICD or testing Vulkan.

Missing or redirected supplied paths, unexpected pins, incompatible modes
and wrong architectures fail the check. A denied source read reports
unknown access. Even on success, `installed_access` remains unknown:
archive permissions cannot establish installed aliases, mount flags,
ACLs or access as `steamos`. `managed_launch` stays unverified. Neither
the reader's exit status nor a wrapper's exit status proves child execution.

## Run an x86-64 probe with local FEX

Valve documents **experimental** non-transparent emulation in
`docs/steam-runtime-emulator.json.5.md` and `pressure-vessel/wrap.1.md`
in the [matching source release](https://repo.steampowered.com/steamrt4/images/4.0.20261110.268882/sources/steam-runtime-tools_0.20261110.0.tar.xz).
The `emulator_v0` interface accepts an ELF interpreter directly. The
optional `main_argv` defaults to the container command and `server_argv`
can be omitted when managing the server separately. This lets us check
the public x86 runtime without a managed FEX depot or `binfmt_misc`.

Use a separate offline disposable guest as above, with no running FEX
instance. Stage only the [pinned FEX and FEXServer](../../vm/GUEST_FEX.md)
ARMv8.2 binaries in its temporary `/usr/bin`. Keep Frame's `FEXBash`
unchanged. The x86 root for setup is Frame's `/usr/share/guestos/fex-mesa`;
it contains the loaders, libc, Bash and graphics provider manifest.
The minimal glibc-only translation fixture lacks this layout.

Stage `SteamLinuxRuntime_4.tar.xz` from the same release in an empty
private directory under the disposable home. Run this in a fresh Bash
process as `steamos`. Keep the descriptor in its own directory because
pressure-vessel shares the descriptor's parent with the container.

```bash
set -eu
test "$(id -u)" = 1000
echo '44ac1a893aab6d8b602e08f36e857c1aaae268a7842731683b09db83dc627f24  SteamLinuxRuntime_4.tar.xz' | sha256sum -c -
tar -xJf SteamLinuxRuntime_4.tar.xz
mkdir -m 700 local-fex
export STEAM_COMPAT_EMULATOR="$PWD/local-fex/emulator.json"
cat >"$STEAM_COMPAT_EMULATOR" <<'JSON'
{"emulator_v0":{
 "argv":"/usr/bin/FEX",
 "environment":{"FEX_ROOTFS":"/usr/share/guestos/fex-mesa"},
 "container_environment":{"FEX_ROOTFS":""},
 "emulated_architectures":["x86_64-linux-gnu","i386-linux-gnu"],
 "required_architectures":["aarch64-linux-gnu"],
 "required_libraries":["libc.so.6","libstdc++.so.6","libm.so.6","libgcc_s.so.1"]
}}
JSON
cd SteamLinuxRuntime_4
pressure-vessel-arm64/bin/pv-verify
file steamrt4_platform_*/files/bin/bash
expected=$(sha256sum steamrt4_platform_*/files/bin/bash)
root=/usr/share/guestos/fex-mesa
export STEAM_COMPAT_MACHINE_ARCHITECTURE=aarch64-linux-gnu
export STEAM_COMPAT_GRAPHICS_PROVIDER="$root/graphics_provider.json"
FEX_ROOTFS="$root" FEXServer --foreground --persistent 420 &
server=$!
trap 'kill "$server" 2>/dev/null || :; wait "$server" || :' EXIT
FEX_ROOTFS="$root" FEX /usr/bin/bash -c 'echo PROVIDER="$HOSTTYPE"'
kill -0 "$server"
status=0
timeout 350 ./_v2-entry-point --verb=waitforexitandrun -- /usr/bin/bash -ec '
  . /usr/lib/os-release
  printf "PROBE %s uid=%s %s %s\n" "$HOSTTYPE" "$EUID" "$VARIANT_ID" "$BUILD_ID"
  test "$HOSTTYPE:$EUID:$ID:$VERSION_ID" = x86_64:1000:steamrt:4
  test "$VARIANT_ID" = com.valvesoftware.steamruntime.platform-amd64_i386-steamrt4
  actual=$(sha256sum /usr/bin/bash)
  test "${actual%% *}" = "$2"
  ns=$(readlink /proc/self/ns/mnt)
  test -n "$ns" && test "$ns" != "$1" || exit 39
  test -r /run/host/usr/lib/os-release
  echo PROBE_PASS
  exit 37
' probe "$(readlink /proc/self/ns/mnt)" "${expected%% *}" || status=$?
echo RUNTIME_EXIT=$status
test "$status" = 37
```

`PROVIDER=x86_64` checks the outer root only. Require `PROBE_PASS` and
`RUNTIME_EXIT=37` from the version 2 launch. The explicit server lifetime
keeps the guest socket available across container setup. If helpers fail
with `Couldn't connect to FEXServer socket` and exit 255, check that the
same user's server is still running. Set its root before starting it;
inside the container, the empty `FEX_ROOTFS` lets FEX use the runtime.

Pressure-vessel can warn about mixing provider and runtime glibc across
architectures. This shell probe does not qualify those libraries for
graphics, 32-bit execution, or any specific game. Discard the private
guest after the check. Leave the normal Steam session and tool mappings
unchanged.

For a separate guest-only draw and readback check, see
[offscreen Vulkan in the x86 container](STEAMRT4_VULKAN.md).
