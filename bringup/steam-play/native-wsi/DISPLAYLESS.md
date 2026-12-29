# Displayless ARM64 loader diagnostic

This probe checks the clean runtime entry before a graphical test. It opens
`libvulkan.so.1`, resolves `vkCreateInstance` and enumerates instance layers.
It never calls `vkCreateInstance`, requests a layer or opens a display.

## Public controls

Build in a disposable directory. Set `src` to this directory in the checkout.
Use the [original loader packages](README.md#native-loader-pins), the
[Gamescope package and digest](../../../xr/session/data/gamescope_openvr_evidence.json)
for `3.16.28-1` and the [published ARM64 archive](../STEAMRT4.md) for
`4.0.20261110.268882`. Verify archive digests before extraction. Extract
the two Frame packages under `frame/` and the runtime under its own
`SteamLinuxRuntime_4-arm64/` directory. Only the loader, SONAME link,
original Gamescope implicit JSON and corresponding layer library are
needed from Frame. Do not run package scripts.

```sh
zig cc -target aarch64-linux-gnu.2.31 -idirafter /usr/include \
    -Wall -Wextra -Werror -O2 "$src/discover.c" -ldl -o discover
python3 -B "$src/public_loader.py"
python3 -B -m unittest discover -s "$src" -p test_displayless.py
```

The public control explicitly selects each library directory and points
`XDG_DATA_DIRS` at the public Frame share directory under QEMU user mode.
It recreates the platform mtree SONAME link in a separate temporary
directory. It checks the symbol owner's stat identity and parses the real
loader's discovery messages. The guest uses neither this path selection
nor QEMU user mode. Generated tests supply synthetic mapping rows, files
and events to exercise the private pipe, rejection codes and outer relay.
Neither control qualifies the installed mount layout.

## Optional loaded-code observation

In the same disposable public directory, build a separate `discover`
variant for the pinned SteamRT4 glibc (the program-header query needs
glibc 2.34 or later). Keep the ordinary build above. The generator checks
both complete [public references](../../install/tests/frame_loader_origin/FUNCTIONAL.md)
before compiling them as comparison data. Keep the header and binary local.

```sh
origin="$src/../../install/tests/frame_loader_origin"
python3 -B "$origin/loader_refs.py" > loader_refs.h
zig cc -target aarch64-linux-gnu.2.36 -idirafter /usr/include \
    -Wall -Wextra -Werror -O2 -DOBSERVE_LOADER -I. \
    "$src/discover.c" -ldl -o discover-observe
python3 -B "$src/public_loader.py" --observe
```

For a separately authorized installed observation, pin and place this
variant as `discover` in the same slot. Require a fresh home with no
`loader.observation`. Keep the original entry, environment, verifier,
placement checks, observer and timeouts. After enumeration and **before**
`HELD`, the child exclusively creates that file in its shared home. Read
it during detached checks even on STOP. Require one complete line, e.g.:

```text
LOADER alias=host owner=1 file=frame rx=frame
```

`alias` reports where the absolute `libvulkan.so.1` link-map name resolves:
`host` for `/run/host/usr/lib/libvulkan.so.1.4.309`, `runtime` for
`/usr/lib/aarch64-linux-gnu/libvulkan.so.1.4.309`, `other` for another
target (including the public test directories), or `unknown` on failure.
`owner=1` requires both exact named symbols on the opened handle.
`file` compares the entire reopened name, and `rx` independently compares
the loaded headers and complete readable executable segment containing
both symbols. Each reports `frame`, `steamrt4` or `unknown`.

Require the matching alias, owner and both content labels for installed
logical agreement. Missing, malformed or conflicting observations cannot
qualify it. Keep the original mapping and Frame checks, manifest, listing,
acknowledgment, close, exit and reboot results separate. A record can
survive a refusal before acknowledgment. It establishes no physical
backing, game launch or presentation. [#1178](https://github.com/DeandreT/frico/issues/1178)
remains a failed `map=01` observation with unknown mapped code.

## Installed guest

Use the ordinary installed Phoenix init and storage implementation from
`3839d0427a834e52b5141ae4ed3fa392bc8cbf1f`, the same kernel, early
modules, board and private lower layer as the installed seat. Keep the
original measured read-only Btrfs system on a loop over fresh 16 GiB
ext4 state. The root overlay has `/private:/board/overlay:/system` lowers,
`/ram/upper` and `/ram/work` on ext4, `index=off,metacopy=off`. Bind
`/ram/home` via `/run/frico-home` to `/home`. A streamed system with a
tmpfs upper and home cannot answer this question.

Boot only a dedicated system target with `home.mount`,
`steamos-create-homedir.service` and `user-runtime-dir@1000.service`.
Keep display manager, user session, Steam and Gamescope stopped. Require
the installed root measurement, matching partition UUID, empty new home,
original Frame loader and layer pins, and independent offline readback of
the runtime, software stack, scripts and executable. Place `discover`,
`displayless.py`, `seat.py`, `evidence.py`, `pixels.py`, `sw/` and the
runtime in `/home/steamos` without replacement. Create the private marker
`/run/frico-displayless` only after verifying placement. Run as the real
steamos user with cleared supplementary groups and a clean environment:

```sh
python3 -Bu /home/steamos/displayless.py
```

Bound the whole unit and its cgroup independently of the verifier and
entry timeouts. Keep the guest offline. Check passive process drain,
ordinary reboot, detached filesystem, embedded Frame digest and original
inputs even on refusal. Never pass the private child stream to the console.

The wrapper uses the original `_v2-entry-point` and leaves pressure-vessel's
generated layer search paths alone. Require a new mount namespace, the
same overlay-backed Frame loader and shared ext4 home, the approved
runtime build, and the remapped numbered implicit manifest with the pinned
policy and library. The child holds the loader until inspection. Its
symbol address must lie in exactly one executable loader range. Compare
every executable loader mapping's reconstructed device and inode against
the open file, the symbol owner's identity and pinned Frame bytes.

`STOP` uses the [fixed phases and reasons](README.md#reading-the-evidence).
The map bits compare device then inode. `owner` compares symbol-owner
stat with the opened path. `address` independently reports whether exactly
one executable loader range contains the symbol, even on device or inode
disagreement. `bytes` classifies that file only. A mismatch
never qualifies mapped bytes. `policy` records the shared inventory
check; `listed` is the separate enumeration result. A dash means
unobserved. A valid discovery result requires exactly one enumerated
match and clean child and wrapper exits. No socket is remapped and no
graphics driver is exercised. This cannot establish layer insertion,
surface creation, presentation, or the cause of an earlier refusal.

`loader-open`, `lookup` (including symbol ownership lookup and stat),
`enum-count` and `enum-fill` require a matching private child marker,
exit status and owner-event order. EOF or inconsistent evidence yields
`early-unproven`. The outer observer distinguishes `layout`, `verifier-pin`,
`verifier` and `entry`. Missing or contradictory wrapper evidence yields
`STOP entry unproven`. No raw address, path or exception crosses that boundary.
