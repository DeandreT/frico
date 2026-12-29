# Native Gamescope WSI diagnostic

This is a test client for an isolated, offline ARM64 virtual seat. It never
starts Steam or a game. Keep guest admission, seat provisioning, shutdown
and detached checks separate. A native result cannot qualify Wine, a
Steam-managed game, direct scanout or hardware performance.

## Public checks

From this directory, use public Vulkan and XCB development headers and
an empty, disposable output directory. Neither link needs a driver or
target SDK image. The executable resolves the guest's native libxcb and
Vulkan loader at runtime.

```sh
export ZIG_GLOBAL_CACHE_DIR="$out/global" ZIG_LOCAL_CACHE_DIR="$out/local" TMPDIR="$out"
clang -Wall -Wextra -Werror present.c -ldl -o "$out/host"
zig cc -target aarch64-linux-gnu.2.31 -idirafter /usr/include \
  -Wall -Wextra -Werror -O2 present.c -ldl -o "$out/present"
readelf -h -d "$out/present"
clang -Wall -Wextra -Werror -O2 test_present.c -ldl -o "$out/control"
"$out/control" 0
"$out/control" 1
for case in 2 3 4 5 6; do
  rc=0
  "$out/control" "$case" || rc=$?
  test "$rc" = 1 || exit 1
done
python3 -B -m unittest -v
ruff check --no-cache .
pyright *.py
```

The generated controls use synthetic diagnostics, RGB arrays and pipes.
The C controls use the client's actual enumeration and submission helpers
with fake Vulkan callbacks. They check exact count/fill, zero and excessive
counts, short or incomplete fills, unwritten slots and the matching binary
semaphore for each present. Cross-link `test_present.c` like `present.c`
to run those controls under `qemu-aarch64` with disposable public libc.
Its separate `loader` mode only opens the selected loader and identifies
the file providing `vkCreateInstance`. It opens no display or Vulkan instance.

## Native loader pins

Both approved ARM64 providers use SONAME `libvulkan.so.1` and the same
real filename `libvulkan.so.1.4.309`. `LOADER_PINS` records the SHA-256
of each **uncompressed ELF**:

* `frame`: [Deckard 0.3.x](https://holo-packages.steamos.cloud/archlinux-deckard-hotfixes/release/0.3.x/)
  `vulkan-icd-loader-1.4.309.0-4-aarch64.pkg.tar.zst`, archive SHA-256
  `fa166842cf0ae2ee61bdc6d65cb06f0dc786e5c82272ee0c8955f3d111553847`,
  member `usr/lib/libvulkan.so.1.4.309`.
* `steamrt4`: [Valve's ARM64 platform mtree](https://repo.steampowered.com/steamrt4/images/4.0.20261110.268882/com.valvesoftware.SteamRuntime.Platform-arm64-steamrt4-runtime.mtree.gz),
  compressed SHA-256 `3d7c1d8e3230e2bcdf4c3f2cccc8d8e2653128272a44468cb5d303d5fac1cadb`,
  member `files/lib/aarch64-linux-gnu/libvulkan.so.1.4.309` from
  Debian `libvulkan1:arm64` `1.4.309.0-1`.

The matching [pressure-vessel source](https://repo.steampowered.com/steamrt4/images/4.0.20261110.268882/sources/steam-runtime-tools_0.20261110.0.tar.xz)
collects the loader by SONAME. Follow the executable mapping inside the
renderer mount namespace, including resolved `/run/host` or runtime paths.
Require one candidate, matching device/inode for the mapping, symbol owner
and opened file, and the same approved bytes for all four observations.
`runtime.c` also generates numbered implicit manifests such as
`0-aarch64-linux-gnu.json` and can add `library_arch: "64"`. Match the
layer name and policy from the JSON and verify its rewritten library path.

## Seat contract

Use the [installed virtual seat](../../full/virtual-seat.md) with the
original Valve Gamescope, PerAppId, two 800×600 Xwaylands and the
unchanged software graphics setup. Admit the same stable seat as
[#1010](https://github.com/DeandreT/frico/issues/1010#issuecomment-8155284415).
Require a fresh disposable home, verified `sw` inputs and
[ARM64 SteamRT4](../STEAMRT4.md) `4.0.20261110.268882` under that home.
The external verifier must pin the client, fixture, runtime and Lavapipe
from the approved input inventory before launch. Never derive the expected
driver digest from the live sample.

Run `python3 -Bu seat.py "$approved_lvp_sha256"` as the existing UID 1000
user with the session bus, `XDG_RUNTIME_DIR=/run/user/1000`, `DISPLAY=:1`
and the virtual guest marker. Put the ARM64 `present` beside the scripts
under the shared home. Bound the whole invocation externally, including
cleanup of its process group. Discard the entire disposable state afterwards,
including per-launch ICD JSON and software dependency links.

The observer runs `pv-verify` once and starts two fresh runtime entries.
Both use a minimal environment and the same manager socket inode. Only
the second inherits the verified manager enable choice. The launcher
rejects a changed choice or disable setting. Neither arm requests focus,
injects layers, forces bypass or supplies Steam IDs. Each opens its own
XCB window and uses the same `FricoSwap` identity. XIDs can be reused
across processes. Separate pipes and disjoint presentation IDs delimit
the two launches.

## Reading the evidence

Valve's [package record](../../../xr/session/data/gamescope_openvr_evidence.json#L54-L66)
pins `gamescope 3.16.28-1`. `seat.py` checks its host manifest and library
against the package member digests. Inside the new mount namespace,
`VK_LOADER_DEBUG=layer,info` supplies discovery and insertion events.
Require a unique Gamescope implicit manifest with the original policy
and an absolute path to the same library bytes. Verify executable mappings
by device and inode while each frame is held. A different loader log
format, unrecognizable runtime rewrite or missing manifest cannot qualify
discovery. The observer never supplies a replacement search path.

`FRAME` reports launch tag, phase, XID, PID, verified manifest/library
availability, instance insertion, flip decision and loader provider. It requires the
selected CPU llvmpipe device, pinned ICD mapping, successful Vulkan
swapchain and present, completed fence and exact image readback. Each
submission signals its own binary semaphore for that present to wait on.
Keep both through device idle. The fence independently gates host readback.
For an inserted layer require ordered [surface, decision and creation
messages](https://github.com/ValveSoftware/gamescope/blob/ea3579ed612151eaa005d526a2533e8932854f58/layer/VkLayer_FROG_gamescope_wsi.cpp#L1060-L1348)
for that XID. Insertion does not identify the negotiated interface version.

`STOP` gives the tag, XID, insertion, surface, flip, layer creation,
client chain and fenced frame count. A fenced frame can still fail validation
before `FRAME`. The remaining fields are the failing check, a fixed reason
(`predicate` for a failed assertion), seven bits, provider and acknowledgment
count. The bits, in order, mean:

1. The client reported the device and inode of the symbol owner.
2. The loader reported at least one implicit manifest path.
3. Exactly one matching manifest passed the policy and library checks.
4. The ICD mapping matched.
5. Layer mappings agreed with insertion, including absence for a clean launch.
6. The open loader file matched the symbol owner.
7. The layer reported a refresh.

Bits 3–6 and the provider reset for each new fenced frame. `none` means
the provider has not passed its hash check for that frame. The outer
reader accepts only the bounded grammar for its tag, including while
waiting for `END`. A stop always fails the run.

`map-loader`, `map-driver` and `map-layer` check the executable mapping
before the separate `symbol-owner` check. Linux maps give hexadecimal
major and minor numbers and a decimal inode. Reconstruct `dev_t` before
comparing with `stat`. On a merged filesystem the mapped backing file
and the visible path may report different identities. Reject that case
even when the path has the expected bytes. A symlink to a pinned loader
alone cannot attest which object supplied `vkCreateInstance`.

`END` reports tag, route, timing support, matched timing count and refresh
notification. Only a successful child and wrapper can qualify the pair.

* `xcb`: no layer insertion or mapping observed.
* `fallback`: the layer created the XCB fallback with `flip: false`.
* `override-requested`: `flip: true` and the successful presents follow
  the pinned [override path](https://github.com/ValveSoftware/gamescope/blob/ea3579ed612151eaa005d526a2533e8932854f58/layer/VkLayer_FROG_gamescope_wsi.cpp#L1527-L1546).
* `override-confirmed`: additionally both optional `VK_GOOGLE_display_timing`
  records return the corresponding IDs and current monotonic presentation
  times. [Refresh](https://github.com/ValveSoftware/gamescope/blob/ea3579ed612151eaa005d526a2533e8932854f58/protocol/gamescope-swapchain.xml#L156-L193)
  alone never proves presentation. Missing timing leaves the weaker
  verdict; malformed, duplicate or stale timing fails the run.

Hold A and B separately until the seat has checked natural focus and
scored the window, named pixmap and first full type-3 composition from
a new private FIFO. Each frame is red with cyan at y [150,450) and
x [100,300) then [500,700). Require all 480,000 RGB pixels and exactly
120,000 changes. Report composition and three-surface results separately.
The [override protocol](https://github.com/ValveSoftware/gamescope/blob/ea3579ed612151eaa005d526a2533e8932854f58/protocol/gamescope-swapchain.xml#L49-L65)
can leave X pixels stale. Either stale X observation fails the three-surface
result and combined exit even on a confirmed override. An earlier
composition fails both pixel verdicts. Exit zero requires both strict
pairs, discovery in both arms and insertion only for inheritance. Fallback
can satisfy this diagnostic without proving bypass.
