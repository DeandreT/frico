# Offscreen Vulkan in the x86 Steam Runtime 4 container

Use the [local FEX procedure](STEAMRT4.md#run-an-x86-64-probe-with-local-fex)
in an isolated, networkless Phoenix guest. This check exercises a Linux
x86-64 application, the Vulkan loader and an x86-64 Mesa driver under
translation. The [separate thunk test](../../vm/GUEST_FEX_VULKAN.md) uses
an ARM64 Vulkan stack. Keep the two fixtures separate.

## What Frame exports

The Frame `fex-mesa/graphics_provider.json` describes x86-64 and i386.
Pressure-vessel exposes this tree at `/run/gfx/main` and writes the
`freedreno_icd.x86.json` and `freedreno_icd.x86_64.json` manifests under
`/usr/lib/pressure-vessel/overrides/share/vulkan/icd.d`. Both
`VK_DRIVER_FILES` and `VK_ICD_FILENAMES` list these manifests. The 32-bit
entry points into `usr/lib32`; the 64-bit entry selects
`/run/gfx/main/usr/lib/libvulkan_freedreno.so`.

Check `LD_DEBUG=libs` for `calling init:` lines. The x86-64 application
loads `libvulkan.so.1` through
`/usr/lib/pressure-vessel/overrides/lib/x86_64-linux-gnu/`. On this
release `readlink -f` resolves the override to Frame's
`/run/gfx/main/usr/lib/libvulkan.so.1.4.321`. The ARM64 libc override
resolves to `/run/host/usr/lib/libc.so.6`, while x86-64 uses the runtime's
`/usr/lib/x86_64-linux-gnu/libc.so.6`. No Vulkan thunks are staged.
With no `/dev/dri` or `/dev/kgsl*` in QEMU, the
Freedreno library can load successfully while physical-device enumeration
returns `VK_ERROR_INITIALIZATION_FAILED` (−3). A missing ICD manifest
instead fails at `vkCreateInstance` with `VK_ERROR_INCOMPATIBLE_DRIVER`.
Check the stage of failure before attributing a problem to missing libraries.

## Private guest inputs

Keep the recovery lower read-only. Use a fresh home, no display or GPU
passthrough, and the ordinary `steamos` environment from the shell check.
Stage these inputs in the disposable home only:

* `probe`: build the existing [Rust probe and shaders](../../vm/guest-fex-vulkan/)
  as in [the VM builder](../../vm/frico_vm/guest_fex_vulkan.py), with
  `ash` 0.38.0+1.3.281, `glslc`, nightly Rust and `mold`. For this variant,
  link `probe.a` with x86-64 `crt1.o`, the ordinary Vulkan loader,
  `libgcc_s.so.1`, `libc.so.6` and `libm.so.6`. Omit the thunk fixture's
  `/lib64` rpath. Check `readelf -d` for `NEEDED libvulkan.so.1` and
  `file` for x86-64 with `/lib64/ld-linux-x86-64.so.2`. Never run the
  guest binary on the build host.
* `challenge`: two distinct four-byte RGBA colors followed by byte `01`
  (the probe's acknowledgement). Generate them outside the VM and keep
  the original eight color bytes for independent comparison.
* `sw/`: extract the amd64 [Debian 13 Mesa package](https://packages.debian.org/trixie/mesa-vulkan-drivers)
  `25.0.7-2+deb13u1` after checking the distribution package hashes.
  Copy `libvulkan_lvp.so` and its unmodified `lvp_icd*.json` as `lvp.json`.
  In that directory also place `libLLVM.so.19.1`, `libz3.so.4`,
  `libedit.so.2`, `libbsd.so.0` and `libmd.so.0` from trixie's `libllvm19`,
  `libz3-4`, `libedit2`, `libbsd0` and `libmd0`, dereferencing symlinks.
  Keep the runtime loader and libc. Do not install packages or copy the
  test driver into the Frame provider.

## Run inside pressure-vessel

Use the same `emulator_v0`, FEXServer and graphics provider as the shell
check. In a separate invocation, while the guest server is alive, pass
`/usr/bin/bash "$HOME/inside" "$(readlink /proc/self/ns/mnt)"` after
`./_v2-entry-point --verb=waitforexitandrun --`. Allow for the cost of
software rendering under two translators. Bound the launch with `timeout`
and keep the server lifetime longer than that limit. Use this as `inside`:

```bash
set -eu
cd "$HOME"
. /usr/lib/os-release
test "$VARIANT_ID:$HOSTTYPE:$EUID" = com.valvesoftware.steamruntime.platform-amd64_i386-steamrt4:x86_64:1000
ns=$(readlink /proc/self/ns/mnt)
test -n "$ns" && test "$ns" != "$1"
run() {
    result=0
    LD_DEBUG=libs VK_LOADER_DEBUG=all ./probe <challenge >"$1.raw" 2>"$1.debug" || result=$?
    echo "$1: $result"
}
run stock
test "$result" = 43
grep -Fq 'calling init: /run/gfx/main/usr/lib/libvulkan_freedreno.so' stock.debug
grep -Fq 'Vulkan error -3' stock.debug
test ! -s stock.raw

export VK_DRIVER_FILES="$HOME/sw/missing.json" VK_ICD_FILENAMES="$HOME/sw/missing.json"
run missing
test "$result" = 42
test ! -s missing.raw

export VK_DRIVER_FILES="$HOME/sw/lvp.json" VK_ICD_FILENAMES="$HOME/sw/lvp.json"
export LD_LIBRARY_PATH="$HOME/sw:$LD_LIBRARY_PATH" LP_NUM_THREADS=1
run soft
test "$result" = 0
grep -Fq "calling init: $HOME/sw/libvulkan_lvp.so" soft.debug
grep -Fq 'llvmpipe' soft.debug
```

The probe requires one CPU device named `llvmpipe`. It clears a 16×8
`R8G8B8A8_UINT` image with the first color, draws a scissored triangle
with the second, copies the image to coherent memory and waits for a
fence. Return the bytes of `soft.raw` over the private serial console
with `od -An -v -tx1` between distinct marker lines. Decode just the hex
payload on the host with `bytes.fromhex`. For eight original bytes `c`,
require the full output to equal `(c[4:] * 8 + c[:4] * 8) * 8`.
Require successful guest shutdown and a zero QEMU exit too.

The mixed-provider glibc warning can coexist with a successful draw and
exact readback. That result covers this software path only. It gives no
assurance about physical Adreno, WSI, Steam-managed selection, games or
VR. Discard the disposable state and traces after the check.
