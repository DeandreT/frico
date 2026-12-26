# Windows x64 Direct3D 11 and DXGI

Use `frico-wine-d3d11` in an unprivileged ARM64 Gamescope session with
the [Wine desktop](../guest-wine-desktop/README.md), a writable home,
BusyBox, Xwayland and a compatible Vulkan driver. This opt-in layer
supplies both native Windows DLLs from the same DXVK release. It can
coexist with the [D3D9 supplement](../guest-wine-d3d9/README.md).
Neither depends on the other.

## Compose the guest

Use the same offline `INPUTS` as the D3D9 recipe:
[dxvk-3.2.1.tar.gz](https://github.com/doitsujin/dxvk/releases/tag/v3.2.1)
and the matching [license](https://raw.githubusercontent.com/doitsujin/dxvk/v3.2.1/LICENSE)
named `dxvk-3.2.1.LICENSE`. The builder verifies the release, notice,
`x64/dxgi.dll` and `x64/d3d11.dll` against pinned SHA-256 digests.
Use the matching `FRICO_RS_BIN` and a private absolute mode-0700 work
directory outside the checkout. Keep inputs and exports private.

```sh
PYTHONPATH=vm python3 -B -m frico_vm.guest_wine_d3d11 \
  --layer-only --inputs "$INPUTS" --work "$WORK"
```

Append `wine-d3d11.cpio.gz` after `wine-desktop.cpio.gz` on a compatible
base, or use `guest_wine_d3d11.stage(inputs, scratch, archive)` during
assembly. The supplement includes the DLLs, license and launcher only.
In the guest, choose a new absolute path under a writable parent:

```sh
export FRICO_D3D11_PREFIX="$HOME/.frico-wine-d3d11"
/usr/bin/frico-wine-d3d11 /path/to/application.exe
/usr/bin/frico-wine-d3d11 --wait
```

The wrapper initializes this dedicated prefix on first use. It preserves
Wine's copies as `.wine` files, links both DXVK DLLs into `system32`,
selects native `dxgi,d3d11` and delegates to `frico-wine`. It ignores
inherited `WINEPREFIX` and refuses existing prefixes without the matching
links. An application shipping its own DLLs can affect library selection.

## Exercise the swapchain

Use the Wine desktop guest prerequisites plus `vkd3d-compiler` with HLSL
to DXBC support. Point `WINE` at the directory containing the matched
desktop export and `GAMESCOPE` at the stock native inputs and kernel.

```sh
PYTHONPATH=vm python3 -B -m frico_vm.guest_wine_d3d11 \
  --inputs "$INPUTS" --work "$WORK" --wine "$WINE" --gamescope "$GAMESCOPE"
```

The engineering client requests feature level 11.0 and a windowed flip
swapchain. It binds Shader Model 5 vertex and pixel shaders and changes
the palette after the first frame. The host checks the lit sphere,
overlapping rings and background against the fresh palette using the
Gamescope image. The client checks `GetDeviceRemovedReason` after each
presentation and after capture. The guest checks live DLLs, Vulkan
thunks, display ownership, submission failures and Wine server drainage.

The D3D11 supervisor uses the existing [Xwayland SHM buffer renewal
helper](../GUEST_FEX_VISIBLE.md#guest-local-shm-compatibility). With
the stock buffer lifetime, Gamescope captured the first frame's dark
silhouette after later presentations. Renewal lets the compositor
import the updated buffer. The helper never reads or writes pixels.
It stays in the engineering guest; the runtime supplement does not
change Xwayland or set `WLR_XWAYLAND`.

The bounded TCG fixture sets `DXVK_CONFIG='d3d11.reproducibleCommandStream = True'`
to allow slow Lavapipe submissions. This DXVK mode waits without its
internal submission timeout, so keep an external deadline. The launcher
leaves driver configuration to the caller. This check covers software
rendering only; it does not test Steam selection, retail games, physical
GPUs, D3D12 or 32-bit clients.
