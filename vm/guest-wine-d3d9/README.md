# Direct3D 9 on the Wine desktop

`frico-wine-d3d9` runs an x86-64 Windows D3D9 application through DXVK
and the [Wine desktop launcher](../guest-wine-desktop/README.md). It
leaves Steam application selection to the caller. The target needs the
ARM64 Vulkan loader and a DXVK-compatible driver with X11 presentation,
the matched FEX Vulkan thunks, Wine's X11 and Vulkan drivers, BusyBox at
`/usr/bin/busybox`, and the local Gamescope Xwayland display.

## Compose a private guest

Build `wine-desktop.cpio.gz` as described in the Wine desktop recipe.
Stage the unmodified [DXVK 3.2.1 release](https://github.com/doitsujin/dxvk/releases/tag/v3.2.1)
`dxvk-3.2.1.tar.gz` and its [license](https://raw.githubusercontent.com/doitsujin/dxvk/v3.2.1/LICENSE)
as `dxvk-3.2.1.LICENSE` in `INPUTS`. The offline adapter pins the
GitHub release asset digest, the x64 DLL and the notice by SHA-256.
Keep the archives private. Use a fresh, absolute, mode-0700 work
directory outside the checkout and the matching `FRICO_RS_BIN`.

```sh
PYTHONPATH=vm python3 -B -m frico_vm.guest_wine_d3d9 --layer-only \
  --inputs "$INPUTS" --work "$WORK"
```

Append `wine-d3d9.cpio.gz` after the Wine desktop layer on a compatible
ARM64 Gamescope base. The supplement contains DXVK's x64 `d3d9.dll`,
its zlib/libpng license and the launcher. It excludes the engineering
program, guest supervisor and challenge. For in-process image assembly,
`guest_wine_d3d9.stage(inputs, scratch, archive)` adds the same files.

Inside the guest, as the unprivileged session user:

```sh
export FRICO_D3D9_PREFIX="$HOME/.frico-wine-d3d9"
/usr/bin/frico-wine-d3d9 /path/to/application.exe
/usr/bin/frico-wine-d3d9 --wait
```

Use a new absolute prefix path on first launch. The wrapper initializes
that prefix, saves the Wine builtin if present, links DXVK into `system32`
and selects native `d3d9`. It ignores inherited `WINEPREFIX` and refuses
an existing prefix without the matching link. Keep the default Wine
`Z:` mapping. Applications that ship their own DLL can change DLL search
order. This layer does not install x86-32, DXGI or D3D11 components.

For a time-bounded TCG/Lavapipe session, set
`DXVK_CONFIG='d3d9.reproducibleCommandStream = True'` before launching,
as the engineering guest does. DXVK 3.2.1 normally treats a five-second
timeline wait as device loss. Its [reproducible command mode](https://github.com/doitsujin/dxvk/blob/v3.2.1/src/d3d9/d3d9_device.cpp)
allows longer submissions and waits for the driver to finish without
an internal timeout. Keep an external deadline. The launcher leaves
this choice to the caller.

## Check the swapchain

Use the Wine desktop build prerequisites and point `WINE` at the directory
containing the pinned desktop export. `GAMESCOPE` holds the signed native
inputs, BusyBox and kernel from the desktop recipe.

```sh
PYTHONPATH=vm python3 -B -m frico_vm.guest_wine_d3d9 \
  --inputs "$INPUTS" --work "$WORK" --wine "$WINE" --gamescope "$GAMESCOPE"
```

The fixed Win32 client draws a near triangle first, then a farther one
with depth testing enabled. Four `Present` calls exercise the windowed
swapchain. Gamescope independently captures the display. The host checks
the clear color, the far triangle, the interpolated foreground colors
and their overlap against a fresh challenge. The guest checks the client
and Xwayland identities and live DXVK, Wine Vulkan, FEX and Lavapipe
mappings around capture. This software-rendered check measures neither
hardware performance nor game compatibility.
