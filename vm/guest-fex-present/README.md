# FEX Vulkan presentation

Run from the repository root with the matching `FRICO_RS_BIN` and an empty
private mode-0700 work directory outside the source and inputs:

```sh
PYTHONPATH=vm python3 -B -m frico_vm.guest_fex_present --inputs "$INPUTS" --work "$WORK"
```

Use the [Gamescope](../GUEST_GAMESCOPE.md) inputs and tools, the signed FEX
and x86 runtime inputs and pinned ash crate from `guest_fex_vulkan`, and
the three `PACKAGES` entries in `guest_fex_present.py`. Obtain these last
archives and their `.sig` files from
`https://geo.mirror.pkgbuild.com/extra/os/x86_64/` using the suffix
`-x86_64.pkg.tar.zst`. The runner checks sizes, SHA-256 and Arch signatures
before extracting only libxcb (X11), libXau and libXdmcp (MIT-open-group).
It builds the fixed guest programs offline with cached nightly Rust, the
ARM64 musl target and mold for the x86 link. It accepts no executable path.

The opt-in `fex-present` supervisor uses the stock isolated TCG guest with
four Cortex-A76 CPUs and 2304 MiB. Gamescope assigns the Xwayland display.
Direct execution must fail with ENOEXEC. The first FEX invocation maps an
XCB window but sees a missing ICD manifest in its own environment. Only
`VK_ERROR_INCOMPATIBLE_DRIVER` at instance creation yields status 42.
The same launcher then runs the same client with the native Lavapipe ICD.

The client clears 48 rectangles in acquired swapchain images from six fresh
bytes, one row per byte, low bit first. It signals readiness after three
successful FIFO presents with a viewable window. The supervisor checks the
client PID, ancestry, Xwayland display, both Vulkan thunks and native
renderer mappings around `gamescopectl screenshot`. It waits for client
exit before accepting the capture. The host checks the transfer digest,
320×240 PNG and at least 560 of 576 opaque interior pixels per tile, plus
reaping and poweroff. This exercises software XCB presentation only.
The standalone offscreen check and default xlogo session remain separate.
