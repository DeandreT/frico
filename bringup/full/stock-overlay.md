# Stock Frame overlay observation

This fixture uses only synthetic windows in the [offline software guest](../../vm/GUEST_GAMESCOPE.md).
The stock Frame package replaces Overpressure for this check. The host
script pins the archive, compositor, CLI and reaper, plus three support
package replacements. It leaves the normal VM manifest untouched.

## Runtime boundary

This tests the stock Frame Gamescope executable in a generated ARM64
initramfs with Xwayland and Lavapipe. It cannot establish behavior on
an installed Frame system. The following links identify the Arch Linux
ARM archives; `REPLACEMENTS` pins each archive's SHA-256 independently
of the older smoke versions:

- `systemd-libs` 262.3-1 → [263-1](https://ca.us.mirror.archlinuxarm.org/aarch64/core/systemd-libs-263-1-aarch64.pkg.tar.xz)
  (`libsystemd.so.0` and `libudev.so.1`).
- `seatd` 0.9.3-1 → [0.9.3-2](https://ca.us.mirror.archlinuxarm.org/aarch64/extra/seatd-0.9.3-2-aarch64.pkg.tar.xz)
  (`libseat.so.1` only).
- `libjpeg-turbo` 3.2.1-1 → [3.2.2-1](https://ca.us.mirror.archlinuxarm.org/aarch64/extra/libjpeg-turbo-3.2.2-1-aarch64.pkg.tar.xz)
  (`libjpeg.so.8`).

Check the matching `desc` record in the source directory's `core.db`
or `extra.db`: filename, version, compressed size and SHA-256. Verify
the decoded `PGPSIG` over the archive with `gpgv` and require the
smoke manifest's Arch Linux ARM fingerprint
`68B3537F39A313B3E574D06777193F152BDBE6A6`. Check `.PKGINFO` for the
package name, version and `aarch64` architecture.

Gamescope links libseat and libudev directly; Lavapipe links libudev.
These can affect seat setup or device discovery. The guest uses no
physical seat, DRM output, system service or JPEG input. The synthetic
X drawables, software composition and PNG path do not require JPEG
decoding. Keep renderer selection and startup checks separate from
pixel checks. Matching SONAMEs alone cannot prove equivalent behavior.

Use a new private work directory with `pinned/` containing the software
guest archives, Phoenix kernel and BusyBox. Substitute the filenames in
`stock_overlay_host.py` from the [Frame record](../../xr/session/data/gamescope_openvr_evidence.json)
and Arch Linux ARM core (`systemd-libs`) and extra (`seatd`, `libjpeg-turbo`).
Place the pinned Arch Linux ARM core Python archive directly in the work
directory. Use trusted, immutable inputs throughout assembly.

Build `init` with `frico_vm._guest_gamescope_init.build_guest_gamescope_init`
and the paired `FRICO_RS_BIN`. Put the [typed client](seat-capture.md)
in the same directory as `seat-capture`. From the repository root with an
ARM64 compiler and matching X11, Xrender and Xcomposite development files:

```bash
"$CC" -Wall -Werror bringup/full/stock_overlay.c -o "$WORK/stock-overlay" \
    -lXcomposite -lXrender -lX11
PYTHONPATH=vm:system/src python -B bringup/full/stock_overlay_host.py "$WORK"
```

Only run the host entry point. The unprivileged guest checks both named
pixmaps before and after each request on `:0`. The opaque rectangle
covers blue; transparent pixels expose blue and yellow. Compare the
selected base XID and X input focus separately. Neither establishes
input delivery. Each request uses the unchanged helper, a different
private path and a matching completion. Decode both PNGs independently
and reject stale or reversed frames. Report compositor exit, PID 1
result, poweroff and QEMU exit separately from the pixels. Headless
output provides no scanout evidence.
