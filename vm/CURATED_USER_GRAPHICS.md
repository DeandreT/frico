# Curated headless user graphics

This opt-in diagnostic extends the curated ARM64 Btrfs boot with one fixed
Gamescope/Xwayland proof. It uses the locked `frico-user` account and stock
PAM-backed systemd user manager from `boot-user-services`. It does not start
a login, claim a seat, or connect to a display, bus or device on the host.

Run with the same base and five user-service archive inputs as
`boot-user-services`, the pinned Phoenix kernel, and the 95 archives from
[`gamescope_software_smoke.json`](manifests/gamescope_software_smoke.json). See
[Preparing curated boot inputs](CURATED_INPUTS.md) for staging the base,
target, kernel, user-service, and separate Gamescope smoke archive sets:

```bash
PYTHONPATH=vm python3 -m frico_vm.curated_boot_user_graphics \
  --packages "$FOSS_PACKAGES" \
  --user-service-packages "$USER_SERVICE_PACKAGES" \
  --gamescope-packages "$GAMESCOPE_PACKAGES" \
  --kernel-gzip "$PHOENIX_KERNEL" \
  --work-dir "$PRIVATE_WORK_DIR"
```

In addition to the [curated boot prerequisites](README.md#prerequisites) and
paired offline Rust tools (`frico-rs`, `system-volume`), this mode requires:

- Python with **Pillow** (`PIL.Image`) for host PNG decoding (the CLI
  preflights `PIL.Image` before staging or compilation and returns
  `missing_pillow` if unavailable).
- `/usr/bin/zstd` for collecting the user-service and `.pkg.tar.zst` graphics
  archives.
- `mold` on `/usr/bin` for linking the offline host `user-gamescope-frames`
  verifier binary.
- A private mode-`0700` work directory (`--work-dir`).

The package pins select the stock ARM64 executables, data and libraries; no
package script runs. The graphics subtree is verified and mounted read-only
from RAM. Its glibc, Vulkan loader, Mesa ICD and helper binaries do not replace
the libraries in the composed guest. Graphics-only device, socket and XKB
setup is applied by the existing bootstrap. The original user-service probe
still runs, and the graphics witness starts only once those checks pass.

This mode uses a fixed **2304 MiB** QEMU guest RAM budget, 1536 MiB above the
other composed boot modes. The software closure contributes about 324 MiB of
uncompressed file data; it is unpacked into RAM before booting systemd. The
sealed 1 GiB read-only Btrfs disk and kernel arguments are the same.

The fixed client paints a 320×240 X11 window and waits for Gamescope focus.
One guest-local XTEST keystroke, including press and release, causes the
client to repaint the center rectangle. Two `gamescopectl` captures cross
the bounded console channel. The host validates the image format, nonce,
payload manifest and digests; Rust checks both opaque frames for the expected
repaint and unchanged background. The user unit is stopped before the stock
boot witness powers down. The sealed disk is read back unchanged.

This demonstrates software-rendered compositor output and synthetic X11
input delivery in TCG. It does not exercise a physical GPU, display, headset,
keyboard, seat, or interactive desktop login.
