# Offline Gamescope software frame

This optional check boots the pinned Phoenix `7.2-15` ARM64 kernel in QEMU and runs stock Gamescope `3.16.28-1` on Mesa Lavapipe `26.3.3`. Xwayland displays a red X.Org `xlogo` on a blue background. The stock `gamescopectl screenshot` must produce a 320×240 PNG with the expected color regions. This checks CPU composition and screenshot readback. It does not qualify physical display, DRM scanout, Turnip, performance, XR, or pose tracking.

## Local inputs

Use a Linux host with `qemu-system-aarch64`, Bubblewrap with namespace support, `zstd`, Python 3.10+, and Pillow. Use an existing, caller-owned `0700` work directory outside the checkout and disjoint from the inputs directory, with at least 1.3 GiB of free space.

Use the paired host `frico-rs` from this checkout, installed in the Python
environment or selected by its trusted absolute path in `FRICO_RS_BIN`. It
verifies the input stream before Gamescope or visible XR uses the staged copy.

The host QEMU binary, ELF loader and libraries must be available through the read-only `/usr` bind. The sandbox supports merged-`/usr` hosts with the 64-bit loader in `/usr/lib64` or `/usr/lib`. It does not mount separate host `/lib` or `/lib64` trees.

Stage these exact basenames as regular local files in one input directory; do not use symlinks:

- `phoenix-7.2-15-Image.gz` and `busybox-1.36.1-2.2-aarch64.pkg.tar.zst`, pinned in [`holo_core_aarch64_preview.json`](manifests/holo_core_aarch64_preview.json). The kernel release asset is named `Image.gz` upstream.
- The 95 package archives under `packages` in [`gamescope_software_smoke.json`](manifests/gamescope_software_smoke.json). Use each `filename` as written, including any epoch prefix (URL-encode `:` as `%3A` if needed when fetching over HTTPS). The source URL templates, versions, sizes, SHA-256 digests and upstream license metadata are recorded there. Use trusted copies matching those pins.

If the rolling Arch Linux ARM mirror (`ca.us.mirror.archlinuxarm.org`) no longer serves a pinned version—for example, `systemd-libs-262.3-1-aarch64.pkg.tar.xz`—use a previously held local copy or a third-party Arch Linux ARM package archive such as [`systemd-libs-262.3-1-aarch64.pkg.tar.xz`](https://pkgmirror.sametimetomorrow.net/aarch64/packages/s/systemd-libs/systemd-libs-262.3-1-aarch64.pkg.tar.xz). Third-party mirrors carry no permanence guarantee, and pin checks verify file bytes only (size and SHA-256 against [`gamescope_software_smoke.json`](manifests/gamescope_software_smoke.json)), not publisher identity. Never substitute an unpinned version.

The check does not fetch packages or run install hooks. It verifies the complete local set before assembly and copies only allowlisted members into a RAM-backed guest initramfs. Its package pins and guest filesystem are independent of Frico's native assembly. Frico harness source is MIT; the input archives and their contents remain under their upstream licenses.

The 96 package archives (including BusyBox) total 114,228,949 bytes; with
the compressed Phoenix kernel the pinned input set totals 143,088,165 bytes.
The launcher separately requires a trusted prebuilt static ARM64
[`guest-gamescope`](guest-gamescope/README.md) supervisor and its independently
recorded SHA-256. It checks the supervisor's pin and ELF before preparing the
inputs. No build runs as part of the application command.

## Run from the repository root

```bash
PYTHONPATH=vm python3 -B -m frico_vm.guest_gamescope \
  --inputs-dir "$INPUTS" --work-dir "$WORK" \
  --guest-run "$GUEST_RUN" --guest-run-sha256 "$GUEST_RUN_SHA256"
```

Exit `0` means the pinned stock programs ran successfully, the bounded screenshot passed checksum and dimension checks, opaque red pixels traced both diagonals with blue gaps, and the VM powered down. Exit `1` reports a check failure as a fixed JSON reason. The report is written to stdout; the screenshot and serial transcript are held in memory, and temporary assembly files are removed.

QEMU runs under Bubblewrap with software CPU emulation, no guest network, disk, GPU, passthrough, or host display or device mounts. The compositor and X11 client run at UID `12345` without effective capabilities. Only the guest's own `/dev/udmabuf` is assigned `kvm` group and mode `0660`; the guest verifies read/write access as the test user.

PID 1 still sets up the isolated guest, drops privileges, and powers off.
The ordinary-user supervisor verifies compositor readiness and screenshot
evidence and accounts for child exit and teardown before reporting success.
