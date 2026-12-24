# Rootless ARM64 Rootfs Assembly (`system/`)

MIT-licensed, rootless offline assembly and read-only verification tooling for building an ordinary private (`0600`) `ext4` Linux ARM64 root filesystem file for QEMU/VM testing and owner-managed staging, targeting Steam Frame OS / Holo Core `aarch64` userspace with PICO 4 adaptations.

## Scope and Safety Boundaries

- Not a flashable image or complete OS: outputs are ordinary private `ext4` files for offline inspection and read-only VM testing—never GPT partition images, recovery images, or fastboot/EDL payloads. Assembling a partial FOSS subset never yields a bootable OS (`boot_ready: false`).
- Strictly offline and rootless: uses system `/usr/bin/mke2fs -d` (ahead of Android SDK forks) and verifies outputs strictly read-only with `/usr/bin/e2fsck -fn` and `/usr/bin/debugfs`. Never mounts images, uses `sudo`/`chroot`, accesses the network, disables package signature policies, or executes `.INSTALL` scripts, ALPM hooks, or target binaries.
- Integrity pins and license-check boundaries: every `.pkg.tar.*` input requires an independent SHA-256 pin verified before decompression. Under default `--license-policy foss-only`, package names and `.PKGINFO` license tags are checked only on Arch `.pkg.tar.*` inputs (blocking proprietary Valve/vendor packages and non-allowlisted `.PKGINFO` licenses). Operator-supplied `--base-dir`, unverified `--overlay-dir`, and `--inject-file` inputs are operator-trusted and not license-audited; `--verified-overlay-dir` enforces fail-closed `manifest.json` file-list and SHA-256 integrity.
- Non-destructive outputs: refuses existing output files, symlinks, identical output/manifest paths, and `/dev/*` paths, and enforces bounded decompression, file size, entry count, and image size limits.

## Layout

- [src/frico_system/](src/frico_system/) — Python 3.10+ stdlib-only package (`contract`, `integrity`, `vfs`, `ext4`, `assembler`, `cli`). Verified overlays use the paired Rust artifact verifier.
- [recipes/pico4-foss-subset.recipe.json](recipes/pico4-foss-subset.recipe.json) — Small pinned FOSS-only ARM64 + PICO 4 demonstration recipe (7 publicly licensed upstream packages; no upstream archives bundled).
- [docs/userspace-assembly.md](docs/userspace-assembly.md) — Overpressure / Holo Core userspace contract, assembly architecture, license boundaries, and remaining gaps.
- [audio/README.md](audio/README.md) — Offline PipeWire `1:1.6.8` / `overpressure-spa-alsa` ABI, `SPA_PLUGIN_DIR` selection, and PICO 4 audio/camera config verifier.
- [power/README.md](power/README.md) — Offline PICO 4 cooling, fan, and battery safety prerequisite assessor and synthetic `--dry-run` verifier.
- [tests/](tests/) — Offline `unittest` suite using synthetic fixtures only.

## Requirements

- Python 3.10+ (standard library only).
- Verified overlays require the matching Linux `frico-rs` executable. Use the binary at the current Python environment's `bin/frico-rs`, or set `FRICO_RS_BIN` to the absolute path to a trusted executable built from the same checkout (see [offline Rust builds](../rust/README.md#userspace-workspace--builds)). If the executable is unavailable or incompatible, verified overlays are refused.
- `.pkg.tar.zst` archives require Python 3.14+ stdlib `compression.zstd` or a host `zstd` binary.
- System e2fsprogs (`mke2fs`, `e2fsck`, `debugfs`; e2fsprogs >= 1.47.1 enables deterministic PAX tarball mode in `mke2fs -d`, with a `dir-debugfs` fallback for older versions).

## CLI Quickstart

Run from the repository root with `PYTHONPATH=system/src`. All commands support `--format json`.

```bash
# 1. Inspect the pinned upstream userspace contract and boundaries
PYTHONPATH=system/src python3 -m frico_system contract

# 2. Validate pins and local staged inputs without writing an image
PYTHONPATH=system/src python3 -m frico_system plan \
  --recipe system/recipes/pico4-foss-subset.recipe.json \
  --pkg-dir /path/to/staged-pkgs

# 3. Assemble a private, deterministic, usr-merged ext4 file and verify it read-only
PYTHONPATH=system/src python3 -m frico_system assemble \
  --recipe system/recipes/pico4-foss-subset.recipe.json \
  --pkg-dir /path/to/staged-pkgs \
  --work-dir /path/to/private-scratch \
  --output /path/to/out/pico4-subset.ext4

# 4. Augment a prepared local base rootfs with verified overlays and ARM64 binaries
PYTHONPATH=system/src python3 -m frico_system assemble \
  --base-dir /path/to/prepared-local-base \
  --verified-overlay-dir /path/to/steamframe-overlay:usr/share/frico/steamframe-overlay \
  --inject-file xr/build/frico-xr-probe-aarch64:/usr/local/bin/frico-xr-probe:0755 \
  --work-dir /path/to/private-scratch \
  --output /path/to/out/pico4-augmented.ext4

# 5. Standalone strictly read-only verification (with Frico manifest or bare filesystem check)
PYTHONPATH=system/src python3 -m frico_system verify \
  /path/to/out/pico4-subset.ext4 \
  --manifest /path/to/out/pico4-subset.ext4.manifest.json \
  --check-all-bytes

PYTHONPATH=system/src python3 -m frico_system verify /path/to/out/pico4-subset.ext4
```

## Reproducing the Pinned FOSS Subset

Upstream archives are not bundled in this repository. To reproduce [recipes/pico4-foss-subset.recipe.json](recipes/pico4-foss-subset.recipe.json) offline:

1. Download the 7 publicly licensed packages listed in the recipe (4 from Holo Core `mash-20251118.3` and 3 `Unlicense` packages from `overpressure/packages` release `2026.12.6`, commit `a78867170d00cbc4cfc6854eb6968813da10eaf3`) into a local directory without executing them.
2. Optionally download the pinned upstream `SHA256SUMS` and `packages.lock` files (expected SHA-256 digests are recorded in `frico_system contract`) and pass `--lockfile PATH=SHA256` to cross-verify against both inline and upstream lockfile pins.
3. Run `frico_system assemble` with `--check-all-bytes` and delete disposable scratch directories afterward.

## Offline Tests

```bash
FRICO_RS_BIN=/absolute/path/to/frico-rs \
  PYTHONPATH=system/src:system python3 -m unittest discover -s system/tests -v
```

## Unassembled and Unverified Gaps

- Full OS userspace: a partial subset omits `glibc`, `systemd`, Mesa, PipeWire, NetworkManager, `udev`, PAM, and user accounts unless supplied via an owner-prepared local base directory.
- Post-install scripts and hooks: `.INSTALL` scripts and ALPM hooks (`ldconfig`, `systemd-sysusers`, `systemd-tmpfiles`, `systemctl preset-all`, CA trust generation, `depmod`) are never executed offline.
- Boot and runtime validation: `frico_system` checks ext4 structure, permissions, ownership, symlinks, and exact file bytes only; kernel/DTB builds and runtime execution are handled separately in `board/`, `vm/`, `xr/`, and `graphics/`.
