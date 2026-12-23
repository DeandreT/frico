# Offline ARM64 Userspace Assembly and Upstream Contract

Primary-source ARM64 userspace contract for PICO 4 (`phoenix`), Frico's licensing and safety boundaries, and how `frico_system` assembles and verifies private offline `ext4` root filesystem files rootlessly.

## 1. Upstream Userspace Contract

Primary references:

- Overpressure PICO 4 internals: https://docs.overpressure.org/phoenix/docs/internals/userspace/ , https://docs.overpressure.org/phoenix/docs/internals/session/ , https://docs.overpressure.org/phoenix/docs/internals/distribution/ , and https://docs.overpressure.org/overpressure/THIRD-PARTY/
- Pinned `overpressure/packages` release `2026.12.6`, commit `a78867170d00cbc4cfc6854eb6968813da10eaf3` (`SHA256SUMS`, `headsets/phoenix/steamos/packages.lock`, and `packages.txt` digests are pinned in `frico_system contract` and [recipes/pico4-foss-subset.recipe.json](../recipes/pico4-foss-subset.recipe.json))

### Package Tiers and License Boundaries

Overpressure builds a read-only, usr-merged `ext4` PICO 4 ARM64 rootfs from three package tiers (plus device-owned partitions mounted at runtime):

| Tier | Upstream Source | Stability & Integrity | Licensing Boundary for Frico |
|---|---|---|---|
| Holo Core `aarch64` preview | `holo-packages.steamos.cloud/holo-core-aarch64-preview/mash-20251118.3/{core,extra}/os/aarch64` | Immutable public snapshot; unsigned (requires independent SHA-256 pins) | Publicly licensed Arch/Holo FOSS packages (`0BSD`, `MIT`, `BSD`, `Zlib`, `Apache-2.0`, `GPL`/`LGPL`). |
| Overpressure package layers | `overpressure/packages` release `2026.12.6` (`overpressure-common`, `overpressure-sm8250`, `overpressure-phoenix`) | Immutable GitHub release with `SHA256SUMS` | Project-authored adaptation packages (`overpressure-base`, `sm8250-base`, `pico4-base`, `pico4-power`, `pico4-audio`, `pico4-xr`, `pico4-session`, `pico4-checks`, `pico4-graphics-tests`) are `Unlicense`; compiled FOSS wrappers follow upstream licenses. |
| Steam Frame hotfixes | `holo-packages.steamos.cloud/archlinux-deckard-hotfixes/release/0.3.x` (also mirrored at `steamdeck-packages.steamos.cloud/archlinux-deckard-hotfixes/release/0.3.x`; distinct from `x86_64`-only `steamdeck-packages.steamos.cloud/archlinux-mirror/`) | Moving channel (retains current package only); unsigned | Mixed: contains FOSS packages (`systemd`, `deckard-mesa-linux-aarch64`, `pipewire`, `steamos-manager`) and proprietary Valve packages (`deckard-steam-rel`, `deckard-steamvr-rel`). Frico excludes all proprietary Valve packages. |
| Device-owned partitions | Headset `persist`, `modem`, `dsp`, stock PICO OS partitions | Owner hardware only | Excluded from Frico tooling and recipes. Overpressure symlinks `/usr/share/qcom/pico4/...` to `/mnt/vendor/persist/...` rather than shipping device data. |

### Target Rootfs and Boot Layout

- Filesystem: `ext4` with 4 KiB blocks, `-O ^orphan_file,^metadata_csum_seed`, deterministic `UUID` and directory `hash_seed`, and `SOURCE_DATE_EPOCH` timestamps.
- Usr-merge symlinks: `/bin -> usr/bin`, `/sbin -> usr/bin`, `/lib -> usr/lib`, `/lib64 -> usr/lib`, `/usr/sbin -> bin`, `/usr/lib64 -> lib`, `/var/run -> ../run`, `/var/lock -> ../run/lock`.
- Init and runtime mountpoints: kernel mounts `devtmpfs` on `/dev` and invokes `/usr/libexec/overpressure/preinit` -> `/usr/lib/systemd/systemd`. Standard runtime mountpoints are `/dev`, `/proc`, `/sys`, `/run`, `/tmp` (`01777`), `/data`, and `/mnt/vendor/persist`. `/usr/bin/steamos-readonly` symlinks to `/usr/libexec/overpressure/steamos-readonly` on `ext4`.

## 2. Rootless Offline Assembly Pipeline

`frico_system` builds and verifies `ext4` files without mounts, `chroot`, `sudo`, or network access:

1. Independent integrity pinning: every `.pkg.tar.{zst,xz,gz,bz2}` or `.tar` input must resolve a 64-hex SHA-256 pin (inline in recipe/CLI and/or in a pinned lockfile). Files are opened with `O_NOFOLLOW`, checked against size caps, and hashed before decompression.
2. Bounded virtual staging: archives stream through a shared `max_uncompressed_bytes` budget. Arch metadata (`.PKGINFO`, `.MTREE`, `.BUILDINFO`, `.INSTALL`, `.CHANGELOG`) is never copied into the image; `.PKGINFO` is read only to enforce `aarch64`/`any` architecture and `--license-policy foss-only` (blocking prohibited proprietary package names and non-allowlisted `.PKGINFO` licenses). Regular payloads are stored as flat `0600` content-addressed blobs in private scratch so untrusted paths and symlinks are never materialized on the host. Device nodes, FIFOs, `..` traversal, escaping symlinks, and unexpected `setuid`/`setgid` bits are rejected.
3. Usr-merge, permissions, and ELF checks: in default `usr-merge` mode, legacy paths are redirected to canonical targets, hardlinks are rewritten and synchronized, and relative symlinks adjust for depth changes. Restrictive host umasks never downgrade shared system directory permissions, while private `0700` directories (such as `/root`) are preserved in local base trees and unverified overlays. Verified overlays (`--verified-overlay-dir`) fail closed on unlisted files/directories, symlinks, invalid paths, or digest mismatches. Regular file headers are inspected in pure Python to inventory ELF architectures and optionally enforce `--require-aarch64-elf`.
4. Rootless `ext4` emission and read-only verification: system `/usr/bin/mke2fs`, `/usr/bin/e2fsck`, and `/usr/bin/debugfs` are preferred ahead of Android SDK forks. On e2fsprogs >= 1.47.1, `frico_system` streams a sorted PAX tarball (re-hashing payloads during streaming) into `mke2fs -t ext4 -b 4096 -d <tarball>` with `E2FSPROGS_FAKE_TIME` and deterministic UUID/`hash_seed` (with a `dir-debugfs` fallback on older e2fsprogs). Outputs are published atomically (`O_CREAT | O_EXCL` / `os.link`) at `0600` without overwriting existing files. Verification runs `e2fsck -fn` and read-only `debugfs` (`stats`, `stat`, `cat`); when `--manifest` is passed, `verify` requires a coherent Frico v1 manifest, and `--check-all-bytes` hashes every regular file.

## 3. Composition with Other Frico Components

- `--base-dir`: reads an owner-prepared local ARM64 rootfs strictly read-only (`O_NOFOLLOW`), normalizes host UID/GID to `0:0` by default, and applies usr-merge normalization.
- `--verified-overlay-dir DIR:PREFIX`: ingests `manifest.json`-verified overlays (for example from `frico_steamframe stage-overlay` or `system/audio/check_audio_stack.py stage-optin`).
- `--inject-file SRC:DEST[:MODE[:SHA256]]`: injects cross-compiled Frico binaries (such as `frico-xr-probe-aarch64`) or compiled Devicetree blobs with exact target modes.
- QEMU consumption: the resulting private `.ext4` file can be attached read-only (`-drive file=...,format=raw,readonly=on`) to ARM64 QEMU runs alongside a separate kernel and initramfs.

## 4. Remaining Gaps and Boundaries

1. Complete OS userspace: [recipes/pico4-foss-subset.recipe.json](../recipes/pico4-foss-subset.recipe.json) demonstrates pinned upstream package ingestion, usr-merge layout, and rootless `ext4` creation, but omits `glibc`, `systemd`, PAM, accounts, networking, and graphics/audio stacks unless provided via an owner-prepared `--base-dir`.
2. Offline hook omission: `.INSTALL` scripts and ALPM hooks (`/etc/ld.so.cache`, `systemd-sysusers`, `systemd-tmpfiles`, `systemctl preset-all`, CA trust stores, `depmod`) are never executed offline.
3. Operator-trusted inputs: `--license-policy foss-only` validates Arch `.pkg.tar.*` `.PKGINFO` metadata only. Operator-supplied `--base-dir`, unverified `--overlay-dir`, and `--inject-file` inputs are operator-trusted and not license-audited.
4. Runtime execution: read-only `e2fsck`/`debugfs` verifies filesystem structure and exact bytes only; runtime booting and hardware validation happen outside `frico_system`.
