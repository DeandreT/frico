# Frico Native Board Bundle Builder (`native/`)

Offline CLI (`python3 -m frico_native`) that pairs pinned PICO 4 (`A8110` / `phoenix`, `qcom,sm8250`) Linux 7.2 kernel/DTB artifacts with Frico's curated FOSS PICO 4 userspace overlay into a fresh, private (`0700`) non-flashable board bundle.

## Licensing & Proprietary Boundary

- Original Frico code, manifests, and documentation are **MIT-licensed**.
- Verified third-party kernel, DTB, and curated FOSS userspace payloads retain their upstream licenses (`GPL-2.0-only`, `BSD-3-Clause`, `BSL-1.0`, `LGPL-2.1-or-later`, `GPL-3.0-or-later`, `Unlicense`).
- **No proprietary files are supplied or downloaded:** Valve Steam Client, SteamVR, recovery images, PICO OS bionic `libSlam`, and device firmware blobs are excluded and must be obtained lawfully by the hardware owner where required.
- No new kernel modules are authored here (all required PICO 4 drivers in `phoenix/7.2-15` are built-in `=y`, and no host modules or firmware are copied). Any future newly written Frico kernel module must be Rust (`CONFIG_RUST=y`, `LLVM=1`, ARM64 LE).

## Prerequisites

- **Python 3.11+** (standard library only; requires stdlib `tomllib`).
- **`.pkg.tar.zst` decompression:** Python 3.14+ (`compression.zstd`) or system `zstd`.
- **Optional `--assemble-rootfs`:** system `mke2fs`, `e2fsck`, and `debugfs` (`e2fsprogs`).
- **Pinned local public FOSS inputs (user-supplied offline):**
  - `overpressure/linux` `phoenix/7.2-15` (`dc26a086d9744a3fbc6f0adedd0927ea4422a67f`): `Image.gz` (or `phoenix-7.2-15-Image.gz`), `sm8250-pico4-phoenix.dtb`, `config`, `version`.
  - `overpressure/packages` `2026.12.6` (`a78867170d00cbc4cfc6854eb6968813da10eaf3`): curated PICO 4 `.pkg.tar.zst` set plus `SHA256SUMS`.

## Commands

Run from the repository root (`--format json` is supported on all commands):

```bash
# Inspect pins and check local staged inputs without writing
PYTHONPATH=native/src python3 -m frico_native plan \
  --kernel-dir /path/to/phoenix-7.2-15 \
  --pkg-dir /path/to/overpressure-2026.12.6

# Build a fresh private (0700) non-flashable board bundle
PYTHONPATH=native/src python3 -m frico_native build \
  --kernel-dir /path/to/phoenix-7.2-15 \
  --pkg-dir /path/to/overpressure-2026.12.6 \
  --output /path/to/private/pico4-native-bundle

# Optional: include separate verified identity-only steamos-manager overlay
PYTHONPATH=native/src python3 -m frico_native build \
  --inputs-dir /path/to/combined-inputs \
  --include-manager-profile \
  --output /path/to/private/pico4-native-bundle

# Optional: compare read-only against a clean user-supplied offline ARM64 base
PYTHONPATH=native/src python3 -m frico_native build \
  --kernel-dir /path/to/phoenix-7.2-15 \
  --pkg-dir /path/to/overpressure-2026.12.6 \
  --base-dir /path/to/offline-arm64-base \
  --output /path/to/private/pico4-native-bundle

# Optional: assemble a private rootless ext4 image via frico_system on a suitable base
# (refuses silent file replacement unless --allow-overlay-replace is passed explicitly)
PYTHONPATH=native/src python3 -m frico_native build \
  --kernel-dir /path/to/phoenix-7.2-15 \
  --pkg-dir /path/to/overpressure-2026.12.6 \
  --base-dir /path/to/offline-arm64-base \
  --include-manager-profile \
  --assemble-rootfs \
  --output /path/to/private/pico4-native-bundle-ext4

# Standalone read-only verification and verified bundle-vs-base comparison
PYTHONPATH=native/src python3 -m frico_native verify /path/to/private/pico4-native-bundle
PYTHONPATH=native/src python3 -m frico_native compare-base \
  --bundle /path/to/private/pico4-native-bundle \
  --base-dir /path/to/offline-arm64-base
```

## Output Layout

```text
<OUT>/                                 (0700, fresh path outside repository)
├── board/                             (0700; verified Image.gz, .dtb, config, version, 0600)
├── target/                            (0700; unmodified frico_target stage + overlay/)
├── manager-profile/                   (0700; opt-in --include-manager-profile only, 0755/0644 overlay/)
├── reports/                           (0700; board/kernel/DTB/target and optional base/merge JSON reports)
├── rootfs/                            (0700; opt-in --assemble-rootfs verified ext4 + manifest)
└── manifest.json                      (0600; provenance, digests, prerequisites, omissions, boundaries)
```

## Safety Assumptions & Limits

- **Private output & no concurrent modifications:** `--output` must be a new path outside the repository without symlink ancestors and is created `0700`. Do not modify input, base, or bundle trees concurrently while `build`, `compare-base`, or `verify` runs.
- **Clean user-supplied base assumptions:** `--base-dir` is read strictly read-only and root-confined (no binaries, daemons, or services are executed; host system paths, user homes, symlink ancestors, and live `/proc`/`/sys` trees are refused). A suitable base must be a clean offline AArch64 OS tree containing a valid `os-release` and verified AArch64 ELF loader, `libc`, and init, with no x86/x86_64 binaries, setuid/setgid files, mixed host ownership, `/home` user data, escaping symlinks, special nodes, or VM/QEMU smoke/mock/synthetic-ID artifacts.
- **Separate overlays & verified comparison:** Per-file conflicts and runtime checks (OpenXR precedence, Valve foveation layer, PipeWire `1:1.6.8` ABI, Basalt sonames, `steamos-manager` unsorted profile shadowing) are recorded in `reports/merge-plan.json`. Prefer keeping separate overlays over replacing base files; `compare-base` verifies the bundle against production pins before reading overlay manifests or comparing against `--base-dir`.
- **Offline `steamos-manager` match:** `evaluate_profiles_against_dtb` and opt-in `--include-manager-profile` verify offline FDT matching and identity-only TOML schema without running `steamos-manager` or enabling hardware tuning.
- **Boot & rollback limits:** Bundles are non-flashable (`boot_ready: false`, `flashable_image: false`) and physical PICO 4 hardware boot is unverified. Standard consumer PICO 4 units have no verified vendor-supported bootloader unlock or OS rollback path; independently verify a real device backup and rollback method before any hardware experimentation.

## Offline Tests

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=native/src:native/tests python3 -m unittest discover -s native/tests -v
```
