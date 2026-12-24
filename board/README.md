# Linux Board Enablement (`board/`)

MIT-licensed offline Linux board enablement tooling, Devicetree compiler/auditor, and Linux 7.2 Kconfig request fragments for targeting native Steam Frame OS (`linux-valve` 7.2, ARM64) on standard consumer PICO 4 (`A8110` / `phoenix`, Qualcomm `SXR2130P` / `SM8250`) hardware.

This component provides offline host tooling and configuration fragments only. It does not boot physical PICO 4 hardware, redistribute upstream kernel sources or firmware, perform network access, or flash devices.

## Contents

- [docs/enablement-report.md](docs/enablement-report.md) — Hardware identity, upstream/community source provenance, recovery and rollback limits, bring-up hazards, Linux 7.2 `CONFIG_RUST` gates, and MIT/GPL-2.0 boundaries.
- [data/pico4_board_catalog.json](data/pico4_board_catalog.json) — Machine-readable catalog of PICO 4 subsystems, Devicetree compatibles, Linux 7.2 Kconfig requirements and conflicts, firmware prerequisites, ABL DTBO hazards, and Linux 7.2 `rust/kernel` gaps.
- [configs/pico4-sm8250-base.fragment](configs/pico4-sm8250-base.fragment) — Mainline Linux 7.2 Kconfig request fragment (SM8250, DRM/MSM, QCA6390 Wi-Fi/BT, SM8250 SoundWire audio, CAMSS, Venus with conflicting `VIDEO_QCOM_IRIS` disabled, USB-C/DP/gadget, pstore/watchdog).
- [configs/pico4-community-drivers.fragment](configs/pico4-community-drivers.fragment) — Kconfig request fragment for existing community GPL-2.0 PICO 4 drivers when building against `overpressure/linux` (`phoenix/7.2`, tag `phoenix/7.2-15`, commit `dc26a086d9744a3fbc6f0adedd0927ea4422a67f`).
- [configs/pico4-rust-kernel.fragment](configs/pico4-rust-kernel.fragment) — Linux 7.2 `CONFIG_RUST=y` Kconfig request fragment aligned with `init/Kconfig` dependencies.
- [frico_board/](frico_board/) — Python 3.10+ stdlib-only CLI (`python3 -m frico_board`) with `build-kernel`, `build-dtb`, `audit`, `rust-check`, `merge-config`, and `catalog` subcommands.
- [tests/](tests/) — Offline `unittest` suite using original MIT fixtures (zero network or third-party source access).

## Upstream Kernel Reference

Users obtain the community kernel tree separately under its upstream licenses:

- Repository: `https://github.com/overpressure/linux`
- Branch / tag / commit: `phoenix/7.2`, tag `phoenix/7.2-15`, commit `dc26a086d9744a3fbc6f0adedd0927ea4422a67f` (Linux `7.2.0`, Valve merge-base `e5fd177675905f750853ad88149ed44b5a0aca87`, tracking Valve's ARM64 `linux-72-deckard` 7.2.0 kernel from `archlinux-deckard-hotfixes/release/0.3.x`)
- Source licenses: kernel tree `GPL-2.0-only` (`COPYING`); `arch/arm64/boot/dts/qcom/sm8250-pico4-phoenix.dts` (`BSD-3-Clause`); `sm8250-pico4-phoenix-dtbo-sink.dtsi` and `sm8250-pico4-phoenix-panel.dtsi` (`GPL-2.0-only`); base `.dtsi` and `include/dt-bindings/*.h` per SPDX headers

## Requirements

- Offline auditing, catalog, and tests: Python 3.10+ (standard library only).
- Offline DTB build (`build-dtb`): `cpp` and `dtc`.
- Sandboxed ARM64 kernel build (`build-kernel`): `bwrap`, `clang`, `ld.lld`, `llvm-*`, `pahole`, `flex`, `bison`, `bc`, `perl`, `openssl`, `dtc`.
- Optional `CONFIG_RUST=y` Kbuild: a Rust toolchain sysroot containing `bin/rustc` and `rust-src` (`lib/rustlib/src/rust/library/core/src/lib.rs`), and a `bindgen` executable compatible with the target kernel and libclang. A known working combination for `phoenix/7.2-15` is clang, LLD, and libclang 21.1.8 with Rust 1.99.0-nightly and bindgen 0.71.1. Use LLVM 21 for the example below: bindgen 0.71.1 with libclang 22 can generate opaque bindings for forward-declared kernel structs.

## Usage

Run from the repository root with `PYTHONPATH=board`. All subcommands support `--format json` (`--format kconfig` for `merge-config`).

```bash
# 1. Inspect the sandboxed no-network bwrap ARM64 LLVM=1 Kbuild plan (dry-run).
#    --build-dir must be a fresh empty private directory (0700) outside source/input paths (no symlinks).
PYTHONPATH=board python3 -m frico_board build-kernel \
  --kernel-tree /path/to/local/overpressure-linux \
  --build-dir /path/to/private/empty-build-dir \
  --jobs 4 \
  --dry-run

# 2. Run the sandboxed ARM64 Kbuild (Image, Image.gz, qcom/sm8250-pico4-phoenix.dtb, modules).
#    Requires arch/arm64/configs/pico4.config in the tree or explicit --fragment paths.
PYTHONPATH=board python3 -m frico_board build-kernel \
  --kernel-tree /path/to/local/overpressure-linux \
  --build-dir /path/to/private/empty-build-dir \
  --jobs 4 \
  --rustavailable

# 2b. Optional: build an ARM64 vmlinux and modules with Rust enabled.
#     Use a fresh output directory and the LLVM 21 toolchain described above.
PYTHONPATH=board python3 -m frico_board build-kernel \
  --kernel-tree /path/to/local/overpressure-linux \
  --build-dir /path/to/private/empty-build-dir \
  --fragment /path/to/local/overpressure-linux/arch/arm64/configs/pico4.config \
  --fragment board/configs/pico4-rust-kernel.fragment \
  --rust-toolchain-dir /path/to/rust-toolchain-sysroot \
  --bindgen /path/to/bindgen \
  --llvm-dir /usr/lib/llvm21 \
  --target vmlinux \
  --target modules \
  --jobs 4

# 3. Standalone offline DTB compile (cpp + dtc without -@) and FDT verification
PYTHONPATH=board python3 -m frico_board build-dtb \
  --kernel-tree /path/to/local/overpressure-linux \
  --output /path/to/out/sm8250-pico4-phoenix.dtb \
  --audit

# 4. Audit a compiled .dtb with a Kbuild-resolved .config (and optional ABL .dtbo overlay)
PYTHONPATH=board python3 -m frico_board audit /path/to/out/sm8250-pico4-phoenix.dtb \
  --overlay /path/to/local/abl.dtbo \
  --config /path/to/private/empty-build-dir/.config

# 5. Evaluate Linux 7.2 ARM64 LE CONFIG_RUST gates on a Kbuild-resolved .config
PYTHONPATH=board python3 -m frico_board rust-check /path/to/private/empty-build-dir/.config
```

Additional subcommands: `merge-config` (deterministic textual merge of a base `.config` and ordered fragments, explicitly marked as an unresolved configuration request) and `catalog` (prints the board hardware/Kconfig/Rust catalog).

### Sandbox and Build Notes

- `build-kernel` runs `make` in a network-isolated `bwrap --unshare-all --clearenv` sandbox without mounting `/home`. For a Rust build, supply both `--rust-toolchain-dir` and `--bindgen`. Only the selected sysroot's `bin/` and `lib/` and the single bindgen executable are mounted read-only.
- By default, all Kbuild steps use `LLVM=1` and resolve tools on `/usr/bin`. `--llvm-dir` selects a complete prefix under `/usr`: it must provide `clang`, `clang++`, `ld.lld`, `llvm-ar`, `llvm-link`, `llvm-nm`, `llvm-objcopy`, `llvm-objdump`, `llvm-readelf`, `llvm-strip`, and `lib/libclang.so*`. The wrapper passes `LLVM=<dir>/bin/`, prepends `<dir>/bin` to `PATH`, and sets `LIBCLANG_PATH` and `CLANG_PATH` for `rustavailable`, configuration, and compilation.
- The wrapper uses the base config and fragments in order to decide whether Rust was requested and reject incompatible requests. Before compiling targets for `CONFIG_RUST=y`, it requires `rustavailable` to pass and checks the resolved `.config` for surviving fragment options, Rust readiness blockers, and a positive `CONFIG_RUSTC_VERSION`.
- With upstream module signing configured to use `CONFIG_MODULE_SIG_KEY="certs/signing_key.pem"`, Kbuild may generate a key inside `--build-dir` during compilation. Keep that directory private (`0700`) and disposable. The example builds `.ko` files without running `modules_install`, the step that signs modules when `CONFIG_MODULE_SIG_ALL=y`. A trailing signature marker alone proves neither trust by a device keyring nor hardware loading.
- Kconfig fragments are configuration requests; resolve them through Kbuild `olddefconfig` before relying on an audit.

## Offline Tests

```bash
PYTHONPATH=board python3 -m unittest discover -s board/tests -v
```

## Primary References

- PICO 4 Official Specs: https://www.picoxr.com/global/products/pico4/specs
- PICO 4 Recovery / Factory Reset: https://www.picoxr.com/global/support/faq/recovery-restore-factory-settings
- PICO 4 Offline Update (`dload`): https://developer-cn.picoxr.com/en/document/unity/offline-upgrade-device-system-version/
- ByteDance GPL 4.19.81 Release (`phoenix-kernel`): https://github.com/bytedance/phoenix-kernel
- Upstream Linux Qualcomm ARM64 DTS Makefile: https://github.com/torvalds/linux/blob/master/arch/arm64/boot/dts/qcom/Makefile
- Valve `linux-valve` 7.2 Snapshot (`valve/7.2`): https://github.com/overpressure/linux/commit/206339c3d05fb29250fbb7eb2c430d8e8e5e2cbb
- Community PICO 4 Linux 7.2 Tree (`phoenix/7.2`): https://github.com/overpressure/linux/commit/dc26a086d9744a3fbc6f0adedd0927ea4422a67f
- Community PICO 4 Kernel Internals: https://docs.overpressure.org/phoenix/docs/internals/kernel/
- Linux 7.2 Rust Support: https://docs.kernel.org/7.2/rust/arch-support.html and https://docs.kernel.org/7.2/rust/quick-start.html
- Linux 7.2 Licensing Rules: https://docs.kernel.org/7.2/process/license-rules.html
- Mesa Freedreno / Turnip: https://docs.mesa3d.org/drivers/freedreno.html

## Hardware Prerequisites and Limits

1. Boot and recovery: A coherent [sanitized probe](../docs/pico4-recovery-evidence.md) can show that a standard PICO 4 is already unlocked; no further unlock is needed, and OEM unlock eligibility is a separate observation. [RAM-only diagnostics](../bringup/README.md#ram-only-diagnostic) still require an independently verified, owner-authorized Linux startup path that does not write to stock storage. Installation separately requires verified stock OS restore evidence.
2. Per-unit verification: Model (`A8110`), `LPDDR4X` memory type, installed PICO OS version, panel revision (`on`/`off` sequence and DSC PPS), and factory optical/IMU calibration must be confirmed per unit via read-only owner-authorized inspection.
3. Device-owned firmware: Non-redistributable vendor firmware (`a650_*`, `adsp.mdt`, `cdsp.mdt`, `slpi.mdt`, `venus.mdt`, `QCA6390` Wi-Fi/BT firmware, `IMX471` register table, and ADSP audio calibration database) must be sourced lawfully from the owner's device.
4. Kernel module policy: Using existing upstream Linux or community GPL-2.0 drivers is permitted under their upstream licenses (preserving `CONFIG_MODULE_SIG_FORCE` signing where enabled). Any newly authored Frico kernel module must be written in Rust against a Kbuild-resolved `LLVM=1 CONFIG_RUST=y` Linux 7.2+ tree in a segregated GPL-2.0-compatible subtree; see [docs/kernel-rust-policy.md](../docs/kernel-rust-policy.md).
