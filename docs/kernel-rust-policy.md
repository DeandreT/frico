# Rust-Only Policy for Newly Written Linux Kernel Modules

All newly written Linux kernel modules authored by Frico must be written in Rust.

Using existing upstream mainline Linux drivers or existing community GPL-2.0 kernel drivers (such as SM8250/Adreno `drm/msm`, `ath11k`, `remoteproc`, or existing PICO 4 board drivers in `overpressure/linux` `phoenix/7.2`) does not require Rust (`CONFIG_RUST`).

Frico ships no custom kernel module code. Any future Frico-authored Rust kernel module must meet the prerequisites and licensing rules below.

## 1. Reuse and Userspace-First Principle

- Reuse existing drivers first: Qualcomm `SM8250` SoC drivers (`drm/msm`, `remoteproc`, `ath11k`, SoundWire/ADSP, CAMSS, USB, clocks/interconnects) and community PICO 4 board drivers already exist in C under their upstream licenses. Rewriting existing upstream drivers in Rust is not required.
- Prefer MIT userspace where practical: functionality that works cleanly across standard kernel UAPI interfaces (`hidraw`, `libusb`, V4L2, IIO, `spidev`, UART, OpenXR/Monado services) stays in userspace.
- Verify real target kernel state first: ByteDance's GPL-2.0 source baseline (`https://github.com/bytedance/phoenix-kernel`) is Linux `4.19.81` (predating Linux 6.1 `CONFIG_RUST`), and modern Linux 7.2 configurations audited in [board/README.md](../board/README.md) do not enable `CONFIG_RUST` by default without explicit Kbuild configuration (`LLVM=1`, `CONFIG_RUST=y`).

## 2. Prerequisites Before Writing a New Rust Kernel Module

1. Confirmed driver gap: no suitable upstream mainline driver, existing community driver, or userspace path covers the verified PICO 4 hardware interface, and the required Linux `rust/kernel` subsystem abstractions are available. All five PICO 4 board drivers (`ls026b3sa`, `ov7251`, `imx471`, `pm8150b-battery`, `q6calibration-pico4`) already exist in C in `overpressure/linux` `phoenix/7.2`; Frico does not reimplement working C drivers or ship placeholder stubs.
2. Rust-enabled target kernel and toolchain gate: a real little-endian ARM64 Linux kernel tree (`>= 6.1`) resolves `CONFIG_RUST=y` with a compatible LLVM, `rustc`, `rust-src`, and `bindgen` toolchain. Use `frico_board build-kernel` with `--rust-toolchain-dir` and `--bindgen` to check `rustavailable` and resolved Rust readiness before compilation. See the [board toolchain example](../board/README.md#usage) for selecting an LLVM prefix and running `rust-check` on the resolved config. Preserve upstream signing and BTF settings, per:
   - [Linux Kernel Rust Quick Start](https://docs.kernel.org/rust/quick-start.html)
   - [Linux Kernel Rust Architecture Support](https://docs.kernel.org/rust/arch-support.html) (`arm64` Little Endian is Maintained)
3. Authorized boot, recovery, and signing path: an owner-authorized unlocked boot and rollback path exists on physical PICO 4 hardware, and any loadable module respects kernel module signature enforcement (`CONFIG_MODULE_SIG` / `CONFIG_MODULE_SIG_FORCE`) without bootloader or security bypasses.

## 3. Licensing Boundaries

- Original Frico host tools, tests, and documentation are licensed under the MIT License ([LICENSE](../LICENSE)).
- Frico does not assign a license to hypothetical unwritten kernel modules.
- If a newly authored Rust Linux kernel module is added against a real target kernel tree, it must live in a segregated GPL-2.0-compatible directory with kernel SPDX headers (`GPL-2.0` or `GPL-2.0 OR MIT`), declare `license: "GPL"` or `"Dual MIT/GPL"` in `module!`, and comply with [Linux Kernel Licensing Rules](https://docs.kernel.org/process/license-rules.html).
