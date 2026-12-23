# Rust-Only Policy for Newly Written Linux Kernel Modules

All newly written Linux kernel modules authored by Frico must be written in Rust.

Using existing upstream mainline Linux drivers or existing community GPL-2.0 kernel drivers (such as SM8250/Adreno `drm/msm`, `ath11k`, `remoteproc`, or existing PICO 4 board drivers in `overpressure/linux` `phoenix/7.2`) does not require Rust (`CONFIG_RUST`).

Frico ships no custom kernel module code. Any future Frico-authored Rust kernel module must meet the prerequisites and licensing rules below.

## 1. Reuse and Userspace-First Principle

- Reuse existing drivers first: Qualcomm `SM8250` SoC drivers (`drm/msm`, `remoteproc`, `ath11k`, SoundWire/ADSP, CAMSS, USB, clocks/interconnects) and community PICO 4 board drivers already exist in C under their upstream licenses. Rewriting existing upstream drivers in Rust is not required.
- Prefer MIT userspace where practical: functionality that works cleanly across standard kernel UAPI interfaces (`hidraw`, `libusb`, V4L2, IIO, `spidev`, UART, OpenXR/Monado services) stays in userspace.
- Verify real target kernel state first: ByteDance's GPL-2.0 source baseline (`https://github.com/bytedance/phoenix-kernel`) is Linux `4.19.81` (predating Linux 6.1 `CONFIG_RUST`), and modern Linux 7.2 configurations audited in [board/README.md](../board/README.md) do not enable `CONFIG_RUST` by default without explicit Kbuild configuration (`LLVM=1`, `CONFIG_RUST=y`).

## 2. Prerequisites Before Writing a New Rust Kernel Module

1. Authorized boot and rollback path: an owner-authorized boot and rollback path exists on physical PICO 4 hardware.
2. Target kernel and toolchain gate: a real ARM64 Little Endian Linux kernel tree (`>= 6.1`) resolves `CONFIG_RUST=y` cleanly (verified via `frico_board rust-check` in [board/README.md](../board/README.md) and `make LLVM=1 ARCH=arm64 rustavailable`), per:
   - [Linux Kernel Rust Quick Start](https://docs.kernel.org/rust/quick-start.html)
   - [Linux Kernel Rust Architecture Support](https://docs.kernel.org/rust/arch-support.html) (`arm64` Little Endian is Maintained)
3. Confirmed driver gap: no suitable upstream mainline driver, existing community driver, or userspace path covers the verified PICO 4 hardware interface, and required Linux `rust/kernel` subsystem abstractions are available.

## 3. Licensing Boundaries

- Original Frico host tools, tests, and documentation are licensed under the MIT License ([LICENSE](../LICENSE)).
- Frico does not assign a license to hypothetical unwritten kernel modules.
- If a newly authored Rust Linux kernel module is added against a real target kernel tree, it must live in a segregated directory and comply with [Linux Kernel Licensing Rules](https://docs.kernel.org/process/license-rules.html).
