# PICO 4 bring-up

The standard consumer PICO 4 (`A8110` / `phoenix`) diagnostics are separate from the [native SteamOS bundle](../native/README.md). There is no verified physical Linux RAM handoff, full OS boot, or stock OS rollback.
See [temporary boot and return to stock](../docs/pico4-stock-restore.md) for the owner steps and what would allow a physical test.

## Read-only evidence and private firmware

- Use the [offline recovery assessors](../docs/pico4-recovery-evidence.md) on a sanitized probe. Coherent boot properties can record that a PICO 4 candidate was observed already unlocked; the OEM eligibility flag is separate. An already-unlocked observation calls for no additional unlock, and does not establish an authorized Linux handoff.
- Compare only owner-selected recovery files to independent references. Partial coverage is useful but does not establish a stock reinstall, and neither matching files nor a complete checklist demonstrate rollback. Shared-file backups have [separate limits](../docs/pico4-backup.md).
- [Private firmware staging](firmware/README.md) selects parts from an already-held, authorized full stock PICO OS 5.13.8 ZIP for `phoenix_ovs`. Supply an independently recorded whole-ZIP SHA-256 or explicitly select `--expected-component-set b10102` or `--expected-component-set b10113`. Component mode checks the archive length and the exact SHA-256 and size of the modem image, Bluetooth image, and reconstructed raw vendor image only. It does not verify the whole ZIP or authenticate the publisher. Start with inventory mode and keep the ZIP and any extracted output private and outside the checkout. Per-unit calibration and runtime audio exports are separate inputs; the RAM-only diagnostic needs none of these files.

## RAM-only diagnostic

The component guides describe the [no-block kernel and DTB](kernel/README.md), [static Rust init](init/README.md), and [Android v2 image builder and verifier](image/README.md). The diagnostic image combines an audited kernel and DTB with a minimal initramfs. It contains no storage-backed root or SteamOS userspace. Host verification and diskless QEMU fixtures cover artifact structure and selected stop behavior; the physical image cannot use simulated telemetry.

The diagnostic kernel leaves the PM8150B battery driver disabled because it programs charging at probe. It also disables the Type-C/PD path and VBUS booster. Init requires real pack temperature and remaining capacity before enabling USB ACM/NCM. With no qualified passive source for those values, the current profile is designed to stop before USB and request poweroff. Physical handoff, poweroff, and USB behavior remain unverified.

## Offline checks

- `make test` includes the offline recovery fixtures and the diagnostic init’s Python tests of archive construction, QEMU command construction, and result parsing. These tests do not start QEMU.
- `make test-bringup` runs the init and Android v2 image tests on synthetic inputs. The image tests also compare a synthetic image against the AOSP tools if both are installed.
- `make test-bringup-kernel` runs the synthetic config checks with Python `libfdt`. The root runner strips both `FRICO_KERNEL_TEST_BUNDLE` and `FRICO_VIRT_USB_TEST_BUNDLE`.
- `make test-bringup-firmware` uses only synthetic ZIP and filesystem fixtures. It requires the [firmware tool prerequisites](firmware/README.md), including the Brotli CLI and `mkfs.ext4` for tests.
- `make test-bringup-rust RUST_TARGET_DIR=/path/to/approved-target` runs the host init policy tests with offline, locked nightly `cargo nextest`. See the [init guide](init/README.md#offline-build) for the toolchain requirements.
