# PICO 4 bring-up

On a standard consumer PICO 4 with an engineering bootloader, [early RAM boots](../docs/pico4-stock-restore.md#graphical-login-from-ram) failed to show a picture. A later [streamed Frame boot showed Steam setup](../docs/pico4-stock-restore.md#visible-steam-setup-from-ram) with the SteamVR CV files excluded. The cause remains open. A separate [flashed diagnostic](../docs/pico4-stock-restore.md#flashed-diagnostic-and-android-return) reached Linux PID 1. [Temporary launches reused persistent internal storage](https://github.com/DeandreT/frico/issues/688#issuecomment-8181679642). This establishes neither normal Frico boot nor exact stock rollback.

Use temporary boot only where the loader supports and authorizes it. The [boot and recovery guide](../docs/pico4-stock-restore.md#choose-a-test) distinguishes transfer from startup and explains what changes if you write a partition.

## Read-only evidence and private firmware

- Use the [offline recovery assessors](../docs/pico4-recovery-evidence.md) on a sanitized probe. Coherent boot properties can record that a PICO 4 candidate was observed already unlocked; the OEM eligibility flag is separate. An already-unlocked observation calls for no additional unlock, and does not establish an authorized Linux handoff.
- Compare available recovery files with the roles you might change. File matches measure coverage; they cannot predict whether a restore tool will work. Shared-file backups have [separate limits](../docs/pico4-backup.md).
- [Private firmware staging](firmware/README.md) selects parts from a lawfully obtained full stock PICO OS 5.13.8 ZIP for `phoenix_ovs`. Supply an independently recorded whole-ZIP SHA-256 or explicitly select `--expected-component-set b10102` or `--expected-component-set b10113`. Component mode checks the archive length and the exact SHA-256 and size of the modem image, Bluetooth image, and reconstructed raw vendor image only. It does not verify the whole ZIP or authenticate the publisher. Start with inventory mode and keep the ZIP and any extracted output private and outside the checkout. Per-unit calibration and runtime audio exports are separate inputs; the RAM-only diagnostic needs none of these files.

## RAM-only diagnostic

The component guides describe the [no-block kernel and DTB](kernel/README.md), [static Rust init](init/README.md), and [Android v2 image builder and verifier](image/README.md). The diagnostic image combines an audited kernel and DTB with a minimal initramfs. It contains no storage-backed root or SteamOS userspace. Host verification and diskless QEMU fixtures cover artifact structure and selected init behavior. Synthetic values are useful for testing branches; label their source so they cannot be mistaken for measurements.

The [kernel](kernel/README.md) and [init](init/README.md) guides describe the selected profile's storage, charging, USB and shutdown behavior. The physical reporter can bind ACM/NCM without battery readings and runs until shutdown or a fault. Look for the [PID 1 record on the matching ACM port](init/README.md#recognizing-startup-on-the-host). A USB interface may come from the loader or the payload. Missing USB output alone cannot establish where execution stopped.

## Frame and Steam

Frico publishes the tools and overlays. Supply the Frame root, proprietary runtimes and device firmware separately as needed, and keep them private.

- **System root:** Compare the [temporary streamed root](full/README.md) with [storage-backed Frame](full/STORAGE.md) for persistent `/home` and `/var`.
- **Display comparison:** Follow [Phoenix assembly](full/ASSEMBLY.md), [verified CV exclusion](full/CV.md) and [stream transfer](full/README.md#transfer) for the graphical RAM profile. The [isolated display control](full/README.md#isolated-display-control) replaces graphical login with a test pattern. Keep both separate from the [installed profile](full/ASSEMBLY.md#profile-selection).
- **Compatibility:** See [Steam Linux Runtime 4](steam-play/STEAMRT4.md), [Windows probes under ARM64 Proton](steam-play/proton/README.md) and [Proton on persistent Frame storage](steam-play/proton/PERSISTENCE.md). These checks run outside the Steam client and do not establish Steam-managed gameplay.

## Installation and recovery

The [temporary installer](install/README.md) replaces `userdata` and `boot` in separate operations. Staging Linux destroys Android data even if stock `boot` stays in place. A [temporary trial](full/INSTALLED-TRIAL.md) can reuse that storage. Preserve Linux files separately before recovery. Each guide requires its own authorization, original backups and verified evidence. Stop and preserve the evidence if the state is uncertain.

- **Stock `boot`:** If `userdata` is staged for Linux, changed, partially restored or uncertain, **do not select START, reboot or force a restart**. Android may reformat it. Keep any Fastboot connection. For a used guarded trial, check [stock-boot userdata recovery](ufs/STOCK-RECOVERY.md) for eligibility.
- **Installed Frico `boot`:** To recover saved Android data after a completed guarded installation, keep the paired Frico `boot` in place. Follow [paired RAM recovery](ufs/PAIRED-RECOVERY.md) to restore and verify all original `userdata` before considering the separate return to Android `boot`.
- **Boot alone:** The [boot-only restore](install/RESTORE.md) has separate prerequisites. It leaves Linux `userdata` in place and breaks the pairing needed for data recovery. No boot or partition check guarantees Android startup, decryption or recovery of apps and files.

## Offline checks

- `make test` includes the offline recovery fixtures and the diagnostic init’s Python tests of archive construction, QEMU command construction, and result parsing. These tests do not start QEMU.
- `make test-bringup` runs the init and Android v2 image tests on synthetic inputs. The image tests also compare a synthetic image against the AOSP tools if both are installed.
- `make test-bringup-kernel` runs the synthetic config checks with Python `libfdt`. The root runner strips both `FRICO_KERNEL_TEST_BUNDLE` and `FRICO_VIRT_USB_TEST_BUNDLE`.
- `make test-bringup-firmware` uses only synthetic ZIP and filesystem fixtures. It requires the [firmware tool prerequisites](firmware/README.md), including the Brotli CLI and `mkfs.ext4` for tests.
- `make test-bringup-rust RUST_TARGET_DIR=/path/to/approved-target` runs the host init policy tests with offline, locked nightly `cargo nextest`. See the [init guide](init/README.md#offline-build) for the toolchain requirements.
