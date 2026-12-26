# Frico ARM64 diagnostic init

The standalone `diag-init` Cargo package provides a short-lived, MIT-licensed Linux PID 1 for an initramfs-only diagnostics image. It keeps its own lockfile and the `diag_init` library. The image builder and kernel remain separate; this directory emits no Android container, uses no kernel modules, and contains no firmware.

## Physical image contract

Use only the statically linked ELF64 LE AArch64 executable `frico-diag-init`, marked with the exact ASCII sequence `FRICO_PHOENIX_DIAG_INIT_PHYSICAL_V1`. The archive contains root:root `init` (regular `0755`), `dev`, `proc`, and `sys` (directories `0755`), and `dev/console` (character `5:1`, mode `0600`). `dev/null` (character `1:3`, mode `0666`) is optional; init never opens it. Keep `/proc` unused. Select `rdinit=/init`, no block root, and only a reviewed local console (PL011 on virt; never the fan UART or an inherited stock console). The binary also checks ARM64 root PID 1 and a RAM-backed `/` before mounting anything. An absent `/sys/class/block` is valid with `CONFIG_BLOCK=n`; any entry blocks the diagnostic.

Enable built-in external gzip initramfs, ELF, OF, sysfs, console, and platform power-off support. Apply the board builder's audited DT, storage, and thermal policy. USB, if qualified later, needs devtmpfs, configfs, TTY, NET, DWC3 gadget/PHY/Type-C support, and the ACM/NCM configfs functions. Keep automatic IP configuration, pstore, and firmware out of the image. Validate these properties for the **effective** kernel configuration and command line.

The diagnostic requires the live DT to identify `pico,phoenix` and `qcom,sm8250`, plus valid readings from all 14 CPU/GPU TSENS zones, three PMIC zones, and a PM8150B battery with capacity, status and pack temperature. It requests power-off if required readings are missing, stale, invalid or duplicated, or if TSENS reaches 80 °C, a PMIC reaches 95 °C, pack temperature reaches 58 °C, or capacity is at most 4%, regardless of charge status. These are test cutoffs for a fanless observation window. A supervisor independent of sampling and USB starts before mounts, expects samples every 200 ms, and requests kernel power-off by 15 seconds since boot. A sample expires 750 ms from sweep start; slow reads cannot renew early values. TTY/kernel stalls cannot hold a userspace join; a hung kernel or unverified platform power-off remains outside the guarantee. Stop codes go to the approved local console on a best-effort basis.

**The current no-storage diagnostic kernel intentionally omits the PM8150B driver that programs the charger.** With no qualified passive source of pack temperature and capacity, the physical init will stop with `missing_battery` before USB configuration. It never substitutes pack voltage or fixture values. If the real prerequisites are established later, the code can bind one ephemeral ACM/NCM gadget, uses no serial descriptor or stock MAC, disables ACM echo and never consumes terminal input. It keeps NCM administratively down with no IP, forwarding, listeners, or bridge. The reporter detaches on stop, expired permission, failure, or exit, without delaying power-off. Output describes USB configuration and netdev registration; Ethernet carrier is **unmeasured**. The independent bounded DT scan classifies each known panel, Adreno, camera or DSP compatible as `declared` (any enabled instance), `declared_disabled` (all instances unavailable, including through disabled ancestors), `absent`, or `unknown` (scan unavailable). Kernel registration/binding is reported separately and does not establish scanout, rendering, tracking, or active cooling.

### PMIC die readings

After the board and storage guards, `battery_driver` runs before ADC discovery. The current profile stops with `MissingBattery` before any temperature conversion by init. A qualified profile must still provide each of the 17 thermal zones exactly once. Init reads the 14 TSENS temperatures through the thermal class. For each PMIC zone it reads `in_temp_die_temp_input` once per sweep from that PMIC's pinned IIO device instead of reading the alarm's `temp`. It verifies the live zone, alarm and ADC5 references, the enabled die channel 6 with 1:1 prescaling, and the unique `die_temp` name. Missing or invalid input stops the diagnostic. A measured 37 °C is valid.

The sysfs mount stays read-only. The kernel [configures ADC5 and requests a conversion](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/iio/adc/qcom-spmi-adc5.c#L235-L269) with the same register writes as a healthy alarm read. This requests a new conversion where the [alarm fallback](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/thermal/qcom/qcom-spmi-temp-alarm.c#L249-L306) would have read only a hardware stage and returned an estimate. It leaves kernel trips and shutdown handling in place. A successful read neither checks alarm-stage readability nor proves physical sample freshness. This path grants no hardware authorization.

## Offline build

Set `PRIVATE_WORK_DIR` to a caller-owned Linux working directory with mode `0700` outside the checkout. Use the installed nightly Rust toolchain, `mold`, `cargo-nextest`, and the `aarch64-unknown-linux-musl` target. The offline build uses the cached version of `libc` pinned in `Cargo.lock`.

```bash
MANIFEST=bringup/init/Cargo.toml
RUSTFLAGS="-Zthreads=4 -Clink-arg=-fuse-ld=mold" \
  cargo +nightly nextest run --manifest-path "$MANIFEST" --offline --locked \
  --target-dir "$PRIVATE_WORK_DIR/cargo" --build-jobs 2
RUSTFLAGS="-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static" \
  cargo +nightly build --manifest-path "$MANIFEST" --offline --locked \
  --target-dir "$PRIVATE_WORK_DIR/cargo" --target aarch64-unknown-linux-musl --release --jobs 2
```

Before handing off the binary, verify the machine/ELF encoding, exact build flavor, and absence of `PT_INTERP` and `DT_NEEDED`. Original code is MIT; the statically linked Rust and musl components retain their upstream terms.

## Diskless QEMU qualification

`frico-diag-fixture` has the distinct ASCII marker `FRICO_ARM64_DIAG_INIT_QEMU_FIXTURE_V1`. It only runs its deterministic samples on Linux `virt` and uses a fixture-only `frico-fixture-case` archive file. Neither executable accepts arguments or environment variables to select another flavor. The fixture uses no physical telemetry, USB or stock devices. The unmodified production ramdisk may also be supplied to verify that the real init refuses QEMU's foreign DT.

Set `VIRT_ARM64_IMAGE` to the audited, unpacked `Image` with the `virt` support described below; see the [kernel bundle handoff](../kernel/README.md#handoff). Set `FIXTURE_ELF` to the built `frico-diag-fixture` executable and `VERIFIED_INITRAMFS` to the `readback/initramfs.cpio.gz` extracted by [boot image verification](../image/README.md#pack-and-read-back). Use the private `0700` `PRIVATE_WORK_DIR` for the harness.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 bringup/init/qemu_fixture.py run \
  --kernel "$VIRT_ARM64_IMAGE" --fixture "$FIXTURE_ELF" \
  --production-initrd "$VERIFIED_INITRAMFS" --work-dir "$PRIVATE_WORK_DIR"
```

The harness requires an already available unpacked ARM64 `Image`, built-in PL011 console and PSCI power-off on `virt`. Both fixture routes pass `debugfs=off`, and neither init mounts debugfs. The harness supplies QEMU's synthetic DT and no guest disk, NIC, USB passthrough, or host shares. Every case requires the expected typed console stop and QMP-confirmed guest power-off. The synthetic cases include separate missing battery, low battery, thermal, deadline and stalled sampler outcomes; none proves physical safety or USB enumeration.

### Guest-local USB software loopback

`frico-diag-usb-fixture` (`FRICO_ARM64_DIAG_INIT_USB_LOOPBACK_V1`) separately links the genuine gadget setup. It requires `linux,dummy-virt`, exactly `dummy_udc.0` and its guest-local `dummy_hcd.0`, plus a separate kernel with built-in dummy HCD, CDC ACM host, USBNET/CDC NCM host, configfs ACM/NCM gadget and devtmpfs. Use a kernel without block devices, IPv4, IPv6, or bridging. The fixture supplies known synthetic safety readings, verifies a known text record on the guest-local CDC ACM host TTY, and observes both NCM interfaces present and administratively down. It checks that IP routing and forwarding interfaces are absent, revokes fixture-only permission, then verifies that the ConfigFS UDC binding is empty and both virtual host interfaces disappeared before the guest powers off. `dummy_udc` can retain its last `state` after unbinding. No QEMU USB device or external networking participates; this does not qualify the PICO 4 USB controller, Type-C, or physical link.

Set `VIRT_USB_ARM64_IMAGE` to `bundle/Image` from the [separately audited virtual USB kernel](../kernel/README.md#optional-arm64-virt-usb-fixture) and `USB_FIXTURE_ELF` to the built `frico-diag-usb-fixture` executable.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 bringup/init/qemu_fixture.py run-usb \
  --kernel "$VIRT_USB_ARM64_IMAGE" --fixture "$USB_FIXTURE_ELF" \
  --work-dir "$PRIVATE_WORK_DIR"
```
