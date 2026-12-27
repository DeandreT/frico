# Frico ARM64 diagnostic init

The standalone `diag-init` Cargo package provides an MIT-licensed Linux PID 1 for an initramfs-only diagnostics image. It keeps its own lockfile and the `diag_init` library. The image builder and kernel remain separate; this directory emits no Android container, uses no kernel modules, and contains no firmware.

## Physical image contract

Use only the statically linked ELF64 LE AArch64 executable `frico-diag-init`, marked with the exact ASCII sequence `FRICO_PHOENIX_DIAG_INIT_PHYSICAL_V1`. The archive contains root:root `init` (regular `0755`), `dev`, `proc`, and `sys` (directories `0755`), and `dev/console` (character `5:1`, mode `0600`). `dev/null` (character `1:3`, mode `0666`) is optional; init never opens it. Keep `/proc` unused. Select `rdinit=/init`, no block root, and only a reviewed local console (PL011 on virt; never the fan UART or an inherited stock console). The binary also checks ARM64 root PID 1 and a RAM-backed `/` before mounting anything.

After identifying `pico,phoenix` and `qcom,sm8250` in the live device tree, PID 1 waits up to 300 attempts spaced 100 ms apart for a single USB device controller. It mounts devtmpfs and configfs and binds ACM and NCM. It does not need battery or temperature observations, inspect block devices, program the charger, or change USB roles. The kernel remains responsible for hardware thermal protection. The physical reporter runs until shutdown or a fault; the synthetic fixture's 15-second deadline does not apply.

The Phoenix kernel needs built-in initramfs, ELF, OF, sysfs, devtmpfs, TTY, NET, configfs, USB gadget, ACM/NCM and the Qualcomm DWC3 controller and USB2 PHY. The diagnostic DT selects the fixed high-speed peripheral path. No extra init arguments are needed. Check the effective kernel configuration and DT if the controller never appears.

### Recognizing startup on the host

Look for product **Frico Phoenix PID1** (manufacturer `Frico`, shared Linux gadget ID `1d6b:0104`). Match the ACM port belonging to that device. Open it raw with echo disabled. While the UDC reports `configured`, init sends this LF-terminated record about every 200 ms, including for a late reader:

```text
FRICO_DIAG PID1 board=phoenix pid=1 udc=configured telemetry=unmeasured
```

A complete line shows that the physical init reached its reporting loop. The numeric USB ID alone is shared with other gadgets. A Fastboot response, USB enumeration, or NCM registration alone does not confirm receipt. Battery, temperatures, cooling and Ethernet carrier remain unmeasured. The existing `FRICO_DIAG USB` line reports link and NCM state changes. Init leaves NCM down, sets no addresses and offers no command shell.

### Requesting a normal reboot

On a physical image built with reboot support, the connected host may request a normal reboot. After reading the complete beacon, write this single ASCII line on the same raw, read/write ACM descriptor (shown here as shell fd 3):

```sh
printf 'FRICO_PID1_REBOOT_NORMAL\n' >&3
```

Use LF alone. Disable echo and output translation. The request can span reads; extra bytes, including CR, invalidate the whole line. Init discards pending input before the first beacon and resets partial lines when it observes a loss of configuration. After reconnecting, wait for another beacon and send the complete line. The beacon is unchanged from earlier, output-only images. Check which image was booted.

The request uses the `SIGINT` shutdown path. Any attached host can request it. There is no reply or reboot timer. Check independently which OS starts next: a USB disconnect alone cannot confirm a return to stock Android.

`SIGINT` requests reboot. `SIGTERM`, `SIGPWR`, an incompatible board or a gadget failure request power-off. Init attempts to detach the gadget and reports stop reasons on the local console when available. It does not wait indefinitely for a USB worker at shutdown. A kernel stall can still prevent detach or power-off. There is no automatic return to Fastboot on a successful attach.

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

### Guest-local ACM normal reboot request

Build the separate `acm-return` example explicitly. It runs on `linux,dummy-virt` with a single dummy controller. It links the physical reporter, input parser and shutdown function, while retaining a distinct fixture marker. The ordinary USB fixture remains output-only.

```bash
RUSTFLAGS="-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static" \
  cargo +nightly build --manifest-path bringup/init/Cargo.toml --offline --locked \
  --target-dir "$PRIVATE_WORK_DIR/cargo" --target aarch64-unknown-linux-musl \
  --release --example acm-return --jobs 2
python3 -B bringup/init/qemu_fixture.py run-return \
  --kernel "$VIRT_USB_ARM64_IMAGE" --work-dir "$PRIVATE_WORK_DIR" \
  --fixture "$PRIVATE_WORK_DIR/cargo/aarch64-unknown-linux-musl/release/examples/acm-return"
```

For a modular Debian 13 arm64 guest, use its unpacked kernel and add `--debian-modules /path/to/lib/modules/<release>/kernel` from the same trusted package. The runner includes only the listed `.ko.xz` USB dependencies and loads them inside the diskless guest. Debian can include IP and block support; QEMU supplies no disks, network devices or USB passthrough. Both NCM interfaces must stay down.

One raw guest `ttyACM0` descriptor receives the exact production beacon, sends a CRLF near miss, then splits the valid request before its final LF. Further beacons must arrive without echo after each incomplete or invalid input. The test requires the reporter’s SIGINT request, an empty ConfigFS binding, disappearance of both host interfaces and a QMP guest reset. The production beacon identifies the wire format here; the fixture never selects a Phoenix board or verifies a headset reboot or stock return.

### Opt-in bootloader trial

The `bootloader-trial` Cargo feature makes a separate `frico-bootloader-trial`
binary and `acm-bootloader` example available. It leaves the diagnostic binary
on normal reboot. To exercise the guest, replace `--example acm-return` above
with `--features bootloader-trial --example acm-bootloader`, point `--fixture`
at `examples/acm-bootloader` and add `--bootloader-trial` to `run-return`.
The runner requires Linux to log `Restarting system with command 'bootloader'`
after detach, followed by a guest reset. QEMU has no Phoenix PMIC or retail loader.

The physical trial requires Phoenix and an exact `bootloader` token in
`/sys/class/reboot-mode/qcom-pon/reboot_modes` before USB setup. Its beacon is
`FRICO_TRIAL PID1 board=phoenix pid=1 udc=configured return=bootloader` plus LF.
Only `FRICO_PID1_REBOOT_BOOTLOADER` plus LF requests `RESTART2("bootloader")`.
The normal command is ignored. A signal or a returned syscall takes the
poweroff path. See the [kernel profile](../kernel/README.md#bootloader-trial)
for what can happen even when the syscall succeeds.

### Observe an already-running trial from Linux

Use a trusted direct USB connection and replace `1-3` with its port. Once
the trial has enumerated and the ACM tty is accessible, run from the repository:

```sh
python3 -IB bringup/init/trial_acm.py 1-3
```

The command checks `Frico Phoenix bootloader trial` (manufacturer `Frico`,
`1d6b:0104`, configuration 1, ACM 0/1 and NCM 2/3). It opens only the
matching ACM tty, exclusively and raw with echo off. It sends no serial data
by default and waits up to ten seconds for a fresh, complete trial line.
The beacon shows that PID 1 reached its reporting loop. USB descriptors
and the beacon do not authenticate the peer.

To request return, add `--reboot-bootloader`. The command asserts DTR and
RTS, discards queued input and waits for its own matching beacon. It sends
the LF-terminated request. PID 1 reads once per 200 ms tick. If the write
has drained and the trial is still present after one second, the command
discards queued input again. It retries once only on a new complete beacon
within the next second and a matching device and tty on the same connection.
The retry message means the first attempt had no observed detach.

The same tty stays raw with echo off while Linux drains pending writes
(up to two seconds) and the command watches for the original USB device to
detach (ten seconds total after writing). A tty hangup alone is insufficient.
If the device stays present, the command exits nonzero. Even an observed
detach leaves the next boot unconfirmed. The ordinary diagnostic and
full-root service use different products and protocols.
