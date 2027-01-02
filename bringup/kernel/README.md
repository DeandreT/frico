# Offline Phoenix diagnostic kernel

This profile builds Linux `phoenix/7.2-15` for the standard consumer PICO 4
(`PICO 4 (phoenix)`, `pico,phoenix`, `qcom,sm8250`) and also retains the
AArch64 `virt` PL011, GIC and PSCI support needed to test a static Linux `/init`.
It is a kernel-and-DTB build; the Android v2 container and external gzip
`newc` initramfs are separate inputs to the boot chain.

**On hardware this profile has no battery capacity or pack temperature.** The
production init's first-USB-bind safety check must therefore fail closed and
request poweroff without binding a gadget. The three PMIC **die** sensors and
the CPU/GPU TSENS zones do not supply pack temperature. Host audit success
does not imply a successful headset boot, actual poweroff or USB enumeration.

For a standalone host test of the pinned Sharp panel and DRM bridge lifecycle,
see [First-light cancellation](first-light/README.md).

## Build

Set `$WORK` to a caller-owned directory with mode `0700` outside the checkout,
with space for the public source, its temporary compressed snapshot, Kbuild
objects, and the verified output bundle. Use LLVM/Clang
21.1.8 in `/usr/lib/llvm21`, `make`, `bwrap`, the Kbuild host tools, `cpp`,
`dtc`, and Python 3.12+ with the system `libfdt` bindings. The source is the
[public Linux tree](https://github.com/overpressure/linux/tree/dc26a086d9744a3fbc6f0adedd0927ea4422a67f);
no proprietary inputs, package installers or prebuilt kernel are used.

The `build` entry points for `phoenix_kernel.py`, `virt_usb_fixture.py`, and
`compat_input_candidate.py` require the matching trusted Linux `frico-rs` from
this checkout
(the `device-tools` binary; see the
[offline Rust build instructions](../../rust/README.md#userspace-workspace--builds)).
Set `FRICO_RS_BIN` to its absolute path, with basename `frico-rs`, or use
`bin/frico-rs` under the current Python `sys.prefix`. The paired executable
and its directory chain must satisfy the standard [artifact engine trust
checks](../../src/frico/_engine.py) and support `artifact python-v1` with
`stage_pinned_package`. A missing or incompatible engine stops the build
before extraction. `audit` and `--help` do not need the engine.

```bash
commit=dc26a086d9744a3fbc6f0adedd0927ea4422a67f
# Verify the peeled release tag equals the commit before first staging.
git ls-remote --tags https://github.com/overpressure/linux.git \
  'refs/tags/phoenix/7.2-15^{}'
umask 077
curl -q --proto '=https' --fail --silent --show-error --max-time 180 \
  --max-filesize 400000000 \
  "https://codeload.github.com/overpressure/linux/tar.gz/$commit" \
  -o "$WORK/phoenix-source.tar.gz"
python3 -B bringup/kernel/phoenix_kernel.py build \
  --source-archive "$WORK/phoenix-source.tar.gz" \
  --workspace "$WORK" --bundle "$WORK/bundle" --jobs 2
```

The paired engine copies and SHA-256-verifies the exact codeload archive,
bounded to 400,000,000 compressed bytes, into a private snapshot. Source
symlinks are accepted. Tar reads only the read-only snapshot, independently
checks its embedded upstream commit ID, and uses the `data` extraction filter.
Build Kconfig against the upstream Gabe defconfig, strictly verify the
resolved diagnostic requests, compile a
Phoenix base DT with `dtc` without `-@`, and build `Image` and `Image.gz`.
The board helper's Bubblewrap isolation binds the source and original DTS
wrapper read-only, provides only a private writable `O=` directory, and
unshares network and other namespaces without binding the user's home.
The diagnostic build does not use the normal full-board driver audit.

## Handoff

```bash
python3 -B bringup/kernel/phoenix_kernel.py audit --bundle "$WORK/bundle"
```

The directory contains exactly `Image`, `Image.gz`,
`sm8250-pico4-phoenix.dtb`, `config`, and `artifacts.json`. The importable
`phoenix_kernel.audit_bundle(Path)` returns the same report as the CLI, with
`verified: true`, actual `sha256` and `sizes` maps keyed by the four payload
filenames, the kernel footprint, and the hardware gates. It raises on any
validation failure; the CLI returns nonzero. Packagers compare all four maps
against their own bounded binary reads and package only those same verified
bytes. The auditor checks the exact gzip/Image pair, the resolved config
embedded in the ARM64 Image, and the Phoenix DT and safety policy independently
of the handoff checksums.

Recheck the real bundle and exercise config and DT negative cases without a VM:

```bash
FRICO_KERNEL_TEST_BUNDLE="$WORK/bundle" \
  python3 -B -m unittest discover -s bringup/kernel -v
```

With the paired `FRICO_RS_BIN` set, the same discovery command also exercises
source custody with synthetic tarballs and a stub Kbuild consumer. It does
not need a real bundle, source download or kernel build for those tests.

## Diagnostic limits

- The kernel cannot create storage-backed block devices (`CONFIG_BLOCK=n`).
  Both UFS nodes are disabled in the DT; no modules, USB storage, persistent
  logging, RTC, or restart-mode writes are enabled. External initramfs remains
  supported without a block layer.
- The diagnostic keeps the fixed 40 MiB ADSP firmware region and disables
  the unused 12 MiB FastRPC heap. [Pinned Linux allocates dynamic regions
  before processing header reservations](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/of/fdt.c#L495-L517).
  The bundle audit requires the disabled heap and its FastRPC reference,
  and rejects active dynamic reservations. Loader edits still require
  independent final-tree checks.
- The pinned SPMI makefile builds its debug translation unit whenever SPMI is
  enabled. `DEBUG_FS_ALLOW_NONE=y` keeps that code buildable while preventing
  debugfs filesystem registration and file creation by default. Use
  `debugfs=off` in the diagnostic boot command line; never allow
  `debugfs=on`, which can override the kernel's default and expose SPMI debug
  controls. Init does not mount debugfs.
- Both SM8250 TSENS providers and the PM8150, PM8150B and PM8150L die sensors
  retain the upstream critical thermal trips. Each PMIC alarm must reference
  its own enabled ADC5 die channel 6 as `thermal`, with 1:1 prescaling.
  Without that input the [alarm driver](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/thermal/qcom/qcom-spmi-temp-alarm.c#L249-L306)
  can report a stage estimate, including 37 °C at startup. The audit checks
  the declarations; it cannot confirm a live ADC conversion.
- The GENI fan MCU UART registers
  without a console or fan commands. PSCI and the existing Phoenix PS_HOLD
  poweroff callback are present. Its probe does not drive PS_HOLD; the kernel
  invokes the callback on explicit shutdown. Physical poweroff is untested.
- The pinned PICO battery driver's probe calls `pico4_jeita_init`,
  `pico4_charge_end_init` and `pico4_memif_init`; omitting DT charging properties
  does not skip all writes. Measuring the ADC battery voltage cannot replace
  capacity and temperature. This profile never binds that driver.
- DWC3 is a USB2-only fixed peripheral with ConfigFS ACM/NCM. The PM8150B
  Type-C/PD block, VBUS booster, role switch, SuperSpeed PHY, and DP are
  disabled. In the pinned TCPM path the VBUS state-sync callback can toggle
  the booster before checking the desired value, so suppressing PD alone
  would not suffice. NCM support is link-layer only (`INET`, IPv6, and
  bridging are off). Physical USB is additionally gated by the init battery
  check.
- Display, Adreno, DSP sensors, cameras, radio, and their accompanying
  firmware are not activated. Their upstream DT descriptions do not prove
  runtime capability. The upstream board identity, symbol destinations and
  memory reservations are preserved.

Frico's original tooling and DT wrapper use MIT. Linux, the upstream DTS and
its includes retain their original terms and notices. This produces local
engineering artifacts only.

## Optional ARM64 virt USB fixture

To check gadget enumeration in a separately authorized QEMU test, build a
distinct `allnoconfig` kernel from the same pinned source archive. Set
`$VIRT_WORK` to a separate caller-owned directory with mode `0700` outside the
checkout. Keep its output bundle separate from the Phoenix bundle. The virtual
kernel is not a Phoenix package input and never includes a board DTB.

```bash
python3 -B bringup/kernel/virt_usb_fixture.py build \
  --source-archive "$WORK/phoenix-source.tar.gz" \
  --workspace "$VIRT_WORK" --bundle "$VIRT_WORK/bundle" --jobs 2
python3 -B bringup/kernel/virt_usb_fixture.py audit --bundle "$VIRT_WORK/bundle"
FRICO_VIRT_USB_TEST_BUNDLE="$VIRT_WORK/bundle" python3 -B -m unittest \
  discover -s bringup/kernel -p test_virt_usb_fixture.py -v
```

The test-only receipt covers raw `Image` and `config` and verifies the
embedded configuration and `-frico-virt-usb-test` kernel release suffix.
The fixture enables the in-guest `dummy_hcd` together with both sides of
ACM/NCM: ConfigFS functions and the host ACM/NCM class drivers. There are no
real USB host or device controller drivers, block devices, IP, bridging, or
packet sockets in this profile. A later guest runner supplies `virt`'s DT,
PL011 console arguments and a static `/init` from its own gzip `newc`
initramfs; no disks, NIC, or USB passthrough are needed. This command builds
and verifies the kernel without launching QEMU.

The pinned tree links Qualcomm ICP and Hexagon platform clients even when
`ARCH_QCOM=n`. The fixture supplies their DMA-BUF and mailbox core APIs to
link unchanged upstream source. Those clients match SM8650 Devicetree nodes
only; the generated `virt` tree has neither node, and the profile enables no
Qualcomm mailbox hardware provider.

## Bootloader trial

`phoenix_kernel.py build` and `audit` accept `--bootloader-trial` for a
separate `-frico-bootloader-trial` profile. It applies `bootloader-trial.config`
last and keeps the board's PM8150 PON node enabled. The audit requires its
existing `mode-bootloader` mapping, power key and built-in reboot-mode driver.
Block storage stays disabled. Default diagnostic audits reject this profile.

[Phoenix reports Fastboot entry](https://docs.overpressure.org/phoenix/docs/internals/kernel/#results)
using [the Linux restart argument](https://github.com/overpressure/phoenix/blob/main/src/reboot/pico4-reboot.c).
The [reboot notifier](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/power/reset/reboot-mode.c)
passes the DT value to the [PON driver](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/power/reset/qcom-pon.c)
for a PMIC register write. It ignores the write result. No BCB or boot-stage
edit is involved. If the write fails or the loader ignores the reason, the
installed boot image may start again. Fastboot entry does not restore stock.
An independent return route is necessary if Linux hangs or USB never appears.

## Opt-in full-board `compat_input` candidate

`compat_input_candidate.py` builds a separate full-board Phoenix candidate from
the same pinned `overpressure/linux` `phoenix/7.2-15` source archive (`dc26a086`)
with `CONFIG_COMPAT=n`. It applies the segregated `GPL-2.0-only` patch series in
[compat-input-gpl/](compat-input-gpl/NOTICE.md) at zero fuzz, merges
`arch/arm64/configs/gabe_defconfig`, `arch/arm64/configs/pico4.config`, and
`compat-input-candidate.config` (`CONFIG_LOCALVERSION="-pico4-compat-input"`),
and builds `Image`, `Image.gz`, and `sm8250-pico4-phoenix.dtb` inside the
unprivileged no-network `bwrap` sandbox. Released `phoenix/7.2-15` pins and
production defaults remain untouched.

```bash
python3 -B bringup/kernel/compat_input_candidate.py build \
  --source-archive "$WORK/phoenix-source.tar.gz" \
  --workspace "$CANDIDATE_WORK" --bundle "$CANDIDATE_WORK/bundle" --jobs 2
python3 -B bringup/kernel/compat_input_candidate.py audit \
  --bundle "$CANDIDATE_WORK/bundle"
FRICO_COMPAT_INPUT_TEST_BUNDLE="$CANDIDATE_WORK/bundle" python3 -B -m unittest \
  discover -s bringup/kernel -p test_compat_input_candidate.py -v
python3 -B bringup/kernel/compat_input_eval.py \
  --bundle "$CANDIDATE_WORK/bundle" --scratch "$CANDIDATE_WORK"
```

The six-file bundle (`Image`, `Image.gz`, `sm8250-pico4-phoenix.dtb`, `config`,
`version`, and `artifacts.json`) verifies `CONFIG_64BIT=y`, `CONFIG_COMPAT`
explicitly disabled, embedded `IKCONFIG` equality, exact DTB parity with the
upstream `phoenix/7.2-15` pin, full-board `audit_board` alignment, and pinned
patch digests. `compat_input_eval.py` boots only the audited candidate `Image`
in headless, network-free ARM64 QEMU `virt` against the `vm/compat-input-init`
ABI diagnostic and `compat-input-check/guest_lifecycle_probe.c` (`fork()` /
`clone()` inheritance, failed/successful `execve()` reset, `EVIOCGBIT` sizing,
and sysfs key formatting). The nested `abi_report.kernel_profile` comes from
the audited candidate after checking the exact guest release and both image
digests. The lifecycle probe checks `EVIOCGBIT(0, 8)` separately from
`capabilities/key`: with only `BTN_SOUTH` (0x130) set, both native and
compat-enabled reads must show `1000000000000 0 0 0 0` (bit 48 of word 4).
See
[compat-input-check/](compat-input-check/README.md) for the standalone
cross-target struct layout and patched-logic host check. Offline host checks
and guest evaluation do not establish physical hardware behavior.
