# Frico Isolated ARM64 Runtime Harness (`vm/`)

MIT-licensed Python harness (**Python 3.11+** for the integrated repository workflow; standalone `vm/` supports Python 3.10+) for booting pinned FOSS `aarch64` userspace inside an isolated, headless, network-free `qemu-system-aarch64` system VM. The boot workflows use the Python standard library; the optional Gamescope check uses Pillow to verify its PNG.

Offline workflows:

1. **Unmodified native filesystem boot check (`native-boot --bundle-dir PATH --inputs-dir PATH`):** Boots an already-verified Frico native board bundle ([`native/`](../native/)) and its unmodified, test-free ARM64 `ext4` rootfs ([`system/base/`](../system/base/) + [`target/`](../target/)) strictly read-only on emulated NVMe with genuine Steam Frame `systemd` PID 1 from the native disk and ephemeral external instrumentation only.
2. **Joint Steam Frame + PICO 4 `ext4` (`run --root-mode ext4 --steamframe [--enable-xr] [--xr-driver-probe-bin PATH]`):** Assembles an instrumented read-only NVMe `ext4` test root combining the pinned `phoenix/7.2-15` (`7.2.0-pico4`) kernel, Steam Frame `systemd 257.7-2.2` ([`steamframe/`](../steamframe/)), curated PICO 4 overlay ([`target/`](../target/)), and optional OpenXR / OpenVR driver / Basalt VIT / `monado-service` checks ([`xr/`](../xr/)).
3. **Standalone `ext4` (`run --root-mode ext4`):** Direct read-only NVMe `ext4` boot with `/init` and optional overlay/init/systemd hooks.
4. **Baseline initramfs (default):** Minimal deterministic `cpio.gz` initramfs boot with the pinned Debian 13 ARM64 generic kernel and Holo Core userspace.
5. **[Optional Gamescope software frame](GUEST_GAMESCOPE.md):** Boots pinned Phoenix and a separate software-only initramfs to capture and verify a 320×240 Xwayland client using stock Gamescope and CPU Lavapipe.
6. **[Optional visible OpenXR stereo](GUEST_XR_VISIBLE.md):** Checks both eye patterns in a stock Gamescope screenshot during live Monado XCB projection in the ARM64 guest.
   **[Translated visible stereo](GUEST_FEX_VISIBLE.md)** runs an x86-64 client through FEX with guest-local Wayland SHM buffer renewal.
7. **[Guarded Wine Vulkan fixture](guest-fex-wine-vulkan/README.md):** Explicitly select a source-built FEX host thunk for a fixed offscreen AMD64 PE and two omission controls. Guest execution requires a separate flag.
8. **[Wine desktop layer](guest-wine-desktop/README.md):** Add x86-64 X11 and font support to an ARM64 Gamescope image, or exercise the launcher with a Windows window and independently checked text and tiles.
9. **[Direct3D 9 layer](guest-wine-d3d9/README.md):** Add x64 DXVK to the Wine desktop and check depth-tested geometry in an independent Gamescope screenshot.
10. **[Direct3D 11 and DXGI layer](guest-wine-d3d11/README.md):** Run x64 applications with paired DXVK DLLs and check Shader Model 5 output through a Windows flip swapchain.

## Scope & Isolation

- **Host QEMU ARM64 `virt` only:** Not PICO 4 hardware, SteamVR, or a flashable device image (`boot_ready=false`, `suitable_for_device_deployment=false`, `pico4_hardware_booted=false`, `steamvr_executed=false`). Zero proprietary Valve, PICO, or Qualcomm blobs, firmware, credentials, or EULA-gated downloads.
- **VM & staging confinement:** Invokes `qemu-system-aarch64` with `-machine virt,gic-version=3 -nodefaults -nographic -display none -monitor none -serial stdio -nic none -no-reboot`, zero host shares or physical devices, and a bounded timeout. Private (`0600`) `ext4` images are attached strictly read-only via JSON `-blockdev` (`file` + `raw`, both `read-only: true`, `rootflags=ro,noload`) and verified for before/after SHA-256 equality. Upstream packages are SHA-256 verified and extracted offline without executing upstream binaries or `.INSTALL` scripts on the host.
- **Non-deployment test fixtures:** Smoke units (`SuccessAction=poweroff`), synthetic `/etc/machine-id`, and the mock OpenXR runtime fixture are strictly for isolated QEMU testing.

## Joint Verified Workflow (`--root-mode ext4 --steamframe`)

Combines four verified layers into one read-only NVMe `ext4` image:

1. **Steam Frame `systemd 257.7-2.2` PID 1** (`steamframe/src/frico_steamframe/systemd_vm.py`, Frame `bash-5.3.3-3`, `filesystem-2021.12.07-1.26` with `ID=steamos` / `VERSION_CODENAME=holo`, smoke units).
2. **Supplemental Holo Core libraries/tools** (`vm/manifests/holo_core_aarch64_preview.json`) plus, with `--enable-xr`, `openxr`, `jsoncpp`, `gcc-libs`, and the pinned `vulkan-icd-loader` delta (`xr/tools/real_monado_openxr_diag.py`).
3. **Curated PICO 4 `target/` overlay** staged and verified via `frico_target.stager.stage_pico4_target(..., profile="default")` and `frico_target.verifier.verify_staged_target(...)` (omits hardware services and uncropped `pico4-base` presets).
4. **Joint verification unit (`frico-vm-joint-probe.service`):** Ordered `Before=frico-steamframe-report.service`. Verifies kernel release, read-only `ext4` mount, target digests, and bidirectional serial handshake.
   - With **`--enable-xr`**, runs three OpenXR checks while preserving `/etc/openxr/1/active_runtime.json -> /usr/share/openxr/1/openxr_monado.json`: explicit mock simulation (`XR_RUNTIME_JSON=/etc/openxr/frico_mock_runtime.json`), absent-runtime negative check, and the real PICO 4 `libopenxr_monado.so` client-ABI check (46 extensions, `XR_ERROR_RUNTIME_FAILURE` with absent IPC — no `monado-service`, GPU, or live OpenXR instance).
   - With opt-in **`--xr-driver-probe-bin PATH`** (requires `--root-mode ext4 --steamframe --enable-xr`), reuses `frico_xr_driver.smoke.verified_driver_guest_entries` (preferring Steam Frame versions for `libdrm`, `systemd-libs`, and `wayland`, verifying exact byte/mode identity on `target/` overlaps with zero overlay replacement) and runs three additional read-only ABI/linkage checks inside the guest:
     - `driver_monado.so` `HmdDriverFactory` ABI check (11 OpenVR interface versions, unsupported interface `rc=105`, `init_called=false` — never calls `Init()`).
     - `libbasalt.so.2.0.1` `--vit` check (VIT `2.0.1`, 9 VIT exports, `tracking_api_called=false`).
     - `/usr/bin/monado-service` dynamic loader linkage check (`LD_WARN=yes LD_BIND_NOW=yes /usr/lib/ld-linux-aarch64.so.1 --list`, zero missing libraries or undefined symbols, `service_launched=false` — never activates the daemon).

Verified `--steamframe` mode rejects `--overlay-dir`, `--verified-overlay-dir`, `--init-path`, `--systemd-unit`, `--allow-unpinned-kernel`, and generic Debian kernel profiles.

### Inputs & Cross-Compiling ARM64 Probes

Set up private directories outside the repository (`INPUTS` must be a new path; `fetch-inputs --dest` creates it and refuses existing directories), then fetch pinned FOSS inputs and unpack the OpenXR headers:

```bash
BASE_DIR="$(mktemp -d)"
INPUTS="$BASE_DIR/inputs"
XR_OUT="$BASE_DIR/xr-out"
WORK="$BASE_DIR/work"
mkdir -p "$XR_OUT/oxr-headers" "$WORK"

# Preview the pinned URLs/digests offline with --dry-run, or omit --dry-run to fetch
# (omit --include xr-runtime if not using --xr-driver-probe-bin)
python3 tools/frico_dev.py fetch-inputs --dest "$INPUTS" --steamframe --include xr-runtime

# Extract OpenXR headers from the verified openxr package for cross-compilation
tar --zstd -xf "$INPUTS/openxr-1.1.53-1-aarch64.pkg.tar.zst" -C "$XR_OUT/oxr-headers" usr/include/openxr
OXR_INC_PARENT="$XR_OUT/oxr-headers/usr/include"
```

Cross-compile the optional ARM64 fixtures offline (`$OXR_INC_PARENT` contains `openxr/`). The probe needs `make`, nightly Rust/Cargo with matching `rust-src` and offline dependencies, libclang, and Zig. Zig also builds the mock directly.

```bash
# Keep all build, compiler scratch, and Zig cache output under the private directory.
mkdir -p "$BASE_DIR/tmp"
export TMPDIR="$BASE_DIR/tmp"
export ZIG_LOCAL_CACHE_DIR="$BASE_DIR/zig-local"
export ZIG_GLOBAL_CACHE_DIR="$BASE_DIR/zig-global"
export CARGO_BUILD_BUILD_DIR="$XR_OUT/cargo"

# OpenXR probe CLI + mock runtime (--enable-xr)
make -C xr linux-arm64 OUT_DIR="$XR_OUT" OPENXR_INCLUDE_DIR="$OXR_INC_PARENT/openxr"

zig cc -target aarch64-linux-gnu.2.31 -std=c11 -Wall -Wextra -Werror -Wpedantic -O2 \
  -shared -fPIC -fvisibility=hidden -I"$OXR_INC_PARENT" \
  xr/tests/mock_openxr_runtime.c \
  -o "$XR_OUT/libfrico_mock_openxr_runtime.so"

# Optional OpenVR driver / Basalt VIT smoke probe (--xr-driver-probe-bin; requires /usr/include/openvr)
PYTHONPATH=xr/driver python3 -c '
import sys
from pathlib import Path
from frico_xr_driver.smoke import compile_smoke_probe

out = Path(sys.argv[1])
compile_smoke_probe(
    out / "frico-driver-smoke-aarch64",
    work_dir=out / "drv-build",
    arch="aarch64",
)
' "$XR_OUT"
```

### Running Offline

```bash
# 1. Verify flat inputs offline (omit --xr-driver-probe-bin for baseline --enable-xr)
PYTHONPATH=vm python3 -m frico_vm verify-inputs \
  --root-mode ext4 --steamframe --enable-xr \
  --inputs-dir "$INPUTS" \
  --xr-probe-bin "$XR_OUT/frico-xr-probe-aarch64" \
  --xr-mock-runtime "$XR_OUT/libfrico_mock_openxr_runtime.so" \
  --xr-driver-probe-bin "$XR_OUT/frico-driver-smoke-aarch64"

# 2. Boot isolated ARM64 QEMU system VM and validate console + RO ext4 integrity
PYTHONPATH=vm python3 -m frico_vm run \
  --root-mode ext4 --steamframe --enable-xr \
  --inputs-dir "$INPUTS" \
  --xr-probe-bin "$XR_OUT/frico-xr-probe-aarch64" \
  --xr-mock-runtime "$XR_OUT/libfrico_mock_openxr_runtime.so" \
  --xr-driver-probe-bin "$XR_OUT/frico-driver-smoke-aarch64" \
  --workdir "$WORK"

# 3. Forced negative failure path (exits 2 after clean systemd poweroff)
PYTHONPATH=vm python3 -m frico_vm run \
  --root-mode ext4 --steamframe --enable-xr \
  --probe-mode force-fail \
  --inputs-dir "$INPUTS" \
  --xr-probe-bin "$XR_OUT/frico-xr-probe-aarch64" \
  --xr-mock-runtime "$XR_OUT/libfrico_mock_openxr_runtime.so" \
  --workdir "$WORK"
```

Omitting `--enable-xr` runs the joint kernel + systemd + `ext4` + curated `target/` boot without XR binaries.

## Stock user manager on the native ARM64 disk

With the matching `FRICO_RS_BIN`, verified user-service bundle, pinned public
bootstrap packages and a private scratch directory, run from the repository root:

```sh
PYTHONPATH=vm:native/src python3 vm/tests/native_user_qemu.py \
  --bundle "$BUNDLE" --inputs-dir "$INPUTS" --work-dir "$WORK"
```

`stock_user=True` selects one reviewed disk and the normal vendor-default
`/sbin/init` boot. The guest checks all 40 files and three links against the
installed ext4 lower and merged view, rejecting upper replacements before
and after the proof. Only the locked `frico-user` account, home and finite
probe unit are added for this check in RAM. The guest starts `user@1000.service`
and checks the stock `systemd-user` PAM session through logind, cgroup
delegation, private bus ownership and broker processes. It observes the
user manager's `/usr/bin/sleep 8` process while running and verifies the
same PID exited successfully with no failed user units. This exercises
manager registration, without interactive login or persistent activation.
Run the PICO lifecycle separately on its own pinned image.

### Opt-in Android v2 delivery of the stock user session

This Linux x86-64 check uses a separate `android-user` init feature. The
default native, GPT and diagnostic profiles do not select it. Keep the
stock user inputs, paired `FRICO_RS_BIN`, offline Cargo cache and static
AArch64 musl toolchain above. The new verifier is a standalone crate.
From the repository root, with a private `TARGET` directory:

```sh
export RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
export RUSTFLAGS="-Zthreads=4 -Clink-arg=-fuse-ld=mold"
cargo +nightly nextest run --offline --locked --target-dir "$TARGET" \
  --manifest-path vm/android-verify/Cargo.toml
cargo +nightly nextest run --offline --locked --target-dir "$TARGET" \
  --manifest-path vm/native-boot-init/Cargo.toml --features android-user
cargo +nightly build --release --offline --locked --target-dir "$TARGET" \
  --manifest-path vm/android-verify/Cargo.toml
```

Use the reviewed host build once per source/toolchain pairing. Bind that
executable read-only at `/inputs/android-verify` in the offline sandbox.
The runner checks its SHA-256 and the installed AOSP `mkbootimg`, certificate
helper and QEMU 11.1.4 pins. With nested unprivileged Bubblewrap available,
run `PYTHONPATH=vm:. python3 -B -m unittest tests.test_native_android`.
The paired tests use synthetic inputs and paused, firmware-free `dumpdtb`
only. Without the verifier the paired cases skip.

For a separately authorized guest, also bind the qualified `virt_boot.LOADER`
read-only at `/inputs/u-boot.bin`. Use a private work directory. The operator
can retain the bounded capture on every exit by passing a fresh
`AndroidCapture()` to `tests.native_android_qemu.qualify(bundle, inputs,
work, capture)` and handling it in `finally`. Keep evidence private. The
equivalent foreground invocation prints only a summary:

```sh
PYTHONPATH=vm:native/src:. python3 -B vm/tests/native_android_qemu.py \
  --bundle "$BUNDLE" --inputs-dir "$INPUTS" --work-dir "$WORK"
```

The fixed machine has two Cortex-A76 CPUs, 768 MiB of RAM and single-threaded
TCG. The preparation helpers run without the root or firmware. AOSP writes
the complete image to a memfd. Rust checks the sealed bytes, legacy ID,
padding and pinned virtual DT. Only QEMU receives the sealed whole-disk
NVMe root, read-only at both block layers. There is no host kernel, initrd,
command line, disk writer or image export option.

`bootm 43fff000 43fff000 40000000` uses the live QEMU DT. The raw kernel
starts at `0x44000000` with resident end `0x4d990000`. The compressed
bootstrap (at most 16 MiB) starts at `0x4c78d000` in future BSS, followed
by the 1 MiB virtual DT. Require XIP and relocation before entering Linux:
ramdisk load address `0x55000000`, header DT address `0x57000000`, final DT
and ramdisk above `0x60000000` and below relocated U-Boot. At `loglevel=4`
the guest compares the exact DT bootargs (NUL) and procfs command line
(newline), PL011 console, PSCI/HVC and relocated initrd bounds. The fresh
nonce binds those observations to the existing user proof. Require one QMP
guest shutdown, exit zero within 120 seconds and at most 1 MiB per stream.
This check makes no physical boot claim.

### Opt-in virtual USB root

Use the same sealed Android v2 stock-user procedure above with `--usb-root`
or `qualify(bundle, inputs, work, capture, usb_root=True)`. The default
remains NVMe. This mode changes only the VM root transport and its evidence;
U-Boot still consumes the Android image from guest RAM. It does not test
physical USB boot, firmware USB discovery, host devices or passthrough.

Keep the fixed read-only `/inputs/android-verify` binding. NVMe accepts
only the original 540,184-byte verifier (SHA-256
`b7e42a32b16093987e2e924162cb13c4e7a04a3115ad30560e168206db6af73b`).
USB also accepts the reviewed 540,016-byte native Linux x86-64 release
build (`26bb84fd868ee8dc1aaa807c6ba16837ed2eae9c49e69f755098be1aabd8429a`).
Both use the same standalone crate, lockfile, arguments and three Rust
sources. Use the locked offline nightly release procedure above. Linker
versions and flags can change the output; source identity alone does not
qualify a build. The image and serial checks must use the same approved
digest selected at preflight. All other tool pins stay fixed.

The file and raw nodes stay read-only. One `qemu-xhci` controller presents
one `usb-storage` device on port 1 with `removable=on` and serial
`FRICO-USB-ROOT-1`. QEMU implements USB Bulk-Only Transport (BOT) with
an emulated SCSI disk. The guest needs built-in PCI xHCI, USB storage,
SCSI disk and ext4 support. There is no alternate controller or fallback.

The `usb-root` feature requires its exact initramfs marker and the vendor
stock-user profile. PID 1 waits up to eight seconds for `/dev/sda` (8:0).
It checks the sysfs aliases, whole-disk sector count, removable and read-only
bits, `sd`, USB interface `08:06:50`, `usb-storage`, serial and PCI
`xhci_hcd` ancestry before mounting. A second disk, partition, extra USB
peripheral or conflicting marker fails selection. The probe rechecks the
topology, the same read-only `noload` ext4 lower and the retained writable
tmpfs backing. Require both USB markers, the live nonce, the Android and
user-manager witnesses, unchanged disk hashes and clean shutdown. Retain
the bounded capture in `finally`, including on discovery failure.

For source-only fixtures, use the nightly nextest command above for
`vm/native-boot-init/Cargo.toml` with `--features usb-root`, then run
`PYTHONPATH=vm:native/src:. python3 -B -m unittest tests.test_native_usb_root`.
These checks use synthetic sysfs and console data and do not qualify a
kernel or launch a VM.

## Offline NetworkManager and iwd readiness

For the independently assembled `--include-wifi` variant, use
`vm/tests/native_wifi_qemu.py` with the same arguments and environment as the
stock user check. `stock_wifi=True` requires `stock_user=True` and its own
reviewed disk. Loopback must be up and the only usable interface. The pinned
kernel can also create `teql0`; the guest checks its exact virtual path,
device absence, type, flags, down state and inactive carrier history before
and after service observations. If NetworkManager lists it, it must be an
unmanaged generic device with no active connection. The wireless PHY list
must be readable and empty. After the PAM and user-service
checks it starts the installed units without enabling them. It compares their
live executables, MainPIDs and unique system-bus owners across read-only calls,
checks NetworkManager's effective `wifi.backend=iwd` and `Startup=false`, and
rejects wireless devices or adapters. The report separates UID 1000's Startup
and iwd object reads from root's observations. A read denial is reported;
a timeout or malformed reply fails the proof. This says nothing about permission
to change connections, radio operation or connectivity.

## PICO-only OpenVR lifecycle in the native guest

For the exact [combined FOSS image](../native/README.md#pico-only-openvr-driver-in-the-combined-ext4),
use the paired `FRICO_RS_BIN`, native boot prerequisites, and the
[pinned public header and ARM64 cross tools](../xr/driver/OPENVR_LIFECYCLE.md).
The opt-in test accepts only the reviewed whole-image digest and verified
PICO-only selection. It snapshots the pinned kernel and disk privately and
builds the existing lifecycle probe offline for the external initramfs.

```bash
PYTHONPATH=vm:native/src python3 -B vm/tests/native_pico_qemu.py \
  --bundle /work/native --inputs-dir /work/inputs \
  --work-dir /work/private --openvr-header /work/openvr_driver.h
```

The vendor-default guest runs a fixed service in RAM. GNU `chroot` drops to
numeric UID/GID 1000 with no supplementary groups before guest Python or
the driver runs. The private view binds the guest's `/usr` and `/etc`
read-only and omits hardware paths. Each child checks its credentials,
zero capabilities and `no_new_privs` before exec. The receiver checks the
kernel-supplied PID/UID/GID on each lifecycle reply.

Expected results: missing settings (105), HMD absent (108) despite the
simulation controls, no registered devices or pose callbacks, and successful
`dlclose`. A failed `Init` never calls provider `Cleanup`. The guest checks
direct Basalt VIT, GTK2 and IBus exports, OpenVR paths, the driver manifest,
controller profile, both bindings and the Frame reference. The SteamVR
remapping link stays unresolved. This does not test login, a user manager,
hardware, tracking, or a SteamVR client. The guest must power off within
120 seconds with both the private disk and original image unchanged.

## Unmodified Native Filesystem Boot Check (`native-boot`)

Verifies booting a clean, unmodified Frico native ARM64 filesystem (`frico_system_base` + `frico_native --assemble-rootfs`) strictly read-only under QEMU `virt,gic-version=3` using the bundle's pinned `board/Image.gz` (`7.2.0-pico4`).

- **Zero native disk mutation:** Runs `frico_native.verify_native_bundle` read-only, audits the `ext4` manifest to refuse baked-in VM/test/mock/synthetic-ID artifacts, attaches the `ext4` disk read-only at both JSON `-blockdev` layers (`file` and `raw`), and verifies before/after byte-identity (`SHA-256` and size).
- **External ephemeral instrumentation (fully disclosed):** A live run builds the locked, static ARM64 [`native-boot-init`](native-boot-init/) with cached nightly Cargo and the installed `aarch64-unknown-linux-musl` target. `--verify-only` needs neither Cargo nor QEMU. The temporary private (`0600`) initramfs contains that `/init`, pinned Holo Core `busybox` + `glibc` from `--inputs-dir`, and the bounded transient payload. PID 1 waits at most eight seconds for `/dev/nvme0n1`, mounts the ext4 `ro,noload`, stages `frico-native-check.target`, units, and the bounded in-guest `/run/frico-native-check/probe` and `/run/frico-native-check/report` (plus `/run/frico-native-check/standalone-unpriv` when `--ephemeral-overlay` runs on an image carrying the verified standalone pair) from the same verified static binary on `/run` tmpfs, and moves `/run` into `/sysroot/run`. A required setup failure stops the guest before handoff. On success, pinned BusyBox performs `switch_root` to the disk's `/usr/lib/systemd/systemd` with that target. The bootstrap and payload are never installed on the disk.
- **In-guest verification without fake apps:** Orchestrated by `/run/frico-native-check/probe` invoking only genuine native rootfs binaries (`bash`, GNU `coreutils`, `systemctl`, `getconf`, `ld-linux-aarch64.so.1`, `dbus-send`, `busctl`) as tested subjects to verify kernel release, genuine `systemd` PID 1, `steamos`/`holo` identity, direct RO NVMe `ext4` mount, zero VM artifacts on `/`, key native file digests, real `ld.so --list` linkage across native PICO 4 XR/Vulkan/Monado/Basalt/HexagonRPC ELF binaries (without executing daemons), serial handshake, and clean `systemd-shutdown` poweroff. When present in the native image, `native-boot` independently permits the exact verified manual DSP helper (`/usr/libexec/frico/pico4-dsp-runtime`, mode `0755`, verified by digest/metadata only and never executed or activating services) and/or the opt-in verified standalone pair (`/usr/libexec/frico/pico4-monado-standalone` + disabled-by-default `/usr/lib/systemd/user/frico-pico4-monado.service`), while still rejecting unknown/test entries under `/usr/libexec/frico`; when the standalone pair is present, it runs `/usr/libexec/frico/pico4-monado-standalone --check --format json` offline in-guest (requiring exit `2`, valid JSON `ready: false`, and `board_identity: false`, no launch). Optional `--xr-probe-bin` and `--xr-driver-probe-bin` stage external ARM64 ABI probes strictly in `/run` tmpfs (no mock runtime, no `Init()`, no tracking calls).
- **Opt-in disposable RAM overlay (`--ephemeral-overlay`):** Keeps the default strict read-only `native-boot` path unchanged while allowing an opt-in run against a `pico4-runtime` native disk. The external bootstrap mounts the read-only NVMe `ext4` at `/run/frico-native-lower` (`ro,noload`) beneath an empty in-RAM `tmpfs` `upper`/`work` `overlayfs` at `/`, proves lower-disk read-only enforcement and RAM-only writability plus before/after host `ext4` SHA-256 identity, and exercises genuine guest `systemd-sysusers.service` (`dbus` user), `ldconfig.service` (`/etc/ld.so.cache`), `systemd-random-seed.service` (byte count only), and the system D-Bus broker. When the verified standalone pair is present, `--ephemeral-overlay` runs `/usr/libexec/frico/pico4-monado-standalone --check --format json` through the bounded static `/run/frico-native-check/standalone-unpriv check` wrapper inside a temporary unprivileged `DynamicUser=yes` service with a verified non-symlink private mode-`0700` `XDG_RUNTIME_DIR` (requiring `ordinary_user=true`, `runtime_dir=true`, `rc=2`, `ready=false`, `board_identity=false`, no launch).
- **System D-Bus on the RAM overlay:** A live `ListNames` reply verifies the broker and identifies owned names. Each of the stock `org.freedesktop.systemd1` and `org.freedesktop.login1` policies requires its corresponding name and a bounded, read-only property reply (`Manager.Architecture` and `Manager.IdleHint`, respectively). With the login1 policy, the ephemeral test target explicitly requests the native `systemd-logind.service` and requires it to be healthy. An older profile can still verify the broker; services with neither a policy nor an owned name are reported as untested, and a listed name alone does not pass the service check. The guest emits only the relevant well-known names, a connection count and query outcomes. The checks do not open login sessions or exercise PAM or physical device access.
- **Observed profile gaps reported honestly:** On `system/base` `xr-extended`, `native-boot` records (without masking) missing `/etc/machine-id`, `/usr/bin/mount`, and `/etc/ld.so.cache` on read-only boots; on `pico4-runtime` (which provides `util-linux` `mount`, empty `/etc/machine-id`, and `dbus-broker`), `native-boot` tightens `.mount` and transient machine-id checks automatically and reports missing upstream D-Bus policy files (`/usr/share/dbus-1/system.d/org.freedesktop.systemd1.conf`, `org.freedesktop.login1.conf`) when absent. Any unexpected failed unit fails the run.

```bash
# Offline pre-check (verifies native bundle, clean ext4, kernel pin, and bootstrap inputs)
PYTHONPATH=vm python3 -m frico_vm native-boot \
  --bundle-dir "$BUNDLE" --inputs-dir "$INPUTS" --verify-only

# Boot unmodified native ext4 strictly read-only (default; zero external probes / fake apps)
PYTHONPATH=vm python3 -m frico_vm native-boot \
  --bundle-dir "$BUNDLE" --inputs-dir "$INPUTS" --workdir "$WORK"

# Opt-in disposable RAM overlay over RO NVMe ext4 (exercises sysusers, ldconfig, random-seed, D-Bus, unpriv standalone --check)
PYTHONPATH=vm python3 -m frico_vm native-boot \
  --bundle-dir "$BUNDLE" --inputs-dir "$INPUTS" --ephemeral-overlay --workdir "$WORK"

# Forced negative control (exits 2 after clean systemd poweroff; ext4 remains byte-identical)
PYTHONPATH=vm python3 -m frico_vm native-boot \
  --bundle-dir "$BUNDLE" --inputs-dir "$INPUTS" [--ephemeral-overlay] --probe-mode force-fail --workdir "$WORK"

# Optional: add external ephemeral real-ABI probes in /run tmpfs (no mock runtime)
PYTHONPATH=vm python3 -m frico_vm native-boot \
  --bundle-dir "$BUNDLE" --inputs-dir "$INPUTS" \
  --xr-probe-bin "$XR_OUT/frico-xr-probe-aarch64" \
  --xr-driver-probe-bin "$XR_OUT/frico-driver-smoke-aarch64" \
  --workdir "$WORK"
```

Pass `--ext4-image PATH --ext4-manifest PATH` if `--bundle-dir` was built without `--assemble-rootfs`.

The opt-in synthetic bootstrap regression uses only the pinned Phoenix `7.2-15`
gzip and local tools. It exercises no-disk, missing mountpoint and missing
payload refusals, and both staging paths up to (but without) the BusyBox
handoff. It uses a fabricated read-only ext4 and does not run systemd:

```bash
PYTHONPATH=vm python3 -B vm/tests/native_boot_init_qemu.py \
  --kernel "$PHOENIX_IMAGE_GZ" --work-dir "$WORK"
```

Use a caller-owned `0700` work directory outside the checkout. For a
shell-versus-Rust comparison with genuine systemd, run the original bootstrap
from the frozen pre-port source against the same verified disk in strict RO,
RAM-overlay, and forced-failure modes. The live runner has no legacy-init
switch.

### Firmware boot from a packaged native disk

`native-disk build` packages the verified **default** `pico4-runtime` combined native
root and pinned Phoenix `7.2-15` kernel for QEMU ARM64 `virt`. Use the independent
manifest SHA-256 of the reviewed native bundle and the same pinned BusyBox/glibc
archives as `native-boot`. Packaging uses paired `frico-rs`, cached offline ARM64
musl Rust, `dtc`, `e2fsprogs` and `sfdisk`; it needs no mounts or device access.

```bash
PYTHONPATH=vm python3 -B -m frico_vm native-disk build \
  --bundle-dir "$BUNDLE" --bundle-manifest-sha256 "$BUNDLE_PIN" \
  --inputs-dir "$INPUTS" --output "$NEW_PRIVATE_DIR"
```

The output is `frico-native-qemu.img` and `manifest.json`. GPT p1 is a separate
ext2 boot filesystem with the raw kernel stored without sparse blocks, native
bootstrap initramfs, and standard U-Boot FIT `boot.scr`. GPT p2 is the verified
combined ext4 byte for byte. Save the returned manifest pin independently.
Verification and boot use the disk set and the pinned Debian Trixie `u-boot-qemu` `2025.01-3+deb13u1`
`qemu_arm64/u-boot.bin`. The launcher uses the `frico_vm` and existing
`frico_xr_driver` linkage-report Python packages, `sfdisk` for layout
verification, and QEMU for boot. It does not need the original bundle,
archives, Cargo, or image builder.

```bash
PYTHONPATH=vm:xr/driver python3 -B -m frico_vm native-disk verify \
  --disk-set "$DISK_SET" --manifest-sha256 "$MANIFEST_PIN" --firmware "$UBOOT"
PYTHONPATH=vm:xr/driver python3 -B -m frico_vm native-disk boot \
  --disk-set "$DISK_SET" --manifest-sha256 "$MANIFEST_PIN" --firmware "$UBOOT"
```

The launcher verifies both pins, checks GPT and partition bytes, and passes
sealed read-only disk and firmware descriptors to QEMU without host-supplied
kernel, initrd or command line. U-Boot loads the boot files itself. Native
systemd boots from `/dev/nvme0n1p2` with `ro,noload`; the existing guest probe
checks root contents, including the manual-only DSP helper's digest, a fresh
serial nonce and clean poweroff. The launcher compares whole-disk and root
SHA-256 after QEMU. This mode has no RAM overlay, NIC, host share or physical
device support. The disk is a QEMU-only artifact, neither flashable nor physical
boot-readiness evidence.

## Guest-only additive composition

Use a clean system-only **raw ext4 file** and its independently recorded whole-file SHA-256, plus the standard verified native bundle built without opt-ins or a combined rootfs. Pin the bundle with the independently recorded SHA-256 of its top-level `manifest.json`.

```bash
PYTHONPATH=vm python3 -B -m frico_vm.guest_compose \
  --system "$SYSTEM_EXT4" --system-sha256 "$SYSTEM_SHA256" \
  --bundle-dir "$BUNDLE" --bundle-manifest-sha256 "$BUNDLE_MANIFEST_SHA256" \
  --work-dir "$WORK"
```

`$WORK` is an existing caller-owned `0700` scratch directory outside the checkout. Keep inputs unchanged during the run. `--inputs-dir` is optional and unused (accepted only for CLI compatibility without reading or modifying it). Input pin verification requires the paired trusted host `frico-rs` executable (`FRICO_RS_BIN` for a trusted prebuilt), and the separate bootstrap uses the existing `phoenix/7.2-15` kernel pins together with a locked offline static ARM64 build of `vm/compose-init` in ext4 mode (requiring cached nightly Rust with the `aarch64-unknown-linux-musl` target; no BusyBox, `glibc`, or `attr` archives are needed). Host checks require `e2fsck`; guest checks use headless, network-free `qemu-system-aarch64`.

The system file must be an unpartitioned, clean 4 KiB-block ext4 image of at most 1 GiB. The verifier uses `e2fsck -fn` and hands QEMU the same open read-only file, with read-only file and raw block nodes. It never host-mounts or resizes the image. Static Rust PID 1 mounts it `ro,noload,nosuid,nodev,noexec` and composes it ahead of the verified target as a second read-only, `noexec` OverlayFS lower, without an upper or work directory. Shared real directories keep system metadata; leaf conflicts, symlink ancestors, incompatible directory structure, special inodes, and OverlayFS control xattrs are refused.

The guest checks the merged target file hashes, modes and symlink targets, plus shared system directory ownership and mode. It checks that writes fail on both views, then unmounts and powers off without switching root or running either layer's programs. The JSON result includes shutdown and timeout evidence and before/after system hashes, including on failed guest checks. `--metadata-fixture` additionally checks the fixed inert test data, ACLs, xattrs, stored capability, hardlink and symlink described by the fixture generator. This is evidence for those synthetic entries, not a generic metadata audit of arbitrary volumes.

This is an additive filesystem check, not a bootability or Steam Frame OS qualification. The command has no linkage, service activation, device, or slot-selection mode.

### Selected Btrfs volume

Use the approved prebuilt `system-volume` ELF and independently recorded
lowercase SHA-256 pins. `$WORK` must be an existing private `0700` directory
outside the checkout. The original input must remain private and unchanged.

```bash
PYTHONPATH=vm python3 -B -m frico_vm.guest_compose_btrfs_launcher \
  --selector "$SYSTEM_VOLUME" --selector-sha256 "$SELECTOR_SHA256" \
  --image "$IMAGE" --image-sha256 "$ORIGINAL_SHA256" \
  --partition-name "$PARTITION_NAME" --partition-offset-bytes "$OFFSET" \
  --volume-bytes "$VOLUME_BYTES" --volume-sha256 "$VOLUME_SHA256" \
  --subvolid "$SUBVOLID" \
  --kernel "$PHOENIX_IMAGE_GZ" --init "$STATIC_COMPOSE_INIT" \
  --init-sha256 "$INIT_SHA256" \
  --target-stage "$TARGET_STAGE" --target-manifest-sha256 "$TARGET_MANIFEST_SHA256" \
  --work-dir "$WORK"
```

Use `--help` for the bounded selector and guest timeouts. The result is JSON
with exit `0` for a passed guest proof and `2` for a refusal; it does not
include private paths or selector output. The standard target verifier
must accept the independently pinned manifest and its overlay before the
selector starts. The invoker freezes that verified content in the initramfs.

The launcher verifies and privately copies the selector before running it.
The selector owns whole-image pinning, GPT selection and extraction, and
Btrfs superblock/geometry policy. A private unnamed `AF_UNIX/SOCK_SEQPACKET`
socketpair carries the handoff. An isolated child assigns only the sender to
FD 3, and the parent reads the other endpoint without remapping its own FDs.
One bounded version-1 report and exactly one close-on-exec `SCM_RIGHTS` FD,
then EOF and selector exit `0`, are required before QEMU. Geometry is
informational at this boundary. The selector closes any writable alias after
sealing. The invoker checks `O_RDONLY`,
regular memfd identity, all four immutable seals (`WRITE`, `GROW`, `SHRINK`,
`SEAL`), exact length, and SHA-256 over the same descriptor before and after
QEMU. The wire receiver closes the received FD after the post-check. The report caps
the whole disk and source at 8 GiB and the selected volume at 5 GiB. A dense
selection needs shmem/swap capacity independent of scratch disk space.

QEMU attaches only that FD with read-only file and raw nodes. Its pinned
Phoenix kernel uses static ARM64 `vm/compose-init` as initramfs PID 1. PID 1
sets and verifies block read-only state, mounts
`ro,nosuid,nodev,noexec,rescue=nologreplay,subvolid=<id>`, and verifies the
live mount, selected tree, and single-device topology without degraded mode.
It accepts the explicitly selected top-level tree or a direct top-level
subvolume; nested selections and nested subvolumes under the selected lower
are refused. The fixture uses ID 5; there is no default for any other volume.
The lower-only overlay retains the ext4 route's system-first precedence,
conflict/unsafe-lower refusals, target metadata checks, and guest-only
unmount/poweroff. Neither layer executes. The observations for activation,
physical boot, DRM, and Steam remain false. To compose a verified PICO 4
board-layer ext4 volume alongside the Btrfs system instead of `--target-stage`,
see [board-layer.md](board-layer.md).

#### Opt-in system observation

Use a trusted static ARM64 `compose-init` built with `--features system-observation`.
Run the same selected Btrfs command above, adding
`--system-observation-profile "$PROFILE" --system-observation-sha256 "$PROFILE_SHA256"`.
The flags are paired. Pin the host profile independently and keep it private.
The profile is a versioned, five-line ASCII file with a final newline:

```text
steam-frame-system-observation-v1
config SHA256 /etc/sddm.conf
desktop SHA256 /usr/share/wayland-sessions/example.desktop
launcher /usr/bin/example-launcher
client -
```

These are example paths for an explicitly declared layout. This profile does
not encode a known stock Steam Frame configuration. The two in-volume file
pins are lowercase SHA-256; each pinned text file is limited to 16 KiB of
ASCII. The only supported selector is a nominated
`/etc/sddm.conf` or single `.conf` under `/etc/sddm.conf.d` or
`/usr/lib/sddm/sddm.conf.d`, containing `[Autologin]` and one plain
`Session=<basename>.desktop`. Any other `.conf` in those directories, an
additional `/etc/sddm.conf`, or other selection directives are refused. The
named desktop entry must be in `/usr/share/wayland-sessions` or
`/usr/share/xsessions`, without a second match. Its `[Desktop Entry]` requires
exactly `Type=Application`, `Name=…`, and `Exec=<declared absolute launcher>`.
Arguments, variables, field codes, other keys and shell forms are unsupported.
This reports a selection relationship in the pinned files; it does not infer
SDDM runtime, saved session state, generated config, or per-user overrides.

`launcher` and an optional `client` candidate use canonical absolute paths
under `/usr/bin/`, `/usr/libexec/`, `/usr/lib/steam/` or `/opt/steamvr/bin/`.
Each component uses letters, digits, `.`, `_`, and `-`, with no leading dot;
paths are limited to 240 bytes.
An explicit client path must end in `/steam`; use `-` if no path is known.
Only the three documented `/opt/steamvr/bin/linuxarm64/` roles are inspected.
Executable evidence requires an execute bit, a regular single-link node, and
little-endian AArch64 ELF64 with an aligned entry backed by an executable load
segment. All symlinks, mount and nested-subvolume crossings, unstable inodes,
and special nodes at inspected paths are refused. Shell wrappers are
classified from their header and never interpreted; foreign ISA is reported
separately from native evidence. No home path or archive member is read.

`system_observation` emits only fixed role/status fields. `direct_aarch64`
means the pinned selection directly names the owner-declared native client
candidate. `native_unselected` means a native candidate was observed without
that selection, and `bootstrap_only` means the bounded Zstandard header check
passed with no observed installed main. Other layouts can remain unresolved.
The profile does not assert upstream provenance, Steam readiness, loader or
symbol closure, or that any software was run.

Use a system-only selection without owner data. The observation opens only
the declared system files; the existing composition step still checks the
whole selected lower's filesystem metadata for unsafe objects.
PID 1 observes only the verified `ro,nosuid,nodev,noexec` system lower, before
checking overlay conflicts. The launcher verifies the receipt against the
volume, subvolume, target, profile and nonce, and publishes its statuses only
after unchanged-volume and clean-shutdown checks. A composition collision
still exits `2` even if an observation is present; composition exit `0` never
means that observation established a native client. Neither input layer
executes. This opt-in is independent of the synthetic policy below.

##### Packaged Steam Frame session configuration (`steam-frame-packaged-session-v1`)

To recognize the published MIT Valve Steam Frame session configuration
(`deckard-steamvr-session` `1.6.1-8`, `aarch64`) separately from installed
client, selection, or runtime readiness, pass the same paired
`--system-observation-profile` and `--system-observation-sha256` flags using
an exact single-line ASCII opt-in file:

```text
steam-frame-packaged-session-v1
```

(32 bytes including the trailing LF) with a static ARM64 `compose-init` built
with `--features system-observation`. The host binds the exact policy, nonce,
subvolume, volume SHA-256, target manifest SHA-256, target index SHA-256, and
profile SHA-256 into the guest request and rejects cross-policy, partial,
duplicate, reordered, or internally conflicting receipts.

PID 1 checks the seven compiled-in public pins (exact path, mode, size, and
SHA-256) on the confined read-only system lower without following symlinks,
accepting hardlinks or special files, crossing mounts or nested Btrfs
subvolumes, executing any file, or interpreting shell/desktop syntax:

- `/etc/sddm.conf.d/steamos.conf` (`0644`, 105 B)
- `/usr/share/wayland-sessions/gamescope-wayland.desktop` (`0644`, 205 B)
- `/usr/bin/start-gamescope-session` (`0755`, 1607 B)
- `/usr/lib/systemd/user/gamescope-session.target` (`0644`, 446 B)
- `/usr/lib/systemd/user/gamescope-session.service` (`0644`, 1079 B)
- `/usr/lib/steamos/gamescope-session` (`0755`, 4074 B)
- `/usr/lib/steamos/gamescope-onready` (`0755`, 676 B)

Provenance and limits: those seven public digests come from the official Valve
HTTPS `deckard-arch-hotfixes-release-0.3` repository metadata (`CSIZE` and
`SHA256SUM`) and internal `.MTREE`; no detached PGP signature is published on
that channel. Matching these files confirms only the packaged session
configuration on the read-only system lower—not real SDDM/systemd runtime
resolution, an installed Steam client or SteamVR runtime, or physical
readiness.

`system_observation` emits only fixed redacted tokens and reports packaged
file match (`packaged_files` plus all seven roles) independently from:

- `sddm_vendor_configs`: competing `*.conf` entries under `/usr/lib/sddm/sddm.conf.d`
- `sddm_etc_configs`: `/etc/sddm.conf` or additional `*.conf` entries under `/etc/sddm.conf.d`
- `desktop_duplicates`: duplicate `gamescope-wayland.desktop` in `/usr/share/xsessions`, `/usr/local/share/wayland-sessions`, or `/usr/local/share/xsessions`
- `systemd_unit_overrides`: masks (`-> /dev/null` or zero-byte unit files), higher-precedence unit overrides, or unit-specific `.d/*.conf` drop-ins across persistent system user-unit directories for `gamescope-session.target`, `gamescope-session.service`, `steamvr.service`, and `steam.service` (ignoring unrelated `.wants` siblings, normal vendor `steamvr.service`/`steam.service`, and private home directories)
- `systemd_broad_dropins`: prefix (`gamescope-.target.d`, `gamescope-.service.d`) and type-wide (`target.d`, `service.d`) `.conf` drop-ins across those system user-unit directories

Because observation runs on the verified `noexec` system lower before target
conflict checks, packaged file matches and configuration conflicts are
preserved even when composition fails on a target-tree collision.
`tests.guest_packaged_session_wired` verifies clean, vendor-default,
override/mask/broad-drop-in, altered/missing/mode/symlink, and target-failure
cases offline on synthetic Btrfs lowers without mounting on the host or
redistributing package files.

#### Synthetic effective-session binding

For the opt-in `synthetic-steam-session-v1` policy, use a `compose-init`
build with `loader-preflight-fixture` and pass both `--session-binding-pins`
and `--session-binding-sha256` to the Btrfs launcher. The pinned ASCII file
has five `sha256 path` lines, in this order (root-relative paths):

- `usr/bin/gamescope`
- `opt/steamvr/bin/linuxarm64/vrstartup`
- `usr/lib/steam/steamrtarm64/steam`
- `opt/steamvr/bin/linuxarm64/vrserver`
- `opt/steamvr/bin/linuxarm64/vrcompositor`

After verifying the composed mount, trusted PID 1 resolves
`gamescope-session.target` and the three fixed persistent system-provided
user services. It accepts only the declared direct argument forms,
unit-specific drop-ins, exact aliases, and loader search policy; it does not
read home units, run systemd, resolve wrappers or translators, or generalize
the service graph. The loader reader checks the very files opened for
identity verification. Its redacted result binds the volume hash, subvolume,
target manifest and index, role pins, and run nonce. A refusal yields a
failed host verdict even when composition and shutdown succeed.
`tests.guest_session_binding_wired` uses `mkfs.btrfs --rootdir` on fabricated
files and checks the valid graph and an unrelated fully linkable replacement
without mounting anything on the host.

For the synthetic Steam loader comparison, build `compose-init` with
`--features loader-preflight-fixture` and record that static init's SHA-256.
With the paired trusted host `frico-rs` available (`FRICO_RS_BIN` for a trusted
prebuilt), use `PYTHONPATH=vm:src python3 -B -m tests.guest_loader_preflight_wired`
with the selector, kernel, init, digest, and work directory options shown below.
After verifying the read-only, noexec composition and synthetic metadata,
trusted PID 1 reports a nonce-bound digest of the Rust preflight result.
The test requires host and guest results to agree on both a satisfied static
closure and a missing-second-hop refusal, with unchanged volume bytes and
clean shutdown. Fixture success is evidence of agreement on that case, not
evidence of a real Steam runtime.

For the wired synthetic test, use the locked MIT `vm/compose-init` crate
built offline as a static `aarch64-unknown-linux-musl` executable, the pinned
prebuilt selector and Phoenix archive, and local `sfdisk`, `mkfs.btrfs`, `btrfs`,
`unshare`, and QEMU:

From a clean checkout with cached Cargo dependencies, installed nightly plus
its ARM64 musl target, and the host `libbz2` link library, build the selector
for the host and the init separately. The deployed ARM64 `device-tools`
build remains a separate package selection.

```bash
cargo +nightly build --offline --locked --release --manifest-path rust/Cargo.toml \
  --package system-volume --bin system-volume --target host-tuple \
  --target-dir "$WORK/cargo-host"

cargo +nightly build --offline --locked --release --manifest-path vm/compose-init/Cargo.toml \
  --target aarch64-unknown-linux-musl --target-dir "$WORK/cargo-init" \
  --config 'target.aarch64-unknown-linux-musl.rustflags=["-C","linker=rust-lld","-C","linker-flavor=ld.lld","-C","target-feature=+crt-static"]'

HOST_TRIPLE=$(rustc +nightly -vV | sed -n 's/^host: //p')
SYSTEM_VOLUME="$WORK/cargo-host/$HOST_TRIPLE/release/system-volume"
STATIC_COMPOSE_INIT="$WORK/cargo-init/aarch64-unknown-linux-musl/release/compose-init"
```

Use the independently recorded SHA-256 of each trusted build for
`SELECTOR_SHA256` and `INIT_SHA256`. An already pinned prebuilt pair can be
used instead of building locally.

```bash
PYTHONPATH=vm python3 -B -m tests.guest_compose_btrfs_wired \
  --selector "$SYSTEM_VOLUME" --selector-sha256 "$SELECTOR_SHA256" \
  --kernel "$PHOENIX_IMAGE_GZ" --init "$STATIC_COMPOSE_INIT" \
  --init-sha256 "$INIT_SHA256" --work-dir "$WORK"
```

The test stages one synthetic FOSS package using `frico_target`, builds a
fabricated GPT around a 128 MiB single-device Btrfs fixture with 4 KiB sectors
and nodes, CRC32C, and mixed data/metadata block groups, and computes
independent pins. It reads back the synthetic feature masks and mixed chunk
before invoking the owner command. Use `--positive-only` to run just this
mount proof without the refusal cases. The test removes its generated data.
Its user namespace is for populating synthetic metadata; there is no host mount.

## Curated FOSS Btrfs Composed Boot

Fixed-profile, FOSS-only ARM64 composed boot (`foss-compose-boot-v1`) over a freshly staged `pico4-runtime` base volume (1 GiB single-device subvolid `5` Btrfs sealed read-only through `system-volume`) and the separate `default` PICO 4 target overlay beneath a 128 MiB RAM `tmpfs` writable layer. It is disjoint from the `noexec` Btrfs inspection path (`compose-init`) and `native-boot`, refuses caller-supplied profiles, images, manifests, command lines, units, or environment executable overrides, never mounts host filesystems, and never activates target services.

### Prerequisites

- Linux host with unprivileged `bwrap`, `mkfs.btrfs`, `btrfs`, `sfdisk`, `qemu-system-aarch64`, and Python 3.11+ from this checkout.
- Paired `frico-rs` and `system-volume` release binaries installed inside the Python environment's `bin/` (`sys.prefix/bin`); `FRICO_*_BIN` environment overrides are ignored on this path.
- Nightly Rust/Cargo with the `aarch64-unknown-linux-musl` target and an offline Cargo crate cache for compiling `vm/compose-boot-init` (`compose-boot-witness` and `compose-boot-init`).
- A directory (`--packages`) containing the pinned offline `pico4-runtime` + `default` `.pkg.tar.zst` archives, `SHA256SUMS`, and pinned static AArch64 `dsp-runtime` binary; the pinned `phoenix-7.2-15-Image.gz` kernel (`--kernel-gzip`) for boot operations; a directory (`--user-service-packages`) containing the five pinned FOSS user-service archives (`systemd`, `pam`, `pambase`, `libnsl`, `libtirpc`) for `boot-user-services` only; and a private mode-`0700` working directory (`--work-dir`).

See [Preparing curated boot inputs](CURATED_INPUTS.md) for sources and local staging.

### Invocations

```bash
# 1. Non-boot staging, Btrfs checksum/owner/readback, and sealed-selector check
PYTHONPATH=vm python3 -m frico_vm.curated_boot_driver verify \
  --packages "$INPUTS" \
  --work-dir "$WORK"

# 2. Minimal composed boot proof (systemd PID 1, RO Btrfs lower, RAM tmpfs upper)
PYTHONPATH=vm python3 -m frico_vm.curated_boot_driver boot \
  --packages "$INPUTS" \
  --kernel-gzip "$PHOENIX_IMAGE_GZ" \
  --work-dir "$WORK"

# 3. Composed boot plus core services, system D-Bus properties, and target-loader checks
PYTHONPATH=vm python3 -m frico_vm.curated_boot_driver boot-services \
  --packages "$INPUTS" \
  --kernel-gzip "$PHOENIX_IMAGE_GZ" \
  --work-dir "$WORK"

# 4. Services boot plus RAM-only unprivileged systemd --user, user D-Bus, and probe proof
PYTHONPATH=vm python3 -m frico_vm.curated_boot_driver boot-user-services \
  --packages "$INPUTS" \
  --user-service-packages "$USER_ARCHIVES" \
  --kernel-gzip "$PHOENIX_IMAGE_GZ" \
  --work-dir "$WORK"

# 5. Opt-in headless Gamescope/Xwayland user-service proof (requires Pillow, zstd, mold)
PYTHONPATH=vm python3 -m frico_vm.curated_boot_user_graphics \
  --packages "$INPUTS" \
  --user-service-packages "$USER_ARCHIVES" \
  --gamescope-packages "$GAMESCOPE_PACKAGES" \
  --kernel-gzip "$PHOENIX_IMAGE_GZ" \
  --work-dir "$WORK"

# 6. Opt-in integrated simulated Monado OpenXR + Gamescope user-service proof
PYTHONPATH=vm python3 -m frico_vm.curated_boot_user_xr \
  --packages "$INPUTS" \
  --user-service-packages "$USER_ARCHIVES" \
  --gamescope-packages "$GAMESCOPE_PACKAGES" \
  --lavapipe-packages "$LAVAPIPE_PACKAGES" \
  --kernel-gzip "$PHOENIX_IMAGE_GZ" \
  --work-dir "$WORK"

# 7. Opt-in plain 768 MiB user-session PipeWire + WirePlumber audio proof
PYTHONPATH=vm python3 -m frico_vm.curated_boot_user_audio \
  --packages "$INPUTS" \
  --user-service-packages "$USER_ARCHIVES" \
  --kernel-gzip "$PHOENIX_IMAGE_GZ" \
  --work-dir "$WORK" \
  --mode routed
```

- `boot` omits `/boot-services`, `/boot-user-services`, and `/user-service-payload` from initramfs and requires ordered `handoff` -> `pass` -> clean poweroff evidence.
- `boot-services` adds only the root-owned mode-`0400` `/boot-services` (`foss-compose-services-v1\n`) initramfs marker and requires the ordered `handoff` -> `services` -> `pass` -> clean poweroff sequence bound to the run context, recording explicit boolean outcomes for core services (`sysusers`, `ldconfig`, `dbus-broker`, `logind`), system D-Bus properties (`systemd1-architecture`, `login1-idle-hint`), and `target-loader` only after verification succeeds without emitting raw bus or process data.
- `boot-user-services` is opt-in and extends `boot-services` with the root-owned mode-`0400` `/boot-user-services` (`foss-compose-user-services-v1\n`) marker and `/user-service-payload` collected by `frico-rs` (`artifact_integrity::user_service_inputs`) from the five pinned FOSS archives. The guest verifies the payload and materializes its 40 regular files and 3 compiled symlinks exclusively into the RAM overlay upper, leaving the sealed Btrfs lower untouched. It runs stock `user@.service` with unmodified `PAMName=systemd-user` (`system-login`/`system-auth`) for one fixed locked non-shadowed RAM account (`frico-user`, UID/GID `1000`, `/run/frico-user`, `/usr/bin/false`) with no privileged helpers, credentials, seat, or interactive login. The host requires the ordered `handoff` -> `services` -> `user-services` -> `pass` -> clean poweroff sequence bound to the run context, services digest, payload, and policy spec, and records explicit boolean outcomes without raw bus, process, or path diagnostics. `verify`, `boot`, and `boot-services` never accept or consume this extra payload.
- `frico_vm.curated_boot_user_graphics` is opt-in on top of `boot-user-services` (fixed 2304 MiB guest RAM; requires local Pillow, `/usr/bin/zstd`, `mold`, and the 95 pinned Gamescope smoke archives); see [Curated headless user graphics](CURATED_USER_GRAPHICS.md).
- `frico_vm.curated_boot_user_xr` is opt-in on top of `curated_boot_user_graphics` (fixed 2816 MiB guest RAM; requires local Pillow, `/usr/bin/zstd`, `mold`, `zig`, Khronos OpenXR/Vulkan headers, and the 6 pinned Holo Core Lavapipe archives; optional `--audio-mode routed|no-wireplumber` adds PipeWire/WirePlumber audio coexistence within the same session at a 360s combined boot ceiling with vendored nightly `rust-src`); see [Curated integrated OpenXR user session](CURATED_USER_XR.md).
- `frico_vm.curated_boot_user_audio` is opt-in on top of `boot-user-services` as a standalone audio-only proof (fixed 768 MiB guest RAM; requires `/usr/bin/zig` and vendored nightly `rust-src` with no extra sealed packages); see [Curated user-session audio proof](CURATED_USER_AUDIO.md).

## Standalone Modes & Tests

Help and manifest inspection need only the VM package. `verify-inputs` and
the input checks in `run` also need the matching Python adapters from
`system/src` and `src` and a trusted prebuilt Linux `frico-rs` from the same
checkout. In a full checkout `PYTHONPATH=vm` finds the sibling adapters.
For a VM-only export, supply both adapter source roots on `PYTHONPATH`.
Python 3.10+ and its standard library suffice; set `FRICO_RS_BIN` to the
absolute executable path if it is outside the Python environment's `bin`.
Input validation fails closed if the adapters or engine cannot be used.

- **Baseline initramfs:** `PYTHONPATH=vm python3 -m frico_vm run --inputs-dir "$INPUTS"`
- **Standalone direct `ext4`:** `PYTHONPATH=vm python3 -m frico_vm run --inputs-dir "$INPUTS" --root-mode ext4 [--enable-xr ...] [--overlay-dir DIR[:PREFIX]] [--verified-overlay-dir DIR[:PREFIX]] [--init-path /init] [--systemd-unit UNIT]`
- **Ordinary guest `/init`:** Baseline initramfs and standalone `/init` `ext4` builds stage the locked static `aarch64-unknown-linux-musl` executable from `vm/boot-probe-init` (compiled offline with cached nightly Cargo and `rust-lld`) alongside a read-only `0400` `/frico-boot-probe-options-v1` mode file.
- **`build-initramfs --output`:** Fresh-only (`O_CREAT | O_EXCL | O_NOFOLLOW`; refuses overwriting existing files or symlinks).
- **`boot-probe`:** Enforces pinned kernel SHA-256 by default (validates ARM64 `Image` headers under `--allow-unpinned-kernel`) and records prebuilt initramfs provenance as `caller_provided`.
- **Offline unit tests:** `PYTHONPATH=vm python3 -m unittest discover -s vm/tests -v`

## Limits vs. Real PICO 4 / Steam Frame OS

- Boots QEMU `-machine virt,gic-version=3` with synthetic DT and emulated read-only NVMe rather than Qualcomm `SM8250`/`SXR2130P` hardware, PICO 4 Devicetree, Adreno 650 Mesa Turnip GPU, dual-DSI panels, OV7251 cameras, SLPI IMU, Wi-Fi/BT, or device firmware.
- OpenXR, OpenVR driver, Basalt VIT, and `monado-service` checks cover ARM64 ABI and dynamic linkage only; they do not call `Init()`, execute tracking pipelines, start `monado-service`, or create a live OpenXR, compositor, or SteamVR session.
- Physical PICO 4 bring-up requires an unlocked bootloader path, lawfully sourced vendor firmware, full GPU/compositor/service runtime closure, and on-device testing.

## Upstream Sources & License

- **Harness license:** MIT ([`LICENSE`](../LICENSE)).
- **Upstream FOSS inputs:** [Collabora Holo Core `aarch64` preview](https://www.collabora.com/news-and-blog/news-and-events/building-an-arch-linux-aarch64-port-for-holo-core.html) / [SteamOS Holo Core `aarch64` package repository](https://holo-packages.steamos.cloud/holo-core-aarch64-preview/), community [`overpressure/linux`](https://github.com/overpressure/linux) (`phoenix/7.2-15` kernel), and [`overpressure/packages`](https://github.com/overpressure/packages) (`2026.12.6` curated open PICO 4 packages). Exact pinned URLs, sizes, licenses, and SHA-256 digests live in `vm/manifests/`, `steamframe/manifests/`, `target/`, and `xr/`.
