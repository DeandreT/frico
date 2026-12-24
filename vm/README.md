# Frico Isolated ARM64 Runtime Harness (`vm/`)

MIT-licensed Python harness (**Python 3.11+** for the integrated repository workflow; standalone `vm/` supports Python 3.10+) for booting pinned FOSS `aarch64` userspace inside an isolated, headless, network-free `qemu-system-aarch64` system VM. The boot workflows use the Python standard library; the optional Gamescope check uses Pillow to verify its PNG.

Supports five offline workflows:

1. **Unmodified native filesystem boot check (`native-boot --bundle-dir PATH --inputs-dir PATH`):** Boots an already-verified Frico native board bundle ([`native/`](../native/)) and its unmodified, test-free ARM64 `ext4` rootfs ([`system/base/`](../system/base/) + [`target/`](../target/)) strictly read-only on emulated NVMe with genuine Steam Frame `systemd` PID 1 from the native disk and ephemeral external instrumentation only.
2. **Joint Steam Frame + PICO 4 `ext4` (`run --root-mode ext4 --steamframe [--enable-xr] [--xr-driver-probe-bin PATH]`):** Assembles an instrumented read-only NVMe `ext4` test root combining the pinned `phoenix/7.2-15` (`7.2.0-pico4`) kernel, Steam Frame `systemd 257.7-2.2` ([`steamframe/`](../steamframe/)), curated PICO 4 overlay ([`target/`](../target/)), and optional OpenXR / OpenVR driver / Basalt VIT / `monado-service` checks ([`xr/`](../xr/)).
3. **Standalone `ext4` (`run --root-mode ext4`):** Direct read-only NVMe `ext4` boot with `/init` and optional overlay/init/systemd hooks.
4. **Baseline initramfs (default):** Minimal deterministic `cpio.gz` initramfs boot with the pinned Debian 13 ARM64 generic kernel and Holo Core userspace.
5. **[Optional Gamescope software frame](GUEST_GAMESCOPE.md):** Boots pinned Phoenix and a separate software-only initramfs to capture and verify a 320×240 Xwayland client using stock Gamescope and CPU Lavapipe.
6. **[Optional visible OpenXR stereo](GUEST_XR_VISIBLE.md):** Checks both eye patterns in a stock Gamescope screenshot during live Monado XCB projection in the ARM64 guest.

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

## Unmodified Native Filesystem Boot Check (`native-boot`)

Verifies booting a clean, unmodified Frico native ARM64 filesystem (`frico_system_base` + `frico_native --assemble-rootfs`) strictly read-only under QEMU `virt,gic-version=3` using the bundle's pinned `board/Image.gz` (`7.2.0-pico4`).

- **Zero native disk mutation:** Runs `frico_native.verify_native_bundle` read-only, audits the `ext4` manifest to refuse baked-in VM/test/mock/synthetic-ID artifacts, attaches the `ext4` disk read-only at both JSON `-blockdev` layers (`file` and `raw`), and verifies before/after byte-identity (`SHA-256` and size).
- **External ephemeral instrumentation (fully disclosed):** Builds a temporary private (`0600`) bootstrap initramfs from pinned Holo Core `busybox` + `glibc` archives in `--inputs-dir` (deleted automatically after the run). Its `/init` mounts `/dev/nvme0n1` (`ro,noload`) at `/sysroot`, refuses to boot if `/sysroot/usr/lib/systemd/systemd` is absent (never substituting PID 1), populates ephemeral `/run/systemd/system/` units (`frico-native-check.target`, success/deliberate-failure control services, probe, and `SuccessAction=poweroff` report) and `/run/frico-native-check/` scripts on tmpfs, moves `/run` into `/sysroot/run`, and calls `switch_root /sysroot /usr/lib/systemd/systemd`.
- **In-guest verification without fake apps:** Runs using only native rootfs binaries (`bash`, GNU `coreutils`, `systemctl`, `getconf`, `ld-linux-aarch64.so.1`) to verify kernel release, genuine `systemd` PID 1, `steamos`/`holo` identity, direct RO NVMe `ext4` mount, zero VM artifacts on `/`, key native file digests, real `ld.so --list` linkage across native PICO 4 XR/Vulkan/Monado/Basalt/HexagonRPC ELF binaries (without executing daemons), serial handshake, and clean `systemd-shutdown` poweroff. When present in the native image, `native-boot` independently permits the exact verified manual DSP helper (`/usr/libexec/frico/pico4-dsp-runtime`, mode `0755`, verified by digest/metadata only and never executed or activating services) and/or the opt-in verified standalone pair (`/usr/libexec/frico/pico4-monado-standalone` + disabled-by-default `/usr/lib/systemd/user/frico-pico4-monado.service`), while still rejecting unknown/test entries under `/usr/libexec/frico`; when the standalone pair is present, it runs `/usr/libexec/frico/pico4-monado-standalone --check --format json` offline in-guest (requiring exit `2`, valid JSON `ready: false`, and `board_identity: false`, no launch). Optional `--xr-probe-bin` and `--xr-driver-probe-bin` stage external ARM64 ABI probes strictly in `/run` tmpfs (no mock runtime, no `Init()`, no tracking calls).
- **Opt-in disposable RAM overlay (`--ephemeral-overlay`):** Keeps the default strict read-only `native-boot` path unchanged while allowing an opt-in run against a `pico4-runtime` native disk. The external bootstrap mounts the read-only NVMe `ext4` at `/run/frico-native-lower` (`ro,noload`) beneath an empty in-RAM `tmpfs` `upper`/`work` `overlayfs` at `/`, proves lower-disk read-only enforcement and RAM-only writability plus before/after host `ext4` SHA-256 identity, and exercises genuine guest `systemd-sysusers.service` (`dbus` user), `ldconfig.service` (`/etc/ld.so.cache`), `systemd-random-seed.service` (byte count only), and the system D-Bus broker. When the verified standalone pair is present, `--ephemeral-overlay` runs `/usr/libexec/frico/pico4-monado-standalone --check --format json` inside a temporary unprivileged `DynamicUser=yes` service with a private mode-`0700` `XDG_RUNTIME_DIR` (requiring `ordinary_user=true`, `runtime_dir=true`, `rc=2`, `ready=false`, `board_identity=false`, no launch).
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

## Guest-only additive composition

Use a clean system-only **raw ext4 file** and its independently recorded whole-file SHA-256, plus the standard verified native bundle built without opt-ins or a combined rootfs. Pin the bundle with the independently recorded SHA-256 of its top-level `manifest.json`.

```bash
PYTHONPATH=vm python3 -B -m frico_vm.guest_compose \
  --system "$SYSTEM_EXT4" --system-sha256 "$SYSTEM_SHA256" \
  --bundle-dir "$BUNDLE" --bundle-manifest-sha256 "$BUNDLE_MANIFEST_SHA256" \
  --inputs-dir "$INPUTS" --work-dir "$WORK"
```

`$WORK` is an existing caller-owned `0700` scratch directory outside the checkout. Keep inputs unchanged during the run. The separate bootstrap uses the existing `phoenix/7.2-15` kernel pins and checks the pinned `busybox-1.36.1-2.2-aarch64.pkg.tar.zst`, `glibc-2.42+r33+gde1fe81f4714-1-aarch64.pkg.tar.zst`, and `attr-2.5.2-1.2-aarch64.pkg.tar.zst` archives. Host checks require `e2fsck`; guest checks use headless, network-free `qemu-system-aarch64`.

The system file must be an unpartitioned, clean 4 KiB-block ext4 image of at most 1 GiB. The verifier uses `e2fsck -fn` and hands QEMU the same open read-only file, with read-only file and raw block nodes. It never host-mounts or resizes the image. The guest mounts it `ro,noload` and composes it ahead of the verified target as a second read-only OverlayFS lower, without an upper or work directory. Shared real directories keep system metadata; leaf conflicts, symlink ancestors, incompatible directory structure, special inodes, and OverlayFS control xattrs are refused.

The guest checks the merged target file hashes, modes and symlink targets, plus shared system directory ownership and mode. It checks that writes fail on both views, then unmounts and powers off without switching root or running either layer's programs. The JSON result includes shutdown and timeout evidence and before/after system hashes, including on failed guest checks. `--metadata-fixture` additionally checks the fixed inert test data, ACLs, xattrs, stored capability, hardlink and symlink described by the fixture generator. This is evidence for those synthetic entries, not a generic metadata audit of arbitrary volumes.

This is an additive filesystem check, not a bootability or Steam Frame OS qualification. The command has no linkage, service activation, device, or slot-selection mode.

## Standalone Modes & Tests

- **Baseline initramfs:** `PYTHONPATH=vm python3 -m frico_vm run --inputs-dir "$INPUTS"`
- **Standalone direct `ext4`:** `PYTHONPATH=vm python3 -m frico_vm run --inputs-dir "$INPUTS" --root-mode ext4 [--enable-xr ...] [--overlay-dir DIR[:PREFIX]] [--verified-overlay-dir DIR[:PREFIX]] [--init-path /init] [--systemd-unit UNIT]`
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
