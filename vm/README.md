# Frico Isolated ARM64 Runtime Harness (`vm/`)

MIT-licensed, stdlib-only Python harness (**Python 3.11+** for the integrated repository workflow; standalone `vm/` supports Python 3.10+) for booting authentic FOSS **Holo Core / Steam Frame `aarch64`** userspace inside an isolated, headless, network-free `qemu-system-aarch64` (`-machine virt,gic-version=3 -cpu cortex-a76`) system VM.

Supports three offline workflows:

1. **Joint Steam Frame + PICO 4 `ext4` (`--root-mode ext4 --steamframe [--enable-xr] [--xr-driver-probe-bin PATH]`):** Boots the pinned community `overpressure/linux` `phoenix/7.2-15` (`7.2.0-pico4`) kernel from a Frico-assembled read-only NVMe `ext4` rootfs ([`system/`](../system/)) with Steam Frame `systemd 257.7-2.2` PID 1 ([`steamframe/`](../steamframe/)), the curated PICO 4 overlay ([`target/`](../target/)), and optional OpenXR / OpenVR driver / Basalt VIT / `monado-service` linkage checks ([`xr/`](../xr/)).
2. **Standalone `ext4` (`--root-mode ext4`):** Direct read-only NVMe `ext4` boot with `/init` and optional overlay/init/systemd hooks.
3. **Baseline initramfs (default):** Minimal deterministic `cpio.gz` initramfs boot with the pinned Debian 13 ARM64 generic kernel and Holo Core userspace.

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

Cross-compile the optional ARM64 fixtures with Zig (`$OXR_INC_PARENT` contains `openxr/`):

```bash
# OpenXR probe CLI + mock runtime (--enable-xr)
zig cc -target aarch64-linux-gnu.2.31 -std=c11 -Wall -Wextra -Werror -Wpedantic -O2 \
  -DFRICO_XR_DLOPEN_LOADER -Ixr/src -I"$OXR_INC_PARENT" \
  xr/src/frico_xr_probe.c xr/src/frico_xr_json.c xr/src/main_linux.c -ldl \
  -o "$XR_OUT/frico-xr-probe-aarch64"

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
