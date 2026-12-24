# PICO 4 Manual DSP, SLPI Sensor & ADSP Audio Runtime Helper

`target/src/frico_target/dsp_runtime.py` is a manual, disabled-by-default, MIT-licensed Python 3.13+ standard-library helper usable both as `frico_target.dsp_runtime` and as a standalone executable with zero broader package imports. Newly staged complete `default` PICO 4 target overlays (including `native/` default bundles with or without `--include-standalone-session`) stage it verbatim as `/usr/libexec/frico/pico4-dsp-runtime` (`0755`, inert, zero systemd units or automatic startup); `xr-core` lacks the DSP stack and omits it.

## What It Does and Does Not Do

- **`check` (read-only; zero writes):** Evaluates three distinct categories inside `--root`:
  1. `required_static`: staged binaries/UCM2, owner-supplied firmware headers (`slpi.mdt`, `adsp.mdt`), SLPI sensor files/persist-linked registry, `audiopd` AVS/DSP tree, and valid `QCMSNDDB` (`GCDB` + `AVDB`) calibration databases.
  2. `conditional_inputs`: optional firmware segments/PD maps, `pico4-imu`, `sami_audio_config.json`, `/mnt/vendor/persist/picoconfig/audiotype`, exported `P4AC` v2 `audio-calibration.bin`, and optional `samivolume`/`micmute` user helpers.
  3. `operating_state`: read-only observation of device-tree board identity (required for active SLPI, ADSP, and top-level operating state), mainline `qcom_socinfo`/`soc0` attributes, `slpi`/`adsp` remoteproc state and crash recovery (preferring sysfs `/sys/class/remoteproc/*/recovery` with debugfs fallback only when unavailable), `/dev/fastrpc-{sdsp,adsp}` (lstat only), `3370000.codec` / `*:calibration` bindings, and `/proc/asound/PICO4`.
- **`prepare-sensors-root` (explicit fresh path under `<root>/run/`):** Validates exact `pico,phoenix` + `qcom,sm8250` board identity, mainline `qcom_socinfo`/`soc0` values (refusing unknowns without synthesizing defaults), and confined persist-backed SLPI sensor paths, then creates a fresh `0700` runtime root containing:
  - `socinfo/{hw_platform,platform_subtype,platform_subtype_id,platform_version,machine,soc_id,revision}` (`0600`), and
  - `sensors/{config,sns_reg.conf,registry,sns_reg_version}` (symlinks only, zero vendor data copied; relative in-root links on synthetic roots so no host-only absolute paths are exposed).
- **Confinement & honesty:** Rejects leading `//`, `..` traversal, existing destinations, symlinked parents, outputs outside `<root>/run/` or overlapping `/run/pico4/firmware` or input trees, and escaping symlinks. Reports emit fixed labels, booleans, and counts only — never raw owner values or host paths — and always report `hardware_verified: false` and `live_imu_or_audio_verified: false`. Never boots DSPs, writes sysfs, enables/starts services, alters permissions, provisions firmware, or runs subprocesses.

## Verified Upstream Contracts

- **Mainline `qcom_socinfo` -> SLPI `socinfo/`:** `hardware_platform` (`8` -> `MTP`), `hardware_platform_subtype` (`0` -> `Unknown`, plus raw `0` in `platform_subtype_id`), `platform_version` (decimal `u32`), `soc_id` (`356` -> `KONA`, plus raw `356`), `revision` (`%u.%u` two `u16` fields).
- **SLPI sensor root (`hexagonrpcd -d sdsp -s -R`):** `/usr/share/qcom/pico4/sensors/config` (flat non-empty dir), `sensors/sns_reg.conf` (file), `sensors/registry` resolving in-root to `/mnt/vendor/persist/sensors/registry/registry` (flat non-empty dir), and `sensors/sns_reg_version` resolving in-root to `/mnt/vendor/persist/sensors/registry/sns_reg_version` (file). Flat SEE sensor directories use a 4096 pre-sort entry cap (audio/DSP flat dirs use 512) and fail closed on overflow.
- **ADSP / Audio (`hexagonrpcd -d adsp -P audiopd -R /usr/share/qcom/pico4-audio`):** `/usr/share/qcom/pico4-audio/acdb/adsp_avs_config.acdb`, `/usr/share/qcom/pico4-audio/dsp/adsp/` (flat non-empty dir), `/usr/lib/pico4-audio/acdb/*.acdb` (`QCMSNDDB` with both `GCDB` and `AVDB`), `/mnt/vendor/persist/picoconfig/audiotype` (`S0`/`S1` default `10002`, `S2` `10003`), and exported `P4AC` v2 calibration framing at `/usr/lib/firmware/qcom/sm8250/pico4/audio-calibration.bin` for speaker `(0xB000, 1)` and handset-mic `(0xB037, 2)`.
- Userspace `qrtr-ns`, `pd-mapper`, and `cdsp`/`cdsprpcd` are not required on `phoenix/7.2-15` for the FOSS Basalt 6DoF + audio path (QRTR NS and PD mapper are in-kernel).

## Practical Usage

```bash
# Read-only check (from repo or staged /usr/libexec/frico/pico4-dsp-runtime;
# exit 0 when required_static passes without contradicting board; exit 2 otherwise)
PYTHONDONTWRITEBYTECODE=1 /usr/libexec/frico/pico4-dsp-runtime \
  check --root / --subsystem all --format json

# Prepare a fresh private SLPI sensors runtime root under <root>/run/
PYTHONDONTWRITEBYTECODE=1 /usr/libexec/frico/pico4-dsp-runtime \
  prepare-sensors-root --root / --output /run/pico4/sensors-root --format json
```

## Manual Operator Ordering Prerequisites (Authorized Target)

Outside this helper, operator-owned bring-up on an authorized PICO 4 running `phoenix/7.2-15` has strict ordering constraints:

1. **Read-only persist & vendor layout:** Mount `/mnt/vendor/persist` read-only (`ro,noload,nodev,nosuid,noexec`) and ensure owner-supplied firmware and vendor trees/symlinks are in place.
2. **SLPI / IMU sequence:** Confirm `slpi` crash recovery is `enabled` before booting the `slpi` remoteproc and waiting for `/dev/fastrpc-sdsp`; prepare a fresh runtime root under `/run/` and run `/usr/bin/hexagonrpcd -f /dev/fastrpc-sdsp -d sdsp -s -R <sensors-root>` (restarting `hexagonrpcd` after any SLPI subsystem restart); wait for IMU readiness (`pico4-imu wait`) before starting Monado.
3. **ADSP / Audio ordering constraint:** Export `audio-calibration.bin` via `pico4-audiocal export` before ADSP/calibration binds, confirm `adsp` recovery is `enabled`, boot the `adsp` remoteproc, and start `/usr/bin/hexagonrpcd -f /dev/fastrpc-adsp -d adsp -P audiopd -R /usr/share/qcom/pico4-audio`. Built-in `va_macro` (`3370000.codec`) fails its early-boot probe when ADSP AFE rejects votes prior to `audiopd` (and has no `bind` sysfs file), and `q6calibration-pico4` maps topologies only after `audiopd` and the card are up — so operator-managed LPASS VA macro and calibration driver binding must happen *after* `audiopd` is running.
