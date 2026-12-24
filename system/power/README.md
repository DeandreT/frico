# PICO 4 Power & Cooling Safety Prerequisite Assessor (`system/power/`)

MIT-licensed offline assessor and isolated dry-run harness verifying whether a PICO 4 (`A8110` / `phoenix`, `qcom,sm8250`) Linux target satisfies the upstream kernel and userspace cooling and battery protection prerequisites required before starting an immersive XR session.

Primary pinned upstream sources:

- `overpressure/packages` release `2026.12.6`, commit `a78867170d00cbc4cfc6854eb6968813da10eaf3` (`pico4-power-2026.12.4-1-any.pkg.tar.zst`, `Unlicense`)
- `overpressure/linux` tag `phoenix/7.2-15`, commit `dc26a086d9744a3fbc6f0adedd0927ea4422a67f` (`config`, `sm8250-pico4-phoenix.dtb`, `drivers/power/supply/pico4-pm8150b-battery.c`, `drivers/usb/typec/tcpm/qcom/qcom_pmic_typec_pdphy.c`)
- https://docs.overpressure.org/phoenix/docs/internals/cooling/

## Scope and Boundaries

- Evaluates documented kernel and `pico4-power` contracts plus Frico's battery-reading plausibility floor. Does not change cpufreq governors, operate fans, or open serial ports or hardware device nodes.
- Isolated host execution: refuses `/` and live host paths (`/sys`, `/proc`, `/dev`, `/run`, `/etc`, `/mnt/vendor`) for offline tree checks. `verify-dry-run` runs inside `bwrap --unshare-all` with synthetic `/sys`, minimal `/dev`, private `/proc`, `PATH=/nonexistent`, and no network.
- Offline and synthetic only (`real_hardware_safety_verified: false`): passing offline checks or synthetic dry-run tests never proves physical GD32 MCU, blower fan, PM8150B hardware, or sustained thermal safety on a headset.

## Kernel vs. Mandatory Userspace Protections

### Kernel-Only Protections (`phoenix/7.2-15` + `sm8250-pico4-phoenix.dtb`)

| Protection | Kernel Mechanism | Behavior and Caveats |
|---|---|---|
| SoC thermal throttling & critical power-off | `qcom-tsens` + `step_wise` + `CPU_THERMAL` + `DEVFREQ_THERMAL` | CPUs throttle at 90/95 °C, critical shutdown at 110 °C; GPU throttles at 95 °C, critical at 110 °C; DDR/WLAN/video/Q6-HVX/camera/compute/NPU cap GPU to 400 MHz at 100 °C (DDR also throttles CPU4/CPU7 at 95 °C). Caveat: resolved `phoenix/7.2-15` sets `CONFIG_THERMAL_EMERGENCY_POWEROFF_DELAY_MS=30000` (30 s delay if `orderly_poweroff` stalls), not `0`. |
| PMIC die overheat shutdown | `qcom-spmi-temp-alarm` (`pm8150`, `pm8150b`, `pm8150l`) | Thermal trips at 95 °C passive, 115 °C hot, 145 °C critical shutdown. |
| PM8150B JEITA charging window & termination | `pico4-pm8150b-battery` (`pico,phoenix-pm8150b-battery`) | Tightens bootloader hard/soft JEITA ADC windows (`0x58cd`/`0x1c22`, `0x4ccc`/`0x20b8`, hysteresis `0x48d4`/`0x23c0`), votes float voltage every 30 s (4.35 V ceiling -> 4.20 V warm + `CHARGER_INHIBIT`), sets -200 mA ADC termination, 98% recharge, 768 min safety timer, and preserves the bootloader 2.0 A current ceiling. Caveats: never shuts down on battery overheat (>59.0 °C) or empty (<1%); omitting any JEITA DT property silently leaves `b->jeita = false`; `CHG_TERMINATION_WA` and suspend wake interrupts do not run. |
| USB-C PD die/connector thermal control | Patched `qcom_pmic_typec_pdphy` (`pm8150b_thermal`) + TCPM | Caps PD contracts at 9 V / 3 A (`caps-0`/`caps-1`), polls die/connector comparators every 1 s (drops 9 V -> 5 V on die Hot; lowers input limit down to 500 mA on connector Hot/Overheat), and tears down PD cleanly on shutdown/reboot. |

### Mandatory Userspace Protections (Required Before an Immersive XR Session)

Neither protection below exists in the Linux kernel on PICO 4:

1. Active cooling fan and stall/silent-MCU thermal shutdown (`/usr/bin/pico4-fan`, `pico4-fan.service`, `/usr/lib/systemd/system-sleep/pico4-fan`):
   - Although `phoenix/7.2-15` enables `CONFIG_SENSORS_PWM_FAN=y`, PICO 4 has no kernel `pwm-fan` DT node; the AVC blower fan is driven exclusively by the GD32F330 MCU over UART1 (`/dev/ttyHS1`).
   - `pico4-fan` polls the 14 CPU/GPU TSENS thermal zones every 200 ms, drives the MCU via `SetFanSpeed` under an exclusive `flock` on `/dev/ttyHS1` (shared with `pico4-monado` IPD/backlight reads), runs 100% boost from 95 °C (or 100% failsafe if sensors are missing), and powers off after 2 minutes at >=95.1 °C if the MCU is silent (`F1`/timeout) or the fan stalls (`0 rpm` at >=30% duty).
   - Without `/usr/lib/systemd/system-sleep/pico4-fan`, suspending leaves the fan running at its pre-sleep duty during sleep.
2. Battery overtemperature and empty/low-battery shutdown (`/usr/libexec/pico4/battery-guard`, `pico4-battery-guard.service`):
   - Enforces PICO OS shutdown limits above 59.0 °C (including while charging; warning from 58.0 °C), below 1% SoC (including while charging, covering weak USB ports where `status` stays `Charging` while draining), and <=4% when screen backlight `bl_power != 0` and not charging. Neither `systemd-logind` nor default UPower enforces these limits.
   - Upstream gap: `battery-guard` writes no `/run/` heartbeat file, silently skips >59.0 °C shutdown when `/sys/class/power_supply/battery/temp` is unreadable (`-ENODATA`), and returns early before checking `temp > 59.0 °C` if `capacity` or `status` is unreadable. Session preflight must independently verify readable `capacity`, `status`, and `temp` within safe bounds alongside a live non-`--dry-run` `battery-guard` process.

### Read-Only Preflight Criteria for a Future Unprivileged Session

These criteria define live readiness on a physical PICO 4. Because the CLI below reads offline inputs, a passing offline report never establishes that a live headset satisfies them.

1. Fan: confirm system-managed `pico4-fan.service` is active and its live main process is pinned `/usr/bin/pico4-fan` in `run` mode without `--dry-run`. Require readable `/run/pico4-fan/state.json` belonging to that PID with `time` within 5 s of the current clock, integer acknowledged `duty` in 0–100%, `error: null`, `sleep: false`, and positive `rpm` whenever `duty >= 30%`. Confirm `/sys/class/tty/ttyHS1` and `/dev/ttyHS1` exist and all 14 CPU/GPU TSENS zones under `/sys/class/thermal` report readable temperatures in 1–110000 m°C and below 95100 m°C.
2. Battery: confirm system-managed `pico4-battery-guard.service` is active and its live main process is pinned `/usr/libexec/pico4/battery-guard` without `--dry-run` (a staged file or enabled unit is insufficient). Read `/sys/class/power_supply/battery/{capacity,status,temp}` separately and require decimal integer capacity 1–100%, status `Charging`, `Discharging`, `Not charging`, or `Full`, and decimal integer temperature −500 through 590 (tenths of °C). The lower bound rejects implausible readings. Missing, unreadable, or invalid telemetry blocks readiness even when the guard is running, and charging does not exempt empty or overtemperature checks. At ≤4% while not charging, the offline assessor and standalone launcher block if `bl_power` reports the screen off; a missing backlight reading warns and is treated as screen on.

If an unprivileged session cannot confirm a live main process or a required reading, readiness remains unconfirmed.

### Optional Helpers and Unresolved Hardware Limits

- `powerkey` (`/usr/libexec/pico4/powerkey`): optional, but `/usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf` (`HandlePowerKey=ignore`) must never be installed unless `pico4-powerkey.service` is active.
- `status-led` (`/usr/libexec/pico4/status-led`): optional RGB LED indicator on `/sys/class/leds/rgb:status`.
- `vr-performance` (from `pico4-session`, omitted by `target/`): caps SM8250 big/prime CPU clocks (2016/2054 MHz). Because `phoenix/7.2-15` inherits `CONFIG_CPU_FREQ_DEFAULT_GOV_PERFORMANCE=y`, omitting cpufreq caps leaves CPUs at uncapped maximum frequency (big 2419 MHz, prime 2842 MHz).
- Unresolved upstream limits: `sm8250-pico4-phoenix.dtb` has no PMIC BCL (`limits-dcvs`) current/voltage limiter nodes; emergency shutdown trips have not been physically triggered on hardware; sustained sessions much beyond ~10 minutes are unmeasured upstream.

## Requirements and Usage

Requires Python 3.10+ and the paired offline `frico-rs` engine for the matrix and assessments. Use an installed pair or the existing `FRICO_RS_BIN` absolute-path override. The assessor uses typed, bounded stdin requests and never falls back to a Python verdict. `assess-tree` only reads a confined offline root. `.pkg.tar.zst` requires Python 3.14+ `compression.zstd` or host `zstd`; `verify-dry-run` retains its `/usr/bin/bwrap` requirement. All commands support `--format json`.

Run from the repository root:

```bash
# 1. Print the pinned kernel-vs-userspace prerequisite matrix
PYTHONDONTWRITEBYTECODE=1 python3 system/power/check_power_prereqs.py matrix

# 2. Audit local phoenix/7.2-15 kernel .config and sm8250-pico4-phoenix.dtb read-only
PYTHONDONTWRITEBYTECODE=1 python3 system/power/check_power_prereqs.py audit-kernel \
  --config /path/to/phoenix-7.2-15.config \
  --dtb /path/to/sm8250-pico4-phoenix.dtb \
  --verify-pinned-hashes

# 3. Inspect a staged private overlay and/or pico4-power .pkg.tar.zst read-only
PYTHONDONTWRITEBYTECODE=1 python3 system/power/check_power_prereqs.py check-overlay \
  --overlay-dir /path/to/staged-pico4-target \
  --pkg /path/to/pico4-power-2026.12.4-1-any.pkg.tar.zst

# 4. Run fail-closed cooling & battery preflight gate against an offline private tree
PYTHONDONTWRITEBYTECODE=1 python3 system/power/check_power_prereqs.py assess-tree \
  --root /path/to/offline-target-tree

# 5. Exercise upstream pico4-fan & battery-guard --dry-run modes inside bwrap --unshare-all
PYTHONDONTWRITEBYTECODE=1 python3 system/power/check_power_prereqs.py verify-dry-run \
  --pkg /path/to/pico4-power-2026.12.4-1-any.pkg.tar.zst \
  --work-dir /path/to/private-scratch

# 6. Run offline unit and regression tests
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s system/power -p 'test_*.py' -v
```

Input verification notes:

- `verify-dry-run` requires the pinned `--pkg` archive (verified against archive and both helper digests) or a `--helpers-dir` containing both pin-matching helpers; synthetic executable fixtures exist only inside unit tests.
- `check-overlay --no-verify-hashes` performs read-only structural inspection without authenticating inputs.
- `assess-tree --no-live-daemons` performs static-only inspection (`assessment_mode: "static-only"`, `launch_allowed: false`) and never claims session readiness.
