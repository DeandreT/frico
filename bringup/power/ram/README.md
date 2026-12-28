# Phoenix RAM cooling simulation

This standalone Rust library always uses the conservative early table.
It has no device adapter, factory lookup, executable, service or shutdown call.

## Licensing

Frico’s original Rust interfaces, reporting and simulation support, tests,
`check.sh` and documentation use the repository’s [MIT license](../../../LICENSE).
The awake control policy in `src/lib.rs` and GD32 exchanges in `src/wire.rs`
ported from [overpressure/packages `pico4-fan`](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-power/pico4-fan)
retain the [upstream Unlicense](LICENSE.pico4-fan). The crate’s
`MIT AND Unlicense` expression reflects these separate contributions.
The [board contract](../../../system/power/power_contract.py) pins the script digest.

## In-process contract

Pass `(thermal_zone index, type)` pairs to `Controller::discover` once.
On a dedicated worker, call `cycle` with monotonic time, a bounded callback
returning optional millidegrees Celsius by index, and a private simulated
`Link`. Schedule at `PERIOD` (200 ms); skip missed ticks. A sender waiting
for credit must not hold resources needed by cooling. The independent battery
monitor must be free to act immediately, without joining this worker or
waiting for a report. `request_power_off` records a cooling intent only.

* Only the matching CPU/GPU TSENS types contribute. Each mean retains 50
  valid readings (1–110000 m°C). `current_zones` counts valid inputs this
  cycle. Zero current inputs can coexist with a retained mean. With no mean,
  target 100%. A current reading from 95000 to below 200000 m°C triggers
  boost, even above the mean filter. Release requires a cooler current
  sample or no such trigger, and a mean below 90000 m°C or no mean.
* `acknowledged` and `rpm` carry cycle start times. An unchanged duty and
  RPM query recur every 10 s. Failed writes retry after 1 s while due.
  The latest transaction determines link health, so a successful RPM query
  can clear a write error. Check the acknowledged duty separately.
* After 120 s at a hottest mean of at least 95100 m°C, and every 30 s
  thereafter, a silent link or three zero RPM readings at acknowledged
  duty ≥30% trigger shutdown intent. A healthy fan yields a warning only.
* Each `begin` starts a clean exchange. Supply bounded, nonblocking I/O
  and a monotonic wait clock. Reply polling stops after 100 ms or 100
  iterations. Only F1-only replies invoke the simulated brightness wake
  (level 63, up to 50 attempts, 10 ms pauses). Two unanswered F1 sequences
  can consume 11.2 simulated seconds in one cycle. There is no real UART
  setup, shared lock, startup diagnostic query, sleep hook or systemd path.

## Offline check

With nightly Rust, the musl ARM64 target, cached locked libc, mold, nextest
and qemu-aarch64 already installed, run `bash check.sh "$PRIVATE_TARGET"`
with an absolute private target path. The native and ARM64 tests use
synthetic time, a scripted peer and a private raw PTY pair following
[the MCU fixture](../../../xr/driver/tests/mcu_guest.py). Only tests use
libc. The battery event is simulated; the check neither runs the battery
monitor nor sends storage data. User-mode emulation cannot establish
physical timing, sensor freshness, airflow, charging or endurance.
