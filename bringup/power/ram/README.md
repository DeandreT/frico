# Phoenix RAM cooling worker

This standalone Rust library always uses the conservative early table.
It has no factory lookup, executable, service or shutdown call.

## Licensing

Frico’s original Rust interfaces, worker, reporting and simulation support, tests,
`check.sh` and documentation use the repository’s [MIT license](../../../LICENSE).
The awake control policy in `src/lib.rs`, GD32 exchanges in `src/wire.rs`
and UART and thermal reading logic in `src/linux.rs`
ported from [overpressure/packages `pico4-fan`](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-power/pico4-fan)
retain the [upstream Unlicense](LICENSE.pico4-fan). The crate’s
`MIT AND Unlicense` expression reflects these separate contributions.
The [board contract](../../../system/power/power_contract.py) pins the script digest.

## In-process contract

`Worker::start(tty, thermal_root, on_report)` takes an `OwnedFd`, a thermal
class directory and a nonblocking `FnMut(Report)` on Linux. Use a dedicated
open file description. The worker sets `O_NONBLOCK`, keeps the descriptor
open and takes an exclusive `flock` per exchange (5 ms retry, 2 s deadline).
It reapplies raw 115200 8N1 and flushes both queues before each six-byte
write. It releases the lock after replies and errors.

After board identification, `open_phoenix_uart(sys, node)` checks the
`ttyHS1` device under `984000.serial` and matches the sysfs device number
before and after opening the character node. Production callers supply
`/sys` and `/dev/ttyHS1`. Backup requires this open before capture.
For optional cooling, `Worker::discover(open, thermal_root, on_report)`
retries a short, nonblocking opener every 250 ms in the worker thread until
it succeeds or the caller stops it. A handle confirms thread creation only.
Neither entry point reopens a disconnected port. F1-only wake can set
panel brightness to 63.

The adapter starts cooling with the zones available on the first tick.
While fewer than [14 CPU/GPU channels](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-power/pico4-fan#L95-L101)
are known, it starts a `thermal_zoneN/type` scan at most once per second,
continuing after 64 directory entries on the next tick. Each new channel
joins the running controller with an empty history. Stock and mainline
names identify the same channels. Discovery stops at a complete inventory;
this covers late registration, not removal and renumbering. The worker
rewinds cached `temp` descriptors, reopening after read or parse failure.
`Controller::cycle`
runs on monotonic time at `PERIOD` (200 ms), skipping missed ticks.
`Worker::stop(self)` interrupts scheduled, lock, reply and wake waits and
joins without sending a final duty. Dropping signals stop without joining.
Cancellation cannot interrupt a stuck kernel call or a blocking callback.

Start alongside the independent battery monitor before sending. A sender waiting
for credit must not hold resources needed by cooling. The independent battery
monitor must be free to act immediately, without joining this worker or
waiting for a report. `request_power_off` records a cooling intent only.

Pass `consume_reports(respond, observe)` as `on_report` to handle this intent
on the cooling thread before optional status. Both hooks must be nonblocking.
`respond(&report)` returns `Ok(())` only when the response takes responsibility
for shutdown for the lifetime of this worker. On `Err`, the next qualifying
report retries. `observe(report, attempt)` receives every report, including
repeats, with `None` when no attempt occurred. Record anything essential
locally before a best-effort status send. The adapter adds no shutdown
criteria and performs no power action itself.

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
  iterations. If the entire nonempty response consists of `F1` bytes at
  timeout, the pinned wake sends **SetBrightness (0x05), level 63**. This
  can change panel brightness; it does not restore a prior setting. Neither
  silence nor mixed malformed bytes trigger it. Retry wake up to 50 times
  with 10 ms pauses after timeouts, then retry the original command once
  on acknowledgment. Two failed wake sequences can consume 11.2 simulated
  seconds before lock waits and scheduling overhead. The worker has no
  sleep hook, startup diagnostic query or systemd path.

## Offline check

With nightly Rust, the musl ARM64 target, cached locked libc, mold, nextest
and qemu-aarch64 already installed, run `bash check.sh "$PRIVATE_TARGET"`
with an absolute private target path. The native and ARM64 tests use
synthetic time for long windows and private PTYs following
[the MCU fixture](../../../xr/driver/tests/mcu_guest.py) for Linux I/O.
The real-time test includes the [unchanged monitor](../../full/src/battery.rs)
with generated supply files and a callback that records intent. It holds
the peer lock during a pending wake while an unrelated sender waits for
credit. No storage data, physical brightness or shutdown action is involved.
User-mode emulation cannot establish
physical timing, sensor freshness, airflow, charging or endurance.
