# Phoenix fan sensor recovery fixture

The [pinned fan daemon](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-power/pico4-fan)
discovers thermal zones once. A late zone never joins its control loop.
After a successful reading, the sensor retains its last valid samples even
if subsequent reads all fail. A cool mean can therefore keep the daemon
from requesting full cooling during an outage.

`coverage.patch` adds an optional `Coverage` object to the daemon in a
private test copy. Only the fixture supplies it. The package, service,
startup command, UART transactions and thermal thresholds stay unchanged.

## What the variant does

- While awake, refresh the inventory once per second. Match each of the
  fourteen Phoenix channels by its stock or mainline name, as in the
  [loader channel list](../ram/src/lib.rs). Only a unique match can feed
  the normal curve. Read every matching zone for boost and shutdown.
  Recheck the type and reopen the temperature on each sample so a removed
  or reassigned zone cannot keep supplying data through an old descriptor.
- With complete readings from startup, use the original controller. On
  any missing, malformed, truncated or out-of-range reading request the
  existing full failsafe duty. An acknowledged duty can still lag a failed
  request. Sleep retains its separate stop and wake behavior.
- Withhold means from duty selection and reporting until **50 consecutive
  complete samples** replace every old value (nominally ten seconds).
  A changed source or a gap of at least one window also requires a refill.
  Repeated gaps can keep the target at full duty indefinitely. Preserve
  the previous table step separately from the forced target, and keep
  boost latched until the controller can evaluate complete data again.
- Keep a separate protection history for each zone type and path. A cool
  alias cannot dilute a hot peer’s mean. A missing source contributes no
  current reading. If it was still boosted, full cooling continues until
  that source returns with valid data and coverage recovers. Permanent
  renumbering of a lost boosted source can therefore keep failsafe active.
- Keep the original last-valid means for the shutdown check during loss.
  Discarding a hot mean could cancel a running overheat timer. A previously
  hot channel can therefore still trigger the original protection with a
  stalled or silent MCU, even if its current temperature is unknown.

## Offline comparison

Use a local overpressure/packages Git checkout containing the pinned commit
and a private scratch parent. From the Frico root, with Python, Git and GNU
patch available:

```bash
python3 -IB bringup/power/fan_recovery/check.py "$PACKAGES_REPO" "$SCRATCH_PARENT"
```

The runner verifies the daemon and upstream test file digests, patches a
second copy and verifies the result. It reuses the upstream fake MCU and
clock, supplies generated thermal trees and records shutdown requests in
memory. It compares complete-input decisions and frames, then exercises
loss, recovery, boost, retry, sleep and protection. The temporary copies
are removed on exit. No service or physical device participates. These
cases cannot establish actual sensor availability, cooling or noise.
