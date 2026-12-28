# Host clock contract

`python3 -IB xr/driver/tests/frame_contract.py LOCAL_PACKAGES_CHECKOUT`
reads the local Git objects at `a78867170d00cbc4cfc6854eb6968813da10eaf3`.
It disables lazy fetch, compiles a temporary native harness and removes it
on exit. It needs no provider binary, family data or guest.

## What runs

`frame_contract.cpp.in` supplies small substitute structures and scripted
clock reads. `source()` selects the ARM calibration branch and replaces
the inline counter read with a supplied tick. Two stores expose the
generation and winning index. The native comparisons exercise:

- `pico4_hmd.c`: integer conversion, calibration loop, periodic and sleep
  conditions, clock reference updates and packet timestamp expression.
- `pico4_slam.c`: calibration loop, per-frame refresh and SOF mapping,
  exposure correction with centering enabled, LED sum and mean expression.
- `pico4_ctrack.cpp`: hand timestamp subtraction. `pico4_blemcu.c`:
  future filtering and increasing-order predicate.
- `pico4_ctrack_runner.cpp`: the two-hand catch-up predicate with the
  header's stale boundary. A missing or stale stream can release the wait
  without proving two-hand coverage.

Python supplies synthetic candidates, events, a packet per modeled batch,
slot ordering, metadata, hand identities and receipt times. A recovery
event directly invokes calibration; there is no disconnect, resubscription
or thread scheduling. The scripts exercise threshold inputs independently
and do not simulate a continuous physical clock. No packet parser, frame
assembly, worker deadline, estimator, callback, teardown or unload runs.

## Independent predictions

Select the first minimum-width candidate from the supplied triples. Its
offset is `floor((before + after)/2) - floor(ticks * 10^9 / 19200000)`.
Predict generation from the event schedule before comparing native results.
For each slot, apply its own generation and exposure correction. Use
factory slot zero plus the sum of differences divided by four with signed
truncation toward zero. Check every corrected slot and each completed mean.

Keep four radio outcomes:

1. Raw: the emitted ledger matches the epoch and every 76,800-tick step.
2. Strict: each consecutive decoded packet advances exactly 4,000,000 ns,
   including the tail. This reproduces the existing packet-spacing test.
3. Mapped: verify identity, generation, absolute offset, packet, both hand
   timestamps and their differences exactly against the independent oracle.
4. Modeled delivery: require both ordered streams, increasing samples,
   nondecreasing receipt, samples strictly before receipt and age at most
   25 ms. Check terminal crossing separately. A predicted jump can still
   fail delivery. These checks cannot qualify real delivery or lifecycle.

## Minimum evidence for a moving comparison

Predeclare distinct, time-varying six-degree-of-freedom trajectories for
each hand. Include translation, rotation, acceleration, reversal and a
stationary reference. Derive body-frame gyro and specific force including
gravity and sensor lever arms, and project the LED geometry through each
calibrated camera at its actual exposure. Fix the head transform or supply
independent timestamped head truth. Define frames, units, handedness,
sample quantization and prediction horizon before measurement.

Evaluate ground truth at each actual unpredicted sample and signed aim
request time. Join counter, hand, generation, Runner input, pose source,
prediction and callback exactly. Keep the tail for catch-up only. Preserve
the original windows and thresholds, startup, per-hand coverage, acceptance,
truth and replay gates. Account for every slot, crossing, replacement,
timeout and missing head. Report activation, worker cleanup, close, process
exit, shutdown and strict residency independently. A caller-only residual
cannot establish an internal calibration choice.
