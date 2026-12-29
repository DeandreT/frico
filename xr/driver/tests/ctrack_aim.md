# Offline CTrack Runner to aim

## Disposable native estimator candidate

Choose one mode per history. For the candidate use the same private scratch,
models and pinned sources as below, with the fourth argument:

```bash
bash xr/driver/tests/ctrack_aim.sh "$packages" "$monado/src/xrt" "$calibration/controllers" --candidate
```

`ctrack_candidate.py` changes the estimator in the disposable archive before
compilation. The candidate runs the actual `ControllerFusion` and
`HighFreqSmoother`. Its outputs become available to subsequent estimator
steps, including `last_good_`, the plausibility check and initialization's
near-known-position test. The three-argument mode retains the fixed reference
and offline comparison below. Neither mode changes the packages checkout.

For consecutive moving 6DoF updates, advance position by the prior velocity
times the interval between unpredicted source timestamps. Consume the previous
timestamp on entry to each IMU call. Only successful moving 6DoF updates
leave one for the next call. This breaks continuity on rejected input,
stillness, strike and fallback. A missing predecessor or a nonpositive
interval gives zero velocity advance, while the measurement update still
runs. The same applies beyond the existing `one_step` high-rate maximum
(30 ms); `check_abnormal` independently rejects steps beyond the default
35 ms IMU limit. No sample counter exists here to detect a silently missing
record inside the accepted source-time interval.

Initialization and resets retain the original 2 ms transition from the
newly seeded state. A moving 3DoF fallback retains its original transition
but cannot supply the next 6DoF predecessor. The measurement horizon,
confidence, covariance, velocity update, rotation, flags and prediction
stamp keep their original rules.

Direct controls precede model loading. The independent recurrence checks
all nine channels using the observed step. The source schedule separately
checks each step against the actual preceding input and reset generation.
Report the original scoring windows, continuous tracked-position count,
restoration errors and right-hand return from stillness separately.
A successful candidate exit covers the inherited deterministic gates only;
the five stationary position-untracked queries remain visible. No inference
about device cadence, scheduling or release suitability follows.

## Same-input timing comparison

Use the command below once for both the reference and the shadow. The
launcher adds read-only observations to a disposable copy of the pinned
IMU source. Keep models and per-sample observations private. The original
strict exposure test keeps its failure exit status. Require the original
stage and exposure gates, the fixed recurrence check and the final shadow
summary before interpreting any comparison. An exception or missing
summary leaves the comparison unqualified.

Each worker records the ramped inputs, source time, reset generation,
initialization, confidence, rate flag, gains, posterior variances and
outputs of every smoother update. After joining all workers, reconstruct
the nine fixed-step channels independently. Reject differences of 1e-12
or more in gain, variance, position (m) or velocity (m/s), and rotation
differences of 1e-8 rad or more. Direct controls cover first use, reset,
4 and 8 ms intervals and a deliberately corrupted output.

For the left position shadow, retain the original first result after
each initialization. On subsequent calls advance the shadow position by
the **previous** output velocity times elapsed source seconds, then apply
the original component gains to the original ramped input positions.
Carry only that position forward. Do not shift timestamps to account
for the ramp or change the measurement, velocity or rotation. Substitute
the resulting position in a copy of the observed output for the original
signed lookup and independent aim transform. The exposure comparison
includes restoration sets 8–49; the prediction-stamp comparison stops
at 48 so truth remains in range. Negative signed changes mean smaller
position error. The shadow never changes the next fused input.

The right-hand diagnostic distinguishes current source timestamps from
optical acceptance. Count repeated model origins (within 1e-9 m of the
prior input), 3DoF flags and tracker lock separately. IMU-only publication
callbacks can repeat a right timestamp or skip intermediate states.
The actual wrapper flags are observed only at the original exposure
queries. These observations do not establish wall-clock selection,
physical behavior or the effect of feeding altered positions back into
the estimator.

Use the [motion fixture](ctrack_motion.md) and its private scratch rules. The
second argument here is the parent of both `include` and `auxiliary` in the
same pinned Monado revision. Only public headers are needed. From the repo root:

```bash
bash xr/driver/tests/ctrack_aim.sh "$packages" "$monado/src/xrt" "$calibration/controllers"
```

The test includes the public wrapper to supply its real Runner and factory
lever arms directly. Linker section collection discards unused driver entry
points. It bypasses boot, packet decoding, station calibration, driver creation
and SteamVR. The camera and LED readers, threaded solve, `Runner::pose_at` and
`pico4_ctrack_get_aim` run unchanged.

Each exposure waits for both IMU outputs at its timestamp before submission.
The runner drains one set at a time. `accepted` counts optical updates;
`predicted` counts published timestamps ahead of the sample. Querying at the
exposure time uses the real prediction path. `conversion` compares the returned
aim with an independent axis permutation and a separate JSON lever read applied
to the queried pose. `err` compares directly with analytic aim truth, including
stationary holds. Distances are millimetres and angles are degrees.

`valid` counts returned aims; orientation and position flags are checked
separately. `flagged` counts position-tracked outputs and `strict` counts those
inside the original scoring window. `held` counts untracked positions whose
unpredicted model origin repeats across exposures. Rotation can still move the
aim lever. A never-placed hand must return no aim. A stationary stillness hold
may retain valid position without tracking here; the engine test continues to
fail any such scored sample. No zero-sample error field demonstrates accuracy.
