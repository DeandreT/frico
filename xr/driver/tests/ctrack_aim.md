# Offline CTrack Runner to aim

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

## Conditional restored-left bound

Use the same private inputs and scratch rules. Run this **instead of** a separate
exposure run. It runs the original schedule once, copies nine outputs in memory
and checks the [reference exposure failure](https://github.com/DeandreT/frico/issues/748#issuecomment-8138961557)
before classifying any interval.

```bash
bash xr/driver/tests/ctrack_aim.sh "$packages" "$monado/src/xrt" "$calibration/controllers" --conditional-bound
```

The original `restore L FAIL` remains visible. In this mode a successful exit
means the reference gates and certificate computation completed. Read each
classification separately. A mismatch prevents a qualified comparison.

For each restored-left set 8–16, **assume just that output is selected**.
Let `a` be age from its IMU timestamp in seconds, `0 ≤ a ≤ 0.025`. The stored
stamp is 41 ms ahead, so the signed interval for `predict_output` is
`[-0.041, -0.016]` seconds. Translation is affine; orientation advances by a
body-axis rotation at the stored angular rate (zero at or below 0.001 rad/s).
The independent aim transform changes both bases to Y-up and rotates the
aim-local lever before adding it. Compare with the analytic moving left aim
at the request time. The entire interval lies within the restoration cycle.

For the vector difference `e` in metres, linearly interpolate its endpoint
vectors over any subinterval of length `h`. If `||e''|| ≤ M`, integrating
the second derivative with zero endpoint residual bounds deviation from the
chord by `M h²/8`. Project the endpoints onto a unit direction toward the
closest chord point. Their smaller projection lower-bounds the chord norm
everywhere. A chord crossing the origin gives a zero lower bound.

With lever length `r` in metres and active predictor rate `w` in rad/s, use
`M = 0.087 × 4.935 + r × (w² + 1.389)` in m/s²:

- Truth translates by a vector shorter than 0.087 m times `(1 − cos(πt))/2`,
  whose second derivative has magnitude at most `π²/2`.
- The truth rotation spans 0.25 rad. Its lever acceleration is bounded by
  `r × (π²/8 + (π/8)²)` from angular and centripetal acceleration.
- The predictor lever contributes at most `r w²`. The axis change is an isometry.
  Angular distance is bounded above by the larger endpoint angle plus
  `(w + 0.393) h/2` radians, using the nearer endpoint.

The test subtracts 0.25 µm from position lower bounds and adds it to witness
errors. Under the checked ranges each aim coordinate is below 2 m in magnitude:
the XRT float rounding error is at most `sqrt(3) × 2⁻²⁴` m in norm. The
remaining margin covers double arithmetic and normalized rotation evaluation.
The angular margin is 0.0001°; a float unit quaternion's component rounding
is at most `2⁻²⁴` in norm relative to the unit input before renormalization.
These are engineering allowances for normal IEEE arithmetic and standard math
functions, not a machine-verified interval implementation.

A lower bound above 5 mm proves an all-age position miss. A witness upper
bound below 5 mm disproves it. Refine undecided intervals by bisection to
depth eight; report any remaining ambiguity. Equality never passes the
original strict `<5 mm` and `<2°` criteria. An angular upper bound of 2° or
more leaves angular compliance undecided. No observation of client selection,
publication time, guest latency or hardware behavior follows.
