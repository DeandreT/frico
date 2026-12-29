# Elapsed smoothing with quiet optical handover

Use the [quiet handover](quiet_handover.md) inputs and private scratch
rules. The local repository must also contain the pinned generator commit.

```bash
bash xr/driver/tests/combined_handover.sh "$packages" "$archive" "$controllers"
```

`combined_source.py` checks the original public IMU source, the quiet-only
source and both files from the source-only elapsed recipe. It compares
the two composition orders byte for byte and pins the combined result.
The only overlap is `sample_output`: both alternatives receive the same
`prior` taken once on entry to `add_imu`. The quiet path publishes a copy
with the held attitude. It skips the moving smoother and supplies no next
predecessor. Ordinary moving 6DoF resumes under the elapsed recipe, including
its existing initialization and reset rules.

Run the standalone decision checks and model-free paired control before
loading either family file. The paired control compares every published
field up to the first different optical report. It checks the next IMU
publication, a negative report while the prior anchor is young, silent
expiry, normal tracking loss, acquisition and the first fresh correction.
It uses a separate source clock from the scored history. No optical report
rewrites an IMU publication retroactively.

The [original scorer](ctrack_still.md) retains its own exit and physical
blackout criterion. The observer snapshots the left smoother before IMU
submission and reads the published result after the pair barrier. For each
eligible left source it reconstructs the forward pose from the unpredicted
pose, velocity, gyro, confidence and prediction ramp. It checks that feeding
this pose to a copy of the immediately preceding smoother reproduces the
published pose and velocity. That copy never supplies estimator input.

Read stage summaries in this order:

1. Unpredicted model origin and lever-adjusted aim at source time.
2. Reconstructed forward aim and published filtered aim at the stamped
   time, each compared with analytic truth at that stamp.
3. Both poses adjusted back to request time, followed by the actual float
   aim returned by the wrapper. Only the latter is the scored aim.

Each entry gives peak mm/degrees and threshold crossings. The peak-request
row instead reports all stages at the **same** source. `residual` groups
current returned-aim misses. The early group covers the entire first
scored phase; earlier aggregate counts do not identify individual historical
misses. Stationary origin excursion measures displacement from the first
sample of the group, not a noise spectrum. Preserve all blackout failures
regardless of when the estimator could first observe darkness.
