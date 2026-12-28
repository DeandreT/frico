# Quiet optical position handover

Use the [still translation fixture](ctrack_still.md) with the same
private scratch rules, public source pins and two approved family files:

```bash
bash xr/driver/tests/quiet_handover.sh "$packages" "$archive" "$controllers"
```

The launcher checks the stock and patched IMU file digests. It applies
`quiet_handover.patch` only inside the disposable source tree. It leaves
the original experiment and scorer intact, renaming the entry point in a
temporary copy so the observer can report after the runner stops.

The extra path requires an accepted tracking report, current high-quality
lock, no loss, and a nonfuture anchor within the fixture's 40 ms camera
period. The first step and adjacent IMU steps must fit the existing 30 ms
propagation limit. Subsequent steps require the preceding running state.
The same 6DoF path then replays or advances position. During those steps
the estimator skips optical yaw correction and publishes the last good
attitude. Its propagation state retains its own rotation. The stillness
detector, moving smoother, tracking flags and loss handling stay unchanged.

The model-free controls use ordinary stationary IMU and optical reports.
They exercise acceptance without quality lock, rejection, missing or lost
vision, future and expired anchors, and interrupted IMU propagation.
The history observer forwards each `add_imu` call once. It records
one-based right-hand interruption ranges, anchor consumption, intervening
steps, attitude changes and disagreements with the running position.

Blackout begins at sample 2251. Queries through 2260 precede processing
the first dark exposure. Report them separately and retain the original
failure for any flagged dark query. The first post-observation query is
2261. Recovery starts at 3251. No dark request earns accuracy or coverage
credit. Continuous lit coverage and the moving peer retain their original
requirements.
