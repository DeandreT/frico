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
