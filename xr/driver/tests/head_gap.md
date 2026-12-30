# Head position after a visual gap

Compare the pinned PICO head filter with a disposable candidate using the
upstream noisy trajectory and generated poses. This exercises the C filter
before the pose adapter. It cannot establish how often a real estimator
produces these inputs, whether a stale warning moved the view, or what
SteamVR displayed.

## Run offline

Use a local [packages clone](https://github.com/overpressure/packages/tree/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado)
and the [Monado include directory](https://github.com/Nyabsi/monado-starvr/tree/3b450e37b624f5edea366492ee2d267d673a35aa/src/xrt/include)
containing `xrt/xrt_{compiler,defines,results}.h`. Supply an existing
private scratch directory and a host C compiler with GNU C11 support.

```bash
TMPDIR="$scratch" bash xr/driver/tests/head_gap.sh "$packages" "$headers"
```

The script verifies the files before compiling. It runs the upstream suite
and the additional controls twice, applying `head_gap.patch` only inside
scratch for the second build. The patch and PICO files retain the
[Boost Software License 1.0](../../tests/fixtures/overpressure-2026.12.6/LICENSES/BSL-1.0.txt).
The source boundary corresponds to the verified `pico4_dst` copy in
[`reproduce_repaired_driver.py`](../frico_xr_driver/reproduce_repaired_driver.py).
The normal build and selected plugin stay unchanged.

## Timing and interpretation

`pico4_hmd.c` submits the gyro sample to SLAM, advances fusion at that
timestamp and then queries the newest visual pose. The [VIT adapter](https://gitlab.freedesktop.org/mateosss/basalt/-/blob/df6e970c8da7636eb401a09e3317fbeaaf829b9a/src/vit/vit_tracker.cpp#L388)
selects inertial estimation. The [estimator](https://gitlab.freedesktop.org/mateosss/basalt/-/blob/df6e970c8da7636eb401a09e3317fbeaaf829b9a/src/vi_estimator/sqrt_keypoint_vio.cpp#L265-340)
waits for IMU data through image time. A sample ahead of the newest
fusion step violates this ordinary ordering. The negative control shows
that its timestamp is consumed even if retried; the candidate leaves
that behavior alone.

The filter interpolates inside the inclusive range of 1,024 IMU samples:
1,023 intervals, about 999 ms at 1,024 Hz. Tracking expires when the
newest IMU time exceeds the last accepted image time by **more than**
500 ms. Even an accepted correction can still be too old to restore
tracked position. A gap in delivery and a gap in image time differ.

On stale recovery the filter deliberately takes over a returning pose
in full through its smoother. A single displaced position with plausible
velocity can then make the correct stream look like a persistent jump.
The original arm must reproduce this unintended re-anchor after an
800 ms interruption with one or two displaced frames. Compare final
position error and the largest per-step velocity change (`kink`).

The candidate checks large residuals only on stale return when the
existing stillness test passes and the IMU detected no motion since the
last accepted image. It waits for the existing persistence count of
consistent visual poses. A break longer than the stale interval, an
inconsistent position or heading, or implausible motion breaks the run.
An in-gate return or detected motion retains ordinary recovery. The
normal jump, runaway, hold and lost-map relock checks remain in force.

At 25 Hz a consistent large displacement under apparent stillness costs
four additional frame intervals (160 ms). Slow real movement below the
IMU thresholds can incur that delay. Persistent estimator bias can still
pass confirmation, and the control does not protect against outliers
during detected motion. Use the [native measurement path](../PICO_SERVER.md#optional-synthetic-vit-measurement-input)
separately for end-to-end pose observations.
