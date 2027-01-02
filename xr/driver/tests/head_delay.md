# Head tracking under delayed visual corrections and hold recovery

Compare the pinned PICO head filter with a disposable candidate at the actual
PICO 4 cadence: 1,024 Hz IMU, 512 Hz Basalt IMU decimation, 25 Hz visual
updates with fractional exposure-middle timestamps, and 72 Hz predicted output.
This exercises the C filter before the pose adapter. It cannot establish how
often Basalt stalls on hardware, whether a physical boot hits these
conditions, or what SteamVR displayed.

## Run offline

Use a local [packages clone](https://github.com/overpressure/packages/tree/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado)
and the [Monado include directory](https://github.com/Nyabsi/monado-starvr/tree/3b450e37b624f5edea366492ee2d267d673a35aa/src/xrt/include)
containing `xrt/xrt_{compiler,defines,results}.h`. Supply an existing private
scratch directory and a GNU C11 compiler.

```bash
TMPDIR="$scratch" bash xr/driver/tests/head_delay.sh "$packages" "$headers"
```

Set `CC`, `CFLAGS`, and `RUNNER` to run with sanitizers or under an AArch64
cross-compiler and `qemu-aarch64`. The script verifies input checksums before
compiling and applies `head_delay.patch` only inside scratch for the second
arm. The patch retains the
[Boost Software License 1.0](../../tests/fixtures/overpressure-2026.12.6/LICENSES/BSL-1.0.txt).
The normal build, selected driver, and `pico4_fusion.h` ABI stay unchanged.

## Expected protection versus defects

`pico4_hmd.c` feeds 1,024 Hz IMU samples into `pico4_fusion_imu()`, decimated
512 Hz IMU samples into Basalt, and 25 Hz visual poses into
`pico4_fusion_slam()`. Tracking holds position when the newest IMU time exceeds
the last accepted image time by more than 500 ms (`stale_ns`). Holding during
visual absence protects against unbounded accelerometer drift; during hold,
`POSITION_VALID_BIT` stays set while `POSITION_TRACKED_BIT` clears.

The baseline arm reproduces three defects separate from the quiet-gap outlier
control in [`head_gap.md`](head_gap.md):

1. **Stale-on-arrival poses (over 500 ms old):** Poses older than `stale_ns`
   still interpolate inside the 1,024-sample ring buffer and trigger repeated
   un-gated `PICO4_FUSION_RESET` updates even though `pico4_fusion_tracking()`
   stays false. Linear projection across 500–999 ms and immediate hold decay
   move a stationary or recently stopped view and amplify velocity error in
   downstream prediction.
2. **Hold-decayed ring steps on recovery:** While holding, `pico4_fusion_imu()`
   decays velocity toward rest (`HOLD_S = 50 ms`) while continuing to record
   world acceleration in `imu_dv`. On `PICO4_FUSION_RESET` and `relock()`,
   `correct_since()` shifts those hold-decayed steps linearly instead of
   repropagating from `imu_dv`, leaving velocity deficits that prolong recovery
   and inflate moving error near the 500 ms boundary.
3. **Backwards startup loop:** On the first visual pose (`!f->started`),
   assigning `f->p = s->p` inside the backwards history loop overwrites `f->p`
   with `m->position` instead of the newest step at `f->ts_ns`, leaving a
   `|v| * latency` step in the ring that can trip false outliers and a
   permanent world re-anchor during moving startup.

## Candidate behavior and limits

`head_delay.patch` leaves all thresholds (`stale_ns`, jump gates, persistence,
runaway limits, and smoothing time constants) unchanged:

- Blocks expired startup, relock and live corrections. After startup, plausible
  delayed observations still enter the runaway history with their original
  image time, world pose, velocity and corresponding IMU velocity change.
  They leave the held state and `slam_ts_ns` alone. Without this history,
  the last reference ages beyond the 500–1,500 ms innovation window and
  a faulty first fresh pose can trigger an unchecked `RESET`.
- Rebuilds `[m->ts_ns, f->ts_ns]` on `PICO4_FUSION_RESET` and `relock()` via
  `repropagate_since()` using recorded `s->imu_dv`, preserving the 50 ms IMU
  gap guard and C1 output continuity through `pending` and `pending_rate`.
- Sets `f->p` directly to the newest extrapolated step at `f->ts_ns` on the
  first visual pose.

## Reading the controls

`moving_delay` delivers two seconds of moving images at 600 ms latency,
then skips replaced images to resume at 120 ms. Fault offsets −3 through 0
start a 0.8 m/s velocity error relative to the first fresh frame. The third
discrepancy must signal `RUNAWAY` even if all three frames are stale.
The clean control (`fault=1`) resumes tracking with one `RESET`. That result
means following a fresh pose after hold; `RUNAWAY` requests a tracker reset.

`hold` totals untracked IMU samples after warmup. Invalid positions fail
scoring even during hold. `rec` measures whole milliseconds from the final
return of tracking (or the new map anchor) to the start of the first
continuous 50 ms of valid, tracked position error below 10 mm. Missing
samples interrupt the window. A run without hold reports −1; every held
case and each relock phase must recover. Relock error uses the re-anchored
world. Later excursions remain possible.

`72Hz` measures peak frame displacement error at the first IMU tick on or
after each 72 Hz deadline with 17 ms linear prediction. `p28` measures
position error with a separate 28 ms horizon. Both are estimates. The
480 ms clean gap drops twelve images; its bounding images are 520 ms apart.

For the generated 550 ms moving stall, baseline and candidate both hold for
272 ms. Recovery falls from 913 to 201 ms and peak frame displacement error
from 26.4 to 15.5 mm. The stationary 600 ms delay shows a trade-off: peak
position error falls from 39.4 to 18.3 mm while recovery rises from 72 to
170 ms. During sustained 650 ms delay, moving error still reaches 485 mm
because a held pose cannot follow the wearer.

This fixture does not replace quiet-gap outlier confirmation in `head_gap.patch`
or on-device Basalt measurement through the
[native measurement path](../PICO_SERVER.md#optional-synthetic-vit-measurement-input).
