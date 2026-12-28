# Moving left optical loss at the SDK boundary

`bash xr/driver/tests/frame_return.sh LOCAL_PACKAGES PINNED_MONADO_TARBALL`
uses a disposable `TMPDIR`, the public pins in `frame_moving.sh`, synthetic
geometry and the real test host's `TrackedDevicePoseUpdated` method. The
launcher takes no family inputs. It builds a temporary copy of the callback
checker with only its upper time and tail counter bounds extended.

This is a host oracle. The analytic IMU and image checks run independently
of constructed optical reports, publication times and poses. The latter
exercise prediction, the origin helper, `apply_pose`, role registration,
thread-local pairing, callback capture, scalar export and scoring. The host
supplies validity and result. It cannot establish estimator behavior,
delivery, provider validity decisions, residency or application-visible pose.

## Fixed protocol

Keep the stationary head and first second of `frame_moving.md`. Continue
both cycles from 320 ms without resetting clocks, motion or prediction.
Use 118 scene/LED pairs. Sets 0–7 acquire, 8–24 are both lit, 25–100
show only the right constellation, 101–117 show both at their current
poses. Use each exposure's corrected middle. Keep all 1,181 radio pairs
including the following pair for catch-up only. Key every counter by
hand: raw numeric identifiers overlap. Do not move the physical edges
of 1,000 and 4,040 ms to an observation or sample time.

At 40 ms per frame the largest non-follow timeout checks 75 previous
misses before incrementing. The 76th opportunity reaches that check.
Variance or a strike can end tracking earlier; following can prevent
timeout. Require explicit left negatives, loss of lock during darkness,
restored identification, acceptance and a subsequent fresh publication.
Retain an unmet transition as a failure. The final 17 sets preserve the
original moving acceptance denominator. No extension or second schedule.

Require at least 16/17 per hand in each moving lit block and 69/76 right
through darkness; any left dark acceptance fails. Count physical SDK
flags at entry independently of the first negative report applied to
the selected publication. Keep invalid, inferred, held, position tracked
and valid Running_OK separate. A pre-miss flag still fails physical
darkness. No held or pre-acceptance output earns recovery. Report time
from restoration to first fresh callback, the last valid to first fresh
change and elapsed interval, and residual to analytic truth. A long gap
can include real motion; the change alone has no jump threshold.

Retain the first-second callback and distinct-source windows, the full
moving right window and the restored window through 4,720 ms. Require
≤100 ms gaps including both edges, ≤25 ms source age, 5 mm / 2° source,
request and SDK truth, 0.01 mm / 0.001° conversion and signed replay.
Check returned velocities in the SDK basis. The difference from the
analytic aim derivative remains diagnostic. Keep raw cadence, literal
decoded spacing, calibration replay, skew, arrival, solves, cleanup and
strict unload independent. Numerical evidence remains diagnostic if
input gates fail.

The generated control has exactly one callback per moving IMU. Measured
streams require their own complete ordinal and query ledger, actual
Runner publication order and processing timestamps, dynamic callback
counts, measured clock mapping and full acquisition and teardown evidence.
Never substitute the generated times, flags or counts for those observations.
