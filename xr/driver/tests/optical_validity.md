# PICO optical loss and controller validity

`optical_validity.patch` is a source candidate for the combined Frame
tracker and the post-cleanup SteamVR provider. Apply it in a disposable
source tree containing the combined `pico4_ctrack*` files and the repaired
`ovrd_driver.cpp`. The normal recipe, installed provider and previous ELF
identities remain unchanged.

## Selection and recovery

`Tracker::update_pose` sends a negative report when it cannot identify the
hand, or a fit to `report_optical` which can itself reject the update. Both
can leave fusion tracked and propagating. A healthy IMU timestamp therefore
does not establish optical position. The previous controller path returned
a held or propagated position and tracked orientation. Controller `GetPose`
starts with valid `Running_OK`; `apply_pose` downgrades for untracked
orientation and copies even an inferred valid position.

Each hand now carries its recovery state in the same output as its source.
A negative or rejected ordinary report marks the current output immediately.
Later IMU outputs and restored last-good records inherit the loss. Neither
reset nor completing the three-body initialization establishes recovery.
An accepted ordinary report supplies a local optical anchor. A newer
six-degree sample must consume it and pass normal publication checks.
The filter still owns prediction, smoothing, reset and initialization.

`Runner::publish` commits the position restriction under the same mutex
as both poses. `pose_at` takes one copy under that mutex. A selection
already copied before the miss may finish after it. A new selection
cannot borrow the old validity, even with an earlier request timestamp.
After the first miss, a request preceding the sample or more than 25 ms
after it gets no valid relation. This affects the copy only. It cannot
invalidate a later timely query or establish freshness at SDK entry;
the latter remains an independent measurement. No callback or camera
schedule feeds this decision.

The aim function handles the loss directly: returning false would ask
`pico4_controller_get_tracked_pose` for the head-relative placeholder.
Grip inherits aim flags. The provider checks PICO aim position validity
before applying the origin transform. Connection remains a separate radio
decision. Initial IMU-only placement retains its existing inferred position
and tracked orientation.

For a fresh IMU during optical loss the relation carries only orientation
valid, orientation tracked and angular velocity valid. The SDK reports
connected, invalid, `Running_OutOfRange`. A consumer must ignore position
and linear velocity without their validity bits. The candidate does not
erase the filter history or replace the pose with a fabricated location.

Stillness has a separate consumer. `pico4_ctrack_still` reads the published
`kStill` status to decide whether the station should start or stop counting.
Keep that status even when the position or the entire query is ineligible.
The station control runs the original decision block against a recording
station stub and checks that actual movement stops only the moving hand.

## Native comparison

Run `bash xr/driver/tests/optical_validity.sh LOCAL_PACKAGES MONADO_TARBALL`
with private build storage in `TMPDIR`. Use the public pins from
`frame_moving.sh`. Both arms compile the real combined fusion and Runner,
aim, controller pose dispatcher, grip transform and patched controller
`GetPose` and `apply_pose`. The harness stops the worker and supplies
generated fits, misses and IMUs directly. The clock, device plumbing,
orientation history and pure translation origin are controlled locally.
This checks selected source behavior and SDK return values. It cannot
establish solver accuracy, scheduling, callback delivery or guest timing.
The long-loss control checks both hands against analytic truth during
recovery. A separate poor fit exercises rejection and a subsequent accepted
anchor without a tracking reset. Stale and future requests are separate
from the post-miss grant count.

Rebuild all consumers together: `OutputPose` is passed by value. A future
measured observer must distinguish handled orientation-only aim from
unhandled fallback and record the selected restriction. The frozen
observer assumes success means valid placement. Keep that historical
observer and its results intact. Preserve the physical darkness gate,
separate in-flight calls, and evaluate the original time, coverage,
accuracy, peer and lifecycle requirements independently.
