# One-second moving stimulus and reference

Run `bash xr/driver/tests/frame_moving.sh LOCAL_PACKAGES VERIFIED_FAMILY_COPY`
with a private `TMPDIR`. The launcher reads pinned local Git objects with
fetch disabled. The only family inputs are independent copies of the
default LED models and aim levers. Keep all inputs, generated calibration,
images, samples and pose values private. The launcher removes its build
directory. Only aggregate results belong in evidence.

## Host comparison

Keep the first 320 ms stationary. Start the opposing two-second cosine
cycles at phase zero there and take only their first 680 ms. Position,
orientation and velocity are continuous; the analytic acceleration starts
at the boundary. Only the phase resets. The clock and counters continue.
Generate left at `4n` ms and right at `4n + 0.25` ms. Pair 250 continues
the trajectory at 1,000 and 1,000.25 ms for catch-up only.

The frozen generator supplies poses, raw IMU and four-camera rasterization.
A separate matrix construction checks orientation, displacement, specific
force and angular rate. The pinned radio parser must recover the exact
quantized codes, IDs, offsets and counters. Keep the generator's gravity
and wire scaling distinct. The model and IMU share an origin after the
public axis permutation. Apply the hand-specific aim lever after prediction
and basis conversion. Check the fixed HMD target against the wrapper's
body transform. This uses a synthetic rig and family defaults, without
per-unit bias, physical head tracking or a grip-pose claim.

For each LED pulse compute the common middle from its integer SOF counter
and exposure correction. Do not round it to an IMU sample. Both models
share that time. Check physical slot, factory index, pulse, counter and
every pixel against a second raster using the pinned camera projector.
The two paths share input models, camera calibration and the specified
Gaussian spot profile. This checks generated LED images before transport;
it does not exercise scene assembly, RAW10 conversion or an optical solve.

The combined source transition verifies the CTrack tree before native
compilation. Compare the actual patched `predict_output` and extracted
wrapper expressions to the independent signed replay from #895 using
constructed moving snapshots, a supplied startup term and separately
read XYZ levers. This checks arithmetic only. The test cannot establish
startup derivation, current publication under the Runner lock, estimator
accuracy or the final OpenVR callback pose.

## Separate requirements for measured delivery

- The host schedule uses a fixed synthetic mapping. Live evidence needs
  emitted counters, payloads, device and slot identities, clock brackets
  and monotonic times. Keep raw 76,800-tick cadence, literal 4,000,000 ns
  spacing and independent exact calibration replay separate. Reconstruct
  every winning bracket, generation, batch, hand stamp and four-slot mean.
  Never use a measured residual to retime the stimulus.
- Retain 25 complete scene and 25 complete LED sets, 251 ordered pairs,
  skew at most 2 ms, IMU arrival at most 25 ms and camera arrival at most
  40 ms. Require 25 solves, both crossings, no replacement, missing head
  or timeout. Check the actual body transform at each exposure.
- Keep all startup observations, sample 101 and the original eligibility
  rules. Require at least 16 of 17 accepted lit updates per hand. Check
  edge-inclusive gaps at most 100 ms in `[320,1000)` ms and separately
  `[500,1000)` left and `[500.25,1000)` right. Require connected, valid
  post-warmup callbacks with result 200. Report distinct sources and
  exclude held, unplaced, future, stale and tail selections from credit.
- Join the actual hand, sample, Runner, prediction and signed request.
  Require fresh age 0–25 ms, request-time truth within 5 mm and 2°,
  signed replay within 0.01 mm and 0.001°. Preserve diagnostic-only
  accuracy when original inputs fail. Verify publication order and final
  callback transforms independently before making those claims.
- Preserve activation, reverse deactivation, late callbacks, worker and
  transport cleanup, close, process exit, shutdown and strict residency
  as separate observations. No host result supersedes a guest failure.
