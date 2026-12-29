# Moving optical acquisition on a fixed instruction clock

Use an isolated private directory with the exact combined `driver_monado.so`,
`Image`, `frame/usr/lib` from the verified Frame closure, the two pinned
[source archives](frame_elapsed.md), and authorized family
`models/{led-models,lever-arm}.json`. Keep inputs, generated calibration,
radio records, images and captures local. The launcher uses the frozen
Git objects from #745, #757, #764 and #770. It requires Zig, native C++17,
Eigen, cJSON, LLVM objcopy, cpio and AArch64 user and system QEMU.

For the calibration comparison set `FRAME_CALIBRATION=1` when running
`frame_elapsed.py "$WORK" --combined`. Keep the original combined output
as `$WORK/driver_monado.so`. After verifying that pin the build inserts
records in the public `pico4_hmd.c` and `pico4_slam.c` and rebuilds
`$WORK/observed.so` separately. Only that test ELF enters the guest.
The observer adds no clock calls. Its stores and changes to compiled code
can perturb the instruction clock, including later bracket widths.
Attribute changes only within the observed run.

`HCAL` and `SCAL` each record a generation, candidates (1), successive
winning assignments (2), trigger (3), applied samples (4), LED exposure
middles (5) and final count (9). Each worker's buffer prints after join.
Radio trigger codes are initial, periodic, resume and recovery (0–3).
Camera updates record both elapsed and sleep operands. Replay evaluates
the predicates independently and uses the earliest minimum width.
It checks both decoded hands and reconstructs each LED mean relative to
factory slot zero with signed truncation. Keep this attribution separate
from the original exact cadence and unload verdicts.

```bash
bash xr/driver/tests/frame_optical.sh "$WORK" build
bash xr/driver/tests/frame_optical.sh "$WORK" preflight
bash xr/driver/tests/frame_optical.sh "$WORK" run
```

The first stage verifies the plugin, libraries, kernel and archives. It
applies the same combined source deltas as the plugin build and checks
all CTrack files before compiling the host observer and native replay.
Preflight runs rejection controls and the actual fork and tracker path
under AArch64 user emulation without starting a provider. A successful
preflight permits a single diskless guest. The
load-only child and the provider child have separate loader inventories.
The latter checks direct and forwarded prediction, including a nonzero
startup term, before provider initialization. No loader binding trace
is enabled; ignore the inherited debug-log counters for opens and bindings.
Use the complete maps and loader snapshots for residency.

This comparison keeps [the primed fixture](https://github.com/DeandreT/frico/pull/945)
and uses `-accel tcg,thread=single -icount shift=0,align=off,sleep=off`.
Keep four `max` CPUs, `cntfrq=19200000`, GICv3, 1536 MiB and no NIC.
`frame_stopped.sh` takes an empty private directory and checks a
kernel-free control. Its early argument read is diagnostic only. The
measured launcher adds the exact boot arguments and starts paused with
`-S`. After QMP negotiation it checks the resolved executable, every
argument byte, CPU topology, counter frequency, memory and stopped state.
Only the measured mode sends one `cont` after successful checks. A failed
launch leaves its exclusive capture in place to prevent a retry.
The launcher bounds one
boot through power-off at 200 host seconds. After the settled snapshot
the guest reports its online CPU count, CNTFRQ, the original counter
bracket and a second bracket. Compare elapsed converted counter time
with the bounds from both monotonic read pairs. This diagnostic never
changes a timestamp or the exact cadence gate.

Interpret `WORK` elapsed values in guest virtual time. The thread CPU
field records guest scheduler accounting only. It cannot measure host
translation costs, establish cache reuse or predict physical throughput.

The activated case forks while single-threaded, after resolving the
plugin symbols and before opening the measured streams, creating the
provider or scheduling the epoch. Only the disposable child constructs
the primer tracker. It opens its own files and submits eleven synthetic
packet pairs and one stationary exposure without wall-clock pacing.
Require both acquisition candidates, a solved publication through the
same `process_frame` target, worker join, destruction and clean child exit.
The parent checks its untouched counters and clock, then creates the
provider normally. Require empty initial Runner statistics and unstamped,
unplaced initial lookups for both hands. The child cannot write back
private solver or publication state across `fork`. Shared code pages,
allocator effects in the system and emulator translation retention are
not individually timed. A faster first solve alone cannot establish cache
retention. Compare its completion and publication with the actual set 2
submission interval and later solves; retain all startup sets.

During record export, ordinary kernel diagnostics stay in the kernel
ring. Restore the console level before shutdown. Reject interleaved
diagnostics or damaged records inside the observer markers.

The provider gets a synthetic head, synthetic camera calibration and
the [moving reference](frame_moving.md). Every 4 ms a packet carries left counter `n` at
offset 1,000 µs and right counter `1000+n` at 750 µs. The observer checks
the decoded records against the input, verifies the actual Runner hand and
sample time, and records the exact predictor copy selected on the same
Runner. Each aim return pairs with the following callback on its thread
and the registered role. A zero timestamp on an invalid initial copy has
no packet identity. Repeated reads of a publication are legitimate.
The observer cannot measure the commit instant inside the Runner mutex,
prove the selected generation was current, derive the startup term or
verify the numerical pose at the downstream callback.

The host checks both possible serialized streams against independent
rasters in physical slot order. A correctly labeled view in the wrong
position fails. The LED correction adds 7,223 ticks to the scheduled
middle. Subtracting the integer epoch conversion and 376,173 ns leaves
24 ns for epoch residue zero modulo 12 and 25 ns otherwise. Select the
stream once using the real epoch. The two models share that middle.
`VIEW` joins actual slot, factory, line count, counter and converted SOF
to the camera calibration records. `ISSUE` and `VIEW` record monotonic
transport observations before delivery. After conversion check sparse
LED content, background origin and the exact view pointers into Runner.
Check the effective identity body transform at each solve.

The [original control](https://github.com/DeandreT/frico/pull/917)
ends with packet 249. Here the transport reads analytic pair 250 using
the next counters and the ordinary 19.2 MHz tick
schedule. `TAIL` reports its two decoded samples separately. Both must
arrive in order at the next 4 ms step. A lookup selecting either sample
cannot contribute to acquisition, callback coverage or accuracy.
The camera inputs, worker policy and scoring windows stay fixed.

Check the emitted `RADIO` ticks against the epoch and 76,800-tick step
independently of the exact 4,000,000 ns decoded step. Subtract the
integer QTimer conversion from each decoded packet. For LED frames,
add back 376,173 ns of exposure correction before subtracting the
converted `SOF` stamp. The latter residual reflects the four-slot mean.
Neither series records the calibration brackets or reason for a refresh.

`CAM` brackets each call into Runner and the subsequent statistics read.
`WORK` records the matching synthetic head request on the solving thread,
the `process_frame` interval and thread CPU duration, and the `publish`
call and subsequent statistics read. Times use the monotonic clock except
for the CPU duration. The scorer prints nanoseconds relative to the radio
epoch and each hand's earliest sample at or beyond the exact midpoint,
including its signed difference from the exposure and submission bounds.
The head request follows batch preparation and propagation. A gap before
that request can include earlier work, scheduling, locks and IMU catch-up.
Only a timeout counter increment establishes a timeout. Submission and
publication brackets do not identify the exact internal write instant.
The observer's statistics reads and timing probes can affect scheduling.

Scene and LED pulses `2i` and `2i+1` each require all four camera slots.
The observer checks LED pixels after factory reordering and joins the
solve to ingress by the exact exposure timestamp. In this single camera
stream Runner has one pending slot: an increment of `dropped` after
submission `i` replaces `i-1`. The worker reads cumulative timeouts and
per-hand acceptance immediately after the original solved publication.
Reconcile the complement of solved and replaced IDs with the no-head
total. Reject inconsistent accounting. A timed-out solve still counts
as a solve. Observer work can affect scheduling.

Score the original interval from 320 ms to 1 s, including edge gaps.
Use all 17 lit exposures after acquisition for each acceptance denominator.
Compare the separate post-warmup interval from 500 ms left and 500.25 ms
right. The optical aim can precede sample 101 because the controller
consults CTrack before falling back to its gravity-initialized history.
Report excluded unplaced, held and stale samples separately. When delivery
or coverage fails, eligible aim comparisons are diagnostic only. Replay
uses the captured startup term and signed request minus prediction stamp
with the independent #895 arithmetic. Compare the unpredicted model pose
and returned aim against matrix truth at their respective source and
request times relative to the original monotonic epoch. Report distinct
source gaps and first eligible request gaps with both window edges.
Strict disappearance
after close remains an independent requirement. Retire the private
directory after readback and all readers exit.

## Numerical hand callbacks

For host controls only, run `bash xr/driver/tests/frame_moving.sh
LOCAL_PACKAGES VERIFIED_FAMILY_COPY PINNED_MONADO_ARCHIVE` with private
`TMPDIR`. The third argument selects the native callback fixture. Both
paths use `frame_compose.sh` to import the SDK host and apply the optical
patches. Host controls supply a generated clock, role properties, relation
and requests. They call the real host method and share the pairing,
scalar export and scoring code. The controls compile the pinned
`u_builder_setup_tracking_origins` with minimal device fields and
PICO-patched `apply_pose` with float quaternion helpers. They do not run
the provider, its threads or Valve's server.

The published PICO wrapper requests `XRT_INPUT_PICO4_AIM_POSE`. Both
controllers share the HMD's `XRT_TRACKING_TYPE_NONE` origin. In Monado's
`u_builders.c` the head writes last; the SteamVR provider adds a zero
global offset. Expect `(0,1.6f,0)` after applying the shared origin to
the returned aim. The hand's local lever is already in that aim. Require
identity SDK transforms and zero declared offset. A valid inferred
position can be copied even without position tracking.

After teardown, export both complete controller streams in registered
index order and preserve ordinal order within each stream. Do not infer
an inter-thread chronology from export order. `STREAM` counts must
match the independent unload inventories. Each `CB` carries scalar SDK
fields, entry time, role, index, ordinal, closed flag and the same-thread
query sequence or -1 for a disconnected call. Successful aim returns
also carry their XRT linear and angular velocities. Match every query
once; reject callbacks after deactivation. Keep all raw records private.

Compare the actual callback to the resolved returned aim within 0.01 mm
and 0.001°. Keep the original source, request and signed replay tests.
Independently evaluate the analytic aim at the earliest callback entry
relative to the measured epoch because `poseTimeOffset` is zero. Require
5 mm and 2°, age from the selected sample at most 25 ms, and 100 ms
edge-inclusive gaps for callbacks, first use of each source and distinct
source timestamps in both windows. Classify by entry time for this
additional comparison. Exclude failed aim lookups, inferred or held
positions, stale selections and catch-up from live credit.

Verify the copied world linear velocity and inverse-rotated local angular
velocity. The angular comparison allows float operation roundoff only.
Report the analytical aim velocity including `omega_world × rotated_lever`
separately from conversion fidelity; it has no tracking-error threshold.
This boundary cannot establish server prediction or application poses.
