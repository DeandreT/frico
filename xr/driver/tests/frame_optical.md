# Stationary optical acquisition with one following packet

Use an isolated private directory with the exact combined `driver_monado.so`,
`Image`, `frame/usr/lib` from the verified Frame closure, the two pinned
[source archives](frame_elapsed.md), and authorized family
`models/{led-models,lever-arm}.json`. Keep inputs, generated calibration,
radio records, images and captures local. The launcher uses the frozen
Git objects from #745, #757, #764 and #770. It requires Zig, native C++17,
Eigen, cJSON, LLVM objcopy, cpio and AArch64 user and system QEMU.

```bash
bash xr/driver/tests/frame_optical.sh "$WORK" build
bash xr/driver/tests/frame_optical.sh "$WORK" run
```

The first stage verifies the plugin, libraries, kernel and archives. It
applies the same combined source deltas as the plugin build and checks
all CTrack files before compiling the host observer and native replay.
The second runs rejection controls and a single diskless guest. The
load-only child and the provider child have separate loader inventories.
The latter checks direct and forwarded prediction, including a nonzero
startup term, before provider initialization. No loader binding trace
is enabled; ignore the inherited debug-log counters for opens and bindings.
Use the complete maps and loader snapshots for residency.

The provider gets a synthetic head, synthetic camera calibration and
stationary projections. Every 4 ms a packet carries left counter `n` at
offset 1,000 µs and right counter `1000+n` at 750 µs. The observer checks
the decoded records against the input, verifies the actual Runner hand and
sample time, and records the exact predictor copy selected on the same
Runner. Each aim return pairs with the following callback on its thread
and the registered role. A zero timestamp on an invalid initial copy has
no packet identity. Repeated reads of a publication are legitimate.
The observer cannot measure the commit instant inside the Runner mutex.

The [original control](https://github.com/DeandreT/frico/pull/917)
ends with packet 249. Here the transport appends packet 250 using the
same level payload, the next counters and the ordinary 19.2 MHz tick
schedule. `TAIL` reports its two decoded samples separately. Both must
arrive in order at the next 4 ms step. A lookup selecting either sample
cannot contribute to acquisition, callback coverage or accuracy.
The camera inputs, worker policy and scoring windows stay fixed.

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
uses the actual startup term and signed request time. Strict disappearance
after close remains an independent requirement. Retire the private
directory after readback and all readers exit.
