# Naturally scheduled native CTrack aims

This topic runs the elapsed-position candidate only. Keep the Git object
for [the candidate generator](https://github.com/DeandreT/frico/blob/0453ca1bff755d382430e68ec9fb5d790cdda3f7/xr/driver/tests/ctrack_candidate.py)
available locally. The launcher applies its behavioral edits to the private
archive, omits the deterministic fixture's diagnostics and verifies both
resulting file hashes before compilation. To check correspondence, generate
the deterministic candidate sources separately with the observer insertions
from the same revision's `ctrack_aim.sh`. Remove the standalone `::timing::`
statements and compare all remaining lines ignoring indentation. No model
or motion run is needed for that comparison.

The transition uses elapsed source time between consecutive moving 6DoF
updates. Resuming without a predecessor suppresses the prior velocity
advance; initialization, resets and fallback retain the legacy step.
The scheduled observer sees the resulting poses, not internal step values.

Use the [native aim recipe](ctrack_aim.md) inputs and private scratch on
Linux x86-64 with GCC and GNU binutils. Keep all models, pose records and
images private. The launcher builds and runs once, then removes its build
directory. It prints aggregate results only. From the repository root:

```bash
bash xr/driver/tests/ctrack_schedule.sh "$packages" "$monado/src/xrt" "$calibration/controllers"
```

This tests public CTrack and the aim wrapper with native synthetic callers.
It bypasses packet decoding, physical head tracking, the ARM plugin, the
OpenVR adapter and client scheduling. SI input preserves the original
analytic precision. No BLE packet or hardware timing claim follows.

## Scheduling

Precompute the joint trajectory and all four-camera images. Start the
analytic clock at 2 s for the first IMU pair. The two producers use absolute
monotonic deadlines, one every 4 ms for both IMUs and one at 36 ms plus
multiples of 40 ms for the LED exposures. A stationary head supplies identity
at each solve. Two independent threads sleep 1 ms per loop and ask for
their role's aim at the actual monotonic request time. Neither waits for a
publication. Only after the callers and producers finish does teardown
drain frames, allow the last queued IMU to run and join the worker.

The Runner can consume either, both or neither of the equal-time records
before the solve. `equal_before` and `equal_after` report that ordering per
hand. `other` counts consumption further ahead or behind. Solver durations
bracket `Tracker::process_frame`. IMU delivery ends on return from
`push_imu`; consumption lag includes queueing. The moving-output counters
identify successful new +41 ms outputs and their **source time** spacing.
They do not measure every internal smoother invocation or filter gain.

## Correspondence and interpretation

Use separate translation units without LTO. Only unresolved object references
at four boundaries redirect to typed test forwarders. Member calls use the
SysV implicit object argument. Before measurement, exercise the real
unplaced wrapper for both roles, compare direct and forwarded predictions
and independent replay, and reject wrong roles, payloads, record times,
request order and a coverage gap just beyond 100 ms.

The lookup observer sees the by-value predictor input after the Runner's
locked copy. The worker observer captures the actual IMU hand, sequence,
payload and resulting tracker output. Verify each hand's entire ordered
input against independently regenerated SI values. Index it by the tracker's
nanoseconds-to-double-seconds round trip, rejecting duplicate keys. Require
each valid selection to agree with the corresponding consumed record and
all output fields. Repeated selections count separately from distinct
source states. A timestamp alone cannot identify a hand or establish that
the serialized exposure fixture produced the same state.

Replay the selected model pose with signed constant velocity and body
rotation, then independently permute axes and rotate the aim-local lever.
Compare with the public float result within 0.01 mm and 0.001°. Evaluate
truth at `2 s + request − monotonic origin`. Score eligible lit tracked
requests strictly below 5 mm and 2°. Exclusions are mutually exclusive in
the printed order apart from the separate repeated-selection diagnostic.
Check the [delivery and coverage limits](https://github.com/DeandreT/frico/issues/782)
before interpreting accuracy. A failed delivery or coverage gate leaves
whole-history conclusions open. Any failed gate or accuracy miss exits
nonzero.

Group −1 is the whole eligible history. Groups 0–5 are rest, left, right,
opposed, left blackout and restoration. Restoration has two separate views:
40 ms request bins indexed from restoration onset, and selections of source
records exactly at the original set 8–16 exposure timestamps. The latter
can occur in the next request bin. Counts of distinct states in overlapping
views are not additive. Preserve the [fixed-snapshot result](https://github.com/DeandreT/frico/issues/772)
independently of this asynchronous observation.

Group −2 combines restoration request bins 8–16, counting distinct source
states across bin boundaries once. Bin 17 prints separately even without
misses. Group −3 covers eligible selections of right sources 1006–1010.
Report the first eligible selection at or after source 1006 separately.
Source indices 951–1005 count current placed still 3DoF outputs with zero
lead and compare unpredicted positions with the preceding source within
1e-9 m. Held requests are grouped by selected source. The two flanking
request times are relative to the monotonic origin; a missing source
index of −1 means that side was unobserved. Neither these selections nor
the worker outputs establish the exact publication times.
