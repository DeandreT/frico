# Optical recovery after a cleared confirmation window

Run `bash xr/driver/tests/recovery_bound.sh LOCAL_PACKAGES` with a private
`TMPDIR`. The host control uses the combined tracker with the fusion portion
of `optical_validity.patch` and generated staggered IMUs. It supplies ideal
fits to `ControllerFusion` and models the engine's one dispatch per hand
per exposure. Only the input generator knows the visibility interval.
Its source stamp is the first observed native recovery output under serial
sample delivery. It does not simulate image solving, Runner batching, the
provider, SDK polling or device performance.

## What another solver could change

After reset and an empty window, let `p` be time to the first usable LED
middle and `T` the interval between LED sets. Even perfect fits require
`p + 2T` to collect three bodies. In `pico4_ctrack_engine.cpp`,
`Tracker::process_frame` dispatches from the prior state. The third
`report_init` initializes the filter with `local_valid_` false. The earliest
ordinary `report_optical` is one set later, at `p + 3T`. Failed discovery
clears the partial window. A better solver can prevent extra losses, but
cannot recover any of those first three ordinary opportunities.

In the moving return fixture, the LED middle is at 36 ms plus multiples of
40 ms and the SOF correction (`frame_live.cpp`). Both hands see the same
pulse. From the 4040 ms edge, sets 101–103 are nominally +36, +76 and
+116 ms. Set 104 is +156 ms. Even confirmation alone misses 100 ms.
There are 14 ordinary opportunities in sets 104–117. Even hypothetically
allowing a separate ordinary test on the third exposure leaves at most
15/17. Accepting the second would require evidence not yet available.

The accepted frame must reach a later fusion sample that consumes its anchor.
`Runner` can batch samples, so the first selected sample need not be the
next radio tick. The fresh source must precede or equal the request, which
precedes or equals SDK entry. Each restored leading gap in `frame_runner_score.py`
(callback, first callback per source, source, request) therefore exceeds the
ordinary exposure offset. Invalid callback presence cannot close these gaps.

## Camera contract

In `overpressure-packages` at `a78867170d00cbc4cfc6854eb6968813da10eaf3`,
see `phoenix/pico4-monado/pico4_station.{c,h}` (announcement, sync and
exposure commands), `pico4_hmd.c` (`PICO4_CAMERA_HZ`) and `pico4_slam.c`
(`handle_led_frame` and scene dispatch). Four OV7251s share FSIN. Metadata
separates alternating scene and short LED frames. The four views produce
one controller set; splitting them adds no independent instant. The station
selects 50 or 60 Hz, hence 25 or 30 LED sets/s. The second exposure block
does not independently schedule more strobes. See also Phoenix
`169450331e82f1b1ace576a5bbea493fa1e5df18`, `docs/internals/xr/cameras.md`
and `docs/reference/driver-settings.md`.

At 30 LED sets/s even zero phase spends 100 ms reaching the fourth set,
before a strictly newer source. A favourable phase can move confirmation
inside the deadline, but cannot fix the acceptance count. Compare the
first 17 opportunities only for this sensitivity control; a faster stream
over the same 680 ms would change the denominator. No alternate stream
qualifies the original trace.

60 Hz raises both controller and scene set rates by 20%. The healthy hand
shares the solve and the pending frame slot. Head tracking must supply poses
more often and process 30 scene sets/s at divisor one; the source documents
XR2 optical flow at 25. A divisor of two would leave 15. With about 9 ms
readout the scene exposure budget falls from about 11 to 7.7 ms (about
400 lines; already the default cap). Taking scene slots instead would cost
head observations, and no such independent mode is documented here.

For arbitrary phase, a periodic stream needs `4T + downstream <= 100 ms`
in the worst-phase limit. Even with zero overhead that requires at least
40 independent LED sets/s. Rate alone never creates 16 ordinary accepts
in the first 17 observations. Keeping the original scoring slots would
require independent evidence outside those slots: three fresh bodies
before the second scored exposure for the existing dispatch, with time
left for the newer source and SDK. Establish a supported independent
acquisition path and its timing, head and peer budgets before considering
an implementation. No such input exists in this fixture.
