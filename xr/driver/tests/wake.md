# Controller wake and digital edges

This opt-in arm uses one Background client, the [first-use](../FIRST_USE.md)
client bindings and the [raw-hand](RAW_HANDS.md) SSC and station transport.
It replaces the motion schedule and scorer. Keep the original signed-motion
qualification separate. There is no action-pose read, dashboard application
key, UI, host input, radio hardware or frame submission.

## Generated controls

Use the pinned `openvr_capi.h` from [OpenVR lifecycle](../OPENVR_LIFECYCLE.md),
absolute paths and a new private `$work` directory. The native control uses
an in-memory input table. Check both restricted reads, origin resolution,
failed update and complete outgoing packets (including the version-one
header, clock and length) against the Python decoder.

```bash
clang -O2 -Wall -Wextra -Werror -isystem "$SDK" "$tests/wake_control.c" -o "$work/control"
(cd "$work" && ./control > packets)
clang -O2 -Wall -Werror -isystem "$PICO_HEADERS" "$tests/wake_writer_control.c" -o "$work/writer"
mkdir "$work"/{normal,gap}
(cd "$work/normal" && ../writer)
(cd "$work/gap" && ../writer gap)
python3 -B "$tests/test_wake_score.py" "$work"
(cd "$tests" && python3 -B -m unittest test_wake_score test_hand_score test_passive_exit)
```

Use the same pinned PICO headers as the guest. The writer control supplies
distinct counter and monotonic bases to the station and SSC writers. It
checks reconnect counts, packet counters and the end window. The `gap`
case omits the last six polls per hand. Require `terminal-gap` for both,
with the independently generated raw and digital observations still visible.
This demonstrates one failure mode; it cannot identify a lost trace's cause.

## One fresh guest

Select [Phoenix 7.2-15](../../../native/src/frico_native/pins.py), ARM64
`7.2.0-pico4` at `dc26a086d9744a3fbc6f0adedd0927ea4422a67f`.
Verify the actual bytes before packing or launching:

* `Image.gz`: `d6dd40013764f7bc4cbc510d892ce82aacc3ccad9a75fdb41df4c7925c80dc89`.
* Decompress to the QEMU `Image`: `0a8024d8bec4719f307618d3ea1e2e97e5c6ff01734499c12abc1b87320175dc`.
* Match its embedded IKCONFIG to the independent release `config`:
  `1a11b02cfcce1f6b937b1b2958fd9e9a9c0b5c0b26cc0da6f2bb6323b0f981e3`.
  Require built-in PCI generic host, NVMe, Btrfs, overlay, devtmpfs, tmpfs,
  evdev, uinput, initramfs, PL011 console, GICv3 and ARM timer support.
  The early init does not load modules.

Use the direct-server [raw recipe](RAW_HANDS.md) and its fixed instruction
clock, stopped barrier, read-only disk, isolated RAM home and deadlines.
Use the early Background dispatch with `hand-pulse` for the guest's audio
daemons. Omit `audio`, recovery/seal, aim, lookup, optical and shutdown
arms. Use the non-recovery clock preflight in the staged session. Keep the
approved #472 plugin (`77a401432c8a0f2d176b2259b3d65113593f24ff140abc0dc825d53cf3716f1a`),
calibration, device roles, input resources and inert motor. Only use approved
read-only inputs for the manifest generator.

With `$frame` the restored Frame root, `$run` the overlay's `$add/run`,
and the [native pose](../PICO_SERVER.md) `cc` array and `exports` map, use
these replacements for the raw recipe:

```bash
python3 -IB "$tests/first_use.py" "$frame" "$add" "$run"
chmod 644 "$run"/first_{use,hmd,controller}.json
"${cc[@]}" -Dpico4_ssc_read=unused_read -Dpico4_station_get_controller=unused_hand \
    -Dpico4_station_close=hand_base_close -c "$tests/pico_sensors.c" -o base.o
"${cc[@]}" -shared -DFRICO_HAND_CLOSE -DFRICO_WAKE -Wl,--version-script=exports \
    "$tests/hand_transport.c" base.o -o "$run/sensors.so"
"${cc[@]}" -DFRICO_WAKE "$tests/raw_hands.c" -ldl -o "$run/raw_hands"
install -m644 "$tests/hand_guest.py" "$run/native_pose.py"
install -m644 "$tests/native_pose.py" "$run/pose_support.py"
install -m644 "$tests"/{hand_score,wake_score}.py "$run/"
touch "$run/hand-early-background" "$run/hand-pulse"
```

Include the staged session, clock preflight, both binaries, four Python
files, three JSON files, driver, stock server, loader and client library in
the guest checksum manifest. Check every entry before accepting a result.
The `wake_score.py` marker selects the joint scorer. Do not reuse this tree
for an ordinary observation.

## Reading the observation

After HMD readiness and the 250 ms lead, pass 0 uses primary select with
left as target, pass 1 secondary switch with right as target. Both hands
are read in each pass. Each pass lasts nine seconds, 500 ms per phase:

* `away`, `no-imu`, `warm`, `fresh`: connect both without IMU, press the
  target, release, warm up on gravity, then supply opposite gyro rates.
* `hold`, `silent`, `release`, `neutral-wake`: press the target, stop its
  IMU only, press the peer while it keeps moving, release both during
  target silence, then restore target motion with neutral key reports.
* `press`, `omit-silent`, `omit-wake`: press, withhold target key reports
  and IMU, then restore IMU alone. The other hand keeps sending both.
* `held-silent`, `held-wake`: supply held reports through another expiry
  and return. `travel` and `bit` isolate full travel and physical click.
  Each of these last three pulses ends with 140 ms of neutral reports.
* `pre-drop`, `drop`, `reconnect`: hold the target, disconnect both at
  the station without a release, then reconnect with no hand records.
  Check the original slots and roles across the link transition.

`hands.txt` retains raw zero-prediction transforms and velocities.
`wake.txt` joins by raw entry time, followed by update entry, pass, update
error, two groups of (read error, active, down, changed, origin error, path
match, index) and completion time. A skipped call has error −1. Calls are
sequential; the bracket cannot establish simultaneous sampling. Compare
the emitted 250 Hz records and radio polls with the common 19.2 MHz clock.
Coverage checks include the endpoints, 50 ms maximum observation and
transport gaps, 25 ms pair and 24 ms delivery limits and 2 ms clock checks.

Read `origin`, `start`, `radio`, `transport`, `raw`, `digital` and `pair`
separately. Counts refer to available epochs, validated polls, matching
packets, raw queries, valid per-hand reads and timestamp joins respectively.
`observed` describes only that stage. `unqualified` preserves partial
evidence and fixed reason counts. `unavailable` supplies no measurement.
Only LF closes a record. A rejected row breaks transition continuity;
later attribution still needs an exact raw entry time and ordered brackets.
An absent client epoch prevents phase assignment. A missing station epoch
prevents stimulus verification. Never infer missing edges from held values.

`WAKE` reports pass, phase and role (1 left, 2 right). Settled counts use
raw `(connected, valid, result)` and action `(active, down, changed, source)`
separately at 300–470 ms,
or 150–330 ms for the three shortened pulses. Source 0 means absent, 1
matches path and connected role index, 2 mismatches, 3 lookup failure,
4 unavailable raw pairing.
Before the first assigned role, raw `(-1, -1, -1)` means unknown. Missing
fixed, resolved or locked slots invalidate the observation. Edges and
transitions show entry and completion in milliseconds from the common epoch.
Bin raw calls by their own bracket and digital actions by update entry through
read completion. Each bracket must fit its window. A bracket crossing a phase
or short-pulse boundary is `unbinned` and cannot satisfy an expected edge.
Phase edge counts include all binned changes with up to four examples.
`unattributed` reports absent, mismatched and failed origins on changes,
including releases. An attributed edge requires the matching path and index
on that sample. State transitions span phase boundaries, including the
action-set change at nine seconds; that change can itself affect state.
Failed updates or reads contribute no digital state and fail paired coverage.

Read `WAKE semantic gaps` (zero-based phase across both passes, zero-based
hand, reason; phase −1 for unbinned changes) separately. Check ordinary press/release controls, attribution
and raw status before interpreting the wake rows. Retention, extra changes,
reconnect state and which isolated component drives an action are measured
outcomes. Do not treat missing reports as releases or a held value as a
new press.

Require `WAKE paired coverage complete`, independent `HANDS lifecycle True`,
matched zero waits, passive idle shutdown, no Quit or compositor request,
`HANDS final PASS`, `FINISH 0` and poweroff for a complete observation.
Coverage and lifecycle can pass with semantic gaps. Keep raw rows and logs
private. These observations cannot establish physical wake behavior, Valve
pointer focus, visible selection or navigation.
