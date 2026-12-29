# Two-hand action aim on Frame

Use a fresh private [first-use guest](../FIRST_USE.md) with audio, its
owned manifest and the pinned #472 driver. Replace the client with
`imu_aim.c`, install `aim_guest.py` and `aim_trace.py` under `/run`, and replace
the sensor build as below. For future runs use the public #745
`xr/driver/tests/hand_transport.c` from `824812caa1412901c7e0a05cbb4292859b8fdf38`.
Supply it explicitly as `$transport`; do not reuse a guest or copy it
into this test.

```bash
test "$(git hash-object "$transport")" = d19c5c10c117a9120309fc83a800768770a12d15 || exit 1
cc=(zig cc -target aarch64-linux-gnu.2.39 -O2 -fPIC -I"$SDK/pico4-monado")
echo '{ global: pico4_cam_*; pico4_ssc_*; pico4_station_*; local: *; };' >exports
"${cc[@]}" -Dpico4_ssc_read=unused_read -Dpico4_station_get_controller=unused_hand \
  -Dpico4_station_close=hand_base_close -c "$tests/pico_sensors.c" -o base.o
"${cc[@]}" -shared -DFRICO_HAND_CLOSE -Wl,--version-script=exports \
  "$transport" base.o -o "$run/sensors.so"
```

The station token has no actuator. The inert motor returns `-ENODEV`;
the optional station-close count is diagnostic only (65535 means at
least that many). Require one export each for `pico4_station_motor`,
`pico4_ssc_read`, `pico4_station_get_controller` and `pico4_station_close`,
with `hand_base_close` hidden. See #745's `RAW_HANDS.md` for the isolated
link controls. The [original observation](https://github.com/DeandreT/frico/issues/737#issuecomment-8138031700)
used `85c8c3d4bb0909ff774f9247ea2f733a0151f9a4` and transport blob
`b87295a1cf3fbb9544fd443fe313917f79f9c311` from `9d05add`, without that
endpoint. The historical failure does not establish a haptic cause.

## Criteria fixed before boot

Use the transport's unmodified counter and packet schedule. Require five
consecutive raw checks at least 40 ms apart after 10 s, before 10.8 s.
Each needs distinct stable roles, connected, finite, valid Running_OK
HMD and controllers, and a two-hand SSC event no older than 50 ms in
the simultaneous turn. Freshness measures fixture output, not fusion
latency. Fail closed before requesting aim if the gate misses.

Take up to 16 right/left pairs 40 ms apart before 12 s. Hand 1 remains
right and hand 0 left. Require the first pre-call gate on the first
ordinal (right), and stop if any subsequent prerequisite fails. Check raw health
and packet freshness immediately before and after each restricted
zero-prediction pose call. Preserve the first result and any first
failure. Score each hand independently: every update and pose read
must succeed, the action must be active, the device connected, the
transform finite, the pose valid and Running_OK, and the origin must
resolve to the requested source and tracked index. Stop on Quit and
acknowledge it. Incomplete windows cannot establish sustained validity.

Separately require mapped client and server identities, zero client
and server exits, passive drain, graceful teardown, no remaining VR
processes, no compositor request or launch, no Quit or forced shutdown.
Compare the logged requester PID with the client. Log visibility brackets
do not identify the initiating API. Keep raw logs and samples in the
guest. This check makes no accuracy, timing or dashboard delivery claim.

The observer holds bounded counter intervals in memory until shutdown.
Intervals report start, end and duration in ms relative to the fixture
epoch. The raw pose call sits inside the baseline, before reading complete
transport lines. Compare the last visible dual and right events separately;
each IMU sample predates its event by 1 ms. Keep the 50 ms dual-event gate
independent of the 12 s cutoff. At 12 s left input stops and right input
continues until 14 s. The 200 ms comparison is a sample-age reference.

After shutdown check the recorded prefix for source identity, sequence,
offsets, signed gyro values and agreement of the monotonic clock and
counter brackets within 2 ms. The row counter ends **before** packet
construction. It bounds which sample could be available; a complete line
establishes visibility only when read. Neither establishes callback return,
driver consumption or the instant represented by an action. Preserve
missing observations on interruption. Velocity signs are diagnostic only.
