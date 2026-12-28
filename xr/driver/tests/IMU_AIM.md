# Two-hand action aim on Frame

Use a fresh private [first-use guest](../FIRST_USE.md) with audio, its
owned manifest and the pinned #472 driver. Replace the client with
`imu_aim.c`, install `aim_guest.py` as `/run/aim_guest.py`, and replace
the sensor build as below. The only #738 input is the public
`xr/driver/tests/hand_transport.c` from `9d05add` (Git blob
`b87295a1cf3fbb9544fd443fe313917f79f9c311`). Supply it explicitly as
`$transport`; do not reuse a guest or copy it into this test.

```bash
test "$(git hash-object "$transport")" = b87295a1cf3fbb9544fd443fe313917f79f9c311 || exit 1
cc=(zig cc -target aarch64-linux-gnu.2.39 -O2 -fPIC -I"$SDK/pico4-monado")
"${cc[@]}" -Dpico4_ssc_read=unused_read -Dpico4_station_get_controller=unused_station \
  -c "$tests/pico_sensors.c" -o base.o
"${cc[@]}" -shared "$transport" base.o -o "$run/sensors.so"
```

## Criteria fixed before boot

Use the transport's unmodified counter and packet schedule. Require five
consecutive raw checks at least 40 ms apart after 10 s, before 10.8 s.
Each needs distinct stable roles, connected, finite, valid Running_OK
HMD and controllers, and a two-hand SSC event no older than 50 ms in
the simultaneous turn. Freshness measures fixture output, not fusion
latency. Fail closed before requesting aim if the gate misses.

Take 16 left/right pairs 40 ms apart before 12 s. Check raw health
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
