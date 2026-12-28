# Selective hand IMU silence

Follow the [aim fixture](ctrack_aim.md) prerequisites and private scratch rules.
Use its pinned public sources and private family defaults. From the repo root:

```bash
bash xr/driver/tests/ctrack_aim.sh "$packages" "$monado/src/xrt" "$calibration/controllers" freshness
```

One invocation runs two independent Runner instances in sequence. Both start at
rest, move the hands oppositely, hide the left LEDs for 87 camera sets and then
restore them. Only the second trial stops left IMU input while dark. The right
hand and the four cameras continue. The test calls `pico4_ctrack_get_aim`
directly, assuming the adapter has no known radio disconnect. It does not
exercise the radio, still-mode commands, SteamVR or device clocks.

`age` uses the last submitted hand sample; `stampDelta` uses the original
predicted publication, before lookup changes its timestamp. Both are in ms.
`OV/OT/PV/PT` are the orientation valid/tracked and position valid/tracked bits.
`LV/AV` are velocity validity bits. Speeds are m/s and rad/s. Status values
come from `OutputStatus` in the pinned `pico4_ctrack_imu.hpp`. `engine` counts
the fusion tracking state, independently of accepted LED observations.
`holds` counts unchanged model origins across consecutive samples when
position is valid and untracked. `fromLastAim` measures change from the final
lit aim, not error against a measured pose.

The normal order helper considers age 200 ms stale. From that point, either
tracked bit, either velocity flag or stale nonzero motion fails the silent
trial. The fresh control requires continued orientation tracking and a
position hold after loss. The runner waits up to 60 ms for missing IMU until
the stream is 500 ms old, so the silent trial expects twelve waits. Neither
trial allows missing camera sets or interrupted right-hand tracking. Recovery
requires a fresh sample, accepted optical update and tracked aim by zero-based
restoration set 29. Share only aggregate results.
