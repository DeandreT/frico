# Scheduled bounded lookup

Use private scratch and the approved read-only family inputs from the
[native candidate](startup_horizon.md). On Linux x86-64 with GCC and
GNU binutils, run once under bounded admission:

```bash
bash xr/driver/tests/bounded_schedule.sh "$packages" "$archive" "$controllers"
```

The launcher extracts the [scheduled fixture](https://github.com/DeandreT/frico/blob/d8f95abe8185d52d4e01c6d6ec2a4c866997ce4f/xr/driver/tests/ctrack_schedule.md)
and native candidate from pinned Git objects. It checks the generated
IMU files and rebuilds all consumers together. Only the fixture and its
test forwarders gain observation lines. Removing those lines must reproduce
the original files byte for byte. The four original link redirects and
independent callers remain in place.

The original scorer decides eligibility and exit. It accepts tracked
optical positions with either a moving or quiet lead after its time,
visibility and acquisition checks. Its replay uses the entire signed
interval without the publication's startup correction. Keep that comparison
and its verdict. The separate audit adds the captured correction to the
translation interval only. It checks the field against the worker's
publication and reconstructs the expected term from the ramp, speed
coefficient, unpredicted velocity and source timing.

The worker records solve order, acceptance, anchor consumption and
propagation. After teardown, join these records by hand and source.
Check quiet tracking against the last consumed acceptance, the 40 ms
source window, attitude, position and predecessor state. A zero lead
alone cannot establish tracking. Report every mode change, its nearest
eligible calls, and the original right interval separately. A neighbor
of −1 means there was no eligible call on that side. A gap across a
deliberately excluded interval is descriptive only.

Wrapper durations include observer overhead. IMU delivery, queueing,
solve duration, caller spacing, source age and eligible coverage measure
different intervals. Wall-clock scheduling can change the observations;
phase peaks from separate histories are descriptive comparisons.
