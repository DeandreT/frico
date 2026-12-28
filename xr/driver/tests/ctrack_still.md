# Position handover with a quiet gyro

Use the [native runner fixture](ctrack_aim.md) with its public packages
checkout, the pinned Monado source archive and only the approved family
LED and lever files. Set `TMPDIR` to private disposable storage. Run once:

```bash
bash xr/driver/tests/ctrack_still.sh "$packages" "$archive" "$controllers"
```

The GNU/Linux test links the stock estimator objects. GNU ld wraps the
out-of-line `report_optical` call, copies filter values immediately around
the real call and forwards its result. Only the test translation unit uses
GCC's `-fno-access-control` to read state at publication barriers. The
runner receives no new input until both hands have published. The aim
request precedes the equal-time image, so a correction can first affect
the following IMU sample. The observer counts an accepted anchor when its
timestamp matches the pending optical state and that state clears on an
ordinary 6DoF IMU step. An initialization or loss prediction does not count.

Use one-based IMU indices, 4 ms apart, and one exposure per ten samples.
The first pair initializes the clock. The right hand rests through 1250,
travels 40 mm along negative world Y by 1750, returns by 2250 and rests
thereafter. Hide its LEDs for 2251–3250 and restore through 3750. The
right attitude stays fixed; compare the analytic acceleration against
finite differences of a separately evaluated position polynomial. The
left repeats the parent motion throughout. All cameras and the head stay
fixed. No scheduling, OpenVR client, individual calibration or hardware
accuracy claim follows from this source-clock test.

`sets` counts processed camera sets. `solutions` includes acquisition;
`accepted` requires the fusion gate. Optical and filter peaks describe
accepted images only, including acquisition warmup after lock. `changed`
counts nonzero position corrections; it does not establish publication.
`post_excursion_mm` is distance from nominal rest. `consumed` counts
handovers by IMU phase, which can follow an image in the preceding phase.

Score visible IMU sources from six exposure periods after first lock or
relock. Require 90% accepted scored images, ordinary tracked flags,
current source time and a consumed accepted anchor within one camera
period. Include leading and trailing samples in the 100 ms coverage
limit. `held` requires placed 3DoF with the preceding unpredicted origin
unchanged within 1 nm. Compare model origin and requested lever-adjusted
aim separately against reference at the source time. Report peak mm/degrees
and miss counts in parentheses at strict <5 mm and <2°. Held, unsupported
and dark observations never earn tracked credit. A phase with no eligible
samples fails even when the held point happens to be accurate.
