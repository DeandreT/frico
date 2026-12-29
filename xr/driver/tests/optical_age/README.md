# PICO optical hand request timing

Use only in empty private scratch. All input derivatives and traces are private.
The test needs the [standalone provider host](https://github.com/DeandreT/frico/issues/759)
inputs, the public overpressure/packages repository and the b10102 family
`controllers` directory (LED model and lever arm only). Supply the frozen Git
objects named in `build.sh` and `host.py`. Put Monado
`3b450e37b624f5edea366492ee2d267d673a35aa` headers under `sdk`: `openvr/openvr_driver.h`
from `src/external/openvr_includes`, `xrt/{xrt_defines,xrt_results,xrt_compiler}.h`
from `src/xrt/include` and `util/{u_logging,u_pretty_print,u_debug}.h` from
`src/xrt/auxiliary`. Use Zig targeting ARM64 glibc 2.39, native C++17, Eigen,
cJSON and QEMU. Run each stage only after its predecessor succeeds.

```bash
bash "$tests/build.sh" "$packages" "$kernel" "$frame" "$providers" "$plugin"
bash "$tests/guest.sh" "$kernel" "$models" 25
bash "$tests/guest.sh" "$kernel" "$models" 350
```

The short control uses only the initial stationary segment. The full sequence
uses the [joint motion](https://github.com/DeandreT/frico/pull/757) without
resetting at phase boundaries. IMU time starts at analytic 2 s, ticks every
4 ms and reaches the first LED midpoint at 2.036 s. Each 40 ms period has a
uniform scene and a four-slot LED exposure 20 ms later. The scene backend
has no external estimator. A guest-only constant head pose cancels the fixed
HMD-to-body transform. This isolates controller motion from VIO. The radio
provides quantized controller samples and no per-unit calibration.

The host forwards the actual PICO aim call through the plugin's runner and
predictor, checking the nested hand, timestamp and callback role on the same
thread. The predictor receives the runner's copied pose before timestamp
adjustment. Sample age is request minus unpredicted time; prediction lead is
the stored pose stamp minus unpredicted time. Neither is a write-commit time.
The direct and observed predictor microbenchmarks include guest scheduling;
the timed snapshot copy covers only part of the observer overhead.

Keep the [predeclared limits](https://github.com/DeandreT/frico/issues/763#issuecomment-8139526221).
Report excluded observations and delivery gaps before interpreting accuracy.
Only fresh, placed, position-tracked observations inside the analytic window
qualify. Native replay uses the predictor's actual pose, velocities and times;
independent truth uses the analytic trajectory and aim-local lever. Inspect
miss counts separately from the replay check. Preserve the [exposure-time
result](https://github.com/DeandreT/frico/issues/758#issuecomment-8139347839).
No Valve client, Basalt, display or physical timing is measured.
