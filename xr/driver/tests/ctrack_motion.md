# Offline PICO controller motion

Use an admitted private host build with Eigen 3, cJSON, C11 and C++17. Supply a clean
`overpressure/packages` checkout at `a78867170d00cbc4cfc6854eb6968813da10eaf3`,
Monado `3b450e37b624f5edea366492ee2d267d673a35aa` headers and only the
[b10102 family defaults](../../../bringup/controller-models/README.md).
Set `TMPDIR` to an absolute, private, disposable build directory. From the repo root:

```bash
bash xr/driver/tests/ctrack_motion.sh "$packages" "$monado/src/xrt/include" "$calibration/controllers"
```

The script runs the upstream engine reference first. The second test reads the family
models, checks the lever and grip readers, and renders both hands into the same four
synthetic cameras. It scores the LED model frame, before aim, grip or OpenVR conversion.
There are no station records or hardware clocks. Ten 4 ms IMU samples per hand precede
each 40 ms exposure, including the sample at the exposure timestamp.

Each fresh trial starts at 2 s. The joint trial runs rest, left motion, right motion,
opposing motion, left blackout and restoration. Each phase lasts 2 s except the 4 s
blackout. Translation and body rotation use the same raised cosine; acceleration and
rate are its analytic derivatives. Truth never uses tracker estimates.

`first` and `loss` are zero-based phase indices; `-1` means absent. `updates` counts
accepted optical reports. `coast` counts continued tracking without acceptance.
For position-bearing 3DoF fallback, `held` means unchanged since the previous sampled
position and `changed` includes transitions between exposures. Neither proves the
internal arm model ran. `orientation` means no position. A tracked engine can still
produce a 3DoF output.

After initial lock or reacquisition skip that exposure and five more. Require
at least 90% optical acceptance per scored lit hand and phase, continuous valid
6DoF at the exposure time and worst unpredicted errors below 5 mm and 2 degrees.
`peak` measures excursion from nominal rest; `err` uses valid timed 6DoF samples
and `optical` uses accepted reports. Missing or 3DoF samples fail independently.
Zero error with no samples is unscored. Preserve failures and share aggregates only.
