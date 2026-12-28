# Startup translation timing

Use the [combined native history](combined_handover.md) and the same
private storage and input rules. The launcher inserts read-only observations
in its disposable test harness. It keeps the estimator and scorer intact.

```bash
bash xr/driver/tests/startup_horizon.sh "$packages" "$archive" "$controllers"
```

At each scored, eligible IMU publication, let `L` be the lead of the
published timestamp over the IMU source. For the ordinary moving branch,
the translation sent **into** the smoother advances by
`A = min(ramp / 50, 1) * min(L, kV * |v_unpredicted|)` seconds. The
published position also depends on the smoother's previous state. `A`
describes the input advance; it does not establish an exact effective
timestamp for the filtered position.

The normal lookup advances the published position by velocity times
`query - publication`. The diagnostic adds `L - A` to that signed interval
only for translation. Both arms use the same filtered state, velocity,
angular lookup, lever and float precision. No reference trajectory enters
the calculation. The observer checks ordinary float replay, zero lead,
speed limiting, the ramp plateau and predecessor semantics.

Query at the source and 2, 4, 20 and 41 ms later before supplying another
sample. The runner predicts from a single state even between sample times.
Compare the +4 ms result with the next publication queried at its source
time to measure revision at a common target. Count only consecutive
eligible sources. Omit targets beyond the history or crossing into the
right blackout. Phase groups use the source index, with sources 90–110
and the remaining startup ramp reported separately. The moving left peer
continues through the right blackout.

`mm` and `misses` give actual then analytical values. `worse` counts
every increase in position error at matched precision; `penalty` gives
the largest increase and its one-based source. `introduced` counts new
strict failures. `jump_mm` measures common-target revision, independently
of truth. The analytical comparison never earns qualification credit.
