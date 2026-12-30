# Recovering lens spacing after startup timeouts

The Frame provider normally starts its lens thread if either the position
or brightness probe succeeds. When both time out it can keep the runtime
spacing indefinitely. A successful measurement by a separate tool cannot
update the OpenVR property or eye transforms.

`monitor.patch` starts the existing monitor even when both probes fail.
It keeps the runtime default until a valid reading passes the existing
change threshold. The poller checks position about once a second, even if
replies stay absent. Brightness control still requires a successful initial
brightness read. The UART lock, transactions, fan and shutdown code are
unchanged. Thread creation can still fail.

## Diskless ARM64 comparison

Use the private [headset fixture](../../OPENVR_LIFECYCLE.md) inputs and
[offline recipe](../../OPENVR_LIFECYCLE.md#steam-frame-system-image),
including the paired `FRICO_RS_BIN` and `readelf`. Use an empty, private
`WORK` on the build volume. From the repository root:

```bash
export TMPDIR="$WORK" ZIG_GLOBAL_CACHE_DIR="$WORK/zig" ZIG_LOCAL_CACHE_DIR="$WORK/local"
fixture=xr/driver/tests/headset_keys.sh
bash "$fixture" "$IMAGE" "$FRAME" "$PROVIDERS" "$APPROVED" "$SDK" "$BOARD" --ipd-baseline
PYTHONPATH=xr/driver:system/src:src:vm python3 -B xr/driver/tests/ipd_recovery/build.py \
    "$PKG_DIR" "$MONADO" "$OVERPRESSURE" "$WORK"
bash "$fixture" "$IMAGE" "$FRAME" "$PROVIDERS" "$WORK/ipd-test.so" "$SDK" "$BOARD" --ipd-absent
bash "$fixture" "$IMAGE" "$FRAME" "$PROVIDERS" "$WORK/ipd-test.so" "$SDK" "$BOARD" --ipd-delayed
```

The opt-in builder checks the original Frame binary before applying the
patch to private sources. It checks both source hashes, rebuilds and
compares dependencies and exports. Only the two candidate modes accept
the separate test binary. Remove the scratch tree after the comparison.

The guest withholds both initial replies. The baseline expects no request
for five seconds after valid data becomes available. The absence case
keeps withholding replies through shutdown. The delayed case supplies
bad checksums before and after a valid 68.75 mm measurement. The host
checks symmetric eye translations and the IPD property. Request gaps
exclude the startup probe and include guest scheduling and lock delays.

The packaged fan and its sleep hook share the simulated UART throughout.
Only simulated fan duty writes are allowed. This checks guest callbacks,
fan state and orderly teardown. It cannot qualify physical cooling, motor
travel, optical alignment, or the rendering of a SteamVR application.
