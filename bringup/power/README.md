# Phoenix power services for the full Frame root

Build the static guard from the checkout root. Use a private build directory
and a new output directory outside the checkout.

```bash
RUSTFLAGS="-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static" \
  cargo +nightly build --manifest-path rust/Cargo.toml --locked --offline \
    --target aarch64-unknown-linux-musl --bin pico4-battery-guard \
    --release --config profile.release.strip=true --target-dir "$BUILD"
bringup/power/stage.sh "$BUILD/aarch64-unknown-linux-musl/release/pico4-battery-guard" "$POWER"
```

Pass `--overlay "$POWER"` to the full-system builder **above** the PICO board
layer. Preserve symlinks, including the `/dev/null` masks. The board supplies
`pico4-fan` and `status-led` from
[pico4-power](https://github.com/overpressure/packages/tree/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-power).
The layer replaces the board's `battery-guard` with the Rust executable
and `powerkey` with [our adaptation](powerkey.py) of the
[upstream helper](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-power/powerkey)
under the [Unlicense](ram/LICENSE.pico4-fan).
The base scripts and the offline assessment inputs stay unchanged.

The multi-user target starts the fan and battery services before user
sessions. Both tolerate late hardware discovery. The fan uses its conservative
early table if the factory batch is unavailable at startup. It discovers
thermal zones once at launch and requests full duty if no readings are
usable. Check `/run/pico4-fan/state.json` for current sensors, acknowledged
duty, RPM and errors; unit startup alone cannot establish cooling. The
sleep hook requests fan stop before suspend and restores control on wake.
The LED service runs when `rgb:status` exists.

The PMIC key helper requests suspend on release before two seconds. At
two seconds or longer, either release or the timer requests power-off once.
The helper checks queued input before firing the timer and uses monotonic
evdev timestamps. If the kernel rejects clock selection, it falls back to
read time and cannot distinguish a hold queued entirely in one read.
After resume it cancels any pending hold and ignores the wake press for
one second. See [Wake the headset](../full/README.md#wake-the-headset).

The layer masks the Frame-specific charger, fan, power monitor, Type-C
logger, LED controller and user power-button daemon. The [Phoenix PM8150B
driver](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/power/supply/pico4-pm8150b-battery.c)
manages charge limits and caches temperature on a 30-second poll. The
guard reads sysfs every five seconds without writing charger settings.
Either 0% or a reading above 59 °C independently requests orderly shutdown,
even while charging. With the panel off and no charging, a drop to ≤4%
below the level at blanking or 60 seconds at ≤4% also requests shutdown.
Missing readings are logged and retried. No reading is synthesized.

Run `python3 -IB bringup/power/test_powerkey.py "$POWER/usr/libexec/pico4/powerkey"`
to exercise the staged event loop with synthetic input and inert actions.
On x86-64, `bringup/power/test.sh "$FRAME_ROOT" "$BOARD_TARGET_OVERLAY" "$POWER"`
checks the stock systemd graph and exercises the ARM64 binaries in Bubblewrap
with QEMU user emulation, synthetic sysfs and a substitute poweroff command.
Real airflow, battery readings and suspend/resume require the physical board.
