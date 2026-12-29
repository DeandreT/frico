# PICO first-use action check

Start with a fresh [private PICO server tree](PICO_SERVER.md). Use the
same pinned SDK, kernel, read-only Frame image, synthetic transport and
production driver. `$FRAME` is the matching clean restored Frame root.
Keep the init, session, `pico-test` marker and driver checksum. Replace
the observer, sensor and action staging steps with:

```bash
python3 -IB "$tests/first_use.py" "$FRAME" "$T/add" "$run"
zig cc -target aarch64-linux-gnu.2.39 -O2 -I"$SDK" \
  "$tests/first_use.c" -ldl -o "$run/observer"
zig cc -target aarch64-linux-gnu.2.39 -O2 -shared -fPIC -I"$SDK/pico4-monado" \
  "$tests/first_use_sensors.c" -o "$run/sensors.so"
touch "$run/audio"
```

Make the new JSON readable by the guest user. Omit all stop, waiter,
overlay and native pose controls. Pack and boot as in the server procedure.
Keep outputs private. The default run checks digital actions and queries
the origins and bindings of the aim action without requesting a pose.

For a separate pose observation, add `touch "$run/first-use-pose"` in a
fresh tree. This adds `GetPoseActionDataRelativeToNow` and origin queries
for active poses. The runtime can request compositor startup during this
run. `FIRST-CLIENT-REQUEST` matches the observer PID in the server request;
it cannot identify a particular API call. A compositor launch or early
Quit fails the server-only control. Preserve the first failure even if
the digital run passes.

The host follows the runtime application reference and both driver profile
defaults. It compares the first-use routes with the shipped action names
and types, then writes independent client actions without a dashboard app
key. The primary and secondary sets run separately. The HMD switch is
already held by head control; a Volume Up press cannot independently
establish which of the two secondary sources selected the head.

`FIRST` reports masks: head 1, left 2, right 4; `down`, `changed` and
`origin` also use 8 for the dashboard toggle. `action` 0–3 means select,
toggle, switch and aim respectively. Check `active`, state, change and
origin separately. An origin needs both the source path and tracked device
index. With `pose_queries=1`, `pose` reports active pose actions, `valid`
requires a connected valid finite transform and `source` records pose
attribution. Pose masks are unmeasured with queries off or in the
secondary set. `changed` covers the whole window; `active` requires
activity throughout its second half. Other masks accumulate observations
in that half. A binding can remain active after the hand disconnects.
This fixture supplies key packets without hand IMU or optical tracking.

`FIRST-DIGITAL-PASS` requires the expected device and button states
throughout each settled window, including releases, the opposite hand,
suppressed volume keys and return to head control. `FIRST-DRAIN-PASS`
checks passive server cleanup separately. Require `FINISH 0` for the
whole run. Neither marker certifies pose validity, complete origins,
optical tracking, dashboard default selection or Steam UI delivery.

## Split Phoenix buttons

For an independent digital-only guest use the same recipe, replacing the
observer build and adding one marker. Run the generated controls first:

```bash
cc -O2 -I"$SDK" -DSPLIT_BUTTONS -DSPLIT_CONTROLS \
  "$tests/first_use.c" -ldl -o "$T/../split-controls"
"$T/../split-controls"
zig cc -target aarch64-linux-gnu.2.39 -O2 -I"$SDK" -DSPLIT_BUTTONS \
  "$tests/first_use.c" -ldl -o "$run/observer"
touch "$run/split-buttons"
```

Use only a fresh private work directory and the offline virt guest with
the read-only Frame disk and RAM overlay. Never forward host input. The
guest creates [Phoenix's two volume devices](../../system/sensors/README.md#selecting-before-pairing)
before launching the server. In the pinned Linux tree
[pm8941_resin](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/input/misc/pm8941-pwrkey.c#L350-L365)
leaves the zero-initialized bus unchanged;
[gpio-keys](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/input/keyboard/gpio_keys.c#L886-L895)
uses `BUS_HOST`. Resolve each uinput sysname to its event node. Require
the name, bus, sole key capability and root:input 0660 permissions.

Independent non-grabbing descriptors must receive exactly the matching
key and sync for each press and release before startup and after server
exit. Keep those same descriptors through neither, left, both, right,
neither, left reconnect and neither. Allow 40 initial and 16 subsequent
connection frames, then eight per edge at the original 40 ms interval.
Check identity and digital state throughout the second half, changes over
the whole edge and origins on settled presses. Require reader silence
for head selection and dashboard toggle, and exact matching reader delivery
with both actions suppressed while either hand is connected.

Hold Up through the reconnect. Report transition activity separately,
require the action to clear, then require the independent reader to receive
the release alone. Check all following edges for stuck state. Require
`SPLIT pre=1`, `SPLIT completed=7 cumulative=1`, `SPLIT post=1` and the
original digital and passive cleanup verdicts. This measures guest evdev
and public digital actions. It cannot certify hardware, device hotplug,
system volume changes or visible setup navigation.
