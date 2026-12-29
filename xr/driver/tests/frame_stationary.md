# Stationary Frame provider differential

Use the [combined build](frame_elapsed.md) in fresh private scratch. After
`frame_elapsed.py "$WORK" --combined`, supply the verified Phoenix kernel
as `$WORK/Image` and keep the same environment. The launcher needs the
frozen Git objects from [the callback host](https://github.com/DeandreT/frico/pull/764)
and [the station transport](https://github.com/DeandreT/frico/pull/745),
Zig, cpio and user/system AArch64 QEMU. From the repository root:

```bash
bash xr/driver/tests/frame_stationary.sh "$WORK"
```

The host uses the original public SDK from the Monado archive. The private
guest uses the combined plugin and the verified Frame library closure.
Two fresh processes load the plugin once each. Only the second calls the
factory, initializes the provider and activates devices. Both optical
tracking and SLAM are disabled.

After HMD readiness, publish a 19.2 MHz epoch 250 ms ahead. Connect both
hands at 2 s. Send level records every 4 ms starting at 4 s for the left
hand and 4.5 s for the right. End input at 6 s and pump frames until 6.1 s.
Check the emitted device IDs, counters, offsets, level payload and timing.
Score callbacks at 3.3–3.8 s (both bare), 4.15–4.4 s (only left fresh)
and 4.7–5.8 s (both fresh). Require connected invalid/201 for bare hands,
connected valid/200 for fresh hands and the HMD, and no gaps over 100 ms
including window edges. Limit the epoch bracket to 2 ms and input age
to 25 ms. Age uses the newest applicable radio record ready at the
synthetic SSC boundary. The callback exposes no selected packet counter.

These onset windows intentionally remain as measured. They include the
driver's first 100 level samples per hand, which establish gravity before
the first orientation history update. At 250 Hz the earliest updates are
4.4 s and 4.9 s. A failure in these windows alone cannot establish a
post-warmup delivery defect. Preserve the original verdict separately
from any future test that waits for initialization.

Check complete capture and late callbacks across reverse deactivation
and cleanup. Compare process task counts with exact file and loader
identity separately. A successful close may leave the library mapped;
the final strict disappearance check still fails in that case. Read the
individual child results and power-down marker even on failure. Remove
private scratch after the guest, probes and all readers have exited.

## Warmup-aware stationary control

In a separate fresh directory use the same combined build and append
`--warmup` to the guest command. The opt-in delta extends the level feed
through 7 s and pumps frames until 7.1 s. It runs synthetic positive and
negative checks against the same scorer before boot. `LEVEL` keeps the
original windows. `WARM` reports the independent verdict, first valid
timestamps and changes in connection, validity and OpenVR result.
The final strict unload check still applies.

At Overpressure `a78867170d00cbc4cfc6854eb6968813da10eaf3`,
`pico4_controller_push` routes by device and subtracts the record offset.
`pico4_blemcu_order_accept` rejects duplicate and backward timestamps
per hand. In `push_imu`, the first 100 accepted samples accumulate
gravity. Sample 100 levels the filter and returns. Sample 101 can first
push tracked orientation history. `placeholder_pose` reads that history
while the newest input is less than 200 ms old. The fixture uses a
stricter 25 ms bound for fresh callbacks.

Use seconds relative to the fixed epoch and half-open intervals. Score
the left hand before startup at [3.3, 4.4), during transition at
[4.4, 4.5) and after at [4.5, 6.8). For the right hand use [3.3, 4.9),
[4.9, 5.0) and [5.0, 6.8). Expect connected invalid/201 up to the first
connected valid/200 callback in transition, then continuous valid/200.
Require HMD valid/200 throughout [3.3, 6.8). Include edges and adjacent
windows when checking gaps. A callback's counter read follows its
monotonic timestamp. Compare it with the SSC batch readiness counter
to count available records. Neither observation identifies the record
selected internally by the driver.
