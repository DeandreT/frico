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
