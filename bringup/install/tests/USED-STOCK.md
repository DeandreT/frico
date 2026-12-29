# Returning a known trial while original boot remains selected

Use the [stock-prefix fixture setup](STOCK-PREFIX.md) and select
`test(=stock_prefix::trial::known_used_return)` in `measure_source`.
The peer also needs `debugfs` and `e2fsck`. All images are generated in
a private temporary directory. No mount, block device or installed boot
is involved.

## What identifies the source

The fixture starts from the inspected guarded ext4 image. Offline ext4
writes add a file larger than the first transfer chunk, then add a second
file to a copy of that first checkpoint. Each editor exits before a
read-only filesystem check and file readback. The first file survives the
second edit. These are genuine filesystem changes, not boots or a run of
fs-verity, login or persistence services.

Before creating the candidate, Python keeps both closed snapshots and
their separate prefix hashes, verified stock context, saved userdata hash
and placement. Rust independently retains both hashes and the selected
trial index, stock measurement request, specification hash, original hash
and placement. It checks both layouts and pages against the fresh image
and checks that the bodies differ. The case selects the intended checkpoint;
the target cannot choose whichever snapshot happens to match.

The stock request binds the guarded stage plan, root, specification,
geometry and manifests. The peer rechecks the five saved images and
compares every protected MSR1 field to the selected snapshot plus the
original tail. Rust independently checks the retained prefix and suffix
against the candidate and builds the original chunk table before approving
the existing `FRICOS01` session. Original equality goes through the existing
verify-only path. There is no fallback from unknown contents to a write.

## Evidence and limits

The test checks the two successful returns, stale selection, an unrelated
healthy guarded filesystem, changed tail, boot padding and a sector reverted
after approval. It counts writable claims and checks every write range,
reopens the entire target for a detached byte comparison and rechecks both
retained sources. After an interrupted second chunk a fresh protected scan
refuses the mixed image. Losing the verified reply instead leaves original
equality without a host receipt. Neither scan replays delivery.

The two expected sources come from a trusted generator under continuous
fixture custody. A new measurement, trial label, intact guard or successful
filesystem check alone cannot identify the history of a real headset.
Returning the prefix discards changes within it. This test preserves the
generated checkpoints through comparison; it supplies no authority to
discard owner data. It establishes no physical entry, exclusion, confidential
transport, power-loss durability, Android key availability or usability.
Recognition of other stage cuts and recovery from a second interruption
remain separate.
