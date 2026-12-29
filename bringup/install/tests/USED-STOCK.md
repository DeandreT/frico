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

Before creating the working copy, the peer combines each closed edit with
the original tail and runs the normal preservation writer on generated
records. Each backup has its own geometry, manifest, manifest pin and full
userdata image. Rust checks each separate prefix against its full image,
checks the tail against the original and retains both sets of hashes.
Both peers select the intended trial before the working copy exists.

The stock request binds the guarded stage plan, root, specification,
geometry and manifests. Ordinary `compare` reports `unknown` for the edits.
The peer uses [compare-capture](../../ufs/MEASURE.md#compare-a-separately-retained-full-capture-offline)
to check every protected MSR1 field against the selected backup and verify
the original tail. Rust independently checks the retained prefix and suffix
against the candidate and builds the original chunk table before approving
the existing `FRICOS01` session. Original equality goes through the existing
verify-only path. There is no fallback from unknown contents to a write.

## Planning recovery

Keep the original five images and `check-stage` inputs together. Only the
original userdata supplies return bytes. Keep each later capture and its
independent pin separate. A matching report for another capture cannot
select it, establish boot order or grant permission to discard changes.
If the original tail differs, prefix replacement cannot restore the whole
volume. Even exact equality leaves separate Android metadata and hardware
keys unverified. There is no headset userdata restore command here.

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
See the [separate interrupted comparison](INTERRUPTED-STOCK.md) for how
the earlier checkpoint constrains a later decision.
