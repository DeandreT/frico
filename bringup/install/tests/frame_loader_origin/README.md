# Generated Frame loader origin control

Run `python3.15 -IB test_origin.py` with `TMPDIR` set to a private Linux
directory that permits executable mappings. The test reads its own maps
and creates inert data in temporary directories. It never executes those
bytes. No image, loader, runtime or mount operation is involved.

The [installed layout](https://github.com/DeandreT/frico/blob/6ce8e9c6/bringup/full/src/main.rs#L269-L316)
puts `ram/upper` above `private`, `board/overlay` and `system`. The test
models only `usr/lib/libvulkan.so.1` and its relative target
`libvulkan.so.1.4.309`. Ordinary `usr` and `usr/lib` directories can
merge. A conflicting leaf, ancestor symlink, whiteout, redirect or opaque
directory prevents inferring that this chain reaches `system`.

The test opens the generated `system` file independently, checks the link
and complete generated digest, and retains the descriptor. The candidate
and its own reference can agree on bytes and mapping identity even when
the candidate is a different file. The separate lower descriptor exposes
that distinction on this ordinary filesystem. The override and `run/host`
links simulate a source choice. Layer metadata and colliding visible
identities are generated records. The test does not emulate OverlayFS
lookup or claim that a particular copy-up occurred.

## Applying the distinction to the installed observer

The [verified loop image](https://github.com/DeandreT/frico/blob/6ce8e9c6/bringup/full/src/storage.rs#L94-L124)
is the independent source for an offline path record. Tie the record to
the measured image and subvolume 5. Resolve the actual SONAME and ancestors
there, recording link targets, the regular file's subvolume and inode,
and the approved Frame ELF digest. Check the same path components in the
actual board and private inputs and the fresh and detached final upper,
including overlay metadata. A byte-identical higher entry still changes
the origin. Missing evidence leaves that question open.

The [observer](https://github.com/DeandreT/frico/blob/6ce8e9c6/bringup/steam-play/native-wsi/displayless.py#L80-L120)
sees the merged host tree through `run/host`. The staging mounts have
already been detached. Reopening that bind cannot independently identify
the lower. Raw lower device/inode numbers are not interchangeable with
merged mapping identities. Keep the actual selected path, pinned bytes,
owner and symbol address checks separate from the mapping comparison.
Manifest policy, single listing and WSI evidence remain separate too.

Identical endpoint observations can hide a transient change. The test
creates and removes a shadow between them to demonstrate the information
gap, without asserting that normal overlay unlink has the same effect.
A persistent shadow is visible at the final check. Without evidence that
the relevant path stayed stable during use, or an independent observation
of the backing object at that time, offline snapshots alone cannot prove
which bytes backed a held mapping.
