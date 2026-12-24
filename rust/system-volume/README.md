# system-volume

`system-volume` is a Linux host tool for selecting one private, pinned Btrfs
partition from a whole raw `.img` or a single-member `.img.bz2`. It accepts an
explicit SHA-256 of the original file and requires the GPT name, byte offset,
byte length, and filesystem. It does not auto-select a slot.

Absolute paths are walked from `/`, and relative paths from the invoking
directory. Symlinks at any component, parent traversal (`..`), and
non-regular inputs are refused. The supplied SHA-256 only binds the bytes
to the caller's pin; it does not establish origin, authenticity, or
which Btrfs subvolume to open.

## Host-to-verifier contract

In Rust, `select(...).into_parts()` gives the caller a read-only `OwnedFd`
and a typed `Report`. For a separate process, use a dedicated connected,
private `AF_UNIX/SOCK_SEQPACKET` socketpair. The launcher maps just the
sender to FD 3 in the selector process. The selector sends one versioned JSON
record and one `SCM_RIGHTS` FD together, after all validation. There is no
stdout report or pathname handoff. Fabricated example arguments for such
a launcher:

```text
system-volume --image ./example.img.bz2 --image-sha256 ORIGINAL_SHA256 \
  --partition-name demo-system --partition-offset-bytes 1048576 \
  --volume-bytes 134217728 --filesystem btrfs
```

The receiver should bound the message, require exactly one FD with no
ancillary or data truncation, set close-on-exec, and verify that it has a
regular `O_RDONLY` memfd sealed against writes, growth, shrinkage, and seal
changes. Verify its exact length and lowercase SHA-256 independently before
and after guest use. Supply an independently selected numeric Btrfs subvolume
ID in the fixed guest configuration. Synthetic fixtures using subvolume
ID 5 do not identify any other image's root. Guest boot or mount proof
belongs to that separate verifier.

The report gives source and selected-volume SHA-256, lengths and partition
offset, filesystem, and limited Btrfs geometry/feature bits. It omits paths,
partition names, and GPT and filesystem IDs. It does not attest signatures,
filesystem-tree integrity, or guest mountability.

## Validation profile and resources

The selector is for canonical 512-byte GPT 1.0 with 128 standard entries,
a protective MBR, and equivalent primary and backup tables. Disks are
limited to 8 GiB before and after decoding; selected volumes are limited to
5 GiB. The Btrfs profile is a single device with two valid CRC32C superblocks
and supported ordinary chunk-tree features. Unexpected or secondary layouts
fail closed.

The host needs Linux memfd no-execute sealing (Linux 6.3 or newer), procfs,
and the installed libbz2 runtime and link library. The input is streamed
once and never handed off; only the selected volume has backing storage.
Working buffers are bounded; nonzero volume contents can consume up to the
selected length in shmem and can be backed by host swap. Allow headroom for
a dense 5 GiB volume. There is no named payload or on-disk fallback. Closing
the last FD releases the anonymous object.
