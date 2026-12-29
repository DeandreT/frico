# Paired startup allocation observation

The `startup2` feature enables a separate request in the normal engineering
responder. Default and `display-test` builds omit it. The matching transfer
client requires `--display --startup --startup2`. It substitutes one
`FRICO_OS_STARTUP2 <id>` request in each scheduled STARTUP slot. A missing
client function fails before opening the port. An unmatched responder times
out; there is no discovery request, retry or fallback.

Like STARTUP, this clears the pending return challenge. The strict client
expects one `FRICO_STARTUP2_V1 <id> <legacy> <named>` line within 4.5 seconds.
The header takes 35 bytes including the 16-digit nonce and spaces. The
original helper limits are 360 and 610 bytes plus a separator. A space and
`1024/999999999999` take at most 18 more bytes: 1,024 before LF. The host
rejects malformed replies before return. An explicit optional gap preserves
the original evidence and its existing incomplete-observation policy.

`named_shm` reports `ok` with a distinct file count and total `blocks_512`,
or just `busy`, `late`, `denied`, `mismatch`, `incomplete`, `truncated`,
`churn` or `overflow`. Compare allocation (blocks × 512 bytes) separately
from logical size (count × 26,214,416 bytes) and filesystem-wide available
KiB. A sparse file counts. The pair of numbers cannot say how many
individual files are fully allocated.

Two passes over the pinned shared-memory tmpfs each allow 1,024 entries
excluding dot entries. Only `u1000-Shm_<hex>` regular files with UID 1000
and the exact logical size qualify. The scan uses metadata-only handles,
rejects mount crossings and counts aliases once. Names, inode numbers and
change times stay local. The scan cannot see unlinked objects or identify
creators, users, process liveness or causes of exits.

After the file helper, the responder starts at most one scan alongside the
system helper. Both original helpers retain 1.5 seconds plus 0.2 seconds
kill grace each. The responder checks once for a result without waiting.
Cancellation is cooperative between directory entries. A blocked syscall
can hold its bounded descriptors until it returns; subsequent requests skip
collection while busy. Each request has its own result channel. Thread
startup and resource contention still cost time.

The system helper reads uptime, checks process state, samples filesystem
capacity and then queries the journal. The scan can precede, overlap or
follow the capacity read. This is a shared request window, not an atomic
snapshot. Equal passes can miss transient changes. Use generated private
tmpfs fixtures for the feature tests; local timings cannot qualify hardware.
