# Offline shared-memory comparison

`seat_shm.py` accepts a borrowed directory descriptor for a private Linux
fixture, its expected filesystem device, the expected UID and home, and a
callback supplying **generated** unit metadata. It has no live collector.
Use a fresh tmpfs fixture with 4 KiB pages for `test_seat_shm.py`. No
service, process scan, object read or guest is needed.

Following [seat-memory](seat-memory.md#account-for-retained-blocks), count
the `u<uid>-Shm_<hex>` regular files of exactly 26,214,416 bytes on that
device and owned by that UID. Two directory passes compare identity, length,
allocation and change time. Each examines at most 1,024 entries. A changed
directory, vanished entry, incomplete pass or identity mismatch invalidates
the file counts. Aliases count once. No name or inode leaves the sample.

All sizes and signed differences are bytes. Filesystem total and available
use `f_blocks` and `f_bavail` times `f_frsize`. Availability covers the entire
filesystem. If capacity changes during the scan it is unknown for that
sample. File allocation is `st_blocks × 512`; full means allocation equals
the logical size rounded up to a page. On 4 KiB pages, two full files total
52,428,832 logical bytes and 52,436,992 allocated bytes (51,208 KiB).
Compare adjacent samples from the same fixture. A net rise of two full
files and a corresponding fall in availability cannot identify individual
births, holders or the cause of the change. Unlinked files and other memory
classes are outside this count. Equal passes cannot exclude transient churn.

The supplied `steam.service` record must cover its members and invocation.
Compare two observations around the file scan, including process birth
times. Match the native MainPID and direct helper by UID, exact executable
under the expected home, service cgroup, parent and parsed `-steampid`.
Missing or ambiguous evidence stays separate from absence. Liveness never
identifies who created a file or why a process exited.

For a future opt-in STARTUP sample, reuse already selected identity metadata
and the existing system observation budget. Skip when evidence or time is
unavailable; do not add waits, retries, service queries or extra slots.
The entry cap bounds work, not syscall latency. The fixture does not
measure on-device cost or establish a link to any physical crash.
