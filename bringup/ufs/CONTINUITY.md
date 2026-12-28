# Generated capture comparison

`continuity.py` compares small generated captures without opening a device.
It assumes private, stable input directories and independent custody of
the original `installed.json` pin, the preserved `manifest.json` pin and
the original geometry bytes. Neither manifest supplies its own trusted pin.
The four-image manifest does not pin geometry.

`compare` reads every saved byte, including boot padding and the userdata
tail, and checks both exact manifest encodings. The separate observation
supplies a fresh 16-byte session tag, geometry SHA-256, four contemporary
reference lengths and SHA-256 digests, and the userdata length and digest
from a completed authenticated stream. Session freshness and authenticated
completion are caller assumptions; the comparator cannot observe either
on the wire.

Both sides supply separate fictional 32-byte board and storage comparison
values and a complete list of disk-to-LUN links in geometry order. No raw
identifiers belong here. Each link assumes a concrete SCSI device under
one independently checked controller. Missing or ambiguous evidence must
be withheld. Disk letters and identical partition groups alone cannot
resolve links. Geometry must match byte for byte, even across boots.
Exchanging equal files under reused observations is undetectable. Neither
an unsigned sender nor this local record proves device identity or origin.

`publish` repeats the comparison and writes `continuity/record.json` outside
both captures using the preservation receiver's private no-replace procedure.
Failure before rename leaves no published record. Failure syncing the parent
after rename can leave a complete record of uncertain durability. Preserve
that record and both captures on conflict.

Record a failed receipt send, local queuing or separately observed sender
confirmation as distinct outcomes. A receipt covers stream delivery only.
The comparison cannot replace original sign-off, the final installation
boot receipt or recovery authorization.

## Generated observation in one RAM boot

Add `--generated-observation` to the [paced guest command](../install/GUEST.md#paced-preservation-on-synthetic-luns).
Only the corresponding fixture cases accept `FRICO_TEST_OBS_1\n`. This
uses the same protected records and credit boundaries as the ordinary
preservation fixture. It requires one extra record after the userdata
digest and before `complete`. There is no negotiation or fallback.

The host generates a fresh tag and supplies it and four reference pins
in the temporary RAM archive. The guest holds all five read-only claims,
measures each reference twice and reads userdata once, checking each
generated chunk before sending it. The terminal scan must still match the
original rows and concrete links. Only then can the guest send the
290-byte observation and authenticated completion.

The observation contains `OBS1`, the 16-byte tag, two fictional 32-byte
board and storage comparisons, the 32-byte SHA-256 of the exact geometry,
six one-byte LUN numbers in `sda` through `sdf` order, four length and
SHA-256 pairs (boot, recovery, dtbo, vbmeta), and the userdata length.
Lengths are little-endian u64 bytes. The host takes the userdata digest
from the preceding authenticated record and verifies it by file readback.

Missing or malformed observations prevent completion. A well-formed
observation can still disagree with the independent expectations. Compare
only after the backup is published. A mismatch or a conflicting continuity
destination leaves the backup intact. A failed terminal receipt is recorded
separately. All comparisons are synthetic; the tag and fictional values
do not establish sender identity or prove an immutable snapshot.
