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
from a completed authenticated stream. The fixture supplies these values
directly. Session freshness and authenticated completion are caller
assumptions; this component cannot observe either on the wire.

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
