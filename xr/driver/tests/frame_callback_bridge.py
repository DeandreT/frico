# SPDX-License-Identifier: MIT
"""Run the native consumer against the generated SDK handler export."""

from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from frame_optical_score import WIRE, callback_records, decode

zero = 4_800_000_000
count = 38
raw = Path("generated").read_bytes()
offset = 0
prev = [0, 0]
packet = bytearray(struct.pack("<qq", zero, count))
for i in range(count):
    data = raw[offset : offset + WIRE.size]
    offset += WIRE.size
    (counter,) = struct.unpack_from("<q", raw, offset)
    offset += 8
    h = int(i < 19)
    n = 70 + (i % 19) * 10
    stamp = zero + n * 4_000_000 + h * 250_000
    assert counter == n + h * 1000
    lookup = {stamp: (h, counter, 1000 - 250 * h, stamp + 1_000_000)}
    decode(data, lookup, prev, i)
    packet.extend(data)
    packet.extend(struct.pack("<q", counter))

text = raw[offset:].decode("ascii")
text += "UNLOAD role=0 received=0 saved=0 late=0\n" * 4
for role in (2, 1):
    text += f"UNLOAD role={role} received=20 saved=20 late=0\n"
records = callback_records(text)
assert records == raw[offset:]
for stream in (records, records[:-1], records + records):
    result = subprocess.run(
        ["./native", sys.argv[1], "callbacks"],
        input=packet + stream,
        capture_output=True,
        check=False,
    )
    assert result.returncode == (0 if stream == records else 1)
print(
    "Generated query and callback bridge passed; truncated and duplicated streams rejected"
)
