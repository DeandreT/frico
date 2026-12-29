# Recover station records before final reporting

Use only with the disposable graphical seat that runs the
[combined watcher](https://github.com/DeandreT/frico/blob/6fc0c240170332eb7d3e6170b9633b68348cbbc3/bringup/radios/fixture/caller/README.md).
The console fixture and standalone station observer need no changes.

In the private guest overlay, install `station-copy` as
`/usr/libexec/station-copy` (0755) and `station-copy.service` under
`/etc/systemd/system` (0644). In the existing watcher unit's `.wants/`
directory link `station-copy.service` to `../station-copy.service`.
Give the copy service the same ordering after hwsim setup as the watcher.
Use a fresh `/run` and a single watcher per boot. Do not order the watcher
after the copy, require it, share its descriptors or wait for it on exit.
Keep the original watcher, callbacks, deadlines and final report.

The companion checks `/run/station.rows` (S) and
`/run/station.events/timeline` (T) once per second until guest monotonic
second 2250. It accepts only known fields and categories. Each complete line
(at most 2048 bytes, 1100 per stream) gets a stream-local sequence number,
base64 framing to isolate legacy console markers, and a CRC32 over the
stream, number and encoded payload. Only `station.done` permits end frames.
Malformed input, file replacement, overflow or a failed nonblocking console
write stops that stream. Shutdown, console interleaving or backpressure can
lose records, including the latest second. No retry holds up the producer.

Keep draining serial zero into the existing private, line-flushed capture.
After capture closes, **including on serial failure**, run from this directory:

```sh
python3 -IB station-copy read < "$single_boot_console"
```

Keep the serial outcome separately. The reader prints validated copies once
per sequence, retaining their original brackets. A missing sequence, damaged
frame, duplicate, absent end, explicit gap, incomplete report or missing
successful `WELCOME-EXIT` leaves the result diagnostic only (exit 1).
Exit 0 means both streams matched the original final report. It grants no
station, visual, stop, drainage, handback or connection verdict. `SEAT_FINISH`
alone establishes none of these. Never fill gaps, combine boots, infer timing
from receipt order, or publish the raw capture.

Run `python3 -IB test-station-copy` for synthetic controls. With the linked
Git object available this also drives its Bash watcher and Python report
with generated replies and the current shared station functions.
