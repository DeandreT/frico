# Typed Gamescope capture for the simulated seat

Use only inside the disposable seat with its verified user session and
`GAMESCOPE_WAYLAND_DISPLAY`. Keep one request outstanding across all
observers. No desktop fallback. A PNG measures a compositor rendering;
verify the selected surface, focus, delivery and scanout independently.

## Why the transport matters

The [Frame package](../../xr/session/data/gamescope_openvr_evidence.json)
reports `3.16.28-43-gea3579ed`. In the stock
[CLI](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/Apps/gamescopectl.cpp#L120-L134),
`gamescopectl screenshot PATH 3` sends only `screenshot` and `PATH`.
The [private handler](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/wlserver.cpp#L1444-L1451)
supplies two arguments, so the [command](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/steamcompmgr.cpp#L1334-L1355)
defaults to type 1. The [Overpressure build](https://github.com/overpressure/packages/blob/a7886717/common/overpressure-gamescope/PKGBUILD)
patches duplicate window registration and OpenVR clicks; neither changes
this transport. Treat prior CLI observations as base captures. Keep their
scores and outcomes separate from typed captures.

With a focus window, type 1 rebuilds the selected base, applicable
overrides and decorations at nested size. Without one it truncates the
existing stack at the external overlay boundary. Type 3 instead uses the
[typed request](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/wlserver.cpp#L1178-L1187)
and [composites the output-sized frame](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/steamcompmgr.cpp#L3121-L3268)
with screenshot LUTs and without mura or composite debug. It retains the
layers actually assembled for that paint, including applicable overlays,
cursor and fades. It selects no XID, server or connector by request.

No focus window does **not** imply a blank capture. A
[held base](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/steamcompmgr.cpp#L2877-L2891)
can still be painted. Without valid pre-overlay contents, or while paused,
[painting returns before consuming the request](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/steamcompmgr.cpp#L2943-L3024).
A later eligible paint can consume it. The
[pending slot](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/steamcompmgr_shared.hpp#L293-L325)
can also be overwritten. Headless `Present()` returns success without
scanout. Request, delivery and completion times do not date a commit.

## Build and stage

From `bringup/full`, provide the public `protocol/gamescope-control.xml`
from [the pinned source](https://github.com/ValveSoftware/gamescope/blob/ea3579ed612151eaa005d526a2533e8932854f58/protocol/gamescope-control.xml)
as `$xml`, a private `$WORK`, host `wayland-scanner` and the guest's
ARM64 compiler and sysroot with Linux UAPI, libc and Wayland client
headers and libraries:

```bash
echo "9f732cd790dbc0d263462e4693fff67f89f3ec210301660933cc0484f12ba1ca  $xml" | sha256sum -c - || exit 1
wayland-scanner client-header "$xml" "$WORK/gamescope-control-client-protocol.h"
wayland-scanner private-code "$xml" "$WORK/gamescope-control.c"
bin="$WORK/extra/private/usr/libexec"
mkdir -p "$bin"
"$CC" --sysroot="$SYSROOT" -std=gnu11 -Wall -Werror -I"$WORK" \
  seat_capture.c "$WORK/gamescope-control.c" -lwayland-client -o "$bin/seat-capture"
install -m644 seat_capture.py "$bin/"
```

`seat_capture.capture(runtime, timeout)` retains a fresh mode `0600`
anonymous Linux memfd. The client points a private `.png` symlink inside
a mode `0700` directory at its dedicated `/proc/PID/fd/0` for the stock
pathname writer. Require normal same-user procfs access; do not grant
access, relax policy or fall back to a disk file. The client requires a unique
control global at version 3 or newer, binds version 3 and requests full
composition with flags zero. Allow at most eight seconds through request
roundtrip within the caller's total budget. Gamescope
[broadcasts successful writes](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/steamcompmgr.cpp#L3487-L3495);
require the exact path and a complete PNG within 6,000,000 bytes. This is
a read and acceptance limit; the trusted compositor generates the image
at the fixture's fixed output size. Keep the
fixture's own decode, dimensions, visual thresholds, freshness comparisons
and deadlines. Fail closed on missing evidence. Never save or log pixels.

For timing, `capture(runtime, timeout=22, report=records.append)` applies
one 22-second budget and returns the same bytes or raises the original
capture error. Supply a non-throwing callback. It receives one dictionary
after cleanup, including failures. All times are absolute monotonic seconds;
unobserved fields are `None`. `request` is local launch start, `first` is
the first positive size seen at an existing check before completion,
`completion` is the client's matching Wayland event timestamp, `exit` is
observed process exit and `cleanup` records resource retirement. A complete
image may arrive between size checks. Never substitute the completion time
for a missing `first` or infer a FIFO terminal-byte time. Keep `returncode`,
`forced` (kill requested), `bytes` (size at handback) and `outcome`
(`ok`, `failed`, `timeout`) separate. A successful event can accompany
invalid pixels, a late exit or a failed observation.

### Late writes and errors

Timeout ends observation. It cannot cancel a pending paint or the
[detached PNG worker](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/steamcompmgr.cpp#L3313-L3319).
Retire the entire request directory by rename while the supervisor still
holds the memory file, then reap the requester and remove the private
link. An already-open writer retains its own anonymous file reference;
it can finish without a pipe reader. A new open at the retired name fails
because its parent is missing. Unlinking just the last component would
let `fopen("wb")` create a regular file.

The [pinned PNG writer](https://github.com/nothings/stb/blob/5736b15f7ea0ffb08dd38af21067c314d6a3aae9/stb_image_write.h#L1215-L1227)
returns failure for encoding or open failure. Gamescope
[logs the failure](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/steamcompmgr.cpp#L3439-L3447)
and sends no success event. After opening, the encoder ignores `fwrite`
and `fclose` errors. Keep the PNG checks and decode even on completion.
Preserve an initial failure regardless of subsequent writes or cleanup.

The old FIFO exposed a blocking late open and an interrupted write could
raise `SIGPIPE`. Gamescope [ignores it in the stats thread](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/steamcompmgr.cpp#L1400-L1407),
which [starts only when requested](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/steamcompmgr.cpp#L8864-L8869).
For a live comparison of that behavior, check bit `0x1000` in `SigIgn`
of the verified compositor PID's `/proc/PID/status` around observation.
`SigBlk` on one thread or the requester's disposition cannot establish
process-wide ignore. Do not change signals or infer them from a timeout.
The anonymous transport needs no signal assumption.

## Generated control

Use the generated files above with the host compiler. The test provides
its own Unix socket, decodes the request independently and writes only
generated bytes. It never starts Gamescope. For ARM64 use a command prefix
such as `qemu-aarch64 -L /path/to/sysroot /path/to/seat-capture` in
`SEAT_CAPTURE_CLIENT`. `SEAT_LEGACY_CTL` optionally selects a verified
`gamescopectl` command with the same prefix to check the private request.

```bash
cc -std=gnu11 -Wall -Werror -I"$WORK" seat_capture.c "$WORK/gamescope-control.c" \
  -lwayland-client -o "$WORK/host-capture"
SEAT_CAPTURE_CLIENT="$WORK/host-capture" timeout -k 2 30 python3 -B -m unittest \
  test_seat_capture test_seat_pointer test_seat_selection
```

The asynchronous cases hold a separate writer with default, unblocked
`SIGPIPE` across timeout. Check both late open and continuation after
partial delivery, the original timeout result, peer disconnect, writer
exit and removal of all paths. Bound the ARM64 comparison the same way.
