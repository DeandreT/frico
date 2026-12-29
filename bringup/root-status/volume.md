# Passive PICO volume prerequisites

For a later normal engineering RAM build after display stabilization,
compile the [responder](src/volume.rs) with `--features volume-probe`
and use the matching `client.py` and `transfer.py --volume-metadata`.
The default and `display-test` builds omit the request. No service or
launch change is needed. The transfer option adds no login samples.
It rejects `--direct`, `--feed-only` and a missing client function before
opening the port. Older clients send no request. An unmatched responder
will time out; verify the build and host pair before transfer.

`FRICO_OS_VOLUME <id>` clears a pending return challenge. Expect exactly
one `FRICO_VOLUME_V1 <id> same <up> <down>` response, where each side is
`missing` or a decimal descriptor count (combined maximum 4096). The
client renders `missing` with a null count and `expected` with a count.
`changed` or `unavailable` replaces the entire payload on an observed
main transition or incomplete observation. Both stop transfer unless
`--return-on-unavailable --reboot-bootloader` permits a fresh challenge
and incomplete exit. Timeout, malformed replies and endpoint changes
stop before return in either mode.

The existing responder invokes its fixed helper with a five-second
timeout and 200 ms kill grace. It accepts at most 32 bytes and validates
the complete reply before forwarding. The host allows eight seconds
once. The helper bounds each inventory to 256 class entries and each
descriptor pass to 4096 entries. The [generated controls](src/volume/controls.rs)
use local files and substitute character metadata; the paired PTY test
uses the same observation and client without calling a live manager.

## What can be observed

- **Keys.** Apply the [split device contract](../seat-keys/control.h)
  from [#1083](https://github.com/DeandreT/frico/issues/1083#issuecomment-8159181084)
  to the kernel name, four ID fields and complete key bitmap. Up is PMIC
  code 115; Down is GPIO code 114 despite the board label. Match sysfs
  `dev` against the character node. `expected` describes a capability
  signature only. `missing` means no matching name in both inventories.
  Unknown, conflicting or changing metadata withholds both counts. Board
  ancestry, udev classification and electrical operation remain separate.
- **Descriptor counts.** Compare followed `stat` filesystem, inode and
  character device number for each existing main-process descriptor against
  the two nodes. Never open or duplicate a descriptor or event node.
  Count aliases separately. A failed lookup, conflicting inode for the
  same device number or different matching descriptor sets invalidates
  both counts; `0` requires two completed scans. These are sequential samples: short-lived
  opens, closes and replacement between checks can escape detection.
  Counts cannot identify libinput, a reader, access mode, an exclusive
  grab, or release.
- **Lifecycle.** The adapter brackets both scans with the
  [LOGIN](src/login.rs) notify/running, owner and installed executable
  checks, [DISPLAY](src/display.rs) main PID, monotonic start and
  restart count, and process start ticks. It returns no identity if any check
  is missing or invalid. Only equal endpoints retain counts. Compare Steam
  and SteamVR lifecycle separately using DISPLAY. No continuity or visible
  frame follows from equal endpoints.
- **Seat and hands.** Reuse LOGIN `graphical_active` for a local active
  graphical SDDM session on seat0. This does not tie the user service to
  that session or prove libseat control. Either HANDS `connected` is a
  positive station report at its own sample. `away` records a bond;
  `unknown`, an unavailable station, a mapped driver or a socket cannot
  establish connection. Keep late HANDS separate. The [driver](https://github.com/overpressure/packages/blob/a7886717/phoenix/pico4-monado/pico4_hmd.c#L869-L915)
  can advance its local state even after a failed grab or release.
- **Policy.** Verify the exact normal image against [#1174](https://github.com/DeandreT/frico/issues/1174#issuecomment-8167498487)
  and the [optional recovery settings](../full/ASSEMBLY.md).
  The OpenVR session flag selects the session path; deferred startup can
  still be paused. Neither LOGIN nor DISPLAY verifies effective arguments.
  A selected Steam volume setting establishes requested policy only.
  Keep absent, unverified and disabled distinct. Do not collect process
  environments or infer pre-login handler registration.

## Timing and attribution

Preserve the [normal transfer order](../full/transfer.py) after display
stability. LOGIN and DISPLAY precede immediate STARTUP, eligible HANDS
(12 seconds reserved), TRACKING and triggered early PLATFORM. Later STARTUP
slots skip missed times in the original 30-second window. HANDS can fall
back once after sampling. The [responder](src/main.rs) dispatches
synchronously. VOLUME follows all selected probes including ABORTS,
before any capture or fresh return challenge. It occupies no timed slot.
Never combine independent samples into a simultaneous
verdict. Export only fixed labels and counts; keep all matching data local.

Actual grab state, grouped keyboard edges, XKB symbols, the server-zero
input main surface at each edge, fallback routing and Steam connection
delivery require independent, time-correlated evidence. A window property
cannot identify that Wayland destination. Even connection delivery cannot
show internal handler execution without a trustworthy client signal.
Volume writes, sink effects and physical output are outside this observation.
