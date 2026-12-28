# Passive PICO volume prerequisites

This [integration test](../passive_volume.rs) reads generated ARM64 sysfs
trees and a generated descriptor directory. Its two callbacks supply synthetic
character-device metadata and Gamescope main identities. There is no live
adapter, protocol command, client option, service or image dependency.
Run `cargo nextest run --locked --offline --test passive_volume` from
`bringup/root-status`. No station, evdev or serial access is needed.

## What can be observed

- **Keys.** Apply the [split device contract](../../../seat-keys/control.h)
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
  Count aliases separately. A failed lookup invalidates both counts; `0`
  requires a completed scan. These are sequential samples: short-lived
  opens, closes and replacement between checks can escape detection.
  Counts cannot identify libinput, a reader, access mode, an exclusive
  grab, or release. A different device-node alias can go unmatched.
- **Lifecycle.** A future local adapter must bracket the scan with the
  [LOGIN](../../src/login.rs) notify/running, owner and installed executable
  checks, [DISPLAY](../../src/display.rs) main PID, monotonic start and
  restart count, and process start ticks. Return no identity if any check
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
  and the [optional recovery settings](../../../full/ASSEMBLY.md#L47-L60).
  The OpenVR session flag selects the session path; deferred startup can
  still be paused. Neither LOGIN nor DISPLAY verifies effective arguments.
  A selected Steam volume setting establishes requested policy only.
  Keep absent, unverified and disabled distinct. Do not collect process
  environments or infer pre-login handler registration.

## Timing and attribution

Preserve the [normal transfer order](../../../full/transfer.py) after display
stability. LOGIN and DISPLAY precede immediate STARTUP, eligible HANDS
(12 seconds reserved), TRACKING and triggered early PLATFORM. Later STARTUP
slots skip missed times in the original 30-second window. HANDS can fall
back once after sampling. Preserve final probes, return and failure handling.
The [responder](../../src/main.rs) dispatches synchronously and queries
clear pending challenges. This test occupies no slot. A later integration
would need its own bounded budget outside those windows before a fresh
return challenge. Never combine independent samples into a simultaneous
verdict. Export only fixed labels and counts; keep all matching data local.

Actual grab state, grouped keyboard edges, XKB symbols, the server-zero
input main surface at each edge, fallback routing and Steam connection
delivery require independent, time-correlated evidence. A window property
cannot identify that Wayland destination. Even connection delivery cannot
show internal handler execution without a trustworthy client signal.
Volume writes, sink effects and physical output are outside this observation.
