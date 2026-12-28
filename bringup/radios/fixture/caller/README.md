# Generate the automatic station caller

This is the observer overlay for a single [automatic B seat](https://github.com/DeandreT/frico/issues/1110#issuecomment-8165499095).
The masked branch exists for generated controls only. Keep the original
whole-stack comparison and its overlapping time bounds.

Run `python3 -IB test-caller` here with the historical Git object available
locally. The test uses the original settled `Passive` subclass, generated
process and service replies, and a disposable Bash watcher with substitute
observers and notifications. It never starts the guest.

`prepare SOURCE NEW_DIRECTORY` takes `bringup/full/welcome_observer.py`
from `0ee44ac4b7668b5d04ac8332b36cb511589bfacd`. `welcome.patch` reproduces
the combined caller from the original source edits. The generator checks
both input and combined source hashes before correcting the masked local,
requiring positive exit evidence and propagating missing coverage. On a
stop command timeout it kills and reaps only its own command process.

Use the six generated files as inputs to the existing B package under
`private/usr/libexec`. Replace `welcome_observer.py`, `bridge.py` and
`radio`. Add `station-timeline` to the 0755 list alongside `radio`,
`station-functions`, `ap`, `observe-station` and `persist`. The generated
station functions and sample observer must match the originals. Keep the
two Python modules at 0644. Retain the original settled wrapper, visual
observer, systemd ordering, graphics overrides, AP, synthetic persist and
unmasked user units. Keep `ramB`, the original serial helper and all B
arguments. No launcher, disk, private reference or boot inputs are included.

Follow the [timeline contract](../station-observer.md#add-a-passive-event-timeline-to-the-automatic-seat).
The station coprocess starts before the watcher opens the timeline FIFO.
The companion starts before the initial request, without a readiness wait.
Only the watcher keeps the writer. It closes the writer after the follow-up
or on failure, then gives the companion at most five seconds within the
remaining watcher budget. A late baseline, missing station watch, stream
gap, failed acknowledgment, failed exit or missing closure leaves incomplete
coverage. Keep the records on either side of a gap separate.

The old wrapper's 2050-second timeout still applies. The hold through
guest second 1950, 55-second marker wait, stop and follow-up budgets can
exceed it. A timeout or absent final report leaves handback unconfirmed.
Check the stop result and the seat handback independently of the marker,
follow-up and `SEAT_FINISH`.
