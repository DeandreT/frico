# Generate the automatic station caller

This is the observer overlay for a single [automatic B seat](https://github.com/DeandreT/frico/issues/1110#issuecomment-8165499095).
The masked branch exists for generated controls only. Keep the original
whole-stack comparison and its overlapping time bounds.

Run `python3 -IB test-caller` here with the historical Git object available
locally. The test uses the original settled `Passive` subclass, generated
process and service replies, and a disposable Bash watcher with substitute
observers and notifications. It never starts the guest.

`prepare SOURCE NEW_DIRECTORY` takes `bringup/full/welcome_observer.py`
with `observe-welcome.sh` beside it, both from
`0ee44ac4b7668b5d04ac8332b36cb511589bfacd`. `welcome.patch` reproduces
the combined caller from the original source edits. The generator checks
both input and combined source hashes before applying `handoff.patch`.
Before the marker, match the observed client's PID, start tick and systemd
invocation against the running unit, and pin its main start timestamp.
Require that same invocation, main PID and timestamp at exit with a
corresponding exit timestamp. Missing or replaced identity leaves the
original exit unknown, even if the unit now reports success.

Use the seven generated files in the existing B package under
`private/usr/libexec`. Replace `welcome_observer.py`, `bridge.py` and
`radio`. Install the generated `observe-welcome.sh` at 0755 in place of
the old wrapper transformation; it already selects `seat_settled.py`.
Add `station-timeline` to the 0755 list alongside `radio`,
`station-functions`, `ap`, `observe-station` and `persist`. The generated
station functions and sample observer must match the originals. Keep the
two Python modules at 0644. Retain the original visual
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

Require ordered, nonoverlapping station brackets through the teardown
marker and follow-up. The initial read must finish by guest second 893.
Require a sample inside 893–1284 and reject blind gaps across that window
longer than a periodic wait plus one full sample (20 + 25 seconds).
The final pre-teardown read must start at or after both guest second 1500
and 1000 seconds after the initial read ends. Assess these samples and
the timeline separately.

Only the settled wrapper timeout changes, from 2050 to 2360 seconds.
Observation keeps its relative 1900 seconds. Hold still targets guest
second 1950 with an absolute 1980 alarm cutoff (minimum one second).
Together these consume at most `max(1900 + 1, 1980)` relative seconds.
Allow 12 for visual cleanup, 17 for client identity, 57 for the marker,
60 for stop, 6 for exceptional command cleanup, 30 for drain, 35 for
follow-up, 120 for handback and 30 for reporting: 2347 seconds total.
Keep the original 50-second stop poll and five-second wait. Reap only
the owned command on errors. The 115-second watcher wait covers stop,
cleanup and drain. The 32-second acknowledgment covers a 25-second
sample and five-second companion shutdown. Clamp watcher waits to the
original guest cutoff of 2250; late observations can still lose coverage.
Host observation and return limits stay at 4500 + 900 seconds.

Check the stop result and the seat handback independently of the marker,
follow-up and `SEAT_FINISH`.
