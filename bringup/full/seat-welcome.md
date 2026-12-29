# Observe Frame welcome without input

Use only a disposable [virtual seat](virtual-seat.md) with the fresh
compressed-home [instruction clock profile](seat-memory.md#follow-one-replacement-in-the-same-login-without-reading-pixels).
Retain the automatic first start only. Set `Restart=no` on the guest Steam
and SteamVR services, preserve the stock start commands, and apply the
documented software graphics overrides. Keep Steam's 20-second stop.
Verify the running QEMU clock arguments, four CPUs, 7680 MiB and no NIC.

Add `frico.welcome=once` to the guest command line. Put `observe-welcome.sh`
(executable), `welcome_observer.py`, `seat_memory.py`, `seat_welcome.py`,
`seat-login-gate` and the private `seat-reference` under `/usr/libexec`.
Use only the first 90,972 bytes of the approved green templates, controller
then Continue. Add `ExecStartPost=/usr/libexec/observe-welcome.sh fresh`
to `frico-compressed-home.service` before home initialization. Run
`/usr/libexec/observe-welcome.sh` from the serial-gated seat journal unit.
Also install `seat_foreground.py` beside the observer. Use the ordinary
paired serial reboot even on an observation failure.

## Match the typed capture helper

Use the [matched helper and build instructions from #1119](https://github.com/DeandreT/frico/blob/44987bc32d6a3ad7c9fe2ce61196cb685ca3a556/bringup/full/seat-capture.md).
Build `seat-capture` from that revision's `seat_capture.c` and pinned
protocol with the guest ARM64 sysroot including Linux UAPI. Stage the corresponding
`seat_capture.py` beside it in `/usr/libexec`, along with this branch's
`seat_welcome.py` and `seat_settled.py`. Verify both helper files against
their staged originals in the packed layer. Do not mix versions or fall
back to the stock command-line client. In generated host controls, use
that same revision's `bringup/full` on `PYTHONPATH` for the shared module
and test peer. Set `SEAT_CAPTURE_CLIENT` to the matching native build
to exercise both callers against the generated peer.

Both callers use `capture(Path("/run/user/1000"), timeout=22, report=records.append)`. The shared
client owns request type, path, bounded PNG framing and completion. Both
callers decode the full 1280×800 image privately in memory, then extract
and score only the two approved green-channel regions. Keep historical
CLI base-plane observations separate. A requester timeout cannot cancel
a compositor paint.
After a launch without matched completion, issue no further requests in
this observer. Use only one observer per boot.

The helper reports once after cleanup, including errors. Record absolute
monotonic seconds for local launch, first positive memfd size observed
before completion, matching event, observed reap and resource retirement.
Leave missing times as `None`. The event gives no frame timestamp or FIFO
terminal time. Record observed size, kill request, return code and outcome
independently. A matched event cannot override a failed transfer.

At an existing request, read `GAMESCOPE_FOCUSED_WINDOW` and the presence
of `GAMESCOPE_FOCUSED_APP_GFX` on the publishing root. Resolve the window
only against a unique entry across both existing Xwayland tree inventories.
Report the watched/other relationship and a coarse class label. Equal IDs
across servers are ambiguous. These sequential observations cannot identify
the keyboard target, prove actionability or show what reached a display.
Do not use `GAMESCOPE_FOCUS_DISPLAY` to resolve a collision.

For each stable capture, report green-channel range and exact equality
with the paired drawables and the previous accepted capture in this
generation. Keep region bytes in memory only. Neither equality nor the
selection sample dates a frame. These observations do not change scoring.

Bracket the session read with seat0 ActiveSession. Require the same active
local steamos session (UID 1000), user manager, notified Gamescope and
Xwaylands through handback. Check both live screen sizes and the effective
headless output arguments. Report the session's `Type` and its agreement
with `wayland` independently of these ownership and graphical checks.

The first probe verifies the empty mounted volume. The observer checks
the visible mount, the live client root, arguments and packaged executable
digests, the direct helper and shared pair. Only aggregate counters from
the new installation leave the guest. The factory marker and any route
mentions do not tell us the result of the client's internal factory check
or its current route. Do not attach to the browser.

Read `cgroup.procs` from the native client's verified `steam.service`
group. The direct helper must belong to that exact group. During one
six-second inventory, require two observations to agree on a unique
direct child with the expected UID, name, parent, installed executable,
`-steampid` argument and both software CEF switches. Pin the PID and
start time, then verify the same helper again after reading mappings
and paint counters. A known helper cannot disappear or change.

Before the first helper appears, two complete empty sweeps can only wait
within the original readiness limit. A member can vanish between reading
`cgroup.procs` and reading its parent or name. For one `ENOENT` or `ESRCH`
on an unidentified member, discard that sweep and require two consecutive
complete sweeps from fresh membership lists. Keep the same six-second
budget and outer alarm (at most four sweeps). Never promote the missing
PID to a candidate. Preserve any identified candidate, prior complete
absence and independent failures across a discard. Loss of a pinned
process or candidate, a second disappearance or incomplete proof ends
observation. Report stage, role, elapsed guest time and inspected count
without member identifiers.
Keep the broader user-wide check for survivors after stop: a process
that escaped the service group would be invisible to a group-only check.

Read each approved rectangle independently. Results are in window,
named pixmap, then Gamescope order. Request a typed composition through
the shared helper only once both drawable controller regions match. Discard
the PNG after scoring. Compare earlier matching drawable bytes privately
against later composition samples to identify stale art. A mismatch,
incomplete sample, change during capture or gap over 30 guest seconds
breaks the 90-second interval.

Identify the window by its persistent display connection and XID. Check
the root, class, viewability and geometry before reading. Synchronize
both displays and drain events with `XNextEvent`. Record structure type,
synthetic flag and configure geometry separately from other pending
event types and asynchronous errors. Attribute errors by connection and
request serial; an XID can be reused across servers. A configure event
alone does not prove a new window.

A lost or changed window, queued event or X error ends original eligibility.
Only a unique verified surface in the same client, helper, seat and shared
pair can begin a diagnostic interval from zero. Preserve stale-frame history
and the original deadline. Stop on ambiguity or unattributed errors.
Report the last diagnostic and drainage independently. The test never
activates Continue and cannot establish that a later page was reached.

## Opt-in settled-window observation

Use the passive welcome fixture alone. Add `frico.settled=once` alongside
`frico.welcome=once` and install `seat_settled.py` beside both observers.
In the disposable observer wrapper only, invoke `seat_settled.py` in
place of `welcome_observer.py`. Keep the fresh-home and login gates.
Do not combine this mode with neutral hotplug or selection.

Only a server ConfigureNotify on the original watched window can start
a later interval. Discard the interrupted sample. Require the same
display and XID, root, Steam class, viewability, zero border, local and
root origin (0,0), and 1280×800 size. Reject destruction, unmap,
reparenting, ambiguity, X errors or drift. Verify the seat and live
client around each sample. Keep both original region thresholds and
require all four drawable checks before requesting composition. Compare
both regions again on the window and a freshly named pixmap. Keep prior
region history across resets. Once the pre-read barrier clears, remember
each readable, nonuniform region that agrees byte for byte on both
drawables. That history can reject a stale composition even if configuration
interrupts the request or post-read. It earns no time. Require exact
drawable agreement as well as the existing template thresholds in this arm.

The request has one 22-second budget including command completion.
Report only reason, bytes, elapsed times to first byte, PNG end and
completion or failure, and command status including forced cleanup.
Never retry an incomplete request. A later `settled-pass` requires its
own 90 seconds with gaps at most 30 seconds. It leaves generation one
failed and the observer exit unsuccessful. It cannot trigger device work.

### Passive comparison of a differing Continue region

Add `frico.mismatch=once` only to the passive settled fixture. Keep the
same frozen prefix, deadlines, strict samples and generation rules.
When both drawables agree exactly, both regions are nonuniform, the
controller matches and Continue differs, break the strict interval and
compare a full composition against those two regions. Use at most two
distinct paired appearances across the boot, including failed requests.
Wait at least 30 guest seconds after a request before another diagnostic.
Reserve 150 seconds at admission for the bracket, a first strict sample
and the 90-second interval. Neither limit applies to strict requests.

Require the same identity, geometry, event barriers and repeated paired
reads. Discard interrupted generations. The 22-second transfer limit
still applies; allow at most 30 seconds from the start of the drawable
read through the repeated check. Report one result only after the root
observer rechecks the live client and seat within the deadline:

- `current`: both composed regions equal the stable drawable pair.
- `prior`: both together equal an earlier clean pair in this generation.
- `different`: neither exact comparison holds.
- `changed`: the drawable readings changed during the comparison.
- `incomplete`: transfer, decoding, readability or timing failed.

These labels earn zero seconds. Equality cannot date a repeated frame.
Keep the strict per-region stale checks across generations. Retain no
screenshots or pixel identifiers. During the usual fresh log scans, take
the union of exact `BViewingPreLoginRoute` records for welcome, language,
timezone and network. Report each role once. Missing or differently
formatted records give no evidence. Neither a stored pathname nor color
establishes focus, clickability, navigation or a visible network list.

### Optional request evidence

For the passive mismatch fixture, include `seat_progress.py` beside the
observer and the matching `seat_capture.py` and `seat-capture` from this
tree. Add `frico.progress=once` alongside the existing markers. Other
callers keep the original client command and completion channel.

The client reports entry, descriptor validation, binding, link creation,
local type-3 submission and the following Wayland roundtrip on a separate
nonblocking pipe. Submission dates the local call; synchronization proves
protocol ordering only. The existing matched callback can precede the
roundtrip's return. Keep missing observations as `None`, including a
missing first positive size. Neither synchronization nor a timeout dates
a render, proves consumption or cancels an outstanding request.

The worker queues a private datagram at cleanup. Once packaged stop starts,
the observer starts one snapshot of at most 64 current-boot journal entries
as the same user with cleared groups. At stop exit, kill and reap any
unfinished reader before handback and report incomplete coverage. Never
wait for a snapshot to finish. Report up to 64 private records, suppressing
save attribution for any reused path. Filter by verified Gamescope invocation,
unit, PID and UID. Match the complete private path internally. `journal-received`
dates journal receipt before, after or uncertain relative to the rename
bracket. Logging can lag the write; a writer can also outlive retirement.
Vulkan and allocation messages provide context only. Even a readable tail
is partial: earlier, lost, filtered or later messages may be absent.
Missing coverage and diagnostics never change capture or shutdown results.

### Observe a late save

Add `frico.late=once` only with the passive mismatch and progress markers.
The caller still returns a timeout at its 22-second deadline and latches
the request unresolved for the rest of the boot. Its size is the last
sample observed by the deadline; absent observations stay unknown. A
deferred transfer has no exit or cleanup stamp in this initial receipt.

On timeout the visual worker gives a background reader sole ownership of
the existing client, private directory and anonymous output. The reader
checks size only. It retires the path on callback, client exit (including
the native alarm 38 seconds after synchronization), or visual teardown,
whichever comes first. It also retires oversized output. Teardown wakes
the reader immediately and joins cleanup without waiting for a save. The
original client may already have exited when retirement starts. A writer
that opened the anonymous file earlier can finish after retirement.

Correlate `client-progress` with the frozen request time. `sampled` dates
the last application size observation, `cutoff` the original deadline,
`late_first` the first positive periodic sample during the extension, and
`size_at` the final size observation. A matching callback can arrive
without any positive periodic sample. Keep callback, forced termination,
exit status and cleanup independent. The diagnostic reader never decodes
or scores late bytes, submits a replacement, or updates the latch.

`after-cutoff-before-retirement` places a stock journal receipt between
the deadline and the start of the rename. It cannot date the open or
prove that the target descriptor was reachable. A receipt after retirement
can reflect an earlier failure. The snapshot may miss delayed messages.
The unchanged visual gates can end the trial before the native alarm.

For this mode the observer pins one private directory under the guest
user's runtime directory. The worker creates its ordinary per-request
directory inside it. Only the late helper arms Linux parent-death SIGKILL
and checks the launching worker is still its parent. If the worker dies,
including on the sample alarm, the kernel terminates a surviving helper.
After issuing packaged stop the observer can retire the remaining live
directory and remove the link using the pinned descriptor. It never takes
a cleanup path from a diagnostic message. The observer reports directory
removal separately from native exit and deferred cleanup.

The observer compares visual transfer receipts with private datagrams.
A missing terminal receipt for a deferred timeout, malformed or lost
progress, interrupted worker or leftover directory means incomplete
coverage. A recovered directory cannot establish that the worker completed
cleanup. Preserve the original timeout and unresolved latch in every case.
