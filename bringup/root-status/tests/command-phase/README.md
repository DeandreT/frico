# Frame user command attribution

Run `python3 -IB /absolute/path/to/run.py` unprivileged from a private
mode 0700 directory under local guest admission. Use the read-only Frame
`rootfs-A` and Debian ARM64 kernel from the
[repair fixture](../../../steam-repair/tests/README.md) with the
[virtual seat](../../../full/virtual-seat.md) static ARM64 `busybox`
(`1:1.37.0-6+b9`). Pins cover extracted inputs. Name the pinned
kernel `Image`. Supply only its required `.ko.xz` files in dependency
order, named `003.ko.xz`, `004.ko.xz`, etc. Use the first occurrence of
each `insmod` path from `modprobe --show-depends` against that kernel's
module tree for `virtio_pci`, `virtio_blk`, `btrfs`, `overlay`, `autofs4`
and `binfmt_misc`, in that order. Never run the guest programs on the host.

The only disk is read-only. The overlay and empty home live in RAM.
The fixture starts the ordinary user manager without logging in. A
synthetic service holds each command at a socket barrier after `exec`.
The checker compares kernel peer credentials, command-local clock
samples and invocation identity with the manager's typed command records.
The test controller alone requests service changes.

The observer connects directly to the private user manager socket,
verifies its peer against the system manager's reported user manager
PID and uses the installed libsystemd with auto-start disabled. It reads
only the four command properties and brackets them with `InvocationID`.
Treat mismatched generations, missing or ambiguous commands, incomplete
bounds and unavailable transport as unknown. A method timeout alone
does not bound authentication. The parent limits each child independently.

Require all phase checks and `done`. Durations include child startup and
decoding. The barriers deliberately stabilize the sampled phases. This
does not measure how often a periodic probe catches a real restart, prove
client log attribution or establish a physical response budget.

## Generated client responses

From the repository root run
`python3 -B -m unittest discover -s bringup/root-status/tests/command-phase -p test_client_phase.py`.
This separate host test feeds generated `vrclient_vrstartup.txt` segments
and typed command records to `client_phase.classify`. It assumes a successful
selector `exec` preserves the command PID. The file has no boot or invocation
field: the caller must independently establish fresh, complete coverage of
one bracketed generation. A zeroed stop slot carries no shutdown evidence.

The proof requires known English UTC timestamps and continuous bounds on
realtime minus monotonic over the whole interval. It expands each timestamp
by one unit of its displayed precision on either side before checking both
command clocks. It returns only phase and response labels in file order, or
unknown. It cannot authenticate user text, establish the deployed timezone
or command forms, or measure how long records survive restart.

## Selector request controls

From the repository root on a Linux host with libsystemd, run
`python3 -B -m unittest discover -s bringup/root-status/tests/command-phase -p test_selector.py`.
The fake bus checks the actual property request arguments. Both invocation
reads and both command properties must address the same SteamVR unit.
`selector.capture` is the explicit capture argument to `guest.read` for
that observation. The default fixture still reads all four synthetic phases.
The slot controls separately check the packaged selector forms, uniqueness
and failure policy. These tests neither contact a manager nor establish that
a natural command record was retained.

## Startup-client file order

Run `python3 -B -m unittest discover -s bringup/root-status/tests/command-phase`
from the repository root. `client_order.order` accepts one bounded startup-client
file from a fresh home and up to two independently witnessed native commands
from the same boot. The caller must verify the executable, process lifetime,
unit, invocation and typed selector slot, and supply file stability and event
coverage. A PID from a header alone cannot establish a witness.

File totals include recognized responses outside accepted segments. A malformed
record breaks attribution until a new supported header. Empty separators are
counted. Duplicate identities, an incomplete tail, unstable source or lost
events prevent affected joins. Counts saturate at 255. The result preserves
response order within each accepted segment without exposing header contents
or converting client timestamps. It cannot establish elapsed time or causality.

## Packaged waiter on the offline display seat

Run the same unittest discovery above for generated records only. The steps
below integrate a read-only observer into a separately prepared guest. Keep
the output private. There is no service controller in the observer.

1. Use the [Frame PAM seat](../../../../xr/driver/FRAME_KMS.md#connected-shutdown-under-the-frame-user-manager)
   with the [first-image inputs](../../../../xr/driver/FRAME_KMS.md#localize-the-first-display-present).
   Boot systemd on the read-only selected root with a fresh RAM upper and
   empty home. Keep the fixed clock, EDID-less 4320×2160 virtio display,
   no NIC or passthrough, active tty login, uinput and DRM seat access.
   Verify authenticated Xvfb and release the DRM master probe. Supply the
   traced ICD, PICO layer, idle sensor preload, SLAM off, package settings
   and false motion control to the managed runtime. Check effective
   environment and executable identities in the guest. Omit the direct
   launcher, subreaper, extra OpenVR clients and manual audio activation.
2. Keep the packaged selector, waiter, health hooks, restart policy and
   90/20 s timeouts. Start the observer outside the unit before the seat
   controller requests activation. The unit must be loaded and dead with
   a stable invocation baseline and zero `NRestarts`. An empty `ay` is
   valid while waiting for first activation. Every active read needs a
   nonzero 16-byte ID. Use one external start and no counter resets.
   In the guest system context, with the display fixture marker already
   present, pin the user manager PID for the private socket check:

   ```sh
   test -f /run/frico-display-guest
   systemctl show user@1000.service -p MainPID --value > /run/manager.pid
   ```

3. Stage `guest.py`, `client_phase.py`, `selector.py`, `waiter.py` and
   `observe_waiter.py` together in a read-only guest directory, alongside
   `xr/driver/tests/frame_bootstrap.py` with that relative layout. From
   that directory as the seat user, run the standalone observer for the
   natural arm only. Its JSONL records history; another process cannot
   recheck its held pidfds or use the output to authorize a stop.

   ```sh
   umask 077
   timeout -k 3 150 python3 -IB -c \
     'import runpy,sys; sys.path.insert(0, "."); runpy.run_module("observe_waiter",run_name="__main__")' \
     natural > "$XDG_RUNTIME_DIR/waiter.jsonl"
   ```

   Wait for `armed` before the ordinary start. The outer watchdog covers
   bus authentication. The observer allows 140 guest seconds overall and
   at most 40 after admission. A cutoff is incomplete evidence. A manager
   `Result=timeout` is separate. Preserve the unit journal, health decision,
   audio timing, server quit log, display trace and cgroup drain independently.

4. In `natural`, leave the invocation alone through `trial.window` (a live
   sample at least 15 s after `trial.live_since`), terminal state or cutoff. Record
   any subsequent cleanup separately.

   `incomplete=setup-process-access` means the process scan was denied in
   `start-pre` with all selector slots and the main PID still zero and no
   tracked processes. `incomplete=launcher-exe-access` means the selected
   launcher was in progress and a member's first executable lookup was
   denied. The latter requires empty main and stop slots, no main PID,
   and no tracked role before or during the scan, in either member order.
   Neither record establishes absence, an exit, a live pair or eligibility.
   A fresh complete sample must witness the pair during that same launcher
   before a later running sample can admit the waiter.

   After a complete pair witness, `incomplete=transition-exe-access` means
   a member's first executable lookup was denied while all previously
   pinned roles passed their identity and pidfd checks. The unreadable
   member's role remains unknown. A denied tracked role, a new partial pin,
   a failed identity recheck or a dead pidfd during that scan ends observation.
   No gap establishes loss or liveness. Keep the original pidfds and require
   a fresh complete running sample with the same pair and selected waiter.

   `live_since` starts at admission. A gap clears it; the next qualifying
   sample starts a new 15 s window. Neither admission nor the 40 s and
   140 s cutoffs move. The natural observer checks again at its normal
   cadence. Changed command identities, a different invocation or a restart
   break the join. Requested observations never retry a denied scan. A
   cutoff with only incomplete records leaves startup unknown.

   `unknown=CandidateFailure` ends the observation without scoring the
   scan. Each record gives the role, failed check, candidate pidfd state
   at diagnosis and whether its initial PID and birth ticks matched a
   pre-scan pin (`same`, `different` or `untracked`). An empty environment
   read can occur across either exec or exit. It proves neither. Require
   one matching invocation entry in a terminated environment, stable
   waiter arguments and a final executable and birth check. A manager
   main PID can still be running the selector. A later basename or
   invocation match cannot repair an earlier read.

   If the final recheck finds the process gone after all other checks
   passed, record loss only for a matching pre-scan identity with death
   confirmed on both the candidate and original pidfds. That role cannot
   qualify as live. Otherwise the final disappearance remains terminal.

   `unknown=RoleConflict` ends the observation without scoring the scan.
   For each affected role, `duplicate` means multiple validated candidates
   appeared in one enumeration, even if one differed from a prior pin.
   `different-pin` means a single validated candidate differed from the
   retained PID or birth ticks. Neither condition identifies a successor.
   A child before exec can still share its parent's executable.

   `original` describes only a pidfd held before the scan, sampled when
   reporting the conflict: `alive`, `dead`, or `unknown` if no prior pin
   or no conclusive poll result exists. It does not establish when the
   candidates overlapped or when an exit occurred. Never use this record
   to authorize a request or continue a trial.

5. **Optional requested arm, fresh equivalent boot.** Integrate the reader
   into the seat controller itself. Follow `observe_waiter.run`'s guest
   guards and `observe_waiter.observe`'s baseline, arming and deadlines.
   The controller owns the loop: keep `with guest.connection("sample") as bus:`,
   one `processes = observe_waiter.Processes()` and one `trial = waiter.Trial()`
   live from before activation through outcome collection. Call
   `processes.close()` in `finally`. Pin the first new invocation as in
   `observe`. Until admission, call
   `sample = observe_waiter.capture(bus, processes, expected)` followed by
   `trial.add(sample, 0)`.

   On first admission, log `intent = observe_waiter.now()` in guest monotonic
   microseconds and atomically rename a sibling temporary file containing
   that decimal value to `observe_waiter.REQUEST` once. Immediately call
   `sample = observe_waiter.capture(bus, processes, trial.generation)`.
   This brackets the scan with invocation and zero `NRestarts` checks.
   Verify the marker still contains `intent`, then call `trial.add(sample, intent)`.
   Require `trial.admission < intent < sample.begin`, current
   `trial.request_state == "eligible"` and a dispatch time within 15 s
   of admission. Skip dispatch on loss, transition, gap, error, cutoff
   or unknown evidence. Never reuse `eligible_at` or an earlier sample.

   Only the controller may issue one ordinary user-manager stop immediately
   after that check. Log dispatch time and job result separately from intent.
   Continue sampling the same invocation with the unchanged intent while
   the job runs. Record `trial.outcome()`, unit result and observed loss
   separately. `manager_stop` requires the actual selector slot; automatic
   cleanup can also run it. Compare its timestamp with dispatch and main
   exit. A race between recheck and dispatch leaves ordering unresolved.

Each sample brackets the typed commands and process scan with invocation
and restart counter reads. A retry seen first leaves the original unknown.
Frame systemd 257.7 [encodes an unset ID as an empty array](https://github.com/systemd/systemd/blob/v257.7/src/shared/bus-get-properties.c)
and [increments the counter when queuing a restart](https://github.com/systemd/systemd/blob/v257.7/src/core/service.c#L2671-L2684).
Command arrays contain realtime/monotonic start, realtime/monotonic
end (µs), PID, wait code and status. Zero-filled slots carry no exit result.
Admission requires the first pair witnessed during launcher pre-start and
the same live pair with the native waiter as running main. PID plus birth
ticks and held pidfds track the observed processes. Loss times are upper
bounds. `autonomous` records child loss sampled while still running before
any observed stop or marked request. A missed transition stays unresolved.
Keep changed invocations, evictions and partial evidence separate. No child
wait status, waiter IPC connection or presentation success follows from
liveness, a command exit or a clean manager shutdown.
