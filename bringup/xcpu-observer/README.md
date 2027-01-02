# Local compositor SIGXCPU observation

## Ordinary-user startup CPU

For a manual engineering start, run this standalone Python script from an
independent terminal as the existing session user (UID 1000), outside
`steamvr.service`, before its normal activation. It can also attach late.
It does not start or restart anything in the session. No image integration,
root, tracing, new client, display device open or configuration is required.

```sh
python3 -IB bringup/xcpu-observer/startup_cpu.py
```

The script prints local categories and relative times. It samples for up
to 45 seconds, with at most two observed compositor lifetimes and ten
windows per lifetime. An in-flight read or closing manager query can finish
later. Each query has a 500 ms timeout. No output file is created.

* A user-manager `systemctl show` brackets discovery and sampling. Each
  accepted window needs matching nonzero invocation IDs, the exact pinned
  service cgroup and an active or activating unit. `start-pre` means both
  boundaries reported that phase. `transition` means the phases differed.
  Ordinals describe observations only: a second compositor can appear in
  the same invocation. Discarded windows carry no CPU evidence.
* The observer selects the packaged compositor by executable in that leaf.
  Open proc directories pin the process and individual tasks. Each window
  samples up to nine times with 50 ms pauses. The row reports the largest
  combined user and system CPU delta **for one thread between adjacent
  samples**, its voluntary switch delta and the relative time interval.
  Other rows may select different threads. Never sum rows. CPU is quantized
  in `SC_CLK_TCK` units; two rounded counters can exceed elapsed time.
  Reads are sequential, so switches near an endpoint can fall on either
  side. Sweeps over 15 ms and pairs over 100 ms break coverage.
* `MSM advanced` means at least one matching compositor DRM client accrued
  [retired GPU work](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/gpu/drm/msm/msm_gpu.c#L818-L846)
  between the same two sweeps. It uses `drm-engine-gpu` in proc `fdinfo`.
  `unchanged` includes idle clients and work still in flight. The counters
  are client-wide, potentially shared, and can lag submission. Missing or
  changed client sets, regressions or excessive descriptor counts give
  `unavailable`. Reading [fdinfo](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/gpu/drm/msm/msm_drv.c#L832-L843)
  also walks buffer accounting; the observer limits reads to four DRM
  descriptors and checks at most 512 entries per sweep.

Coverage is partial even with zero detected gaps. Discovery, manager
queries, interruptions and the window caps can miss starts, threads or
exits. More than 128 members or tasks, access restrictions, overlapping
compositors and short service lifetimes can prevent a result. A surviving
process is not sampled again after its window budget. Use a trusted unified
cgroup hierarchy with ordinary service membership; endpoint checks cannot
exclude transient migration or re-exec. A busy interval without observed
voluntary switches does not establish uninterrupted execution, scheduling
policy, callback activity, a present, scanout, a watchdog crossing, signal
generation or delivery. The log forwarder and historical application files
do not identify that thread interval. Missing coverage is inconclusive.

Generated controls and a short child-process accounting check:

```sh
cd bringup/xcpu-observer
python3 -B -m unittest test_startup_cpu
```

### Permanent engineering session

The optional [Controls build](../controllers/controls/README.md#optional-startup-cpu-evidence)
adds a weak `steamvr.service.wants` link. The observer shares the existing
gamescope and stock-ready ordering when those jobs are present. It has
no ordering against SteamVR itself. The manager can launch both in parallel
before the main tracker starts. Neither first-fork coverage nor a particular
launch order is guaranteed. Sampling itself adds work.

The oneshot stays active after completion so an automatic SteamVR restart
does not replace the first result. Stopping the graphical session stops the
unit and removes its private runtime directory. The only output is an
atomically replaced mode 0600 summary under `/run/user/1000/frico-startup-cpu`.
Treat it as unauthenticated local evidence: the same user can replace it.
Each life shows the highest sampled thread CPU delta in a verified pair,
its elapsed time, voluntary switches and client-wide MSM status. Unit numbers
are observed invocation ordinals. Gaps count errors and missing coverage;
discarded windows are a subset with unverified closing boundaries.

To qualify in a disconnected [Frame manager guest](../root-status/tests/command-phase/README.md),
stage the optional layer with inert binaries and an executable report stub.
Keep the vendor SteamVR unit and its session slice. Replace its commands
with a drop-in that clears the existing command lists, runs a synthetic
compositor at the expected path during pre-start, then runs a tracker
that exits once. Substitute inert gamescope, readiness and dashboard jobs.
Start only SteamVR. Check effective Wants, Before and After, tracker startup
while sampling, an unchanged observer invocation across automatic restart,
the rendered page and runtime cleanup without stopping the tracker.

## Separate signal observer

This standalone Rust library is for a trusted ARM64 Linux engineering
caller. It has no executable, service, default build integration, storage or
transport. `steamvr.service` can launch the compositor during `ExecStartPre`;
the main command tracks the server and can appear after the fault.

## Caller contract

For early discovery, start one `Startup` independently of the launcher.
Call `observe_next` before the service starts and again after it returns to
cover a possible restart. Each call checks the exact leaf immediately and
then at roughly 3 ms intervals for up to `wait` (positive, at most 25 seconds).
It consumes one of two attempts even on timeout or failure. The first call
can find an already running unit. The second skips the previously attempted
inode. Directory identity selects a candidate; the manager must still
confirm the invocation. A short absence, a retained inode across restart,
or a very early fork can leave a gap. Never reset the caller to count an
existing leaf again.

```rust,ignore
let mut startup = Startup::default();
let wait = Duration::from_secs(10);
let window = Duration::from_secs(1);
let result = startup.observe_next(&site, wait, window, &mut read_manager);
let local = Summary::local(result);
```

For external discovery, use one `Series` per boot. Watch only the existing
SteamVR unit in the intended user manager. Call `observe` when its service
cgroup appears. The default interval is two seconds; `observe_for` and
`observe_next` accept capture windows of one to 25 seconds.
Both APIs need a window that covers fork through exit and ends while the
same unit invocation is still observable. Include time for the final
manager query. Discovering the leaf does not arm perf: the initial manager
query and setup on every CPU must finish before the fork. Waiting for the
main process can miss a pre-start failure. Never delay a launcher for coverage.

```rust,ignore
let mut series = Series::default();
let site = Site::new(verified_binary, reviewed_file_range)?;
let local = Summary::local(series.observe(&site, || {
    let live = read_current_steamvr_properties()?;
    if !live.active_or_activating { return None; }
    Invocation::new(&live.control_group, live.invocation_id)
}));
```

The embedding caller supplies these inputs:

* A fresh, bounded manager query before and after each successful capture.
  Require the intended unit and manager, the exact `ControlGroup` and
  nonzero 16-byte `InvocationID`. Never use an environment value, cached
  response, process name, main PID or restart count as the identity. The
  callback runs outside the perf window and owns its own timeout. A restart
  needs a fresh call, even if the directory survives. `first` and `next`
  distinguish up to two accepted invocations; they imply no continuity.
* An open, independently verified immutable compositor file and an aligned
  half-open ARM64 instruction range in **file offsets**. Translate through
  the matching executable ELF load segment. Pick one reviewed site for
  the whole comparison. No path or offset is selected by the observed task.
* Optionally, `site.with_rt_sender(send_signal_locked_range, soft_return)`.
  Only supply these private runtime values after matching the exact running
  kernel, symbol extent and boot relocation. Verify the unique RT soft-limit
  call in the kernel image: the branch tests per-thread RT ticks converted
  to microseconds, sends SIGXCPU to the group and raises the soft limit by
  one second in microseconds. Distinguish CPU-limit and deadline sends.
  `soft_return` is the instruction immediately following that call. Omit
  the reference if symbols are hidden, the send is inlined, or any part
  of the match is uncertain. The library cannot authenticate caller inputs.

## Offline managed stop

For the [direct-server control](../../xr/driver/FRAME_KMS.md#explicit-unit-stop-with-the-pico-background-client),
start the private observer outside the unit before activation. Discover the
exact leaf independently and call `Series::observe_until_exit` once. Use
the same manager checks as above. Only the closing query may also accept
`deactivating` with the same invocation and leaf. Supply a nonblocking
check for the pinned compositor's pidfd exit. It closes the snapshot
promptly, with a 60 s ceiling from arming. A timeout cannot replace exit
evidence. Never hold the service open for the reader. If teardown wins
the race, record unavailable.

Pin the original compositor by pidfd, birth ticks, executable and cgroup.
Record a monotonic timestamp bracketed by live checks. Before consuming
`Summary` with `local`, use `timing_for(pid, live_ns)` to check the process
and lifetime. Keep timestamps private. On the guest's `CLOCK_MONOTONIC`
timeline (nanoseconds; multiply manager and journal microseconds by 1,000):

* Record arming, exec, generation, delivery, leader exit and capture end.
  Generation describes the sending context and group target. Delivery
  identifies the receiving thread, which can differ. Record pidfd readiness,
  independent wait status or signal notice and report time separately.
  Neither a kill decision nor a delayed journal entry dates generation.
* Independently bracket reads of the pinned process's `Max cpu time`
  (seconds) and `Max realtime timeout` (microseconds), soft and hard,
  from discovery through exit. Compare the last complete read ending
  before generation with the first starting afterwards. Discard reads
  spanning generation. A later sample can still precede a kernel update.
  Preserve gaps. Use the existing [root-status `--xcpu` filter](../root-status/README.md#compositor-sigxcpu-limits)
  for terminal metadata only. Its summary alone cannot join an invocation.
  Never infer an initial value by subtracting a second from a later one.
* For the same verified kernel as `with_rt_sender`, optionally chain
  `with_cpu_sender` with the distinct return PC after the process CPU
  soft-limit send. Check aggregate CPU time against the seconds limit
  converted to nanoseconds and the subsequent one-second increment.
  Require a unique call distinct from RT, deadline and hard-limit paths.
  Withhold uncertain references. `Timing::cpu_soft` and `rt=soft` require
  the respective adjacent frame match. Conflicting matches support neither.
  A kernel code alone leaves the source open; a user signal describes an
  observed self-send. Outside-leaf generation can leave an unpaired delivery.
* Preserve all stop gates. Record WirePlumber's request, original server,
  observer and Pulse readiness, any spontaneous quit or loss, dispatch,
  authenticated selector interval, shutdown IPC and quit initiator, job
  completion, audio release and session teardown independently. Bracket
  wall-clock log conversions with paired clock reads; leave overlapping
  intervals unordered. Generation before dispatch excludes that request
  as the trigger. Later generation alone cannot implicate shutdown.

Qualify with a disconnected synthetic manager first. Let an ordinary
generated child wait on a pipe, send itself signal 24 after synthetic
stop IPC and have its parent reap it. Check both manager boundaries,
the private timing join, independent status, service result and leaf
removal. A synthetic stop can leave time for the closing query; the real
selector offers no such guarantee. Keep the packaged service, scheduling,
limits, watchdogs and application unchanged in the measured control.

### Local refusal diagnostics

For a private engineering caller, enable the `diagnostics` Cargo feature
and call `Series::diagnose_until_exit` **instead of**
`observe_until_exit`. Both use the same checks. On `Ok`, apply the same
`timing_for` identity check. On `Err`, keep just the first `Refusal`
category locally and treat the observation as unavailable. Do not try
another capture to recover a reason. The ordinary API and `xcpu1` format
carry no refusal detail.

* `Setup`: unsupported caller or exhausted series, initial leaf, file,
  CPU set, tracepoint, ring setup, enable or initial clock failure.
* `ManagerOpen` or `ManagerClose`: missing manager response, repeated
  invocation at entry or mismatched closing identity. After a successful
  opening query, the closing query runs only if capture and resolution
  succeed.
* `Coverage`: changed or unverifiable leaf, CPU set or capture interval,
  disable failure or throttle record. `RingRead` means the final counter
  read failed or was short. `Capacity` means the ring reserve or decoded
  record bound was reached. `Loss` requires a reported loss count or record.
* `Decode`: malformed, unsupported or rejected record or sample.
  `SignalPair`: missing, extra or incompatible generation and delivery.
  `Lifetime`: missing, ambiguous or out-of-window process or thread evidence.
  `Mapping`: missing, ambiguous or unusable executable mapping or address.

These describe where the reader stopped. They cannot establish whether
a signal occurred. A later failed `timing_for` join remains separate.

For a finer local reason, use `Series::diagnose_with_lifetime` in place
of `diagnose_until_exit`. It returns the same summary or an error pair
`(Refusal, Option<LifetimeIssue>)`. Only `Lifetime` carries detail.
The first failed check wins:

* `MissingExec`, `MultipleExecs` or `WrongLeaderExec`: require one exec
  for the candidate process and the expected leader name. A launcher that
  replaces itself with the compositor can produce two exec records. An
  ordinary thread rename does not count. Multiple records alone cannot
  identify a launcher, distinguish PID reuse or justify picking the last exec.
* `MissingBirth`, `MultipleBirths`, `MissingExit` or `MultipleExits`:
  require unique boundaries for the leader, generator and recipient.
  A missing birth cannot distinguish late attachment from missing evidence.
* `OutsideWindow`, `BirthOrder`, `ExitOrder` or `ThreadBeforeExec`:
  check coverage, birth before generation, exit after the required signal
  event, then birth relative to exec. The leader must predate exec.
  `ThreadBeforeExec` means a nonleader birth record strictly predates exec.
  A tie gives `BirthOrder`. The distinct sender exception below still applies.

### One verified launcher replacement

With `diagnostics`, choose a replacement method **before** capture
only for a known single-threaded `vrcompositor-launcher` replacing itself
with `vrcompositor`. Ordinary entry points retain the single-exec rule.
Never retry a refusal or stall a launch to obtain evidence.

For `Series::diagnose_replacement`, supply verified, distinct, immutable ELF files from the trusted guest and
their single private read/execute load ranges in file bytes, launcher first.
Round the start down and the end up to 4 KiB pages. Verify the reviewed
instruction is in the actual compositor text. An oversized initial ELF
reservation that differs from the reviewed mapping is unsupported by this method.

During capture call `LauncherPin::new(pid)` while the launcher is live.
Consume that pin with `replaced()` while the compositor is live, before
signal generation. Each call brackets an open `/proc/PID/exe` and exact
leaf check with the same live pidfd. Retain the `Replacement` for the
one-shot proof callback. Use the normal independent compositor live join
and exit check. Missing either image, a timeout or an unreadable pidfd at
completion leaves the capture unavailable.

Linux [announces exec](https://github.com/gregkh/linux/blob/v6.12.117/fs/exec.c#L1374-L1395)
before [loading ELF segments](https://github.com/gregkh/linux/blob/v6.12.117/fs/binfmt_elf.c#L997-L1176).
Require birth, launcher exec, launcher mapping, first live bracket,
compositor exec, compositor mapping, second live bracket, generation,
delivery and leader exit in strict order. Both mappings must agree with
the held files by device and inode, expected path, protection and extent.
Reject earlier thread activity because a nonleader exec can assume the
leader's ID. Keep the usual participating thread, loss, manager, origin
and site checks. `Timing::exec` identifies the compositor transition.

`Timing::leader_exit` ends the leader's live join. Process completion still
requires pidfd readiness. After leader exit, only an in-window worker exit
with a unique matching birth and exit qualifies. The worker must have
started after the compositor mapping and before leader exit. Signal
delivery must still precede leader exit.

These checks assume a trusted procfs in the observer's PID namespace,
stable undelegated membership and ordinary immutable ELF loads. They
cannot establish an unobserved image from a name or a later PID sample.
A short-lived launcher can escape discovery entirely.

#### RX-first position-independent executables

For two trusted AArch64 `ET_DYN` images with an interpreter, use
`RxFirst::new(&site, &launcher)` for offline preflight. Authenticate both
immutable files and the instruction independently. The reader supports
exactly two 4 KiB-aligned loads: RX at file and virtual offset zero with
equal file and memory lengths, then RW with virtual address one page
above its file offset. At most one unmapped page may separate them.

Linux [reserves the whole image and unmaps the excess](https://github.com/gregkh/linux/blob/v6.12.117/fs/binfmt_elf.c#L372-L384).
Perf reports that first mapping before the trim. The reader checks its
length against the page-rounded end of the RW memory segment. That
length is never a file range. Only bytes within the RX segment's exact
file size can match a reviewed instruction.

Choose `Series::diagnose_rx_first(&pair, manager, exited, proof)` once.
Use `pair.pin(pid)` while the launcher is live, then `pin.replaced()`
while the compositor is live. In each pidfd bracket the reader checks
the executable and a bounded `/proc/PID/maps` snapshot. It requires the
same base as perf, exact private RX pages at offset zero, the expected
gap, non-executable file data at the correct offsets (including possible
RELRO splits) and any anonymous writable tail. No map contents leave
the reader. The same ordering, live join and manager checks apply.

Preflight cannot guarantee a live bracket. Record a failed preflight,
launcher pin or replacement check locally. Missing proof leaves the
capture unavailable; a plain pin cannot substitute for trim evidence.
Keep the first refusal and never fall back to a different method.

### Live limits

For interpreting live limits, [Linux 6.12.117 `check_thread_timers`](https://github.com/gregkh/linux/blob/v6.12.117/kernel/time/posix-cpu-timers.c#L925-L961)
checks RT hard expiry first. On soft expiry it sends SIGXCPU and increments
the soft limit by one million microseconds without clamping it to hard.
The resulting soft value can exceed hard. A matching change between
samples cannot identify the writer, the signal recipient or delivery time.

## Scope and interpretation

Use only existing access to cgroup v2, tracefs event descriptions and
`perf_event_open`. The library changes no policy. It pins the exact
`session.slice/steamvr.service` directory, rejects descendants, checks
the path and CPU set during recording and verifies each signal sample's
cgroup ID. Linux cgroup perf includes descendants: use an undelegated leaf
in a trusted mount namespace. Polling cannot exclude a transient nested
group between checks. A new path never retargets an open event.

On up to eight CPUs with 4 KiB pages, each CPU has two filtered tracepoints
and at most 512 KiB of ring data plus two metadata pages. One event per CPU
also collects exec, mapping and lifetime metadata. The reader takes a single
snapshot after disabling all events, reserves space for a maximum-size
record and caps decoded records at 4,096. No process memory, stack bytes,
command lines or environments are read. Drop closes events and mappings,
including after partial setup. No global fallback exists.

`xcpu1 unavailable` covers denied or missing facilities, late attachment,
loss, throttling, ambiguous events, incomplete lifetimes, a changed leaf or
manager identity and empty captures. It cannot exclude a failure.

For a single ordered, compatible generation/delivery pair, `threads` compares
the sample TIDs in one process lifetime. A distinct nonleader sender can
exit after queuing a group signal and before delivery. The leader and
recipient must live through delivery, and all relevant births and exits
must be observed. `signal` describes the signal code.
`site=pc` matches the saved user PC; `caller` matches a return frame adjusted
to the ARM64 call instruction. The reader uses the observed executable
mapping, path, device, inode and file offset. It assumes ordinary immutable
ELF text; perf does not give a complete unmap history. A missing or unmatched
user frame leaves `site=unknown`. A frame locates the sample and cannot
establish time spent looping. `rt=soft` additionally requires kernel origin,
the generating thread as target and adjacent matching frames in the initial
kernel callchain. Otherwise RT stays unknown. `exit=unknown` is unconditional:
perf exit records do not carry wait status. A future fatal attribution needs
an independent trusted exit match before reducing evidence to local categories.

## Verification

Run `cargo +nightly nextest run --manifest-path bringup/xcpu-observer/Cargo.toml --locked --offline --target host-tuple`
for generated decoder and identity tests. Repeat with `--features diagnostics`
to exercise the private entry point. These tests open no perf events.

For live qualification use a disposable disconnected ARM64 systemd guest
with synthetic inputs only. Provide a synthetic user manager at the expected
hierarchy and a `Type=simple`, `Restart=always` user service. During pre-start
fork and exec a generated PIE at the expected path. A FIFO worker blocks
SIGXCPU and repeatedly checks a fixed valid sequence; the leader alone
unblocks the signal. Check the launcher's wait status separately. Let the
tracker exit for an automatic restart. Query the user manager independently
on each side of the window. Withhold the matched kernel reference on the
second invocation. Exercise an outside-leaf signal, ring pressure from
synthetic thread renames, and unit removal mid-window. Check descriptor
counts, leaf removal and guest shutdown. Keep all references and raw
evidence private and disposable.

To test startup timing separately, use ordinary scheduling and a
process-directed SIGXCPU sent by a worker with the signal blocked. Mirror
the pre-start commands with independent synthetic setup work, then let a
launcher spawn a server that forks, execs and reaps the synthetic worker
process. Do not synchronize with the observer. Compare the exact leaf,
manager query completion, full arming, fork, generation, delivery, exits
and teardown on one monotonic clock. Include automatic restart, discovery
only after the main process starts, immediate tracker exit and a failing
pre-start command. A user-generated signal cannot qualify RT attribution.
