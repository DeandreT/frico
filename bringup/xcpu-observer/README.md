# Local compositor SIGXCPU observation

This standalone Rust library is for a trusted ARM64 Linux engineering
caller. It has no executable, service, default build integration, storage or
transport. `steamvr.service` can launch the compositor during `ExecStartPre`;
the main command tracks the server and can appear after the fault.

## Caller contract

Use one `Series` per boot. Watch only the existing SteamVR unit in the
intended user manager. Call `observe` when its service cgroup appears. The
default interval is two seconds; `observe_for` accepts one to 25 seconds.
Choose a window that covers fork through exit and ends while the same unit
invocation is still observable. Never delay a launcher for coverage.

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
the sample TIDs in one process lifetime. `signal` describes the signal code.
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
for generated decoder and identity tests. These tests open no perf events.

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
