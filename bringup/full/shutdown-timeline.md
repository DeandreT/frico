# Passive installed stop observation

`shutdown_timeline.py` is a test module for the disposable offline ARM64
installed guest. It never sends a signal, starts a client, waits on another
process's child or issues a service command. It needs Python 3.12+, guest
root and the fixture's already mounted tracefs. Keep it out of production.

## Caller boundary

After verifying the original service invocation, executable, direct parent,
user manager and seat, construct `Timeline` with keyword arguments `main`,
`helper`, `manager`, `displays` and `group`. Each identity is a pair of
integer PID and `/proc` start ticks. `displays` holds Gamescope and the two
original Xwaylands in a fixed order. `group` is the exact Steam `ControlGroup`.

- Call `arm()` before starting the stop timer. Within the protected block,
  call `request()` immediately before the existing session-user `systemctl`
  stop. This marks caller intent, not receipt by the manager.
- Call `sample()` at existing stop/drain observations and `command()` when
  the caller observes command completion. Keep all original time limits,
  launch arguments and verdicts, including the 20-second packaged stop.
- In `finally`, even on failure, call `finish()` once after the last available
  drain/exit observation. Every recorded request gets a final display sample
  even when trace setup fails. Setup failure closes any open pidfds and
  reports `pidfds: unavailable`. Preserve any caller exception. Only the returned
  aggregate belongs in a separate bounded receipt; reject an oversized
  envelope rather than truncating it. Keep command status, unit result,
  original main and helper statuses, health stop-post, restarts, process
  inventory and cgroup drainage independent. Do not gate those on tracing.

## Reading the result

Times are first observations in guest monotonic microseconds relative to
`request: 0`. `command` and `end` bracket caller completion and trace stop.
Tracefs uses `mono` with six fractional digits; do not order ties or
adjacent microseconds. An absent field means unknown. `selected` counts
client TIDs, `omitted` counts unselected members at the cgroup snapshot.
The observer selects up to 84 client TIDs, prioritizing the original two
leaders and their workers. There is no automatic expansion to new threads.

- `*_gen15_manager` and `*_gen9_manager` are successful generation records
  in the pinned manager leader's context. `_other` is any other context.
  `nonzero_generation` records another kernel result. `*_delivery15` and
  `*_delivery9` are separate receiver-side events, with `_thread` for a
  selected worker. A delivery cannot uniquely identify its sender. Linux
  can emit a SIGKILL delivery during group exit without a separate manager
  kill. Only the caller's unit evidence establishes a stop timeout.
- `main_exit` and `helper_exit` are scheduler exits of the original leaders.
  `*_gone_by` is the first sampled readable process pidfd, an upper bound on
  group termination. Neither supplies the wait status. `parent_wait4`
  requires a successful `wait4` return of the original helper PID on a
  selected native thread. This confirms a wait result, not which child
  state was reported or that a terminal reap occurred. `waitid` returns
  zero on success; no inference from it, disappearance or a zombie sample.
- `main_child`, `helper_child` and `other_child` distinguish process creation
  by selected tasks from `new_thread` and `sibling` (`CLONE_PARENT`). They
  do not establish what subsequently executed. `gamescope_exit`, `x0_exit`
  and `x1_exit` concern original leaders. `display_samples`,
  `display_changed_by`, `display_gap` and `pidfd_gap` describe sampled
  identity coverage, not responsiveness or presentation.

Only `coverage: selected` permits use of trace timings. Other categories
identify setup, missing request, read, loss, format, clock, identity, reuse,
scope or request-boundary uncertainty. `unavailable` can name the event
whose setup failed. Check `cleanup` independently. A fresh instance uses
64 KiB per CPU, filtered before event enablement. Stop tracing before the
single bounded snapshot. Discard event conclusions on overrun, commit
overrun, dropped events, missing counts, inconsistent headers or ambiguous
identity. Never export the buffer, task identifiers, handler fields or
exception text. No core or instruction mapping is needed.

## Kernel contracts and generated checks

See Linux 6.12.117 [signal events](https://github.com/gregkh/linux/blob/v6.12.117/include/trace/events/signal.h),
[group exit](https://github.com/gregkh/linux/blob/v6.12.117/kernel/signal.c),
[task creation](https://github.com/gregkh/linux/blob/v6.12.117/include/trace/events/task.h),
[scheduler events](https://github.com/gregkh/linux/blob/v6.12.117/include/trace/events/sched.h),
[wait semantics](https://github.com/gregkh/linux/blob/v6.12.117/kernel/exit.c),
[syscall printing](https://github.com/gregkh/linux/blob/v6.12.117/kernel/trace/trace_syscalls.c)
and [tracefs](https://docs.kernel.org/6.12/trace/ftrace.html). Kernel source
defines the contracts; enabled events and their filters depend on the guest
build. Run only the generated tests on the host:

```sh
python3 -IB -m unittest discover -s bringup/full -p test_shutdown_timeline.py
```
