# Synthetic user journal attribution

## Late service failures

For a separate diskless control, use the [same private inputs](#private-inputs)
in a fresh directory and run `python3 -IB /absolute/path/to/run.py --late`.
The controller stops `user@1000.service` while the system manager and
volatile journal remain available. It reads selected structured fields
once after the manager becomes inactive, without flushing the journal.
The fixture directs the user manager to the journal at its ordinary log
level. It does not model system-wide reboot, storage handback or journal
delivery on a headset.

`late@.service` runs synthetic commands. The stop command lets the main
exit first. The independent post hook records its incoming `SERVICE_RESULT`,
`EXIT_CODE` and `EXIT_STATUS` in guest RAM. These describe the result so
far and the main process. In particular, the post hook can see success
and then fail itself. No client, compositor or health script runs here.

`late_result.classify` takes a successful, untruncated query for both
manager process exits and terminal failures plus a separately witnessed
boot, UID 1000 manager PID, unit, invocation and monotonic interval.
Keep the [journal reader](guest.py) limits: four seconds with one second
of kill grace, at most 1 MiB, fewer than 512 rows. Discard failed queries.
Require one `COMMAND` with `EXIT_CODE=exited` and a nonzero `EXIT_STATUS`,
then one `UNIT_RESULT=exit-code` for the same `USER_INVOCATION_ID`.
Reject tied times, conflicting generations in the interval, duplicate
records and unsupported results. A phase identifies the command category,
not a specific program among multiple commands in that category.

The pre-start failure belongs only to the startup interval. A failed
earlier stop on the same unit must be identifiable in its own interval
and absent from the clean generation's verdict. The other positive cases
exercise main, stop and post failures during manager teardown. `unknown`
includes ordinary success. Journal times mark receipt, so the caller must
verify live invocation identity and phase before the boundary. The pair
alone cannot establish who requested a stop, the status of a child, or
that a successful main preceded a failed control command.

## Coordinated reboot

For `--reboot`, also copy the stock Frame files `reboot.target` and
`systemd-reboot.service` from `usr/lib/systemd/system`, and
`persistent-store.conf` and `system-max-use.conf` from
`usr/lib/systemd/journald.conf.d`, beside `Image`. The launcher checks
their combined manifest. All guest storage is RAM. The fixture includes
the vendor journal settings but no persistent partition or flush job.

The synthetic user manager uses plain `systemd --user` and must report
`LogTarget=auto` and `LogLevel=info`. The request service captures the
active invocation in `/run` and requests `systemctl --no-block reboot`.
Normal service dependencies stop the observer during shutdown. Its
`Before=user@1000.service` reverses on stop, so its 12-second stop hook
can verify manager inactivity and PID disappearance before querying once.
It neither holds journald open nor requests a flush.

The host checks the failure pair and synthetic main status separately
from QMP's guest reset under `-no-reboot`. Missing evidence stays unknown.
This tests delivery before reset in a minimal service graph. It cannot
show survival across boots, installed mount ordering or headset behavior.

## Crash association

This test exercises a stock Frame manager and journal in a diskless ARM64
guest. Only the synthetic commands emit the fixed marker strings. No game,
Steam session, graphical stack, device or production responder is involved.

Run `python3 -IB -m unittest discover -s bringup/root-status/tests/crash-association`
from the repository root first. These generated selections cover delayed
reporting across restart, ambiguous or missing witnesses, conflicting fatal
classes, PID reuse, a forwarder-only 307 and incomplete journal data.

## Private inputs

For an authorized boot, use an empty mode 0700 directory. Copy the pinned
`Image` and `busybox` from the [command fixture](../command-phase/README.md).
Build `runtime/usr` from a verified stock Frame root. Copy regular files
under their requested names, resolving links within that root. Keep ELF
files executable and other files readable. The launcher checks the sorted
path and content manifest before adding fixture files.

- `usr/bin`: `systemctl`, `journalctl`, `python3.12`.
- `usr/lib/systemd`: `systemd`, `systemd-executor`, `systemd-shutdown`,
  `systemd-journald`, `systemd-coredump`. Under `system/` include
  `{basic,sysinit,local-fs,sockets,paths,timers,shutdown,umount,final,poweroff}.target`,
  `systemd-poweroff.service`, `systemd-journald.{service,socket}`,
  `systemd-journald-dev-log.socket`, `systemd-coredump.socket` and
  `systemd-coredump@.service`. Under `user/` include
  `{basic,default,sockets,timers,paths,shutdown,exit}.target` and `systemd-exit.service`.
- `usr/lib/python3.12`: direct `*.py` files there and in `encodings`, `json`,
  `re`, `collections`, `importlib`, `importlib/resources`, `importlib/metadata`
  and `urllib`. Include matching `lib-dynload` extensions for `_posixsubprocess`,
  `_socket`, `select`, `_struct`, `math`, `fcntl`, `_json`, `array`, `_opcode`,
  `_typing`, `_bisect`, `_random`, `binascii`, `zlib`, `_bz2`, `_lzma`, `_heapq`,
  `_datetime`, `unicodedata` and `_contextvars`.
- `usr/lib`: `ld-linux-aarch64.so.1`, `libseccomp.so.2`, `libzstd.so.1`,
  `libpcre2-8.so.0`, `libsystemd.so.0`, `libcap.so.2`, `liblzma.so.5`,
  `liblz4.so.1` and the recursive `DT_NEEDED` closure of all ELF inputs.
  Keep `libsystemd-*` private libraries in `usr/lib/systemd`.

Run `python3 -IB /absolute/path/to/run.py` unprivileged under local guest
admission. `PACK_ONLY=1` checks packing without launching. A launch consumes
the directory's single attempt. Never execute `guest.py` on the host.

## Interpretation

The boot job starts a user manager without PAM or a login. In each invocation
the child inherits stdout and emits the Xwayland marker; the main emits the
overlay mismatch even on ordinary exit. The post command uses its own marker
and exits 23 on the abort arm. Socket credentials provide independent writer
witnesses. Holding the main alive lets two `InvocationID` reads bracket
`MainPID`, `ExecMainPID` and the monotonic start. This favors metadata
availability compared with natural teardown.

`writer` reports matching main, child and post PIDs within the witnessed
invocation, then shared main/child stream identity. `exits` counts manager
records, second-generation matches, main and post commands. `reports` counts
selected victim reports, explicit victim invocation fields and matching PIDs.
`fields` counts output rows, executable and invocation fields, matching dumped
main exits and timestamped signal-six reports. All values stay aggregate.

Each event selection has a four-second timeout, one-second kill grace,
512-row ceiling and 1 MiB limit. Reaching the row ceiling is ambiguous.
Only stdout selection includes marker text. Dump storage and processing are
disabled; check the empty dump directory and journal field names separately.
The classifier never uses the reporting process as the victim. A compatible
victim PID, signal, executable, user unit and whole-second realtime interval
support association only within the supplied witnesses. A delayed receipt
uses journal monotonic time. Unwitnessed reuse, clock changes, prior journal
loss and cause remain outside this proof. The host requires a dumped exit and
a compatible report; `done` alone only establishes completion.
