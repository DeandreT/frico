# Calling-process session for the idle DRM worker

Use `idle-observe.service` only in the disposable [scanout guest](SCANOUT.md).
The host supplies a verified, root-owned `/opt/idle` with `supervisor.py`,
`login.py`, `route.py`, `scanout.py`, the ARM64 `idle` helper, the isolated
software ICD and its providers, and a fresh decimal challenge. The service
has no restart or install target. Keep the system manager responsible for
starting the PAM worker, retiring it and powering off. It never supplies a
session ID or opens the worker's devices.

Run `python3 -B -m unittest test_login` here for generated controls. They
replace the libsystemd calls, local session state and child launch boundary.
The worker calls `sd_pid_get_session(0, …)` inside the same process that
starts Gamescope. A missing inherited ID is allowed; an empty or conflicting
value, missing calling session, unreadable property or changed ID stops the
observation. Verify the active foreground terminal, UID, capabilities,
session attributes and owned private runtime directory before filling
missing XDG fields. Repeat the checks before Gamescope and at both ends
of each capture. Keep the first failing stage and operation or errno.

Use `frico.drm-session=once` and the virtual-seat marker. Start with
no input nodes, an empty temporary home and only loopback. Preserve
the original seat isolation, stock device rules and service masks.
Record `DRM1121` messages from this unit separately from compositor logs.
`producer-ready` requires both bound identities and udev settlement.
`servers-ok` and `descriptors-ok` are separate observations. Inspect the
compositor log for actual DRM initialization, renderer selection and the
first allocation, export, import, commit or presentation failure.

After each draw the worker allows 15 seconds to settle. The host issues
one fresh QMP PPM request after the first `KMS` report of each pair.
Require its matching completion before the second report, with a 10-second
guest interval before the second sample. Reject late, extra or reordered
records. Use the original host challenge, window ID, both acknowledgements,
four KMS reports and two completed files with `scanout.compare`. A worker
exit of zero alone cannot establish scanout.

Bound the observation phase at 540 seconds, each child stop at 16 seconds
before forced cleanup, and the worker unit at 620 seconds. The outer boot
unit allows 690 seconds plus 50 seconds for independent retirement. Verify
the worker result, drained user slice and manager, empty session, input
and X inventories, one guest-originated QMP shutdown, closed streams and
QEMU exit zero within 900 host seconds. Stop on failure; no fallback.
