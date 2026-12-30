# Restartable Steam repair

Use the [shared assembly](../full/ASSEMBLY.md#shared-pack-arguments) for
both home profiles. The composer requires Python 3.11+, GNU tar, zstd and
the matching restored unpacked Frame root. Keep generated files private.
Stage into a new directory outside that root:

```bash
python3 -IB bringup/steam-repair/stage.py --base-root "$FRAME_ROOT" --output "$REPAIR"
```

The stage checks pinned inputs, including the archive, and generates only
the adapted scripts, Steam user unit, helper and archive directory list.
The original selector, client, archive, user drop-ins and SteamVR unit stay
in place. Do not mix the layer with another Frame revision.

## Offline staging for SteamOS 0.5.11

The default remains 0.3.0. For `vr/aarch64` build `20261201.6121205`,
use the matching unpacked tree and a fresh output:

```bash
python3 -IB bringup/steam-repair/check.py --profile 0.5.11 "$FRAME_ROOT"
python3 -IB bringup/steam-repair/stage.py --profile 0.5.11 --base-root "$FRAME_ROOT" --output "$REPAIR"
```

The profile checks the whole input set together. The Steam health script,
`RUNSTEAM.sh`, SteamVR user unit and client archive differ from recovery.
The login ordering experiment remains specific to 0.3.0.

This checks the repair layer only. It does not select a boot root, enable
the recovery Steam environment or qualify a live session. Keep the
[signed parent and private CV selection](../full/CV.md#steamos-0511-offline-selection-only)
separate. A measured installation needs the selected file's own digest and
fs-verity measurement. The ordinary packer still rejects 10 GiB roots.

## Experimental login ordering

Pass `--early-pending` to `stage.py` only for the isolated ordering
experiment. The default overlay is unchanged. `gamescope-session.target`
wants a oneshot after Gamescope and before SteamVR and Steam. A SteamVR
restart can restart Gamescope through `PartOf=` and bring its bound
session target back in, including the oneshot.

`frico-steam-login.service` checks pending intent on the first activation
and stays active with `graphical-session.target`, even when the home was
healthy. If pending, it creates an `armed` subdirectory. The early unit
checks for that directory before systemd sets up its `RuntimeDirectory=`.
Concurrent starts of the same oneshot coalesce. Systemd removes the
subdirectory on teardown, including failed startup and interrupted
extraction. Later starts skip the condition without running another
preparation. The login service owns the parent until graphical logout.
The next session checks pending again.
The helper still honors the selected sideload.

Ordering waits for the job to finish. A failure remains visible on
`frico-steam-pending.service`; the weak dependency lets normal health
and restart handling continue. Inspect that unit separately from the
target. Steam still runs mandatory preparation and checks admission,
including after an interrupted replay or a new request. This can cost
an additional 90-second attempt on failure. It does not extend any
individual deadline or prevent later overlap.

## Request and replay

The stock health policies still decide when to repair. Missing installation,
Steam's fifth failure, SteamVR's third failure, fourth-failure fallback and
first-init reset all reach the same request. `steam-health-check --repair-now`
records intent for the next managed start. A failed request exits before
clearing the Steam tracker, invoking fallback or consuming first-init reset.
The original unit prefixes still control how systemd treats health exits.
First-init uses the same PICO OpenVR registry template as Gamescope when
the file is missing, including after a requested reset. Its copy still
preserves an existing registry during ordinary startup.

The user helper syncs `~/.local/share/.frico-steam-repair/pending` and its
ancestors. Repeated requests for the same outstanding repair coalesce.
`/usr/libexec/frico/steam-repair prepare` runs in the mandatory launcher
refresh slot. It blocks repair of a running client, removes and syncs the old
`.install-complete`, then extracts the pinned archive into the existing
installation. It checks tar, executable presence, the applicable SteamVR
default path request, launcher refresh and filesystem sync before publishing
the empty sentinel and clearing pending. Either pending or a missing sentinel
forces replay. Failed preparation blocks startup. Both stop deadlines and
the inherited startup deadline remain unchanged.

Replay can leave mixed files on disk until it succeeds. Free space or
resolve redirected directories before retrying. The helper leaves
`~/.steam`, its registry and unrelated user files in place. GNU tar replaces
archive leaf links; symlinks in installation directory paths block repair.
Normal Steam updates retain the original launcher refresh policy. A valid
devkit selection bypasses OS repair; an incomplete devkit trampoline cannot
authorize repair of the OS installation.

The user manager and desktop/URI launcher share a gate with preparation.
They record PID and process start time under `/run/user/1000` before exec.
The lock closes on exec. A separate short lock serializes requests with
admission and completion. Desktop requests during pending recovery can fail;
the managed start performs recovery. Arbitrary direct execution outside
these launchers is unsupported. Persistent homes retain pending across
boots. A fresh volatile home provisions from scratch. A stale stock sentinel
from before adoption needs an explicit request if damage is suspected.

## Observability and host checks

The journal reports `Frico: Steam repair requested`, `Frico: unpacking Steam
repair` and `Frico: Steam repair complete` at separate points. The missing
sentinel message now announces a request. The old backup and unpack messages
are absent. The #712 STARTUP responder's stock health markers 5 and 6 cannot
identify this transaction. Their absence gives no assurance of success.

Run `python3 -IB bringup/steam-repair/check.py` for disposable host controls.
Append the private restored root to check staging and exercise the generated
policy with inert reset, notification and request commands. Optionally append
`$BUNDLE/target/overlay/usr/share/pico4/openvrpaths.vrpath` after the root
to check first-init with a disposable home and simulated reset. No client starts.
