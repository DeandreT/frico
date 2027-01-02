# Local Phoenix setup report

From a terminal in the existing `steamos` session, choose one scope:

```sh
frico-setup-report --current
frico-setup-report --previous
```

Both commands read the system journal under the caller's permissions.
The command requires real and effective UID 1000. It does not grant access,
start a service, request an update or save a report. A working desktop and
permission to read the system journal are separate requirements. Neither
Fastboot return path provides a terminal. If setup blocks access, the command
cannot help until a local session is available.

## What the report means

* **Boot selection.** Require a visible system record for the current kernel.
  `--previous` selects the preceding visible retained boot, which may skip a
  lost boot. Both queries use that same boot ID. No ID is printed.
  Unavailable includes denial, missing tools, timeout and overflow. No data
  means a successful query found no usable rows. A partial tail may omit
  evidence; even an uncapped tail depends on permissions, logging and retention.
  A hard power loss can lose the final records or the entire boot.
* **SteamOS.** [Updater](../updater.md) rules select root `atomupd.service`
  and `rauc.service` reports (128 rows combined, 256 KiB). Failures and retry
  progress can coexist. A slot lookup error need not mean an installation
  failed. These markers cannot explain a dialog or establish activation.
* **Compositor.** The [XCPU](../README.md#compositor-sigxcpu-limits) filters
  cover eight candidate reports at most (64 KiB). Only a single verified
  signal-24 report can show monotonic report time and soft/hard limits.
  CPU time uses seconds and real-time timeout uses microseconds. These
  snapshots cannot establish the cause. No core is opened.
* **Only with `--current`:** the existing `bootstrap_log.txt` tail (64 KiB)
  under `/home/steamos/.local/share/Steam/logs` is **undated history**.
  Neither an old file nor a replacement establishes the boot or attempt.
  The command ignores rotated siblings. The live volume setting comes from
  the launch environment of the current `steam.service` main process (128 KiB
  maximum). This can be a launcher. It does not prove how Steam handled a
  key. The command skips `wpctl` unless the user manager reports
  `pipewire.service` active. If the service exits between that check and
  connection, socket activation can still restart it. The Steam setting
  remains independent. The default sink reports the `wpctl` scalar and mute flag;
  it cannot recover earlier volume or establish audibility.

### Native manager history

`--current` appends two ASCII lines from `systemmanager.txt` in the same
Steam log directory. `--previous` never reads this file. **Both lines
describe undated user history.** The records can predate this boot. Neither
line identifies a setup screen, a particular dialog or the cause of an
aggregate error such as (2).

```
Steam manager history (boot unknown): scope=periodic os-check=error client-check=none coverage=observed
Steam apply history (boot unknown): os-check=unknown client-check=unknown os-apply=unknown client-apply=unknown coverage=unknown
```

* `scope=periodic` requires a periodic marker immediately before the check
  job. `check` means the job has no such attribution. `unknown` withholds
  attribution. The closing counts delimit the check; their values and the
  combined “up to date” message never supply either component result.
  The last separately closed check in file order replaces the whole prior
  check. Missing components stay unknown. Overlapping jobs, a session
  boundary inside a check or an unfinished later check leave the result
  partial rather than falling back to an earlier observation.
* `error` requires an explicit component check error. `available` and `none`
  mean a successful check reported an offer or no offer, respectively.
  On an ordinary check, an explicit OS offer line sets `os-check=available`
  without exposing the version string. A helper exit alone cannot establish
  an offer, no offer or error. A check cannot establish download,
  installation, activation or a change to the running build.
* The apply line stays separate even if a periodic check precedes or follows
  an apply attempt. When an apply attempt records the ordered sequence of
  apply start, nested OS recheck with explicit OS offer, nested Steam client
  recheck with no offer and type-1 skip, and the exact OS apply start marker,
  the apply line reports `os-check=available client-check=none
  os-apply=started client-apply=unknown coverage=partial`. Final apply
  outcome remains unknown, and forwarded helper or RAUC lines stay opaque.
  They never establish installation, success, failure, code (2) or RAUC
  cause. Any incomplete, ambiguous, overlapping or unverified later apply
  activity clears prior apply state to unknown fields with
  `coverage=partial`. The reader never splices attempts or fills apply fields
  from an adjacent check, a skip alone, a restart prompt or another attempt.
* `coverage=observed` describes the listed observations only. `partial`
  warns of incomplete or ambiguous evidence. `unknown` includes absence,
  unsafe paths, access errors and unrecognized history. Never interpret
  missing evidence as success.

The reader uses the same ordinary-user `openat2` restrictions as bootstrap
history. It reads at most 64 KiB, rejects larger files as partial and
ignores rotated siblings. It checks the open file and path again before
using a snapshot. Only fixed categories leave the parser. Command text,
timestamps, identifiers and user strings stay out of the report.

## Current fan snapshot

The last line of `--current` reads up to 64 KiB of the public
`/run/pico4-fan/state.json` as the session user. The daemon replaces this
file about once a second and queries RPM about every ten seconds. Reject
timestamps older than five seconds or more than 0.1 seconds ahead. A
clock change can invalidate a snapshot. Missing access, stale state, sleep
and controller errors withhold measurements.

Duty is the last acknowledged setting; target is the requested percentage.
Count current readings from the fourteen standard Phoenix CPU and GPU
channels. Show the hottest instantaneous reading only when all are present,
in range and consistent with the daemon's peak. These readings differ from
the rolling means used for the curve. They cannot establish continuous
coverage, airflow or the cause of a startup delay. No UART access is needed.

## Optional full-build overlay

From `bringup/root-status`, use the existing nightly ARM64 musl toolchain,
locked offline dependencies, a separate target directory and a fresh overlay.

```sh
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --release --locked --offline --target aarch64-unknown-linux-musl \
  --target-dir "$TARGET" --features setup-report --bin frico-setup-report
install -Dm755 "$TARGET/aarch64-unknown-linux-musl/release/frico-setup-report" \
  "$OVERLAY/usr/bin/frico-setup-report"
```

Use `--overlay "$OVERLAY"` in the permanent full build. The only file is
`private/usr/bin/frico-setup-report` in the archive. The static command uses
Frame's `/usr/bin/{timeout,prlimit,journalctl,systemctl,wpctl}`, procfs,
`openat2`, the existing user manager and PipeWire. Individual sources can
be unavailable independently. No root-status layer, unit or new storage is
needed. Check the final archive delta and fit during assembly.

For synthetic checks, run `cargo +nightly nextest run --locked --offline
--features setup-report --bin frico-setup-report`. Tests use generated files,
records and command replies, without querying a live session.
