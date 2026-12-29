# Raw controller orientation in the offline PICO guest

For a separate same-client observation of trigger edges across IMU loss,
recovery and a radio disconnect, see [Controller wake](wake.md).

Use a fresh [direct-server guest](../PICO_SERVER.md) with the approved
driver, runtime, seed and resources. Use its stock `pico_server_init.sh`
and `pico_server.sh` native dispatch. Omit the action client, camera
inputs, Basalt, optional flags and other observers. Keep the pinned
`openvr_capi.h`, SSC and station headers in the include path. With the
same ARM64 `cc` array, export map and absolute paths as the native pose
recipe, build in private storage:

```bash
"${cc[@]}" -Dpico4_ssc_read=unused_read -Dpico4_station_get_controller=unused_hand \
    -Dpico4_station_close=hand_base_close -c "$tests/pico_sensors.c" -o base.o
"${cc[@]}" -shared -DFRICO_HAND_CLOSE -Wl,--version-script=exports \
    "$tests/hand_transport.c" base.o -o "$run/sensors.so"
"${cc[@]}" "$tests/raw_hands.c" -ldl -o "$run/raw_hands"
install -m644 "$tests/hand_guest.py" "$run/native_pose.py"
install -m644 "$tests/native_pose.py" "$run/pose_support.py"
install -m644 "$tests/hand_score.py" "$run/"
```

The motor callback ignores all arguments and returns `-ENODEV`. The
optional close wrapper reports one count per process at station close
(65535 means at least that many). Missing or ambiguous reports are unknown.
This diagnostic never gates qualification. To check the combined library
without a server, link `hand_motor_control.c` against `sensors.so` and
`-ldl`. Run it in fresh isolated ARM64 processes with `zero` and `both`;
require exit zero and close counts of 0 and 2 respectively.

Verify the driver, stock server, loader, client library and these five
guest files in `/run/driver.sha256`. Boot once with a 19.2 MHz counter.
The client sets a common future tick after HMD acquisition. Each phase
lasts two seconds: disconnected, connected without IMU, gravity warmup,
left yaw, right yaw, opposing reversals, left silent, both silent and
disconnected. The transport supplies 250 Hz per active hand. The scorer
decodes outgoing records independently and checks signed yaw against
their integral. It compares both hands and the HMD in the same raw
zero-prediction query, using the connected indices across disconnect.

Inspect `HANDS` distributions, missing roles, exclusions, timing,
mapping and passive exits separately. Require `HANDS coverage and
lifecycle complete`, `FINISH 0` and poweroff. Keep traces in guest RAM.
The controller pose uses the driver's aim frame with inferred translation.
This measures neither action binding nor optical or physical tracking.

Treat every aggregate as diagnostic until the final verdict. A clock
violation fails qualification even when signed motion matches. Read the
QTimer bracket, absolute clock skew and delivery age separately. Expiry
times bracket native query observations relative to the last input;
they do not locate the driver's internal transition exactly.

Attribute the selector child's wait status to the server only when both
the mapped PID and executable match. The client has its own identity and
wait status. Fault and teardown labels preserve order within each log,
with at most two occurrences per label shown. A missing label cannot
exclude an unlogged failure. Keep guest logs and sample data private.

For a passive shutdown diagnostic without audio daemons, omit both
`/run/audio` and `/run/hand-pulse`. Install `passive_exit.py` as
`/run/native_pose.py` and `hand_guest.py` as `/run/hand_guest.py`.
Include both in the checksum file. Run `test_passive_exit.py` and
`test_hand_score.py` with unittest discovery before booting. The wrapper
runs the same observer and reports `PASSIVE` counts after it returns,
including on an unqualified run. Interpret assertion labels as source
hints from the same line only. A kernel process name alone cannot
establish PID identity. Check the wait records separately. Worker stop
messages show shutdown progress; they cannot prove a thread joined.

For a matched audio comparison, boot first without audio daemons. In a
second fresh boot add only `$run/hand-pulse`. The native dispatch runs
before the general `/run/audio` branch, so the hand guest starts its own
PipeWire and pipewire-pulse processes. It checks their executable identities,
the native socket and `pactl info` before starting the server. Require
`AUDIO: Pulse context ready` while the matched server and client are live.
Keep both daemons running through passive exit and check audio cleanup
before releasing them. No WirePlumber or compositor is required. Compare
the two exit statuses independently of whether input timing qualified.

The background client polls for public Quit events during HMD acquisition,
lead-in and observation. On Quit it acknowledges and shuts down immediately.
An interrupted window fails even if its interior samples pass. Unterminated
and malformed rows and complete rows missing required slots each fail
independently and never enter timing coverage. The client writes lifecycle
checkpoints in guest monotonic nanoseconds. Server log observation times
are upper bounds; use each stream's own ordering. A wait signal does not
identify its sender. A guest-wide OOM counter alone cannot identify a victim.

### Fixed instruction clock, passive arm

Keep the no-daemon recipe, original deadlines and client. Compile `raw_clock.c`
with `-DCONTROL` on the host and require exit 0 before launch. Build the
same source without that define using the client cross compiler, install
as executable `/run/raw_clock`, include it in the guest checksums and call
it immediately after `sha256sum -c` in the staged session under `set -e`.
This checks four online CPUs and 19.2 MHz counter progress against two
monotonic brackets before starting X or SteamVR.

In a fresh private staging directory with `Image`, `initrd` and the verified
read-only `rootfs-A`, use the stopped barrier adapted from #965:

```sh
timeout -k 3 600 python3 -IB "$src/raw_stopped.py" qemu-system-aarch64 \
  -machine virt,gic-version=3 -cpu max,cntfrq=19200000 -accel tcg,thread=single \
  -icount shift=0,align=off,sleep=off -smp 4 -m 4096 -nodefaults -no-user-config \
  -no-reboot -display none -serial stdio -nic none -kernel Image -initrd initrd \
  -append 'rdinit=/init console=ttyAMA0 panic=-1 loglevel=4' \
  -drive if=none,id=stock,file=rootfs-A,format=raw,readonly=on \
  -device nvme,drive=stock,serial=stock -S -qmp unix:profile.sock
```

The launcher checks the actual executable, argument bytes and stopped QMP
state, including negative controls, before one `cont`. Check `serial`
separately for guest success, coverage, lifecycle and poweroff. The scorer
prints the scheduled epoch and status changes at query start with call
duration; these are observations, not exact internal transition times.
If the session ends during server wait, tmpfs traces can disappear before
scoring. Client completion alone cannot qualify any phase.

### Retain diagnostics across the outer timeout

For the fixed-clock no-daemon arm only, add `-DFRICO_HAND_SEAL` when
compiling `hand_transport.c`. Stage `hand_recovery.py` beside
`hand_score.py` in `/run` and include both in the guest checksum list.
Use the matching init, session, passive wrapper, observer and `raw_hands.c`
with `hand_writer.h`. The recovery dispatch already calls `/run/raw_clock`
after verification; omit the separate insertion above. Keep the same
clock preflight, QMP barrier and 600 host-second limit
through poweroff. Use fresh RAM filesystems; never reuse receipts.

Use the standard `sha256sum` format (two spaces before each absolute path).
Require all nine `/run` payloads, the driver and the three stock runtime
files. The session checks the complete list with `--strict` before creating
`hand-manifest-verified` in the fresh runtime directory. PID 1 rejects a
pre-existing marker and skips recovery without the new directory. A
checksum failure cannot dispatch the unverified reader.

`timeout -k 2 95` starts around Python dispatch after X and environment
setup. Compare the pre-exec uptime (centisecond resolution), passive Python
entry, selector launch and session return. The first two observations
bound dispatch; neither reports the exact instant the timer was armed.
The extra two seconds are kill grace only. The readiness loop sleeps up to
150 × 0.1 s, then one second. After client launch the observer polls for
35 s, then allows 2 s for the client and 40 s for the selector child.
Those allowances total 93 s before Python startup, scheduling, scans,
diagnostics or scoring. The client's five-second HMD acquisition limit
after initialization, 250 ms lead and 18 s window run inside the observer
budget. Never restart a timer at selector launch or infer a server exit
from the wrapper's status.

The client checks both the stream error indicator and close result for
the epoch and pose writers. A lost line can leave a sticky write error
even when close succeeds. Pose write or close failure returns 7 and
prevents the client receipt. `start.tick` is published by rename.
A matched client wait of zero after
identity checks records the closed `hands.txt` length in `client.closed`.
The server can still hold both input streams open. Each sequential writer
closes its log on its first callback at or beyond the exclusive end tick
and atomically publishes the epoch, observed tick and byte count. A stalled
writer without that callback leaves no receipt. A flush, newline or stable
file size alone cannot substitute for closure.

Keep the original normal scoring and lifecycle checks. On nonzero session
return, PID 1 reports that status first, then gives an unprivileged offline
Python reader up to 90 guest seconds (2 s kill grace) before poweroff,
within the same host bound. It checks receipts, lengths and final newlines
before invoking the same scorer. Require the provisional completion line
and diagnostic status 0 for a usable provisional score. Status 1 rejects
the score; 2 means missing or invalid evidence. A diagnostic timeout or
incomplete console report leaves the score unavailable. `FINISH` always
retains the session status. No provisional outcome qualifies the session:
require the matched server wait of zero, original cleanup and scoring
success, `FINISH 0`, poweroff and clean QEMU exit together.

### Early background dispatch

For the fixed-clock no-daemon recovery arm, an empty `/run/hand-early-background`
opts into skipping only the one-second sleep after a positive
`Initializing Pulse Audio` poll. Check `HANDS early-background skipped-delay`
alongside the ordinary marker and client-launch timestamps. If all 150 polls
miss, retain the sleep even if the subsequent log scan observes the line.
Without the flag the sleep always applies. The marker only controls when
the client starts: public initialization and a connected, valid HMD/200
must still precede the full 250 ms lead and 18 s observation.

The separate [public aim arm](PUBLIC_AIM.md) adds source-restricted
action calls to this same client and retains independent raw scoring.

The [render lookup arm](RENDER_LOOKUP.md) checks the public model and
texture APIs instead. Keep the two diagnostics in separate guests.
