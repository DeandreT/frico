# One installed standalone typed comparison

Disposable offline ARM64 Phoenix test only. This reconstructs the
[#1010 procedure](https://github.com/DeandreT/frico/issues/1010) from the
[corrected receipt](https://github.com/DeandreT/frico/issues/1010#issuecomment-8155284415)
and [precedence control](https://github.com/DeandreT/frico/issues/959).
The earlier CLI images establish base capture only. Keep overlay qualification
independent. The default fixture leaves the active WSI route unknown.
Neither mode establishes scanout, gameplay, physical support or Steam-managed launch.

## Public sources and generated controls

On this diagnostic topic use [early boot evidence](EARLY.md) for the
instrumented PID 1 and its paired host. An ordinary init lacks the required
stage records.

Use a complete repository with the objects listed in [sources.py](sources.py).
From the topic root, with `W` an empty absolute private directory:

```bash
set -eu
umask 077
R=$PWD
P=$R/bringup/steam-play/proton/installed
python3 -B "$P/sources.py" "$W/deps"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$W/deps:$R/bringup/full:$R/xr/session:$R/vm:$R/native/src:$R/system/src:$R/board:$R/target/src:$R/steamframe/src:$R/src:$R"
cd "$P"
timeout -k 2 45 python3 -B -m unittest -v test_comparison test_diagnostics test_wsi test_handback test_early.Transport
```

These controls use generated files, including inert capture and responder
placeholders. They run the real status staging script and archive checks,
mocking the external static ELF verifier for the responder fixture.
They neither boot nor repeat the [native typed peer
comparison](https://github.com/DeandreT/frico/issues/1139#issuecomment-8164715011).
The [original receipt readers](https://github.com/DeandreT/frico/tree/707d05c97d973d702567e7208df5b3e56e312029/bringup/steam-play/proton)
and PE are retained through the pinned typed caller. The system observer
uses the public welcome observer's account-free process, flag, mapping,
paint-counter and seat functions. It never starts its visual worker.

### Optional Proton route evidence

For a separately approved diagnostic export, add `--wsi` to `sources.py`.
Use the resulting `seat_swap.py` in both the inventory and the observer
dependencies. Only the application wrapper receives `VK_LOADER_DEBUG=layer`.
The runtime records the existing log length at each ready marker. After
both drains and live qualification the observer reads only the single-link
regular `readback.log` (at most 8 MiB). Missing output means unknown.
This report never changes acceptance.

The observer sends `SWAP_DETAIL wsi unknown <stage>` in one record on
rejection. The host keeps `detail wsi unknown` and reports the first failed
check as `detail wsi-rejection <stage>`. Stages cover renderer events
(`renderer`), file and offsets (`log`, `boundary`, `truncated`), Wine and
loader evidence (`executable`, `insertion-syntax`, `insertion-layer`,
`insertion-duplicate`, `insertion-boundary`, `insertion-order`, `instance`,
`device`, `mapping`) and Gamescope (`layer`, `surface`, `swapchain`,
`refresh`, `teardown`). On any `insertion-*` rejection the observer also
sends a bounded `SWAP_DETAIL wsi-insert` record, reported by the host as
`detail wsi-insert` with the context relative to callstacks and A/B
boundaries, fixed syntax or layer category, and capped post-load counts
(Gamescope, other layers, malformed rows, late rows, instance stacks and
device stacks). No raw line, path or identifier accompanies the stage. Older
`unknown` records, malformed records and duplicates supply no stage.

The [loader filter](https://github.com/KhronosGroup/Vulkan-Loader/blob/v1.4.309/loader/log.c)
accepts any matching category bit. `layer` therefore includes insertion
(`INFO | LAYER`) and the [device stack](https://github.com/KhronosGroup/Vulkan-Loader/blob/v1.4.309/loader/loader.c#L5133-L5160):
its structural rows print `DRIVER`, while layer names, metadata and the
separator after a layer print `LAYER`.

Require one [loader instance and device chain](https://github.com/KhronosGroup/Vulkan-Loader/blob/v1.4.309/loader/loader.c#L4861-L4888)
after the test executable loads and by A, the same sampled renderer,
mapping state and focused XID at both fenced presents, and the original
paired reader and pixel checks. `direct` means both chains went straight
to the driver without a Gamescope mapping or layer output. It does not
identify the driver's internal transport.

For an inserted Gamescope layer require the ordered [surface, flip decision
and successful creation](https://github.com/ValveSoftware/gamescope/blob/ea3579ed612151eaa005d526a2533e8932854f58/layer/VkLayer_FROG_gamescope_wsi.cpp#L1066-L1340)
for that same XID by A. A different Wine child XID, extra chains, recreation,
early destruction, refusal or incomplete evidence leaves the route unknown.
`flip: false` identifies `fallback`; `flip: true` supports only
`override-requested`. The DXGI client has no matching Vulkan presentation
IDs and compositor timings for A and B. Refresh events cannot confirm
override. Keep [native Vulkan timing evidence](../../native-wsi/README.md)
separate.

## Preparation for a separately approved comparison

Bound the complete preparation through disk readback to 1,800 host seconds.
Use the same working directory throughout. All files below are private
inputs or disposable outputs. Stop on any missing pin or failed control.

1. Follow [ordinary installed assembly](../../../full/STORAGE.md#ordinary-startup-and-shutdown-regression).
   Supply `base/` (restored unpacked stock root), `frame.btrfs` and its
   independently verified digest alone in `frame.sha256`. Keep the diagnostic
   init and normal session layers. Omit compressed home,
   trial return, test poweroff and any other repair layer. `assemble.py`
   invokes the separate pinned #755 stage. Its pinned unit, selector and
   RUNSTEAM script must agree with the ordered `FLAGS` in the exported
   observer after expansion. Check this against the actual packaged launcher
   before admission; never print the invocation.
2. Provide the [guest kernel and early modules](../../../full/virtual-seat.md#guest-only-early-boot)
   as `Image`, `early/{busybox,guest-start,early/}`. Include NVMe, GPT,
   Btrfs, loop, ext4 and fs-verity support. Supply `graphics/` rooted at
   `usr/` and `etc/` with the verified software ICD and libraries and the
   [native-size headless wrapper](../OPENTTD.md#check-native-size-presentation).
   Preserve the stock launch, notification, onready and filter settings;
   apply the wrapper via a distinct Gamescope ExecStart drop-in. Only the
   backend and four dimensions change. The comparison layer supplies the
   graphics environment, timeout overrides, single SteamVR attempt, late
   Steam-only switches and paired serial gate. No other user overrides.
3. Build `seat-capture` in `W` from `deps/seat_capture.c` with the
   [pinned protocol and matching ARM64 sysroot](https://github.com/DeandreT/frico/blob/44987bc32d6a3ad7c9fe2ce61196cb685ca3a556/bringup/full/seat-capture.md#build-and-stage).
   Verify ELF dependencies and source provenance. Keep the paired module in
   `deps`; only the seat loads it. Never relax procfs or use a CLI fallback.
4. Build and inspect `swap12.exe` from `deps/swap12.c` per
   [installed GUI](../D3D12.md#standalone-gui-on-an-installed-gamescope-seat)
   with `-mwindows -DFRICO_INSTALLED_SEAT`. Supply independently recorded
   `pe.sha256` and `lavapipe.sha256` (digest only). Verify the
   [archive pins](../README.md#private-staging), Valve checksum, UMU
   release digests and SHA-512. Extract as UID 1000 preserving symlinks.
   `payload/` contains exactly `SteamLinuxRuntime_4-arm64` build
   `4.0.20261110.268882`, `UMU-Proton-11.0-2e-aarch64`, `sw/`, `swap12.exe`
   and copies of `seat_swap.sh`, `seat_swap.py`, `seat_pixels.py`, `d3d12.py`
   from `deps/`. No seeded Steam home, developer overrides, registration,
   verifier warmup, prefix, account or additional application.

Build the default [root-status responder](../../../root-status/README.md#add-the-overlay)
from the same verified checkout. Use the paired `frico-rs` artifact engine
as for the standard packer. Record the build digest before staging:

```bash
cd "$R"
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/root-status/Cargo.toml \
  --target-dir "$W/status-target" --bin frico-root-status \
  --locked --offline --release --target aarch64-unknown-linux-musl
responder="$W/status-target/aarch64-unknown-linux-musl/release/frico-root-status"
sha256sum "$responder" | cut -d' ' -f1 > "$W/root-status.sha256"
install -m755 "$responder" "$W/frico-root-status"
```

`prepare` runs `root-status/stage.sh` into a fresh `status-overlay/`.
Include it exactly once. The comparison drop-in alone cannot start the
responder. `finish` checks the packed executable against the build digest,
static AArch64 policy and status/login protocol, the canonical service,
its `sysinit.target.wants` link and the sole guest override on `/dev/ttyAMA1`.

Use absolute paths in the standard packer's `common` array, including
`--root` as applicable to the [normal assembly](../../../full/ASSEMBLY.md).
Use the same pinned Btrfs input and Python module paths above. From `W`:

```bash
cd "$W"
python3 -B "$P/assemble.py" prepare
python3 -B "$R/bringup/full/pack.py" "${common[@]}" \
  --overlay "$W/status-overlay" \
  --overlay "$W/repair" --overlay "$W/graphics" --overlay "$W/comparison" \
  --state-spec "$W/state.spec" --output "$W/local"
python3 -B "$P/assemble.py" finish
python3 -B "$P/host.py" prepare-disk
```

The fresh 16 GiB partition holds a sibling of the absent user home.
Require independent ext4 readback of all 16,656 entries, source and packed
early/late controls, matched layer bytes/modes, UUID, verity spec and a
byte-matched 1 MiB-offset disk. No separate payload disk. Keep the verified
working set exclusive through handback.

## Comparison and handback

`host.py compare` is a separate single-use phase. Confirm the proposed
[#1142 paused boundary](https://github.com/DeandreT/frico/pull/1142)
before use. `graphical_command()` retains its `-S`, machine, inherited
affinity and QMP channel, removes storage-only masks, forced target and seed
marker, and adds the automatic seat observer, serial1 PTY and console gate.
Require exact child/executable, argv, start ticks and affinity while paused
and at first verity construction. Resume only after the paused check.
Verify the live four vCPUs share one thread with inherited affinity, 7680 MiB,
single-thread TCG, shift 1, sleep off and no NIC. No immediate post-spawn
argument-count heuristic or retry.

The export instruments a separate copy of the pinned host client. Each
30-second STATUS exchange (admission and normal reboot) reports no data,
unmatched bytes or a matching challenge, plus any write timeout or write error. A challenge
alone does not establish that the reboot command was sent or acted on.
Keep the first error even if the final request also fails.

Only the disposable offline `-no-reboot` comparison arms the [#805](https://github.com/DeandreT/frico/pull/805)
guest handler. A rejected or expired 300-second gate exits 78 before the
observer starts. Its failure unit checks the monitored service, exit and
virtual machine identity before requesting normal systemd reboot. Once the
host observes gate failure it skips further serial queries and checks for
rejection before each write, including retries and the reboot command.
It cannot retract a write already in progress. This path cannot
earn a successful comparison or replace the serial challenge.

Placement after stock home creation and before sessions has 300 guest
seconds. After the serial gate, allow an empty seat or local SDDM greeter
while waiting for automatic login. Share the 540-second Gamescope deadline
with that wait and retain the same foreground session. Require notified Gamescope,
Steam startup within 760 (score 420 independently), one genuine repair
unpack/completion, all nine ordered arguments, both helper switches,
PerAppId and both 800×600 displays. Require fresh FirstPaint and the same
main, direct helper and two jointly held and mapped objects for 90 seconds
within 900 of Steam active-enter. Preserve the single standalone invocation
limit of 1,800, unprimed verifier 90+5, entry 1,630+10 and application
1,010+5. Keep the 75+5 bootstrap drain and 120+5 application drain separate.

The [unchanged caller](../seat_swap.py) starts the seat at `.app-start`.
Each observer waits independently for A (480 seconds) and B (100 after
its A acknowledgment). Each ready phase allows seat sampling 127 seconds,
runtime fallback 136 and PE polling 150 nominal seconds. The fence wait
is separately 60. Preserve three attempts, four-second spacing, eight-second
drawables, typed transfer 30 including setup and transfer plus decode 41
clipped to the phase. An unmatched launch in either phase suppresses all
later requests. Release every reached phase even on failure. Require both
readers before each acknowledgment, fences 1/2, zero wrong RGBA and the
same selected software adapter. Require natural focus, matching XID and
exact independent window, pixmap and composition A/B scores: 60,000 cyan,
420,000 red, 120,000 changed and 360,000 preserved per surface.

Keep every stage status, Wine exits, pidfd, SteamVR, observer and application
results separate. On invocation timeout kill the process group, close the
reader and allow five seconds to reap the leader, even if a writer survives.
Require one matching observer summary, timestamped `APP_EXIT` receipt and
shell result in order. Stop Steam once with packaged 20-second timeout, command
35 and drain 30. Require main, direct helper, stop-post and cgroup evidence.
The host allows 14,400 seconds including 900 reserved for serial handback.
Require both home unmounts, final loop release, normal guest reset and
zero emulator exit. Within 900 detached seconds verify the copied partition,
UUID, clean state, no recovery, original journal, read-only e2fsck and distinct
single-link receipts and acknowledgments. Any missing proof remains a failure.
Retain only sanitized aggregates. Never reuse a state or replay a failed arm.

The host prints one `stage` line per `RETURNS` field. A signed process
return is the value observed at that boundary. Several stages can propagate
the same code, including 124. `skipped` requires an explicit entry or seat
skip; `wait-timeout` is the wrapper's explicit wait expiry. `unknown` means
no result was observed. Malformed, duplicate or conflicting records are
`invalid`. A damaged or repeated serial summary invalidates the whole set.
These diagnostics do not change application, observer or shell status.

`detail verifier` reports whether collection was complete or truncated,
the launcher's guest monotonic `VERIFY-START` and `VERIFY-RETURN` in
milliseconds, and their difference. This interval includes subprocess
startup and reaping. Compare it only within the guest. The observer
emits the summary before checking presentation receipts.

`TERM` and `KILL` each report `attempted` for a unique, complete GNU
`timeout` send diagnostic naming exactly `pressure-vessel/bin/pv-verify`
in the verifier interval (C locale, ASCII single quotes). This records
an attempted send. It cannot establish timer expiry, delivery, sender
identity or why the command returned. `absent` requires complete collection
and both ordered timestamps; it describes the captured text only.
Missing evidence is `unknown`, incomplete output is `truncated`, invalid
syntax is `malformed` and duplicate or conflicting evidence is `ambiguous`.
An observed attempt can survive a later truncation. No command output
or raw diagnostic crosses the serial link.

The host reports `detail samples` in phase order (A then B), three attempts
per phase, each in window, pixmap, full-composition order. `M` means pixel
match, `D` mismatch, `U` unavailable and `?` missing or ambiguous. Pixel
matches alone do not establish focus, identity or acceptance. `detail wine`
reports Steam then swap12 exit evidence. `steamvr` reports the observed unit
state and `stop` the packaged Steam stop and drain verdict. Missing, malformed
or duplicate detail records stay unknown. These diagnostics do not score the
run. A unique validated adapter permits detached receipt checks on clean
storage even when the application failed; readback cannot reverse that failure.

### Locating an observer rejection

`detail primary` identifies the first failed check before shutdown, or
`passed`. After collection, distinguish post-application state references,
foreground ownership, graphics, snapshot acquisition, identity comparison
and helper continuity. For A and B, `ack` names the acknowledgment and
`runtime` or `seat` names the reader. `missing` means no matching record
(including malformed input), `duplicate` means multiple matches and `time`
means a matched timestamp could not be parsed. `before-previous` precedes
the previous acknowledgment; `late` includes equality with the current
acknowledgment. `adapter` marks disagreement. Later checks may be unreached.

`agreement` names the software adapter only after both readers agree across
both phases in order. `validation` records whether live receipt checks ran
and passed. A receipt failure identifies the run record, phase and operation
(`stat`, `present`, `ack`) or alias check. Only the existing `SWAP_ADAPTER`
record after validation supplies `validated-adapter` and can permit detached
checks. Missing, malformed or repeated detail records give `unknown`.

`gates` lists false predicates from collected output even if another check
rejects first. It covers the invocation bound, application and stage zero
returns, unique seat, child, inner and drain markers, exactly two packaged
renderer markers, absence of the timeout diagnostic substring and both
Wine zero exits. A false predicate includes missing proof. `startup420`
classifies an admitted Steam start independently of its 760-second bound.
`vrquery` describes querying SteamVR, independently of the unit state.
`stop-info` independently reports the packaged Steam stop step, command
outcome, direct helper exit classification (`zero`, `exited`, `sigterm`,
`sigkill`, `signal`, `missed`, `pre-gone`, `alive`, `absent`), `SWAP_STOP`
post-stop classification and failed or unreached drain predicates within the
existing 35-second stop and 30-second drain bounds.
Either a failed query or unverified packaged stop can still reject the
observer after `primary passed`.

`detached-receipts checking` records entry only. Require `passed` for
success. `failed` preserves the original exception path; `skipped` names
storage or adapter ineligibility. An interrupted or missing terminal report
leaves the result unknown. None of these diagnostics changes qualification.
