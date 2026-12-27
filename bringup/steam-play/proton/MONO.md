# Windows mono capture in a disposable Frame VM

Use only a new offline ARM64 `virt` guest with `-nodefaults -nic none`,
no sound card, host audio socket, camera, passthrough or shared home.
Keep core dumps and swap off. Use the [verified runtime archives](README.md#private-staging)
and a fresh home snapshot containing only the extracted ARM64 runtime
and tool. Do not supply a Steam profile, title, game ID or OpenVR state.

Build the guest-only PE in private scratch:

```bash
x86_64-w64-mingw32-gcc -Os -Wall -Werror -mwindows \
  -Wl,--no-insert-timestamp -o mono.exe "$src/mono.c" -lole32 -luuid
```

Use the standalone Phoenix kernel, read-only Frame Btrfs root, RAM
upper and guest software GL libraries. Stage `mono.exe`, `mono.py`,
executable `check.sh` as `check`, the `frico-proton-guest` guard and
the [offline interface check](PERSISTENCE.md#installed-phoenix-variant)
as `no-network` in `/run`. Use the normal `steamos` groups, fresh
`/run/user/1000` and clean environment from the windowless check.
Run `dbus-run-session -- python3 -IBu /run/mono.py` from `/home/steamos`.
Apply an outer deadline to the whole guest.

The controller checks guest isolation and the initial source inventory,
then connects a memory-only marker generator to a virtual mono adapter.
It leaves default selection to Frame. The PE reports the default WASAPI
multimedia capture endpoint label category and mix format, then requests
shared 48 kHz mono PCM. Before allowing `Start`, the controller verifies
that the only Pulse recording stream targets the synthetic source.
Windows may use a generic label for the default. Keep the same stream
open for all four phases:

1. Match the first digital marker.
2. Change the generator and match a different marker.
3. Mute the source through Pulse while continuing to supply the second
   marker. Discard the first second of queued input and require at least
   96,000 consecutive silent frames without discontinuities. Report
   aggregate nonzero frames, peak magnitude and marker matches.
4. Restore the original unmuted state and match a third marker.

Only phase acknowledgements and aggregate results cross the test
boundary. No sample files are written. Even if mute fails, finish the
restoration and passive drain checks. On mute failure, after Wine drains,
repeat the live/muted/live check with native PipeWire and Pulse readers
on the same virtual source. Compare complete marker periods and peak
levels to locate any leakage. These diagnostics cannot turn failure into
success. Require `DEFAULT-STABLE`, `MUTE PASS`, every phase, zero
client and wrapper exits, `MONO-DRAINED`, `RUNTIME-EXIT=0` and
`MONO-PASS`. Retire the snapshot and staging. This checks software
capture and mute, without qualifying physical input or Steam voice chat.

## Interpreting a mute failure

Run `python3 -IBu /run/mono.py native` in a fresh guest under the same
session conditions to isolate the virtual source without Wine. Inspect
the links and `port.monitor` flags. The null adapter takes the generator
on `input_MONO` and exposes `capture_MONO` as a monitor. Its node mute
and monitor mute are separate. A marker on that monitor under source
mute fails the strict check. Do not change the monitor or defaults to
obtain silence, or infer physical microphone behavior from this graph.

For a separate native ALSA comparison, use a matching guest kernel and
`snd-aloop` module. Omit all other sound devices. Before opening any
stream, verify the offline VM, sole Loopback card, `snd_aloop` driver,
and both ends of the guest cable. Keep normal udev permissions. Allow
WirePlumber to choose the capture device; verify its non-monitor ports
and connect the producer only to the opposite Loopback playback PCM.
Match the capture `hw_params`, including access mode, on the producer.

Compare native PipeWire and Pulse mono readers with continuous drain
and a bounded Pulse reader latency. Exercise the installed microphone
helper's `update` function with one ownership set. Establish two live
markers first. Introduce a unique marker only after confirming source
mute, then a different marker after release. Check every window for
all markers, peak and exact zeros after draining queued frames. Keep
this separate from the Windows probe, which rejects ALSA devices.
