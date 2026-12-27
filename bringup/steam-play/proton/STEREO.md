# Default Windows stereo output in an offline Frame guest

Use a fresh [installed Phoenix guest](PERSISTENCE.md#installed-phoenix-variant)
with the [pinned ARM64 runtime and tool](README.md#private-staging) and
[software graphics stack](OPENTTD.md). Keep the ordinary `steamos` groups,
private runtime directory, empty profile, separate desktop, external
deadline and offline checks. Use `-nodefaults -nic none`, no sound card,
audio backend, passthrough or host audio sockets. Omit all game, Steam
client, OpenVR and preference inputs. Never run the probe on the host.

Build the non-game x64 diagnostic in private scratch:

```bash
x86_64-w64-mingw32-gcc -Os -Wall -Werror -mwindows \
  -Wl,--no-insert-timestamp -o stereo.exe "$src/stereo.c" -lole32 -luuid
```

Stage `stereo.exe`, `stereo.py`, executable `check.sh` as `check`, the
empty `frico-proton-guest` guard and the linked `no-network` script in
guest `/run`. As `steamos` in `/home/steamos` with the extracted tool,
runtime and `sw` directory, run `dbus-run-session -- python3 -IBu /run/stereo.py`.
The observer starts Frame's PipeWire, WirePlumber and Pulse server in
that session. Leave the default device, volume and pressure-vessel
socket handling alone. Only `auto_null` and its monitor may be present.

After prefix bootstrap and passive drain, `waitforexitandrun` launches
the PE. It opens the default multimedia render endpoint in WASAPI shared
mode and submits six seconds of 48 kHz stereo PCM. Each channel repeats
a different 64-bit pattern, least significant bit first, eight frames per
bit. Windows must report an empty queue before stopping.

Outside the container, `parec` reads only `auto_null.monitor` in the VM.
The observer checks both signs in each frame above a minimum magnitude
of 256. Require at least four intact 512-frame periods and reject any
match with the two channels exchanged. Silence, a mono mix and swapped
stereo cannot pass. No sample files are created.

Require `WASAPI-DONE 288000`, zero client, helper and wrapper exits,
`STEREO-DRAINED`, `RUNTIME-EXIT=0`, `MONITOR` and `STEREO-PASS`. Inspect
service diagnostics separately for bootstrap and application startup.
Request ordinary guest reboot and check the detached state as linked
above. Retire staging after review. This measures digital routing only;
it cannot establish timing quality, headset output or Steam-managed play.
