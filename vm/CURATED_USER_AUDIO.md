# Curated user-session audio proof

This opt-in diagnostic (`foss-compose-user-audio-v1`) extends `boot-user-services`
on the curated ARM64 Btrfs boot at fixed **768 MiB** guest RAM with no Gamescope,
Vulkan, or OpenXR dependency. It proves genuine systemd socket activation of stock
PipeWire and automatic stereo routing through WirePlumber and `auto_null` inside
the locked `frico-user` (`1000:1000`) PAM-backed `systemd --user` manager.

It retains all core service checks and all user-service checks unchanged as a
standalone 768 MiB audio-only proof. To exercise Gamescope, Monado OpenXR, and
PipeWire/WirePlumber together in one `frico-user` session, run
`frico_vm.curated_boot_user_xr --audio-mode {routed,no-wireplumber}` (see
[Curated integrated OpenXR user session](CURATED_USER_XR.md)).

## What is staged in RAM

Only four ephemeral items are added on top of `boot-user-services`:

- Two RAM wants symlinks under `/run/systemd/user/`:
  - `sockets.target.wants/pipewire.socket -> /usr/lib/systemd/user/pipewire.socket`
  - `pipewire.service.wants/wireplumber.service -> /usr/lib/systemd/user/wireplumber.service`
    (omitted in `--mode no-wireplumber`, which instead masks
    `/run/systemd/user/wireplumber.service -> /dev/null`)
- One fixed read-only RAM-upper PipeWire drop-in at
  `/etc/pipewire/pipewire.conf.d/60-frico-fallback-sink.conf` loading
  `libpipewire-module-fallback-sink` (verified absent from the sealed Btrfs lower
  and target layers).
- One diagnostic user unit (`frico-user-audio.service`) running the pinned witness
  worker and offline-built ARM64 `spa-alsa-probe` clients from a read-only RAM
  bind mount (`/run/frico-audio`).

No additional sealed packages, host audio paths, hardware device nodes, or manual
`pw-link` / direct daemon starts are used.

## Modes and invocation

Run with the curated base/target packages, five user-service archives, and pinned
Phoenix kernel described in [Preparing curated boot inputs](CURATED_INPUTS.md):

```bash
# Positive routed mode (socket activation + WirePlumber auto-routing through auto_null)
PYTHONPATH=vm python3 -m frico_vm.curated_boot_user_audio \
  --packages "$FOSS_PACKAGES" \
  --user-service-packages "$USER_SERVICE_PACKAGES" \
  --kernel-gzip "$PHOENIX_KERNEL" \
  --work-dir "$PRIVATE_WORK_DIR" \
  --mode routed

# Matched negative control (WirePlumber masked; PipeWire + auto_null live, zero links/data)
PYTHONPATH=vm python3 -m frico_vm.curated_boot_user_audio \
  --packages "$FOSS_PACKAGES" \
  --user-service-packages "$USER_SERVICE_PACKAGES" \
  --kernel-gzip "$PHOENIX_KERNEL" \
  --work-dir "$PRIVATE_WORK_DIR" \
  --mode no-wireplumber
```

In addition to the [curated boot prerequisites](README.md#prerequisites), this
mode requires `/usr/bin/zig` and vendored nightly `rust-src` so
`system/audio/_frico_audio_probe.py` can cross-compile the unprivileged ARM64
`spa-alsa-probe` client offline.

## Verification boundaries

- **Pre-activation:** Confirms `pipewire.socket` is active/listening on
  `/run/user/1000/pipewire-0` and `/run/user/1000/pipewire-0-manager` (`1000:1000`),
  `pipewire.service` and `wireplumber.service` are inactive (`MainPID=0`), zero
  PipeWire/WirePlumber processes exist, and no ALSA sound card/PCM/control
  devices, `/dev/dri`, `/dev/kvm`, or `/dev/video*` nodes exist.
- **Socket activation & routing:** The first ordinary consumer connects to
  `/run/user/1000/pipewire-0` to trigger socket activation. In `routed` mode,
  stock WirePlumber automatically links FL/FR playback and FL/FR `port.monitor`
  capture through `auto_null` (`support.null-audio-sink`), enforcing the PICO 4
  minimum quantum floor and transferring 4096 ordered F32LE 48 kHz frames
  whose per-channel counts and SHA-256 digests are independently verified in the
  witness via `system/audio/src/pattern.rs`. Live `pw-dump` graph verification,
  stock binary digests, cgroup paths, UID/GID `1000:1000`, `NoNewPrivileges=1`,
  and zero capabilities are checked before stopping streams.
- **Routed start:** The unprivileged worker waits for the exact four active
  links for the two live client nodes before releasing the pattern once. It
  checks the same route in a fresh snapshot after the consumer verifies the
  samples. Both snapshots and the transfer share the existing deadline.
  These are discrete checks; they do not track every intervening graph change.
  Refusals distinguish no input, incomplete priming, the priming limit, and
  silence after locking onto the pattern.
- **Withheld WirePlumber control:** In `no-wireplumber` mode, `pipewire.service`
  is socket-activated and `auto_null` plus both unprivileged clients are present
  in `pw-dump`, while `wireplumber.service` remains masked with zero WirePlumber
  processes, no default sink, zero links, and zero audio frames transferred.
- **Teardown & immutability:** Stops clients, worker unit, WirePlumber, PipeWire,
  and `pipewire.socket`; confirms empty cgroups, absent PipeWire sockets, zero
  remaining processes, zero failed units on both system and user buses, clean
  poweroff, and byte-identical sealed Btrfs disk and input archives.
