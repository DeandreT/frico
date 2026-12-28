# Standalone translated X11 comparison

Use only a fresh offline installed guest. This diagnostic combines the
[Frame launch binaries](../steam-play/STEAMRT4.md#inspect-the-supplied-linux-launch-files-offline)
with a standalone x86 runtime and local FEX. It never needs a Steam
library, app ID or account.

## Prepare the seat

Use the [16 GiB installed layout](STORAGE.md#ordinary-startup-and-shutdown-regression)
and default static `phoenix-root`. Keep the root measurement and ordinary
home bind. Use the [virtual seat kernel and software graphics](virtual-seat.md)
in the guest only, adding `nvme` and its dependencies to early boot. Keep
the two Xwaylands and `PerAppId`. Set headless nested and output dimensions
to 1280×800. Use the [client masks](virtual-seat.md#isolate-pointer-motion-without-steam)
without the radio or motion fixture. Supply no NIC or host input.

Use the virtual seat's separate decompression, alignment and append
commands. Close the base writer before passing the file to `cpio`.
A buffered writer can leave part of `board.ext4` pending and append
that data after the guest archive. Before boot, check the complete
uncompressed base prefix, zero padding and first guest header against
the **finished** image. In the private working directory:

```bash
python3 -IB - "$BASE" ram <<'PY'
import gzip, sys
with gzip.open(sys.argv[1], "rb") as base, open(sys.argv[2], "rb") as ram:
    while chunk := base.read(262144):
        if ram.read(len(chunk)) != chunk:
            raise SystemExit("base archive changed")
    padding = -ram.tell() % 512
    if ram.read(padding) != bytes(padding) or ram.read(6) != b"070701":
        raise SystemExit("guest archive boundary mismatch")
PY
```

Also list the guest archive separately and verify the executable
`guest-start`, BusyBox and observer entries. Use `panic=-1` with
`-no-reboot` so a boot panic terminates the run promptly. Preserve an
independent host timeout and classify a panic as failure even if QEMU
returns zero.

Build `seat_xlib.c` as a Linux x86-64 executable linked with `-lX11`.
Check its imports against the pinned x86 platform's libraries and
`usr-mtree.txt.gz` links. Keep the genuine `linuxarm64/steam-launch-wrapper`
and `steamrtarm64/reaper` from the verified bootstrap unchanged. Keep
the platform outside `steamapps`. Stage only trusted files on a separate
read-only guest disk. Check the whole device, trimmed serial, UUID and
block read-only flag before mounting ext4 `ro,noload,nodev,nosuid`.
Extract as `steamos` into a new private directory on the executable
installed home. Recheck the pins and run the ARM64 `pv-verify` there.
Allow space for the runtime's writable `var`.

## Observe one invocation

Check active local `steamos` on seat0, the existing user manager, the
notified Gamescope executable, PID, start time, invocation and restart
count before and after. Require both Steam units masked and inactive
and no client processes. Check both X screens and live compositor sizes.
Use `DISPLAY=:1` and the manager's `GAMESCOPE_WAYLAND_DISPLAY`.

Follow the [local FEX procedure](../steam-play/STEAMRT4.md#run-an-x86-64-probe-with-local-fex)
for the descriptor, FEXServer, provider and runtime environment. With
absolute paths, launch as UID 1000 from the x86 runtime directory:

```sh
"$wrapper" -- "$reaper" SteamLaunch -- \
  "$runtime/_v2-entry-point" --verb=waitforexitandrun -- \
  /usr/bin/bash -ec "$inner" probe "$challenge" "$outer_namespace"
```

Inside, check the x86 platform, build, UID and changed mount namespace
as in the shell probe. Run the client in the fresh private directory
with a 32-character lowercase hex challenge. Record its PID and wait
for its actual status. Require the same live process, mount namespace,
FEX, client and Xlib mappings around both phases. Compare the mapped
client and interpreter to the staged files through the process root.
Use a private guest tracefs instance with a global clock and
`sched_process_{fork,exec,exit}`. Reject lost events. Pass the trace,
initial launcher PID, live client PID and ordered absolute launcher,
reaper and entry point paths to `seat_xlib.lineage`. Discard trace data.

The client writes `phase0` and `phase1` after `XSync`. Validate each
with `record`, retaining the same window. Call `compare` as the seat
user while the phase is held. Require both external drawable reads
(window and named pixmap) around a matching complete mode-3 PNG.
The two 48×48 interiors start at (296,376) and (936,376). The first
two six-digit groups of the challenge give the initial RGB values.
Only the right patch changes, by complementing all 24 bits.
Record stale and missing deliveries. The observer allows two attempts
within 105 seconds; each client hold expires after 120 seconds.

Only after a match, atomically publish `ack0` or `ack1` containing the
exact challenge without a newline. Require `done`, successful inner
wait, disappearance of the window and process, outer return and passive
descendant drainage. Bound the whole invocation independently. Finish
with ordinary reboot, final loop release and the detached filesystem
checks. Keep all raw data private. A successful outer return alone
establishes neither presentation nor Steam-managed execution.
