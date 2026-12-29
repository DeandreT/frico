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

Build the two archives independently. Close both writers before joining
them so buffered data cannot land after the guest archive. In an empty
private working directory with `extra` staged and `BASE` set to the
packaged `initramfs.gz`:

```bash
set -euo pipefail
umask 077
gzip -dc "$BASE" >base.cpio
truncate -s %512 base.cpio
(cd extra && find . -mindepth 1 -printf '%P\0' | LC_ALL=C sort -z |
  cpio -0 -o -H newc --owner=0:0) >guest.cpio
cat base.cpio guest.cpio >ram
python3 -IB "$REPO/bringup/full/seat_archive.py" "$BASE" guest.cpio ram >inventory
```

The guard compares both full inputs and zero alignment against the final
uncompressed image and lists both newc inventories. Check names and modes
against the staged files, including all modules in dependency order,
the observer and its service. Verify static ARM64 init and BusyBox and
the `/busybox sh` interpreter used by `guest-start`. Use `panic=-1` with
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

Install `seat_xlib_guest.py`, `seat_foreground.py` and `seat_xlib.py`
together in the guest-only `/usr/libexec`. Follow the
[typed capture build and staging instructions](https://github.com/DeandreT/frico/blob/44987bc32d6a3ad7c9fe2ce61196cb685ca3a556/bringup/full/seat-capture.md#build-and-stage)
from the same revision as `seat_capture.c` and `seat_capture.py`. Stage
the ARM64 `seat-capture` executable and `seat_capture.py` alongside the
observer. Keep the seat user's runtime directory and compositor socket.
Run the first observer as root from a
bounded system service with `frico813=1` on the dummy virt machine.
Use payload serial `XLIB813`, `/etc/x813-uuid` for its filesystem UUID
and `/etc/x813-pins` for SHA-256 checks relative to the extracted
directory. Supply `input.tar` at the payload root. Record the observer
status before requesting ordinary reboot, including on failure.

Bracket each unfiltered `loginctl show-session` with seat0 ActiveSession
reads. Require one matching value per required field, in any order.
Use separate `-p` options when selecting individual loginctl properties;
a comma-separated list can select a single nonexistent property.
Report field verdicts only. Reject changes of session or compositor
generation across staging, capture and handback.

### Isolate runtime startup

For the [exit-37 shell probe](../steam-play/STEAMRT4.md#run-an-x86-64-probe-with-local-fex)
use a separate fresh guest. Add `exit37=1` to the guest command line and
install and run `seat_exit37.py` alongside the same observer modules in
place of the graphical observer entry point. Replace the client in the
payload checklist with the platform's `files/bin/bash` hash. Keep the
stock wrapper setting, launcher paths, provider, FEX server and seat
checks. Disable core dumps in this disposable guest.

The observer gates the wrapper until a private tracefs instance follows
its PID and future descendants. The global clock orders events across
CPUs. ARM64 raw exit arguments are hexadecimal; `25` means decimal 37.
The Unix socket supplies sender credentials for stdout and stderr.
Correlate each writer with the exec history and signal records. A relay
can report a different process's failure. A shell pass requires both
challenge markers from the same translated descendant, platform and
namespace checks, a matching exit request and process exit without a
fatal signal or trace loss. Keep server and shutdown results separate.
The shell probe does not exercise Xlib presentation.

### Check the direct route

Use `seat_direct.py` alongside the shell observer on a fresh installed
seat with `direct935=1` and `systemd.mask=systemd-binfmt.service`. Use
the same guest-only prerequisites and bounded reboot service. The
payload contains the [official x86 archive and emulator descriptor](../steam-play/STEAMRT4.md#run-an-x86-64-probe-with-local-fex)
only. Pin the archive, descriptor and absolute stock graphics provider
manifest in `/etc/x813-pins`. Put the hash and relative path of the
archive's platform `files/bin/bash` in `/etc/direct-shell`. Extract the
verified archive as UID 1000 on the private installed home.

Start one foreground FEXServer from the runtime directory with the
provider root and `--persistent 420`. Require the outer provider Bash
marker, exit zero and a still-live server before invoking the v2 entry
point directly. Do not set `FEX_ROOTFS` on that invocation. The emulator
descriptor selects the outer root and clears it inside the container.
No Steam launch wrapper or reaper participates. Require direct wait
status 37 separately from the translated process and marker checks.
The original foreground server must still be alive when the entry
probe returns. Even a clean exit by that point fails the comparison.
Report handled signals separately from default fatal dispositions.

Wait passively for the server even on probe failure, then check the
seat again. The reference shell uses an explicit cleanup trap, so its
completion alone does not establish passive server shutdown. Keep
kernel, home layout, extraction, provider warmup and launcher differences
in mind when comparing outcomes.

### Check the graphical client

Check active local `steamos` on seat0, the existing user manager, the
notified Gamescope executable, PID, start time, invocation and restart
count before and after. Require both Steam units masked and inactive
and no client processes. Check both X screens and live compositor sizes.
Use `DISPLAY=:1` and the manager's `GAMESCOPE_WAYLAND_DISPLAY`.

Follow the [local FEX procedure](../steam-play/STEAMRT4.md#run-an-x86-64-probe-with-local-fex)
for the descriptor, FEXServer, provider and runtime environment. With
absolute paths, launch as UID 1000 from the x86 runtime directory:

```sh
export STEAM_LAUNCH_WRAPPER_AUDIO_NAMESPACE=0
"$wrapper" -- "$reaper" SteamLaunch -- \
  "$runtime/_v2-entry-point" --verb=waitforexitandrun -- \
  /usr/bin/bash -ec "$inner" probe "$challenge" "$outer_namespace"
```

Verify the export against the ordinary unmasked Frame `steam.service`.
The standalone wrapper pair does not include the default sibling
`pw-audio-namespace`. Keep the original executables unchanged. On early
return record the ordered successful exec prefix, available exec errors
and exit requests for descendants, and the outer process return code
(negative for a signal). A prefix alone cannot prove live client identity.
Record the inner shell and client statuses independently.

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
Use one outstanding typed full-composition request (mode 3, flags 0)
with anonymous memory and matching completion. The stock screenshot CLI
ignores the trailing mode. Require PNG framing, decode and 1280×800 size.
Allow 38 seconds per request and 105 seconds overall per phase. Retry
once only for a complete decoded frame with stale pixels. A timeout,
missing completion or invalid image fails the phase without another
request or acknowledgment. Each client hold expires after 120 seconds.

Only after a match, atomically publish `ack0` or `ack1` containing the
exact challenge without a newline. Require `done`, successful inner
wait, disappearance of the window and process, outer return and passive
descendant drainage. Bound the whole invocation independently. Finish
with ordinary reboot, final loop release and the detached filesystem
checks. Keep all raw data private. A successful outer return alone
establishes neither presentation nor Steam-managed execution.
