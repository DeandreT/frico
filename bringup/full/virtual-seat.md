# Optional ARM64 graphical seat fixture

Use a disposable, offline QEMU `virt` machine to follow the normal Frame
login through Gamescope and the PICO SteamVR provider. Keep the working
directory private (`umask 077`). Never put this guest's kernel, modules,
software renderer, observer or timeout on a headset. Keep the ramdisk,
console, captures, socket and guest files local. Use an empty home without
accounts or saved sessions. No assertion about HMD scanout follows from
virtual KMS, Xwayland or a running compositor.

## Inputs

- A verified, streamed [Frame root](README.md), its matching `initramfs.gz`,
  the PICO board and [session layer](../../xr/session/README.md), and
  [root status](../root-status/README.md) with the matching login-capable
  client. Use the normal PICO provider and retain the board safety masks.
  Omit automatic inspection, login and reboot fixtures. Use a private
  read-only `root.disk`: the matching gzip stream padded with zeros to a
  512-byte boundary. The guest `/init` verifies the decompressed image.
- Extract an ARM64 Debian kernel and static BusyBox into a private `kernel/`
  using the packages' data archives, without running package scripts.
  Reference pair: `linux-image-6.12.117+deb13-arm64` (`6.12.117-1`) and
  `busybox-static` (`1:1.37.0-6+b9`). Verify against the distribution index.
  Use the uncompressed ARM64 boot image and modules from the same package.
- A locally verified ARM64 Lavapipe ICD, its matching dependencies and a
  compatible software GLX/DRI stack. One combination uses LLVM 21 Lavapipe
  with matching XML and ICU libraries, and Noble's GLX Mesa, glapi,
  swrast DRI, LLVM 17 and dependencies. Resolve sonames within the guest.
  Copy libraries readable by UID 1000, with `zink_dri.so` pointing to the
  matched `swrast_dri.so` in this fixture. Keep the original system tree
  read-only.

## Guest-only early boot

Run in a fresh working directory. `modprobe --show-depends` only lists
module paths. Load the selected modules **inside the VM**. `uinput` is
built into Phoenix; omitting the Debian module can stall SteamOS manager
screen-reader setup and the pre-session cleanup job.

```bash
set -euo pipefail
release=6.12.117+deb13-arm64
depmod -b kernel -m /usr/lib/modules "$release"
mkdir -m 755 -p extra/early
install -m 755 kernel/usr/bin/busybox extra/busybox
cat >extra/guest-start <<'EOF'
#!/busybox sh
set -e
/busybox mount -t proc proc /proc
/busybox mount -t sysfs sysfs /sys
/busybox mount -t devtmpfs devtmpfs /dev
exec >/dev/console 2>&1 </dev/null
EOF
for m in virtio_gpu virtio_input uinput uhid evdev xhci_pci usb_storage sd_mod \
         hid_generic usbhid btrfs ext4 overlay zram lz4 ipv6 loop dm_mod; do
    modprobe -C /dev/null -d kernel/usr -S "$release" --show-depends "$m"
done | awk '$1=="insmod" && !seen[$2]++ {print $2}' >modules
while read -r file; do
    name=$(basename "$file" .xz)
    xz -dc "$file" >"extra/early/$name"
    echo "/busybox insmod /early/$name" >>extra/guest-start
done <modules
cat >>extra/guest-start <<'EOF'
/busybox ip link set lo up
/busybox umount /sys
/busybox umount /proc
/busybox umount -l /dev
exec /init
EOF
chmod 755 extra/guest-start
```

## Guest-only overlay

Stage the graphics files under `extra/private/usr`, including the ICD
manifest at `share/vulkan/icd.d/seat-lvp.json` with an absolute guest
library path. In `extra/private/etc/systemd/user/`, give each of
`gamescope-session`, `steamvr` and `steam` a `SERVICE.service.d/99-seat.conf`
using its actual service name:

```ini
[Service]
Environment=VK_DRIVER_FILES=/usr/share/vulkan/icd.d/seat-lvp.json
Environment=LIBGL_ALWAYS_SOFTWARE=true GALLIUM_DRIVER=zink LP_NUM_THREADS=2
Environment=LIBGL_DRIVERS_PATH=/usr/lib/dri MESA_LOADER_DRIVER_OVERRIDE=zink
```

For Gamescope, add `TimeoutStartSec=120` to its service section to
allow for TCG shader and Xwayland startup. For Steam, use
`TimeoutStartSec=420` to allow the stock health check to unpack its
archive on a fresh home. Do not precreate `.install-complete`. Inspect
the extraction counters and the marker written by the health check.
These allowances only apply to the guest. Keep `Type=notify`, the original
OpenVR backend, SDDM, PAM and `/usr/lib/steamos/gamescope-onready`. Record
any guest Steam client flags separately. The stock service can launch with
`-skipinitialbootstrap`; `-cef-use-vulkan` changes client rendering.

Set `REPO` to the checkout and `BASE` to the matching private initramfs.
Ensure all staged subdirectories under `extra/private` are traversable by
the guest user. The outer work directory stays private.

```bash
units=extra/private/etc/systemd/system
mkdir -p "$units/frico-root-status.service.d" "$units/user@1000.service.d"
cat >"$units/user@1000.service.d/99-guest-log.conf" <<'EOF'
[Service]
Environment=SYSTEMD_LOG_TARGET=journal
EOF
cat >"$units/frico-root-status.service.d/guest.conf" <<'EOF'
[Unit]
ConditionPathExists=
[Service]
ExecStart=
ExecStart=/usr/lib/frico/root-status --guest-tty /dev/ttyAMA1
EOF
install -Dm755 "$REPO/bringup/full/observe-seat.sh" extra/private/usr/libexec/observe-seat
cat >"$units/seat-journal.service" <<'EOF'
[Unit]
After=sddm.service
[Service]
Type=simple
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
ExecStart=/usr/libexec/observe-seat
EOF
find extra/private -type d -exec chmod 755 {} +
chmod 644 "$units/seat-journal.service" "$units/frico-root-status.service.d/guest.conf" \
  "$units/user@1000.service.d/99-guest-log.conf" extra/private/etc/systemd/user/*.service.d/99-seat.conf
gzip -dc "$BASE" >ram
truncate -s %512 ram
(cd extra && find . -mindepth 1 -printf '%P\0' | cpio -0 -o -H newc --owner=0:0) >>ram
timeout 1350 qemu-system-aarch64 -no-user-config -nodefaults -no-reboot \
  -machine virt,gic-version=3 -accel tcg,thread=multi -cpu max -smp 4 -m 8192 \
  -display none -nic none -serial stdio -serial pty -qmp unix:seat.sock,server=on,wait=off \
  -kernel "kernel/boot/vmlinuz-$release" -initrd ram \
  -append 'rdinit=/guest-start rootfstype=tmpfs fstab=no systemd.gpt_auto=no console=ttyAMA0 loglevel=5 systemd.log_target=console systemd.wants=seat-journal.service systemd.show_status=yes systemd.log_color=no panic=-1' \
  -drive if=none,id=stream,file=root.disk,format=raw,readonly=on \
  -device qemu-xhci -device usb-storage,drive=stream,removable=on,serial=FRICO-TEST \
  -device virtio-gpu-pci,xres=1280,yres=800 -device virtio-keyboard-pci \
  -device virtio-tablet-pci </dev/null >console.log 2>&1
```

## Observe

Use the second serial PTY printed by QEMU. At `SEAT_OBSERVE`, use the
matching client to request status and `--login`. Repeat `--login` after
30 seconds before `--services` or `--audio`. Avoid `runuser`: it can create
the very session under test. The [observer](observe-seat.sh) checks the
existing user manager, unit state and executable. It waits up to four
minutes for readiness after the initial sampling delay. `SEAT_READY` starts
a fresh eight-minute window. Samples include job state, process elapsed and
CPU time, configuration and log sizes, and pixel hashes without headers when
the largest X window is viewable and readable. Rootless Xwayland may reject
root-window captures. At each `SEAT_CAPTURE`, use QMP `qmp_capabilities` then
`screendump` to a private PPM. Compare dimensions, RGB ranges, color counts
and frame digests. A changing cursor or root background alone cannot prove
that Steam drew a frame.

At `SEAT_FINISH`, query login again and request normal reboot with the
serial client. Verify `reboot: Restarting system` and QEMU exit. Review
monotonic timestamps across relogins: a new session can replace a timed-out
one. `start-pre` alone says nothing about forward progress. Check the
OpenXR link, `vrstartup`, `vrserver`, service main timestamps and logs
before diagnosing a failure. Remove private fixture outputs after review.

### Synchronize an instrumented guest

For an offline timing comparison, replace `echo SEAT_OBSERVE` and the
fixed `sleep 45` in the private observer with a single call to
`source /usr/libexec/seat-login-gate` at the original echo location.
Install [the gate](seat-login-gate.sh) there in the guest overlay.
The observer waits for the host before inspecting the user manager.
The two login samples can still show startup in progress.

Before packing the instrumented guest only, add the failure handler to
the private overlay. Use the same setup for the pointer observer below.

```bash
units=extra/private/etc/systemd/system
install -Dm644 "$REPO/bringup/full/seat-login-failed.service" "$units/seat-login-failed.service"
mkdir -p "$units/seat-journal.service.d"
printf '[Unit]\nOnFailure=seat-login-failed.service\n' >"$units/seat-journal.service.d/gate.conf"
```

Keep `-nic none` and `-no-reboot`. The runner marks this disposable boot
with `frico.seat_gate=once`. On a failed acknowledgment the gate emits
`LOGIN_GATE_FAILED` and `SEAT_FINISH`, then exits with reserved status 78.
The guest service checks the boot arguments, virtual machine model and
failed unit's exit status before requesting normal reboot. QEMU exits on
reset. Never send another command on a failed serial connection. Record
the original failure even if shutdown completes, and check the console
for detachment and reboot separately.

From `bringup/full`, pass the QEMU argument list above (starting with
`qemu-system-aarch64`, without the shell timeout or redirection) and a
private binary output stream to [seat_serial.py](seat_serial.py):

```python
import runpy
import seat_serial

seat_serial.run(argv, output, runpy.run_path("../root-status/client.py"))
```

Use the client matching the guest. The runner reserves `ttyAMA0` for
the acknowledgment, masks its serial getty in this boot only, and drains
the console while the second PTY handles status, login and reboot.
It bounds QEMU at 1,800 host seconds. A completed serial exchange verifies
transport only. Evaluate the service and visual evidence separately.

### Check the login gate without a graphical session

[seat_handback.py](seat_handback.py) runs two offline ARM64 controls
with the real system manager. Use a fresh private `$WORK` with these
independent inputs:

- `kernel/`: the Debian kernel and static BusyBox from the virtual seat,
  with the `virtio_blk` and `ext4` module closure in the original layout.
- `client.py` and `root-status`: the matching normal ARM64 pair from
  `7cf260f`. The runner checks both digests.
- `runtime/usr/`: the minimal Frame systemd 257.7 runtime. Include
  `lib/systemd/{systemd,systemd-executor,systemd-shutdown}`,
  `bin/{systemctl,bash,grep,test,timeout}`, their loader and transitive
  shared libraries, and just the boot and shutdown units listed in
  `UNITS`. Copy resolved files under their requested names. Omit
  graphical services, additional targets and smoke-test power actions.

From the repository root, use the project Python and existing QEMU and
ext4 tools:

```bash
export PYTHONPATH="$PWD/vm:$PWD/bringup/full"
python3 -B bringup/full/seat_handback.py "$WORK" pack
python3 -B bringup/full/seat_handback.py "$WORK" healthy
python3 -B bringup/full/seat_handback.py "$WORK" timeout
```

Both boots use a fresh tmpfs root and the same read-only synthetic ext4
disk. The healthy control requires status, two login replies, the gate
acknowledgment, final login and serial reboot. Missing graphical units
are expected. The timeout control raises `TimeoutError` at the first
host login call before sending that query. It keeps the gate's normal
wait, requires exit 78 and records the monitored unit and status after
the guard checks. The serial observer must still report the original
error. The timeout control passes only when that failure is preserved
and the guest shuts down independently.

Check the private console and QMP evidence for detachment, a single
ordinary kernel reboot, guest-originated reset and zero process exit.
Reject forced termination or a competing shutdown. Retire the private
workspace after reviewing the aggregate evidence. This checks the
serial exchange and failure handler only; it cannot diagnose a previous
timeout or establish graphical login readiness.

## Isolate pointer motion without Steam

Use a fresh offline QEMU guest with the temporary profile and the
[passive hwsim access point](../radios/fixture/README.md#check-discovery-from-the-graphical-session).
Include only the AP and synthetic persist setup from that procedure.
Use the [headless Gamescope configuration](seat-memory.md) at 1280 × 800
for both nested and output sizes. Keep both Xwayland servers, the normal
SDDM login and Gamescope notification. Do not supply host input or open
a second login. This control measures XTEST on an owned window. It
does not exercise a physical input device, the headset or the Steam UI.

Before boot, mask `steam`, `steamvr`, `steamvr-logs`,
`steamvr-proxmicmute`, `steamvr-v4l2cam` and `steam-notif-daemon` with
`NAME.service` symlinks to `/dev/null` in `extra/private/etc/systemd/user/`.
Omit the Steam and SteamVR service overrides. Keep the guest root-status
override after `trial.conf` in lexical order, for example `zz-guest.conf`.

Stage the [typed capture client and module](seat-capture.md) first.
Build [seat_pointer.c](seat_pointer.c) for ARM64 with the matching
guest headers and libraries. From `bringup/full`, with an ARM64 compiler
and complete sysroot, stage the observers **instead of** `observe-seat`:

```bash
bin="$WORK/extra/private/usr/libexec"
mkdir -p "$bin"
"$CC" --sysroot="$SYSROOT" -std=gnu11 -Wall -Werror seat_pointer.c \
  -o "$bin/seat-pointer" -lXtst -lX11 -lpng -lz
install -m755 seat_pointer.py "$bin/"
install -m755 observe-pointer.sh "$bin/watch-seat"
install -m644 seat-login-gate.sh "$bin/seat-login-gate"
```

Use `ExecStart=/usr/libexec/watch-seat` for `seat-journal.service`.
Use the paired serial client and login gate above. The system observer
checks the active seat, the notified user unit's main PID, executable,
invocation ID and restart count. UID 1000 checks the unit against a
fresh root-owned marker around the measurements. Reject observations
without a matching `IDENTITY verified` at handback. Keep procfs policy
unchanged. The executable link can be inaccessible to the user, and
the main thread can be named `gamescope-wl`.

For each display, check the geometry and overlapping windows before
interpreting the result. `control stopped 9` means the initial placement
check failed and no motion was requested. On an eligible window, compare
the root child, local and root coordinates, focus and mask before the
request, after synchronization and after five guest seconds. The control
requests one motion to `(636,738)` and never sends a button event or sets
focus.

The left patch identifies `:0` (red) or `:1` (yellow). The right patch
starts blue and turns green only on receipt of matching motion. Require
the expected colors across all 2,304 pixels of each sampled patch on
both the window and full composition before and after motion. Check the
event and pointer readings independently. A zero control exit indicates
that sampling finished; it does not establish motion delivery. A missing
composition leaves presentation unresolved. Preserve aggregate values
only. Compare the last passive radio sample with the teardown marker
and require normal guest shutdown.

### Compare relative motion

For a separate motion-only comparison, set the observer service to
`ExecStart=/usr/libexec/watch-seat --relative` before packing. This mode
opens only `:1`. Keep the packaged sensitivity. Require an unobstructed
window, the same verified compositor, and solid yellow and blue patches
on the window and full composition. Immediately before motion, require
natural focus on the owned window, the matching root child, no nested
child, zero masks and `(640,400)` in both coordinate systems. A missing
frame or failed precondition stops the comparison without input.

The single relative request is `(-4,+338)`. Record the actual event and
both pointer queries, including their masks, even if the final position
differs. Require `(636,738)` at delivery and after settling, the same
focus and child, zero masks, and the yellow and green patches on both
surfaces. Do not retry or adjust sensitivity. Existing journal messages
can show initialization or errors; an untyped libei message cannot
identify the motion class.

The [native preflight test](test_seat_pointer.c) substitutes focus and
pointer queries. Build it with `-ffunction-sections -Wl,--gc-sections`
to discard the unused guest entry point. The Python tests check that a
missing or mismatched baseline withholds the motion command.

## Observe automatic Steam recovery

Use the [replay layer](../steam-repair/README.md) and matching STARTUP
responder and client. Check the effective guest serial command: it must
select `--guest-tty /dev/ttyAMA1` without a later trial override. Expose
no ESP, EFI variables, alternate slot or physical storage. Keep packaged
OpenVR, health hooks, restart policies and stop deadlines. Omit the
client and retry overrides in the exit controls below.

Provision a blank 6 GiB ext4 home using the checkpoint mount below. In a
separate non-graphical boot, run first-init, `--track-started` and `prepare`
as UID 1000 under the user manager. Verify the [synthetic probes and archive
inventory](../steam-repair/tests/README.md), completion marker and absence
of pending after normal shutdown. Use an independent writable clone for
one cold boot so the final state survives QEMU exit. Under TCG allow 540 s
for Steam startup and 120 s for Gamescope. Record the actual unit settings.

After both login observations, sample STARTUP every five seconds. Match
its bounded windows against current-boot unit, invocation, PID and monotonic
journal records. Steam preparation can renew a SteamVR request. Trace the
health process tree, extractor and selector execs and exits separately.
Join the registered PID and start ticks to the native executable. Record
the marker pair across service phases. A fallback command exit alone
cannot establish a slot change or reboot.

Report the last control PID, job age and reason sampling stopped before
requesting normal reboot. A fixed cutoff can interrupt an active repair.
After QEMU exits, check the detached clone with `e2fsck -fn` and compare
all archive entries and probes. Check the OpenVR paths JSON separately
from Steam's writable `registry.vdf`. A generic VDF root key cannot prove
probe preservation. Final contents do not establish integrity at exec.

## Isolate a native Steam exit

Keep the shipped client, offline loopback and normal login. Run the
following comparisons serially. To reuse provisioning, add `virtio_blk`
to the early module list and attach a new private disk:

```bash
test ! -e home.img && mkfs.ext4 -q -m 0 -L SEAT475 home.img 4G
```

Add `-drive if=none,id=home,file=home.img,format=raw` and
`-device virtio-blk-pci,drive=home` to QEMU. On a base with the compressed
home service, replace only its guest `ExecStart` using
`extra/private/etc/systemd/system/frico-compressed-home.service.d/99-checkpoint.conf`:

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/bash -ec 'test "$(findmnt -n -M /home -o FSTYPE)" = tmpfs && test "$(blkid -s LABEL -o value /dev/vda)" = SEAT475 && mount -t ext4 -o nodev,nosuid /dev/vda /home'
```

For the ext4 checkpoint, include [seat_home.py](seat_home.py) in the
guest overlay as `/usr/libexec/seat_home.py`. Once SteamOS has created
the UID 1000 home, run `python3 -IB /usr/libexec/seat_home.py` as root
before seed provisioning and in the observer on each cold boot. Capture
its check line on the console and stop on failure before writing to the
home. It checks the visible mount ID, whole `/dev/vda` device, ext4 root
and magic, and the account directory on that same mount. The earlier
tmpfs check applies only before mounting the checkpoint.

Allow up to 480 seconds for Steam's start job under TCG. After the health
check writes its marker,
reboot normally, wait for QEMU to exit and verify the filesystem is clean
with `dumpe2fs -h home.img`. For every subsequent boot append `,snapshot=on`
to the **home** drive and keep temporary files inside the private directory.
Do not use a signed-in home or an updater disk.

For the control, keep Zink. Put client arguments in a separate guest
`extra/private/etc/systemd/user/steam.service.d/zz-seat-client.conf`:

```ini
[Service]
Environment="STEAM_EXTRA_ARGS=-skipinitialbootstrap -cef-use-vulkan"
```

Systemd sorts drop-ins with different names lexically across directories.
The packaged `disable_bootstrapper.conf` sorts **after** `99-seat.conf`
and replaces `STEAM_EXTRA_ARGS` with `-skipinitialbootstrap`. Keep that
flag in each comparison. Verify the running client as described in the
[memory check](seat-memory.md) before attributing a result to CEF.
The launcher redirects errors to
`~/.local/share/Steam/logs/steam_output.log`. A retry can replace this
file. Append this diagnostic to the same `[Service]` section to report
only known errors before restart:

```ini
ExecStopPost=-/usr/bin/grep -Fo -e "XOpenDisplay failed" -e "unable to open display" -e "glXChooseVisual failed" %h/.local/share/Steam/logs/steam_output.log
```

Correlate the user journal with the Gamescope and Xwayland PIDs, Steam's
main start timestamp and its exit status. A failed `vrstartup` pre-start
skips `ExecStop=…vrstartup -shutdown`. The `ExecStopPost` sequence starts
with health tracking. If that command times out, systemd can skip the next
command, `/usr/bin/displays_turn_off_drm_master`.

In the [standard Phoenix assembly](ASSEMBLY.md), the PICO board overlay
supplies an executable no-op at that path. It exits successfully without
touching DRM. The [mount order](src/main.rs) puts it ahead of Frame's
`modetest` script. If the layers differ, check which file the path resolves
to. Check the command's own start and exit records for the same SteamVR
invocation. Assess DRM master ownership, visible display changes and
Gamescope teardown separately.

On this image, `gamescope-session.service` declares `PartOf=steamvr.service`.
When systemd retries SteamVR, it stops Gamescope and its X servers. Steam
can lose an existing connection or try to open the display between servers.
To test this, add **only** `Restart=no` to the guest SteamVR `[Service]`
section. Leave its initial attempt, cleanup, dependencies and failure
visible. Check for the same live Steam PID across several former retry
intervals, a live `steamwebhelper`, and `Before Login total time` in
`webhelper_js.txt` under the Steam logs directory. `NoLAN` in
`connection_log.txt` is expected offline.
Check current-run entries only; the disk can contain earlier logs.

To test rendering separately, keep that single SteamVR attempt and change
only the guest **Steam** service, replacing `zz-seat-client.conf`:

```ini
[Service]
UnsetEnvironment=GALLIUM_DRIVER MESA_LOADER_DRIVER_OVERRIDE
Environment="STEAM_EXTRA_ARGS=-skipinitialbootstrap -cef-disable-gpu -cef-disable-gpu-compositing"
```

Compare the mapped Steam window on both X servers with account-free setup
controls at matching geometry. Check the redirected pixmap with
`XCompositeNameWindowPixmap` and `XGetImage` if the ordinary window read
is black. Keep only aggregate measurements. A live helper, pre-login
JavaScript or a nonuniform frame alone cannot identify setup controls.
Even a matching window says nothing about headset presentation.
Keep automatic VR recovery and hardware rendering intact on physical images.

If the service exits with `status=7/BUS`, record it separately from an
exit with status 1. Check `/dev/shm`, `/tmp`, home free space, guest memory
and swap before attributing a signal to resource exhaustion. A later
out-of-memory report during `swapoff` only establishes a shutdown failure.
Require the normal reboot marker even if QEMU returns zero.
For a [headless setup and memory check](seat-memory.md), measure both
the filesystem backing the fault and the guest's available pages.
