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
