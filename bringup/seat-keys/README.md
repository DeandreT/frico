# Phoenix split keys on the Frame input seat

Guest-only prerequisite check for [#1029](https://github.com/DeandreT/frico/issues/1029).
Does stock libinput discover both one-key devices and report ordinary pairs
through a real logind-controlled session? [#999](https://github.com/DeandreT/frico/issues/999#issuecomment-8153932625)
measured independent evdev readers. This fixture has no VR driver, compositor,
input bridge, Steam client, audio or volume observation. Its grab simulates
the ownership boundary only.

## Generated controls and public build

Run from this directory with `WORK` pointing to an empty disposable directory.
Host controls use generated structures, clocks, service records, DTs and
QMP transcripts. They never start a service or a VM.

```bash
cc -std=gnu11 -Wall -Wextra -Werror test.c -o "$WORK/check"
"$WORK/check"
bash test-boot.sh
TMPDIR="$WORK" PYTHONPATH=../init python -B test_virt.py
```

Build `guest.c` for ARM64 with a complete public target sysroot. Do not
execute the result on the host. The [Frame 0.3 channel](https://holo-packages.steamos.cloud/archlinux-deckard-hotfixes/release/0.3.x/)
publishes `libinput-1.26.1-1.1-aarch64.pkg.tar.zst` (SHA-256
`d483e29ccf56923824c8bc0d88f0f33e9308a9b8045281b3a371b459ddb1ea66`)
and [systemd-libs 257.7-2.2](../../steamframe/manifests/steamframe_systemd_257_foss.json).
Use the [seatd 0.9.1-1 SDK](../../system/gamescope/manifests/pico4_gamescope_delta.json)
for libseat and the public mash-20251118.3 ARM64 libc and Linux headers.
Retain the installed Frame libraries, udev rules and quirks in the guest.
Require their versions, dynamic loader, dependency closure and the logind
backend to be verified before use. An SDK link cannot establish those facts.

```bash
"$CC" --sysroot="$SYSROOT" -std=gnu11 -O2 -Wall -Wextra -Werror guest.c \
  -linput -lseat -ludev -lsystemd -o "$WORK/seat-keys"
```

## Single offline ARM64 boot

Use an isolated ARM64 `virt` TCG boot with a read-only Frame root and fresh
RAM overlay. Use `-nodefaults -no-user-config -no-reboot -nic none -display none`,
serial output only, no emulated input peripherals, forwarding or shared
sockets. Require VT/tty1, evdev and uinput. Account for QEMU's own
[GPIO power key](https://github.com/qemu/qemu/blob/v10.2.0/hw/arm/virt.c#L1070-L1088):
pass only that machine's generated DT bytes to `virt.isolated_tree` and
use the returned DT. It checks `linux,dummy-virt`, disables `/gpio-keys`
if present and reads back the status on a disposable copy. Leave board DTs
unchanged. Require loopback alone and zero event nodes before creation.

For Phoenix `7.2-15`, attach a verified private copy of the Frame Btrfs
image as a read-only raw NVMe namespace. Confirm the system tree is at the
top level (ID 5) and record its filesystem ID privately. In the guest,
set and verify the block read-only flag before mounting:

```sh
blockdev --setro /dev/nvme0n1
test "$(blockdev --getro /dev/nvme0n1)" = 1 || exit 1
mount -t btrfs -o ro,nodev,rescue=nologreplay,subvolid=5 /dev/nvme0n1 /lower
```

This kernel rejects standalone `nologreplay`. Before overlay setup, check
`/proc/self/mountinfo` for `/lower` rooted at `/`, the expected Btrfs
source, read-only mount and superblock, disabled log replay and tree 5.
Use [the project identity checks](../../vm/compose-init/src/mounts.rs):
require one device and the expected filesystem ID from `BTRFS_IOC_FS_INFO`,
and tree 5 from `BTRFS_IOC_INO_LOOKUP` with object ID 256. Verify
`/lower/usr/lib/systemd/systemd` is present. Stop on any mismatch.

Copy the fixture layer to tmpfs before `switch_root`. Use the fixture
above `/lower` with fresh RAM upper and work directories, `index=off` and
`metacopy=off`. Follow the [Frame handoff](../full/src/main.rs): keep
backing mounts outside the new root, use an empty tmpfs home, and move
`/dev`, `/sys`, `/proc` and `/run` into the merged root before starting PID 1.

Use the [local PAM tty1 pattern](../radios/uhid/uhid-user.service) with
the stock Frame system manager, system bus, udevd and logind. In the RAM
overlay only, install the guest binary as `/usr/libexec/seat-keys` (0755),
`boot.sh` as `/usr/libexec/seat-keys-boot`, the three services under
`/etc/systemd/system`, `user-manager.conf` under
`/etc/systemd/system/user@1000.service.d/` and `seat-keys-idle.target` under
`/etc/systemd/user/` (0644). Install the `/dev/null` links from `virt.masks`
using the union of all installed `basic.target.wants` basenames, including
vendor dump-info and migration jobs. Check for other activation paths,
including user overrides, sockets and generators, before accepting the graph.
Only the isolated virt initramfs creates `/run/seat-keys-virt` in the
shared guest `/run` before switch-root. Preload uinput and evdev if modular.
Append `virt.SEAT_CMDLINE` to this disposable guest's kernel arguments
before any `--`. Keep `-nic none`. Phoenix builds the traffic equalizer
into the kernel; [its default creates one virtual master even without a NIC](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/net/sched/sch_teql.c#L517-L549).
`sch_teql.max_equalizers=0` prevents that registration for this boot.
Keep both workers in the guest's network namespace. Neither a private
service namespace nor an exception for a down interface establishes
guest-wide loopback isolation.

Use normal early boot and no graphical, getty, network, audio or other
input clients. [Systemd 257](https://github.com/systemd/systemd/blob/v257.7/src/login/logind-session.h#L41-L65)
permits device access for a regular `user` session and starts its user manager.
Keep that manager idle with a guest-only empty user target selected through
`user@1000.service`. Verify the effective guest dependency graph and masks
offline. Require a real active local UID 1000 seat0 session on tty1;
do not add groups, ACLs, seat rules, classification overrides or fallback
backends. The only IPC outside the two helpers is guest-local system services.

The initial service starts the worker transaction synchronously with no
worker dependency of its own. Both workers retain their exit records.
Require successful conditions, a real start and clean exit for each.
PID 1 bounds startup at 70 s and `ExecStopPost` at 15 s. Cleanup cancels
both jobs, stops the UID slice including the PAM scope, removes any stale
socket, settles udev and checks unit, session and event retirement. Both
unit outcomes request `poweroff-force` after cleanup on this disposable
overlay. A failed or missing cleanup record always invalidates the observation.

Use `virt.collect` with a private inherited QMP socket, piped serial stdout
and a monotonic timestamp from immediately before launch. Within 120 s
require QMP greeting, capabilities acknowledgement, exactly one guest
`SHUTDOWN` with reason `guest-shutdown`, no reset or panic, EOF and zero exit.
On expiry kill only this VM and allow five seconds to reap it. Require
`KEYS workers=ok` then `KEYS retire=0 service=success` as well as the
separate worker evidence below. A clean shutdown alone cannot score input.
No restart or second attempt. A timeout, skipped unit, unexpected device,
lost session, missing handback, or incomplete observation invalidates the run.

## Evidence

- Both workers must print `KEYS guest=ok` before their local socket setup.
  A refusal prints `stage=guest reason=` with a fixed label for the virt
  check, command-line access, missing opt-in, interface enumeration,
  empty inventory, extra entries or a sole non-loopback entry. Do not log
  raw arguments, interface names or network state. A refusal precedes
  input discovery and cannot establish any delivery result.
- Root owns the two uinput writers. It publishes only kernel sysnames to
  the local reader and accepts only successive step numbers. The fixed
  sequence never derives input from an observed event. `pm8941_resin` is
  bus zero, Up 115; `gpio-keys` is BUS_HOST, Down 114 with [vendor/product
  1:1 and version 0x0100](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/input/keyboard/gpio_keys.c#L886-L895).
  Neither synthetic device reproduces board ancestry or electrical timing.
- Require distinct initialized virtual event nodes, parent seat tags,
  default/explicit seat0, no ignore flag, `ID_INPUT=1`, `ID_INPUT_KEY=1`
  and absent `ID_INPUT_KEYBOARD`. [Both key tags qualify](https://gitlab.freedesktop.org/libinput/libinput/-/blob/1.26.1/src/evdev.c#L76-78).
  Check `root:input` 0660, actual membership and direct raw opens separately.
  The libinput **udev** context assigns seat0. Its restricted opens go
  exclusively through libseat `logind` for the bound paths and device numbers.
  Require two keyboard additions with the corresponding single keys.
- Require 300 ms quiet before input and after each expected set of observations.
  Receipt must precede two seconds on the guest monotonic clock. Reject
  the entire step at or beyond 2.3 seconds, including quiet time. Step 10 is
  the initial quiet control. Steps 0–3 and 6–9 each cover Up press/release
  then Down press/release. Require `seen=3` (raw 1 plus libinput 2) per edge.
  Require the correct device, code, direction, synchronization and seat key count.
- Before baseline, pre-open the separate Up reader and independently check
  its ordinary Up pair. Root watches both inodes for opens and the directory
  for changes through final quiet. Reject any notification, including overflow.
  At both ends require exactly two reader descriptors per device (plus the
  extra Up descriptor initially), one logind descriptor and one PID 1
  [fd-store copy](https://github.com/systemd/systemd/blob/v257.7/src/login/logind-session-device.c#L502-L523).
  Reject any other holder by device number. Setup probes must have closed.
  Recheck local seat and foreground VT before each edge and at handback.
- Step 4 holds Up with the separate exclusive reader (`seen=4`). Release the
  grab while the key is down. Step 5 must yield raw Up release alone (`seen=1`).
  [The fallback dispatcher skips orphan releases](https://gitlab.freedesktop.org/libinput/libinput/-/blob/1.26.1/src/evdev-fallback.c#L486-517).
  Score silence only with the positive raw witness, unchanged consumers,
  both recovery pairs, `KEYS complete`, `KEYS removed` and successful cleanup.
  An extra library release is a mismatch. Missing raw data cannot establish
  filtering. Even a pass establishes no downstream routing or physical behavior.
