# Isolated installer guest

## From sparse transfer to installed startup

`installed_guest.py` takes a fresh, private 16 or 106 GiB [installed pair](../full/PROVISION.md)
with the standard #472 driver, repaired [Basalt layer](../full/ASSEMBLY.md#recommended-basalt-shutdown-repair)
and default installed PID 1. Use the host paths below, the `guest-fixture`
state verifier from the read-only check, the same Debian kernel tree with
its filesystem and storage modules, and Fastboot 37.0.0. Use a fresh
private directory on a Linux filesystem supporting range reflinks and hole punching.
Keep the pair, logs and guest files private.

For guarded media add `--state-spec-sha256 "$STATE_SPEC_SHA256"` to
`installed_guest.py` and use the matching guarded state verifier. The helper
checks the whole prefix. Each installed start must report guard admission;
the detached host checks the page separately from the shorter ext4 range.
Fastboot loopback exercises transport only. It produces no authenticated
final boot installation receipt and cannot authorize boot return.

For `full_wire_guest.py` with a guarded 16 or 106 GiB pair, supply both
`--root "$ROOT"` and `--state-spec-sha256 "$STATE_SPEC_SHA256"` with the
guarded wire fixture. The 16 GiB profile uses its own 1 MiB partition tail.
The authenticated state receipt covers the declared prefix, including its
guard. Chunk statistics exclude the plan's specification suffix.

The state length selects the fixture. Both use a 100,663,296-byte boot
partition. The 16 GiB case leaves 1 MiB of userdata padding. The 106 GiB
case uses a 113,885,650,944-byte partition and checks all 69,017,600 trailing
bytes. Only these capacities model the headset; the GPT layout is synthetic.
For 106 GiB the loopback peer allows 397.5 seconds between commands while
Fastboot prepares the first download. The 60-second payload timeout and
600-second overall transfer limit stay fixed.
The pre-mount VM budget scales from 900 seconds to 5,962 seconds for the
larger scan, below the physical verifier's two-hour watchdog. The observer
exchange and each installed boot retain their original deadlines.

```sh
umask 077
python3 -B bringup/install/installed_guest.py --work "$WORK" --media "$MEDIA" \
  --root "$ROOT" --kernel "$KERNEL" --helper "$STATE_CHECK_GUEST" --client "$FASTBOOT"
```

Bubblewrap gives the pinned client a private loopback interface, an empty
sysfs and no USB devices. The TCP peer accepts only the fixture's unsuffixed
`userdata` and `boot` operations. It advertises a 768 MiB download limit
and raw partitions. Every sparse piece starts at partition offset zero.
`DONT_CARE` preserves earlier bytes; RAW and FILL must cover the image
exactly once in order, including zeros. Every partition starts nonzero.
The fixture reflinks a nonzero seed across userdata. Large explicit zero
fills punch holes in that file; the verifier still reads every planned byte.
These are loader assumptions. No claim about retail flash permissions,
erase policy, sparse handling or image acceptance follows.

The pre-mount guest checks the full intended prefix through the same
six PCI UFS LUNs. It uses #638's synthetic LUN names and serial verdict
exchange. The host compares the paired boot bytes, then uses the ramdisk
read from that partition. Only the guest copy gains a module prelude and
a storage test service. Debian supplies the kernel and QEMU supplies the
device tree because the Phoenix kernel lacks PCI UFS. The prelude execs
the original `/init`. After the graphical target the service checks
the composed libraries, `/home` and `/var`, and requests ordinary reboot.
This checks storage and systemd startup, not a working graphical seat.

Each cold start uses a new QEMU process with the same disks. Only the
first may build the verity tree. After each exit the host checks a detached
ext4 range with `dumpe2fs` and `e2fsck -fn`, compares boot again and checks
all GPTs, partition tails and non-target bytes against their original values.

## Interrupted mounted startup

Use a separate **fresh 16 GiB guarded** pair with the same root, installed
init, driver, Basalt and Debian guest inputs as above. Supply the retained
specification digest from packing. Choose an absent `WORK` under private
storage with range reflinks. This fixture writes only new synthetic LUNs
and skips the loopback transfer. It needs e2fsprogs with `debugfs logdump`
and the Python and systemd tools in the Frame image.

```bash
umask 077
export PYTHONPATH="$PWD/bringup/install:$PWD/bringup/full:$PWD/vm"
python3 -B -m unittest test_mounted_guest
python3 -B bringup/install/mounted_guest.py --work "$WORK" --media "$MEDIA" \
  --root "$ROOT" --kernel "$KERNEL" --state-spec-sha256 "$STATE_SPEC_SHA256"
```

The guest checks the live home binds and writable overlay. It creates
unique home and `/var/lib` witnesses, fsyncs both files and their parent
directories, reads them back and reports the boot ID while mounted. The
host kills that QEMU process at the checkpoint. It checks the recovery
flag and original internal journal, then uses a detached read-only view
to require a descriptor, logged data and commit in the starting transaction.
This establishes pending journal work without attributing a specific
transaction to either file.

Only a byte-compared clone of all six LUNs proceeds to the next cold start.
Require another boot ID, guard admission, recovery on the selected volume,
measurement without rebuilding, exact witnesses and owners, and a transient
UID 1000 job under the user manager. The fixture explicitly starts the
manager. Check ordinary reboot, loop release, detached journal and read-only
filesystem results independently of reaching the graphical target.
Keep disks and consoles private. Stop on a failed check; never repair or
reuse a failed run. This exercises committed storage and service execution.
It does not establish automatic login, graphics, uncommitted write survival
or physical flash behavior.

## Offline side-by-side Frame staging

`frame_stage_guest.py` accepts only a work directory, the public
[Debian ARM64 kernel and BusyBox tree](../full/virtual-seat.md#inputs)
and the static fixture below. Use private sparse storage, QEMU, e2fsprogs
and btrfs-progs. The host creates two synthetic Btrfs images and a fresh
regular file with a 106 GiB guarded prefix and the full userdata tail.
Only the guest mounts ext4. It uses a single virtio disk, without boot
partitions, a network or installer transport.

```sh
umask 077
export PYTHONPATH="$PWD/bringup/install:$PWD/bringup/full:$PWD/vm"
RUSTFLAGS='-Zthreads=4 -Clinker=mold -Clinker-flavor=ld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/install/Cargo.toml \
    --locked --offline --release --target aarch64-unknown-linux-musl \
    --features guest-fixture --example frame_stage_guest --target-dir "$WORK/target"
python3 -B bringup/install/frame_stage_guest.py --work "$WORK" --kernel "$KERNEL" \
  --helper "$WORK/target/aarch64-unknown-linux-musl/release/examples/frame_stage_guest"
```

Only the example includes `src/frame_stage.rs`. Its `stage` caller must
already hold the verified offline state directory exclusively, provide a
finite stream and independently trust the aligned length (up to the
10,737,418,240-byte ARM64 Frame 0.5.11 root),
SHA-256 and Linux fs-verity measurement. Both `stage` and `verify` enforce
those length, alignment and distinct-digest checks. The fixture computes these
from generated inputs. This operation does not authenticate a release, inspect
the partition, select a root or change `/frame.btrfs`.

Staging needs space for a full second image and its verity tree. Before
reading input or creating an unnamed file, it checks the pinned directory
without following symlinks (`fstatat` with `AT_SYMLINK_NOFOLLOW`) and rejects
any pre-existing destination, including dangling symlinks. It writes an unnamed
file, syncs it, reopens it through procfs and closes the writer. After enabling
verity and syncing the reader, it requests advisory page-cache eviction with
`POSIX_FADV_DONTNEED`, checks the return code, then reads back the full file
and verifies the measurement, length and SHA-256. Because `POSIX_FADV_DONTNEED`
is advisory, the independent cold read-only reopen remains authoritative for
persisted contents. `linkat` remains the atomic no-clobber publication step for
`frame-<64 lowercase measurement hex digits>.btrfs` and refuses concurrent
entries, including dangling symlinks, created after the precheck. Success
requires directory sync. Before linking, interruption leaves no name. After
linking, a stop or sync error can leave a verified file with uncertain
durability. Inspect it independently; never overwrite it on retry.

The full copy uses a 128 MiB generated root. Short streams exercise the
5 and 10 GiB length declarations and a length whose low 32 bits match the
input. The guest rejects larger declarations and pre-existing entries before
reading input. It kills a writer mid-copy, checks concurrent destination
appearance after the precheck and exercises direct `verify` controls on
freshly opened handles for invalid bounds, wrong measurements and valid
measurements with mismatched SHA-256 or length. A second cold guest gets only
the original expectations and a read-only disk, with no candidate stream. It
checks the published file without enabling verity again. After each unmount the
host checks ext4, compares both roots and the upper, home and work witnesses,
and compares every guard and tail byte. This covers process interruption and
clean remount, not flash power loss, available space on a real installation or
OS compatibility.

## PCI UFS with six logical units

This opt-in check needs QEMU `virt` with `ufs` and `ufs-lu`, util-linux
`sfdisk` with `--sector-size`, the [Debian ARM64 kernel and static
BusyBox](../full/virtual-seat.md#inputs), and its matching `scsi_common`,
`scsi_mod`, `sd_mod`, `ufshcd-core` and `ufshcd-pci` modules. Only guest
Linux loads the modules. Use the installer host Python paths and a fresh
private absolute `WORK` directory:

```sh
umask 077
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/ufs/Cargo.toml --example lun_guest \
    --locked --offline --release --target aarch64-unknown-linux-musl --target-dir "$WORK/target"
python3 -B bringup/install/lun_guest.py --kernel "$KERNEL" --work "$WORK" \
  --helper "$WORK/target/aarch64-unknown-linux-musl/release/examples/lun_guest"
```

The harness creates six disposable regular files. Each GPT uses the same
partition number and 4 KiB LBA range. The guest checks the actual SCSI LUN
number, 512-byte sysfs counts, exporter selection and checked block opens.
It uses local synthetic plan vectors to exercise the installer’s state,
boot and whole-boot return checks, including a mismatched companion digest.
The host compares every byte of every disk after shutdown. Only the staged
state prefix should differ. This covers the storage layer below Phoenix
controller selection. The separate wire tests cover authentication; the
fixture has no external command channel, physical USB or firmware inputs.

### Read-only userdata source lifetime

For the source check, build `--example source_guest` in place of
`--example lun_guest` above. Run only this variant with that helper:

```sh
python3 -B bringup/install/lun_guest.py --source-only --kernel "$KERNEL" --work "$WORK" \
  --helper "$WORK/target/aarch64-unknown-linux-musl/release/examples/source_guest"
```

Each 2 MiB partition has a different byte pattern in each half. The guest
checks SCSI addresses and geometry, uses the fixed-role preservation
selector and reads through the exporter's chunk and digest helper.
Missing and duplicate roles, overlap, wrong node, short extent and a changed
final inventory use altered in-memory observations. The opens and competing
partition and whole-disk claims use real guest block devices.

The guest checks the claim at each chunk, digest, inventory recheck and
local completion, then reclaims after interruption, rejection and success.
It also tries an ordinary writable open during an exclusive read claim and
closes it without writing. An exclusive claim alone cannot ensure a stable
snapshot. The host compares all six writable disks with their initial bytes
after shutdown. This exercise covers neither physical storage nor transport.

### Paced preservation on synthetic LUNs

Build `--example preservation_guest` with the same cross-build above.
Use the host Python paths above and the UFS receiver's `cryptography`
dependency. The launcher creates its own disposable recipient and disks.

```sh
PYTHONPATH="bringup/install:$PYTHONPATH" python3 -B bringup/ufs/preservation_guest.py \
  --kernel "$KERNEL" --work "$WORK" \
  --helper "$WORK/target/aarch64-unknown-linux-musl/release/examples/preservation_guest"
```

The module bootstrap execs the helper as PID 1. It checks virtual mounts,
swap, other userspace processes, inherited block descriptors and storage
holders. The final inspection runs with both monitors active and the fan
sensor open. If a battery read closes a descriptor during enumeration,
the fixture repeats the whole inspection once on `ENOENT`. It never skips
a descriptor. These observations depend on the isolated guest. An ordinary
writable open can coexist with the exclusive claim.

The fixture substitutes only the 2 MiB expected capacity for the receiver
call. Linux can assign disk letters asynchronously. The guest reads the
letter-to-LUN permutation separately from SCSI addresses and reports it
on PL011. Both sides build the six expected geometry rows from that mapping
and fixed fixture roles, offsets and lengths. The receiver retains
the space margin, exact extent check, pacing, record verification and local
publication code. A dedicated virtio serial port carries the greeting,
records, credits and terminal receipt through the bounded transport.
PL011 carries diagnostics and synthetic temperature stimuli separately.

The Linux cooling worker owns an emulated PCI UART. A private host peer
checks duty and RPM requests and supplies generated replies. A credit
stall spans a fan refresh. For the blocked emergency, the peer answers a
boost request with F1 and observes repeated brightness-63 wake frames
before the host raises the simulated battery temperature. No panel is
connected. Ordinary teardown cancels and joins the worker. Battery
shutdown goes directly to poweroff, independent of sender and cooling.

Withholding a credit or changing the final inventory must prevent publication.
The sender checks re-claim before waiting for the receipt. Only a received
`.` confirms delivery to the sender. A disconnect prevents queueing the
receipt; a late emergency holds the queued byte at the relay and waits
for poweroff before local verification. Both cases still require complete
host sync, readback and publication of the authenticated image.
The host checks every backing byte after each guest exits. Local
sync and readback do not establish power-loss durability, physical USB
behavior, device identity or recoverability.

### Read-only prefix comparison

For the [separate verifier](STATE-CHECK.md), first build its normal ARM64
example as documented there and copy it to `$WORK/state_check` before
building the guest variant. Use the same private environment, including
`FRICO_RS_BIN` and the Debian `KERNEL` above.

```sh
export STATE_CHECK_INIT="$WORK/state_check"
export STATE_CHECK_GUEST="$WORK/target/aarch64-unknown-linux-musl/release/examples/state_check"
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/install/Cargo.toml --example state_check \
    --features guest-fixture --locked --offline --release \
    --target aarch64-unknown-linux-musl --target-dir "$WORK/target"
PYTHONPATH="bringup/install:$PYTHONPATH" python3 -B -m unittest test_state_check
python3 -B bringup/install/lun_guest.py --state-check --work "$WORK" \
  --kernel "$KERNEL" --helper "$STATE_CHECK_GUEST"
```

The package test substitutes dummy kernel and DT bytes. The guest variant
uses the QEMU PCI device and LUN-relative fixture names while retaining
real Linux nodes and device numbers. It exercises the verdict and explicit
return request over PL011, then powers off in the harness. It cannot test
physical USB, PON or loader entry. Each case compares all disks after exit,
including the incomplete state with intact identity and the nonzero tail.

Use `--state-battery` instead of `--state-check` with the same helper for
the focused emergency checks. Synthetic readings appear only in the guest
ramdisk. The host withholds the greeting for a late hot reading and requests
return before the final hot and empty readings. Missing readings and 59 °C
must preserve the ordinary verdict and return path.

## Diskless Linux ACM session

Use the [diskless ARM64 guest inputs](../full/ACM.md), including the
Python 3.12 `zlib` extension. Only the installer example needs building.
From the checkout root with the same environment:

```bash
cargo +nightly build --manifest-path bringup/install/Cargo.toml "${build[@]}" --example installer_acm
python3 -B bringup/full/acm_guest.py --installer --work "$WORK" \
  --kernel "$KERNEL" --runtime "$RUNTIME" \
  --release "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release"
```

Guest Linux provides the configfs gadget, `dummy_hcd` and CDC ACM driver.
The Python `transfer` function opens the guest host port, selects raw
nonblocking I/O and runs the production feeder. The separate Rust example
uses the shared gadget, installer session, chunk verifier and readback
with a guarded memory buffer. No partition or filesystem is opened.

The payload contains two different nonzero 4 MiB chunks separated by
a locally generated zero extent, then a 4 KiB tail. Success requires
the host's verified result and the guest's receipt acknowledgment.
Changing the second data chunk after planning makes the sender stop and
close the port; the guest checks the completed prefix and untouched
remainder. A third case supplies an invalid receipt after successful
readback and requires the host to reject it without printing success.
These cases isolate wire behavior. Use the separate checks below for
partition access, cache invalidation and startup. Physical USB and UFS
remain outside the scope of all three fixtures.

## Serial session with a small disk

The `wire-fixture` build runs the installer's authenticated session and
block writer in an ARM64 guest. It requires QEMU `virt` and uses only the
synthetic NVMe inventory. The Python harness owns a PTY and runs the
ordinary `installer.py feed` command on its slave. QEMU connects the other
end through a relay to the guest PL011. Keep the kernel console on `tty0`;
console messages would corrupt the binary protocol.

From the checkout root with the [host setup](README.md#prepare-offline)
and a private absolute `WORK` directory:

```sh
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/install/Cargo.toml \
    --target-dir "$WORK/wire-target" --features wire-fixture --release \
    --locked --offline --target aarch64-unknown-linux-musl
gzip -dc "$BUNDLE/board/Image.gz" > "$WORK/wire-Image"
python3 -B bringup/install/wire_guest.py --work "$WORK" \
  --kernel "$WORK/wire-Image" \
  --init "$WORK/wire-target/aarch64-unknown-linux-musl/release/phoenix-install"
```

The fixture uses synthetic bytes, no Valve root or supplied destination.
It waits for PID 1 to put the UART into raw mode before starting the CLI.
The relay fragments responses and checks that the guest received the host's
acknowledgment of the signed readback result before powering off. A second
run stops forwarding in the middle of a nonzero block. The receiver's
inactivity timeout should end that run without a success receipt. Both
runs compare the entire disk including the boot partition, zero extent,
unwritten tail and GPT. The ready and acknowledgment diagnostics exist
only in this fixture. PL011 cannot establish USB enumeration, ACM flow
control, cable behavior or UFS compatibility.

### Emergency shutdown on the small disk

Append `--cooling` to the small `wire_guest.py` invocation to exercise a
separate guest PTY with synthetic sysfs identity and temperatures. It checks
a mismatched device number, delayed UART registration, duty/RPM refresh
while the host withholds data, late GPU boost and normal retirement. Two
other guests hold a generated zero write while the real battery poll fires
during unanswered brightness-63 wake or the real two-minute hot stall
policy fires. Both require the emergency flag, poweroff without a receipt
and unchanged bytes outside that write. The hold is inside the fixture
writer after a successful write, not a simulated kernel hang. The ordinary
guest has no fan device. None of these cases measures airflow or durability.

Append `--battery` to the small `wire_guest.py` invocation above. The
QEMU-only wire build reads fixture files under `/battery`. A 59.0 °C
reading with no capacity must allow the normal authenticated exchange.
Other cases expose 59.1 °C or 0% with the other channel absent while
waiting for the greeting, writing generated zeros or received data,
rereading the synchronized extent, or waiting for the final acknowledgment.
The disk cases pause inside the selected I/O call so the polling worker
must shut down the guest independently. The relay withholds the greeting
or acknowledgment in the corresponding serial cases.

The host checks the guest emergency marker, poweroff, guard bytes and
receipt ordering. Only the acknowledgment case can already have a valid
receipt. Interrupted writes have no required durable prefix. These checks
use a private synthetic disk and cannot establish physical power loss
behavior, cooling or battery accuracy.

## Guarded installation and boot-only return

Use the `wire-fixture` receiver and Debian kernel tree described below.
Keep `TMPDIR` and `WORK` on private reflink-capable storage. First run
`python3 -B -m unittest test_guarded_wire_guest` with `bringup/install`
on the packer Python path, `WIRE_KERNEL` set to the absolute kernel tree
and `WIRE_INIT` to the absolute receiver. This uses a generated 64 MiB
state and dummy paired boot. The installed init is never executed here.

For the integrated comparison, stage separate read-only copies of a fresh
16 or 106 GiB guarded pair and root. Verify the copies against independently
held hashes. Use the original specification pin from that handoff. The
`Capacity` controls use sparse files to check the larger GPT and final
chunk without assembling a pair or launching a guest.

```sh
python3 -B bringup/install/guarded_wire_guest.py --work "$WORK" \
  --kernel "$WIRE_KERNEL" --init "$WIRE_INIT" --media "$MEDIA" \
  --root "$ROOT" --state-spec-sha256 "$STATE_SPEC_SHA256"
```

Three fresh receiver boots share one generated disk. The first stages
userdata, so omit the separate state-only run for this pair. Each operation
uses a new key. The host waits for authenticated readback, acknowledgment
and poweroff before using the completed plan digest. A Fastboot transfer
cannot supply this evidence. Data counts exclude the specification and
return context. Payload bytes include only transmitted chunks, including
the actual length of a partial final chunk. Guest elapsed time runs from
launch through exit; the overall time also covers planning and comparisons.

For 106 GiB, the final 4096-byte guard starts at userdata byte
113,816,629,248. Chunk 27,135 must carry the digest of the final 4 MiB
including that guard. No omitted chunks may follow it. The fixture reports
the preceding zero run and the maximum writable wait both overall and
during the last attempted state chunk. Buffering can hide part of the gap.
The 180-second writable and 7,200-second receipt limits stay unchanged.

The synthetic capture includes the full 96 MiB boot, recovery, dtbo and
vbmeta. After each shutdown the host checks the entire staged prefix,
guard, nonzero tail, companions, GPT and expected boot bytes. The tail is
1 MiB for 16 GiB and 69,017,600 bytes for 106 GiB. Recovery starts at the
exact end of userdata, including the fractional MiB of padding. The
paired image must retain the original padding. Return restores the full
synthetic boot. This exercises the guest NVMe and virtual console paths;
it cannot establish physical storage, USB or Android startup behavior.

## Full-size RAM installer wire

Use the `wire-fixture` binary above with a fresh ordinary `storage.prepare`
106 GiB directory (`state.ext4` and `state.spec`). Use the Debian ARM64
kernel tree from the six-LUN check with BusyBox and the matching `nvme-auth`,
`nvme-core` and `nvme` modules. Budget for a fully allocated target even
when the host supports reflinks and hole punching. Run under a bounded
external supervisor with enough time for delivery and full readback.

```sh
umask 077
python3 -B bringup/install/full_wire_guest.py --work "$WORK" --media "$MEDIA" \
  --kernel "$KERNEL" --init "$WORK/wire-target/aarch64-unknown-linux-musl/release/phoenix-install"
```

The fixture creates an ephemeral plan and key, a private PTY and a synthetic
NVMe GPT with the measured boot and userdata capacities. A guest-only marker
selects a virtio console for bulk data. The installer uses the same raw tty
settings, session, checked partition write, sync, cache flush and full
readback as the serial fixture. QEMU can unmap zero writes below the guest
block layer. The receiver still submits every zero byte to the block device.
The host checks the receipt, guest acknowledgment, poweroff and guards
including the entire nonzero userdata tail.

Each intervening 4 MiB zero block delays the receiver's next data read.
The feeder waits up to 180 seconds for each writable event. Buffered data
can make this wait differ from the time to write the gap. Trailing zeros,
sync and readback instead contribute to the 7,200-second receipt wait.
The reported waits measure this virtual transport only. They give no
physical ACM or UFS throughput guarantee.

## Full paired system and boot readback

Use only test media. The `guest-fixture` executable accepts QEMU `virt`,
uses synthetic NVMe for the destination and reads the prepared artifact
from a read-only emulated USB disk. It has no ACM session or physical UFS
selection. This lets the full kernel exercise exclusive block access,
cache invalidation and readback separately from host authentication.

Use the [host setup](README.md#prepare-offline) and a private `WORK`.
Prepare a separate [8 GiB pair](../full/STORAGE.md#two-start-guest-check)
with `--overlay bringup/full/storage-fixture` and no session overlay.
Set `MEDIA` to that output. Use absolute paths for `WORK`, `ROOT`,
`BUNDLE` and `MEDIA`. The following GPT and disk letter are synthetic.

```sh
set -eu
T=$(mktemp -d "$WORK/installer-test.XXXXXXXX")
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/install/Cargo.toml \
    --target-dir "$T/target" --features guest-fixture --release --locked \
    --offline --target aarch64-unknown-linux-musl
TEST_INIT="$T/target/aarch64-unknown-linux-musl/release/phoenix-install"
gzip -dc "$BUNDLE/board/Image.gz" > "$T/Image"
truncate -s 8260M "$T/disk.raw"
sgdisk -n 1:2048:+64M -c 1:boot -n 2:133120:+8G -c 2:userdata "$T/disk.raw"
printf 'sda 1 2048 131072 boot\nsda 2 133120 16777216 userdata\n' > "$T/geometry.txt"
printf STOCK_FIXTURE | dd of="$T/disk.raw" bs=1M seek=1 conv=notrunc
options=(--media "$MEDIA" --root "$ROOT" --bundle "$BUNDLE" \
         --geometry "$T/geometry.txt" --init "$TEST_INIT")
python3 bringup/install/installer.py prepare "${options[@]}" \
  --erase-userdata --installer "$T/state"
python3 bringup/install/installer.py prepare "${options[@]}" \
  --replace-boot --installer "$T/boot"
```

Run the following in the same Bash session. QEMU has only the indicated
file-backed disks and no network. The first comparison happens **before**
any guest mount of the new state. Boot directly from the paired system
for the trial. Then install normal boot, unpack the newly written bytes
and start those components with the same state disk.

```sh
guest() {
  local kernel=$1 init=$2 phase=$3
  shift 3
  timeout 1000 qemu-system-aarch64 -no-user-config -nodefaults \
    -machine virt,gic-version=3 -accel tcg,thread=multi -cpu max -smp 4 \
    -m 4096 -display none -nic none -serial stdio -no-reboot \
    -kernel "$kernel" -initrd "$init" \
    -append "rdinit=/init rootfstype=tmpfs fstab=no systemd.gpt_auto=no console=ttyAMA0 loglevel=6 systemd.log_target=console systemd.unit=frico-storage-test.service panic=-1 frico.fixture=$phase" \
    -drive "if=none,id=state,file=$T/disk.raw,format=raw" \
    -device nvme,drive=state,serial=FRICO-INSTALL "$@" > "$T/$phase.log" 2>&1
}
deliver() {
  guest "$T/Image" "$T/$1/initramfs.gz" "$1" \
    -drive "if=none,id=source,file=$MEDIA/$2,format=raw,readonly=on" \
    -device qemu-xhci -device usb-storage,drive=source,removable=on,serial=FRICO-SOURCE
  grep "phoenix-install: verified $3 " "$T/$1.log"
}
deliver state state.ext4 userdata
cmp -n 8589934592 -i 0:68157440 "$MEDIA/state.ext4" "$T/disk.raw"
printf STOCK_FIXTURE | cmp -n 13 -i 0:1048576 - "$T/disk.raw"
guest "$T/Image" "$MEDIA/initramfs.gz" seed
grep FRICO_STATE_WRITTEN "$T/seed.log"
deliver boot boot.img boot
dd if="$T/disk.raw" of="$T/read.img" bs=4096 skip=256 \
  count="$(($(stat -c %s "$MEDIA/boot.img") / 4096))"
cmp "$MEDIA/boot.img" "$T/read.img"
unpack_bootimg --boot_img "$T/read.img" --out "$T/recovered"
gzip -dc "$T/recovered/kernel" > "$T/recovered/Image"
guest "$T/recovered/Image" "$T/recovered/ramdisk" readback
grep FRICO_STATE_RESTORED "$T/readback.log"
```

This starts the kernel directly with QEMU's DT. It cannot test a retail
loader, USB gadget, actual headset geometry or power-loss recovery.
