# Local Frame root and persistent state

Use this profile to start the full Phoenix kernel without feeding a root over
USB. The default [temporary profile](README.md) remains available for trying
the system before changing storage.

For measured sizing, game space, transport and readback, see
[preparing an installation offline](PROVISION.md).

## Build a pair

Follow the [build setup](README.md#prepare) and define `common` using
[standard PICO 4 assembly](ASSEMBLY.md), skipping the gzip stream. Add
`--state-gib` to the Btrfs pack command. For example, with `mkfs.ext4`
from e2fsprogs and GNU `cp`:

```bash
python3 bringup/full/pack.py "${common[@]}" \
  --state-gib 8 --output "$WORK/local"
```

For [verified CV exclusion](CV.md), keep the selected `ROOT` and `--cv-kernel`
in `common` for both fresh pairs and repacks. An original-root pair cannot
switch to the selected filesystem by repacking its boot image.

Omit the compressed-home overlay: it would cover the persistent home. The example
size is for a storage test. With a 5 GiB root, the 8 GiB test pair fell
short of the [Steam setup budget](PROVISION.md#create-and-inspect-the-pair)
before any games. Budget for the root, ext4 metadata, the verity tree,
updates, downloads, games and user data. Free space inside a partition beyond
the ext4 image is unused by this profile.

`state.ext4` is one filesystem image, with no GPT. Keep it with the matching
`boot.img` and `state.spec`. The initramfs contains the new filesystem UUID
and expected fs-verity measurement. To change the init or services while
keeping state, replace `--state-gib 8` with `--state-spec "$WORK/local/state.spec"`
and choose a new output directory. This checks the same Frame root and
rebuilds boot media without opening the volume. Existing upper files may
hide changes to lower layers. Replacing a populated
state image with a fresh one loses saved changes. Keep private copies of
important files before switching pairs. This format provides no encryption.

### Guarded state (opt in)

For fresh offline media, add `--guarded-state` to `--state-gib`. The
default remains the two-line UUID and measurement pair. Guarded media
require an init with the `FRICO_STATE_V2 guard verified` capability string.
Use a trusted build: the string detects incompatible builds but cannot
authenticate the executable.

The declared prefix keeps its full length. Its final 4,096 bytes are
ASCII `G` outside the smaller ext4 filesystem. Never extend ext4 over
this page or place it in partition padding. The canonical `state.spec`
is at most 256 ASCII bytes, with LF after every line:

```text
FRICO_STATE_V2
<32 lowercase UUID hex digits>
<64 lowercase Frame fs-verity hex digits>
<prefix bytes> <prefix bytes minus 4096> 4096
4f936eee8955a5e746d06143545f337bdc303a4b18b48220e3934c65e0c1c019
```

Use unsigned decimal byte counts without leading zeros. The final line
is the ordinary page's SHA-256. Separately retain `state.spec.sha256`
from generation: it covers **all** specification bytes including the final
LF. For guarded repacks, supply `--state-spec PATH --state-spec-sha256 HEX`
with that independently retained digest. The packer never takes the pin
from adjacent media. Keep the pin with the pair's records: removing both
the guarded fields and the independent evidence leaves an ordinary-looking
legacy specification. Repacking does not establish installation completion.

After unique UUID discovery, guarded startup checks the live ext4 extent
and reads the complete page before mounting writable. A short read or
mismatch stops startup. A matching page allows ordinary journal recovery.
Only use a transport and boot return path that explicitly support guarded
media. Direct flashing cannot provide an authenticated installation receipt.

### Installed startup

PID 1 looks for the ext4 UUID on partitions visible through sysfs and
devtmpfs. It mounts the matching volume writable, then enables fs-verity on
`frame.btrfs` on first use. This initial operation reads the whole file and
writes a hash tree. Later boots check the measurement and read verified
blocks on demand through a read-only loop device. The small board layer
still uses zram. OverlayFS keeps `/etc`, `/var` and other changes in
`upper`; a separate `home` directory on the same volume backs `/home`.
PID 1 binds that directory at `/run/frico-home` and then at `/home`.
Moving `/run` into the new root keeps the bind source available to the
replacement `home.mount` unit. Services can require this unit without
pulling in the stock partition and filesystem-check jobs.
Once OverlayFS and the home binds hold the filesystems, PID 1 detaches
the staging mounts before switching roots. Leaving them hidden under the
new root would keep the loop and writable state mounted through shutdown.
`work` belongs to OverlayFS. Trust the state volume: a UUID identifies the
pair and fs-verity covers the Valve file only. Writable files can override
system binaries. Keep copies with identical UUIDs detached from the guest.

## Request a Steam client update

For a persistent installation, add `--overlay bringup/full/client-update`
to the pack command. For an existing pair, use the `--state-spec` workflow
above to keep the same home. This optional overlay adds one command and
doesn't change automatic startup.

If Steam offers a client update and restart in its own UI, use that first.
Valve's [Frame dashboard](https://help.steampowered.com/en/faqs/view/2668-0B6E-79E0-A85B)
also offers system and device updates. Those are outside this procedure.
On the recovery image, `steam.service` can download a client update but
keep launching with `-skipinitialbootstrap`, leaving it pending even after
a reboot. The desktop shortcut starts the executable directly and doesn't
manage this user service.

Finish games and downloads, save your work and connect power. Allow room for
both the download and extraction alongside the installed client. From a
terminal independent of Steam in the running `steamos` session:

```sh
df -h /home
frico-steam-update
```

The command restarts only the running `steam.service` through `systemctl
--user`. It requires the persistent home and a completed stock installation.
It temporarily removes `-skipinitialbootstrap` from the unit's extra
arguments, then restores the normal service configuration as soon as the
launch request returns. Valve checks the packages and decides whether to
install them. Its service handles a requested relaunch (exit 42).
Keep the session running until Steam returns. The command reports the
request, not installation success.

If already current, expect the same build. Offline, an installed client
can return to setup after a failed network check. Reconnect and request
again if necessary. Check **Settings → System** for the client version
when available. For a client that fails to return, check `systemctl --user
status steam.service` and the latest startup in
`~/.local/share/Steam/logs/bootstrap_log.txt` locally. Look for installation,
verification, or download failures. Keep logs private. Custom environment
files or launcher overrides may change the effective options.

### Manual request on a permanent Phoenix boot

For the [guarded permanent profile](PERMANENT-RETURN.md) only, include both
`--overlay bringup/full/client-update` and
`--overlay bringup/full/client-update-service`. The latter installs a static
user unit. Leave it disabled; it has no login, timer or Steam activation.
Keep the optional volume drop-in separate. Check the merged helper and unit
paths, including upper-layer whiteouts, masks and user drop-ins.

After an explicit request from the running `steamos` session, start the
following job once, instead of running the helper directly:

```sh
systemctl --user start frico-steam-update.service
```

The Linux session and a running, provisioned `steam.service` are required.
Steam account sign-in is not. A caller should wait off the UI thread for
the job result. Concurrent starts join the running job. A later start makes
a **new** request, even when the client is current. Never retry on a lost
reply or attach this job to session startup. The separate service lets the
helper restore its runtime override across a Steam restart. Keep the user
manager alive through cleanup.

Success reports a restart request only. Check the running build and setup
separately. On failure inspect the request unit's `Result` and journal
alongside Steam's own restart history; preserve any conflicting override.
The optional [permanent PICO Controls tab](../controllers/controls/README.md#steam-update-permanent-installations)
can request this job from the headset. It adds no remote shell or OS updater.

## What a fresh retail install would change

The full Phoenix configuration includes Qualcomm UFS, its PHY, SCSI disk,
GPT, loop, ext4, fs-verity, Btrfs and OverlayFS. The board DT enables the
SM8250 UFS host and PHY. These are driver and configuration observations.
Use [the UFS inventory work](https://github.com/DeandreT/frico/issues/418)
to compare actual LUNs, names, sizes and available recovery material. The
stock BLOCK OTA names `boot`, `recovery`, `dtbo` and `vbmeta` without slot
suffixes. It gives no basis for assuming a spare boot slot.

- A temporary loader launch with the default RAM profile needs neither
  image written to internal storage. If a suitable unused partition exists,
  it could hold `state.ext4` while the paired boot image launches temporarily.
  Writing that partition destroys its previous contents.
- For an authorized fresh installation, a sufficiently large `userdata`
  could hold `state.ext4` without changing GPT. That replaces Android apps,
  settings, saves and personal files, including encrypted data. Stock Android
  may refuse to start or reformat that volume. Returning to Android could
  therefore erase the Linux state as well.
- Autonomous startup would additionally need a loader that accepts the
  paired image, for example in place of `boot` if it fits. This replaces
  Android's normal kernel and ramdisk. The design leaves `recovery`, `dtbo`,
  `vbmeta`, calibration, firmware and GPT unchanged. Loader checks or an
  incompatible device tree could prevent startup. No partition sizes or
  offsets are inferred here. See [recovery choices](../../docs/pico4-stock-restore.md).

The packer builds files only. It does not install to a headset or establish
physical UFS discovery, verified boot acceptance, graphical startup or Steam
compatibility.

## Two-start guest check

Pack as above with `--overlay bringup/full/storage-fixture` in a fresh
directory. Use this overlay only for the test. The example below creates a
new synthetic GPT disk with one 8 GiB partition starting at 1 MiB. It uses
NVMe on QEMU `virt` and the full Phoenix kernel. The disk layout and
transport are independent of the headset. Use a fresh private directory
for the guest, with `WORK` and `BUNDLE` absolute:

```sh
set -eu
mkdir -m 700 "$WORK/guest"
cd "$WORK/guest"
gzip -dc "$BUNDLE/board/Image.gz" > Image
truncate -s 8200M guest.raw
sgdisk -n 1:2048:+8G -c 1:fixture guest.raw
dd if="$WORK/local/state.ext4" of=guest.raw bs=1M seek=1 conv=notrunc,sparse
for phase in seed readback; do
  timeout 640 qemu-system-aarch64 -no-user-config -nodefaults \
    -machine virt,gic-version=3 -accel tcg,thread=multi -cpu max -smp 4 \
    -m 4096 -display none -nic none -serial stdio -no-reboot \
    -kernel Image -initrd "$WORK/local/initramfs.gz" \
    -append "rdinit=/init rootfstype=tmpfs fstab=no systemd.gpt_auto=no console=ttyAMA0 loglevel=6 systemd.log_target=console systemd.unit=frico-storage-test.service panic=-1 frico.fixture=$phase" \
    -drive if=none,id=state,file=guest.raw,format=raw \
    -device nvme,drive=state,serial=FRICO-TEST > "$phase.log" 2>&1
done
grep FRICO_STATE_WRITTEN seed.log
grep FRICO_STATE_RESTORED readback.log
```

The test service requires `home.mount`, checks systemd as PID 1 and looks
for the board driver. It replaces a file as UID 1000, records state under
`/var/lib` and syncs before poweroff. A new guest process checks ownership
and contents on the same disk. Only the first boot should report building
the verity tree. This targeted service powers off early. It does not exercise
normal graphical startup or the full shutdown sequence.

### Ordinary startup and shutdown regression

Use a new pair and disk for this check. Allow room for normal home creation:
for example use `--state-gib 16`, `16392M` for the disk and `+16G` for
the partition. Keep the 1 MiB offset. Include the normal session overlays
and [serial responder](../root-status/README.md) without trial return.
Keep all test additions in a guest-only copy. Use the secondary serial
port as described in the responder's guest check.

Reuse `usr/lib/frico/check-storage` from `storage-fixture` in the guest.
Run it with `bash -eu` in a guest-only service wanted by `graphical.target`
after `home.mount`. Omit the fixture's forced poweroff actions. Keep
`frico.fixture=seed` and `frico.fixture=readback` on successive cold starts,
omit `systemd.unit=` and use `-m 7680`. Require the matching storage marker,
the measured root and `Reached target Graphical Interface` on both starts.
Query login before and after startup, before probing user services. Reaching
the target alone does not establish a graphical seat. Request an ordinary
serial reboot with `-no-reboot` so each QEMU process exits.

The root loop can still be busy before the shutdown pivot. Require final
loop release after the old root unmounts. After **each** exit, before
starting another guest, check a fresh copy of the detached partition.
For the 16 GiB fixture above, from the private guest directory:

```sh
set -eu
export LC_ALL=C
part="$phase.ext4"
dd if=guest.raw of="$part" bs=1M skip=1 count=16384 conv=excl,sparse
test "$(stat -c %s "$part")" = 17179869184
dumpe2fs -h "$part" > "$phase.header"
e2fsck -fn "$part"
grep -Eq '^Filesystem state: +clean$' "$phase.header"
if grep -qw needs_recovery "$phase.header"; then exit 1; fi
```

Do not repair the copy or count journal replay on the next start as a
clean shutdown. `e2fsck -fn` can skip journal recovery and exit zero even
when the superblock still advertises `needs_recovery`.

### Reduced installed shutdown diagnostic

Use `installed_release.py` only in a fresh private Linux guest workspace on a
filesystem supporting range clones. Generate the 16 GiB `local/state.ext4`
and `local/state.spec` pair above. Use the normal installed layers and the
same state spec for the guest ramdisk. Add `release-fixture` and only
`usr/lib/frico/check-storage` from `storage-fixture`; omit its forced poweroff
unit. Supply the uncompressed ARM64 `Image` and static BusyBox from the
[Debian virtual seat](virtual-seat.md). For this **NVMe** disk, extend that
guide's `modprobe --show-depends` loop with `nvme virtio_pci dm_verity
sha256_generic` before deduplicating. The generic list alone omits NVMe.
Keep the dependency order and load every resulting module under `set -e`
before `exec /init` in `/guest-start`. The reference `6.12.117+deb13-arm64`
closure has 44 modules, including `nvme-auth`, `nvme-core`, then `nvme`.
PCI host support, GPT, virtio PCI, SHA-256 and fs-verity are built in.
The installed root measures `frame.btrfs` with fs-verity, then uses a
read-only loop; the profile's dm-verity module does not replace fs-verity.

Append the prelude as an uncompressed newc archive after decompressing the
guest initramfs and padding it to a 512-byte boundary. Inspect **both**
archives in the resulting `ram`. Match `/init`, `/state.spec`, the guest
unit and scripts, executable `/guest-start` and `/busybox`, and every
`/early` module to their staged bytes. Check kernel release, configuration,
module vermagic and dependency order against the same kernel tree.
Run `python3 -B /path/to/bringup/full/installed_release.py`
from that workspace under the intended CPU affinity.

The reduced service verifies both home binds and the read-only loop backing
device around the existing user and overlay writes. It requests an ordinary
reboot. Start QEMU with `-S` and the inherited QMP socket. After capability
negotiation, require a stopped `prelaunch` state. Check the direct child's
executable against the resolved binary, its parent, exact argument vector
and affinity before sending `cont`. Repeat at first verity construction,
requiring the same PID and start ticks. Neither sample may be empty.
Record counts and classifications only. A proper byte prefix describes the
read, not its cause. A later match cannot clear a failed check.
Verify running state and the worker configuration after resume and consume
events through disconnect. The target ext4 message marks entry to teardown. The host uses
`libext2fs.so.2` to read the internal journal directly at the disk partition
offset, then checks the detached view with `dumpe2fs` and `e2fsck -fn`.
Check both results even when console, reset or process observations fail.
Never restart from the disk or replay its journal to qualify the result.

### Optional host progress observations

For an installed caller using the existing blocking socket pair and stdout
pipe, opt in at both existing call sites. Keep the same reader thread,
monotonic elapsed-seconds callback, reserve timer, joins and handback checks.

```python
console = witness.Console(elapsed, ingress=True)
# Start the existing console.read(...) thread as usual.
with control.makefile("rwb") as stream:
    profile = release.monitor(stream, cpus, events, verify, progress=(console, control))
# Keep console.report() after joining the reader.
```

After the normal profile check, one writer attempts three read-only queries
at approximately 30, 300, 1200 and 7200 host seconds from that check.
It borrows the same socket for nonblocking sends. A short or failed send
ends sampling. The original buffered QMP reader consumes replies and events
through EOF, without waiting for any particular reply. Shutdown or EOF
cancels pending waits. The monitor joins the writer. `console.report()`
prints one `progress` row per attempted batch after handback. Monitoring
can affect scheduling.

The leading time is the host sample time. `bytes/lines` counts bytes read
from the merged output pipe and complete bounded console lines processed
by then. This includes unclassified output; bytes can arrive ahead of line
processing. `serial-end` gives final counters and reader end time. Neither
silence nor partial input identifies where a guest is waiting.

Each reply has its own `@` host receipt time. Missing, unsupported,
duplicate or unusable values stay `unknown`. Compare like counters across
observations; the queries are not an atomic snapshot.

- `query-status` reports runstate only.
- `query-replay` reports raw cumulative instructions only in mode `none`.
  QEMU 11.1.4 uses [raw icount](https://github.com/qemu/qemu/blob/v11.1.4/replay/replay.c#L170-L173);
  idle clock jumps change a separate bias. Instructions can include spins.
- `query-blockstats` reports cumulative successful reads/writes and failed
  reads/writes, in that order, for the unique top-level `state` backend.
  Flat counts cannot exclude pending I/O, flushes or a blocked host.

These observations earn no launch or reset credit. Keep malformed QMP
streams, unexpected lifecycle events, missing guest reset and reserve
termination as failures. From `bringup/full`, run the generated controls
with `python3 -B -m unittest test_installed_progress test_installed_witness`.
