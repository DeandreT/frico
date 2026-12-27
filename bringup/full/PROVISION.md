# Preparing a Phoenix installation offline

Start with a [temporary boot](README.md#transfer) on the intended headset.
That experiment can establish loader acceptance and collect the optional
[UFS inventory](../ufs/README.md). A working QEMU disk says nothing about
the headset's partition sizes or the commands its loader accepts.

These tools read private local files. They never open a device for writing.
Keep the Valve root, inventory, media, pieces and readbacks private. Use the
`geometry.txt` from a single inventory, without mixing device visits. No
recipient keys, stock dumps or backup directories belong in an overlay.

## Select a destination and size

From the repository root with the [packer environment](README.md#prepare):

```sh
umask 077
F=bringup/full
python3 "$F/provision.py" --geometry "$GEOMETRY" --dedicated-bytes "$CAPACITY"
```

Prefer an independently identified, disposable partition if one exists.
`CAPACITY` is its measured length in bytes. This option replaces that
partition and leaves Android `userdata` alone. It does not discover a spare,
shrink Android or infer that a partition marked `other` is free. An external
disk can test the pair if visible during early boot; autonomous cable-free
use needs storage available without that disk or connection.

**Fresh install alternative: replacing `userdata` erases Android apps,
settings, saves and personal files.** To size that option, replace
`--dedicated-bytes "$CAPACITY"` with `--fresh-userdata` in both checks.
This selects the unique measured `userdata` extent. It does not measure
free space inside Android, authorize a write or preserve Android encryption.
Reformatting or resetting in Android may later erase Linux. If there is no
confirmed dedicated partition and the data matters, retain temporary boot.

The tool reads Linux 512-byte sectors, checks overlaps within each LUN and
requires a unique `boot` for the persistent boot size comparison. Disk
letters are local to the capture. `max_state_gib` rounds down to the packer's
whole-GiB size. Select `SIZE` within that limit. Space beyond the filesystem
is unavailable to games. A large sparse host image can still require its
full logical size on the target.

## Create and inspect the pair

Use [Prepare](README.md#prepare) and [standard PICO 4 assembly](ASSEMBLY.md)
to build `phoenix-root` and define the Bash array `common`. Use the same
verified whole Valve Btrfs `ROOT`, board bundle and runtime layers as the
temporary test. Leave out compressed home, operator services and guest
fixtures. Set `MEDIA` to a new output path.

For optional x86-64 launchers, add
[`--wine-desktop "$WORK/wine-desktop.cpio.gz"`](../steam-play/PERSISTENT.md)
to the fresh `pack.py` command. This consumes state space before sizing
the library. Leave additional room in the budget for each Wine prefix.
To offer x64 Direct3D, include one or both
[DXVK supplements](../steam-play/PERSISTENT.md#optional-x64-direct3d)
in the same pack command. For a Linux x86-64 OpenVR application, pass
[`--wine-openvr "$WORK/wine-openvr.cpio.gz"`](../steam-play/PERSISTENT.md#optional-linux-x86-64-openvr-dependencies)
to both `pack.py` and the fresh `provision.py` media check.
Only the virtual display fixture needs a
software driver. Keep its test overlays out of installation media.

```bash
python3 "$F/pack.py" "${common[@]}" \
  --state-gib "$SIZE" --output "$MEDIA"
python3 "$F/provision.py" --geometry "$GEOMETRY" --dedicated-bytes "$CAPACITY" \
  --media "$MEDIA" --root "$ROOT"
```

The second check uses GNU cpio and e2fsprogs. It compares the embedded
initramfs, filesystem UUID, root length, SHA-256 and fs-verity measurement,
checks ext4 read-only and streams `frame.btrfs` back out of the filesystem.
Use it on **fresh** media. Boot and state must each fit their own extent.
This comparison does not check signing, bootloader transfer limits or the
authenticity of your supplied root.

`estimated_library_bytes` starts with fresh ext4 free space, excluding
reserved blocks. The packed root and any seeded Wine or DXVK files already
count against that space. The estimate deducts the first-boot verity tree,
1 MiB of slack and **6144 MiB by default** for future system growth.

The packer leaves `/home` for first boot. In one guest, `/home` used
2,576,490,496 bytes before Steam launch, peaked at 4,466,171,904 bytes
during an official update and settled at 3,381,960,704 bytes after sync.
These are successive totals. The default allows about 1.84 GiB above the
sampled peak for `/var`, writable overlays and other growth. One-second
sampling can miss peaks, and later updates can need more.

**A positive `system_shortfall_bytes` means the pair falls short of the
selected budget before any games.** The 8 GiB test pair with a 5 GiB root
had 3,388,100,608 bytes after verity and slack. It falls short by
3,054,350,336 bytes at the default and reports zero library space. Choose
a larger state image within the measured limit and recheck. The estimate
does not block installation. `--reserve-mib` replaces the entire budget
for other workloads; `--reserve-mib 0` still accounts for verity and slack.

Allow additional space for game downloads, staging, prefixes, shader caches
and saves. `/home` and `/var` compete for the same space. After startup
check `df -B1 /home /var` and budget against
the shared available count once. The profile retains `/var/log` and
`/var/tmp` in the upper layer; log rotation and journald storage policy
still determine what survives. `/run` is volatile.

## Transport and readback

For a fresh `userdata` installation, the separate [temporary Phoenix
installer](../install/README.md) can stream the local pair directly over ACM
and verify each written extent on the target before first mount. It handles
state and normal boot in separate launches. The file transport below remains
useful for moving media between trusted hosts.

For a filesystem or link with small file limits, split each image separately.
For example, to carry the state filesystem in at most 16 MiB pieces:

```sh
PIN=$(python3 "$F/parts.py" "$PARTS" --split "$MEDIA/state.ext4" --part-mib 16)
python3 "$F/parts.py" "$PARTS" --index-sha256 "$PIN"
```

Retain the printed index digest (`PIN`) separately from the transported
directory. Transfer its `index` and `.part` files. The receiver needs
Python and `parts.py`. Copy missing or corrupt pieces again by the reported
hexadecimal byte offset. All-zero chunks are represented in the index.
Reconstruct on private storage supporting large sparse files and hard links:

```sh
python3 "$F/parts.py" "$RECEIVED" --index-sha256 "$PIN" --output "$NEW_IMAGE"
python3 "$F/parts.py" "$RECEIVED" --index-sha256 "$PIN" --readback "$NEW_IMAGE"
```

An interrupted reconstruction can restart from the received pieces. The
final name appears only after verification and sync; existing files are
never replaced. Repeat for `boot.img` with its own directory and digest.
These pieces are **not Fastboot flash chunks**. Repeated raw flashes to
the same name can overwrite the start of a partition. If the actual loader
supports the ordinary Android sparse protocol, the host Fastboot client's
`-S` limit can split a single logical flash to fit `max-download-size`.
That capability and partition access remain unmeasured on this headset.
Sparse transfers may skip zero extents; old bytes there can fail a raw
comparison. Skipping is not data sanitization.

For an eventual installation, compare the current partition roles and
lengths again. Place the whole raw `state.ext4` on the selected partition,
without a GPT wrapper. A file copy into Android shared storage will not
produce the ext4 UUID the initramfs seeks. Keep stock `boot` while testing
the paired `boot.img` temporarily if supported. Replacing `boot` changes
normal startup; the design needs no writes to `recovery`, `dtbo`, `vbmeta`,
firmware, calibration or GPT. See [recovery risks](../../docs/pico4-stock-restore.md).

Before first mount, the optional [read-only state verifier](../install/STATE-CHECK.md)
can compare the staged state prefix locally when an independent authorized
boot handoff is available. It cannot check the installed boot image.
For independent captures, use `--readback` on a private regular-file capture
starting at byte zero of each partition. It checks the exact image prefix
including zeros, ignores trailing partition padding and identifies the
first mismatching chunk. The UFS reference exporter does **not** capture
`userdata`; a full state readback needs an independently available read path.
If a device write is interrupted, treat that destination as incomplete.
Re-establish the actual target and recover or rewrite the complete image
through a supported path. A host transfer receipt cannot prove a device
write. First boot creates the verity tree and changes state, invalidating
the original raw state digest. For later boot-only changes use
[`--state-spec`](STORAGE.md#build-a-pair) and retain the populated volume.
