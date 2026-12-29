# Installed Phoenix boot references

This optional overlay lets the [temporary full system](../full/README.md)
report internal partition geometry and stream four installed images back
to the operator. Nothing here mounts storage, writes partitions or runs
as a startup prerequisite. Leave out the overlay for ordinary boots.

## Prepare on the trusted host

Use a fresh, absolute, owner-only directory outside the checkout on private
storage. The host needs Python 3.11+ with `cryptography`. From `bringup/ufs`:

```sh
umask 077
mkdir -m 700 "$CAPTURE"
python3 -B -c 'from receive import prepare; from pathlib import Path; import sys; prepare(Path(sys.argv[1]))' "$CAPTURE"
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --offline --locked --release --target-dir "$WORK/target" \
    --target aarch64-unknown-linux-musl
install -m 755 "$WORK/target/aarch64-unknown-linux-musl/release/ufs-export" \
  "$CAPTURE/overlay/usr/lib/frico/ufs-export"
```

Include **only** `--overlay "$CAPTURE/overlay"` alongside the full-root
status overlay built with the UFS hook in the trusted temporary image.
The static exporter needs no guest crypto packages. Keep `owner.pem` on the host;
never include the parent directory in any image. Use a fresh recipient per
capture. Verify the temporary image and root before use.

## Receive in the existing operator process

For a [full-root transfer](../full/README.md#transfer) with the V2 helper
below and the matching recipient, append `--capture-ufs "$CAPTURE"` to
`transfer.py`. Use the absolute private directory prepared above, outside
the checkout. The command checks the recipient before the transition, takes
the requested login samples and probes, then receives one paced capture.
It checks systemd once more before any separately requested challenged
return. There is no V1 fallback, retry or automatic reboot. On a transfer
error it sends nothing further.

`inventory-only` exits 1 and supplies no images. After verified image
readback the host saves the SHA-256 of `images/installed.json` in the
owner-only file `$CAPTURE/installed.json.sha256`. Retain its hex value
independently on private storage at capture time. These four readbacks
are not a complete backup. **If the trial was flashed to boot, `boot.img`
contains the trial, not the original Android boot bytes.**

For a custom operator using the original V1 service:

After feeding the root, confirming systemd status and allowing SCSI discovery
to finish, pause other requests. Import `receive` from this directory and call
`receive.receive(fd, Path(capture))` once on the same open raw ACM connection.
It restores the descriptor settings. Do not start a second serial client.
Keep the headset directly connected to the trusted host. Recheck status before
requesting reboot. If interrupted, let the sender finish or time out (285 s)
before reusing the port. A partial transfer cannot be resumed.

### Opt-in paced transport

Keep the default call for existing V1 images. A sustained V1 stream can
lose bytes on Linux CDC ACM, even inside one 1 MiB record. The receiver
rejects damaged records. Buffering ahead on the host cannot bound what
the gadget sends when the host stops reading.

For a **new** temporary build with the updated status service, install
the freshly built exporter a second time as
`$CAPTURE/overlay/usr/lib/frico/ufs-export-v2` and use
`receive.receive(fd, Path(capture), paced=True)`. The separate V2 request
requires both new binaries. There is no automatic fallback. An older
status service can ignore the request until the host deadline.

V2 keeps the V1 encrypted reply format. Every 64 KiB of wire data,
including headers, the exporter waits up to 15 seconds for a one-byte
acknowledgment (`06` hex) before sending more. The host sends it only
when it needs more bytes. This controls flow; only the verified final
record and local readback authorize publication. The 285-second helper
alarm and 300-second default host timeout still cover the whole stream.
After a failure, wait for the helper to exit and check status again.

The recipient public key is fixed in the overlay. The guest wraps a fresh
AES-256 key with RSA-3072 OAEP/SHA-256 and encrypts ordered records with
AES-GCM using the record counter as nonce. A peer cannot specify a key,
path, offset or command. An observer can see traffic length and timing.
Encryption protects the contents; it does not authenticate the headset.
Anyone with the public key could construct a new stream. Keep the trusted
direct connection and compare evidence independently.

## Interpret the result

`geometry.txt` has one row per internal partition: Linux disk name, partition
number, start and length in **512-byte sectors**, then a limited role or
`other`. Disk letters can change between boots. No serials, GUIDs or free-space
claims are included. The exporter checks the board compatible and the UFS
controller's device-tree link, then follows sysfs ancestry across LUNs.
USB disks with matching labels are excluded.

* `inventory-only/` means at least one required unsuffixed partition was
  missing, ambiguous, overlapping, over the transfer limit or unavailable
  for exclusive read. No image was returned.
* `images/` contains `boot.img`, `recovery.img`, `dtbo.img`, `vbmeta.img`,
  geometry and `installed.json` with full byte lengths and SHA-256. The guest
  checks block type, device numbers and `BLKGETSIZE64`, and checks geometry
  again after reading. The host verifies saved bytes before renaming the
  private directory. Limits of 128, 128, 32 and 8 MiB bound transfers; they
  do not describe the partition map.
* A timeout or error provides no complete backup. Check for and remove only
  known incomplete staging directories after a host crash. Keep previous
  results separate.

Compare complete images with matching [stock references](../../docs/pico4-stock-restore.md)
only when build, role and length agree. An OTA may contain just a short
`vbmeta` payload. Never trim a partition dump to force equality. These four
images do not cover app data, calibration, `super` or backup partitions.
The [read-only measurement profile](MEASURE.md) compares unmounted userdata
with retained evidence without exporting partition contents.

The [dedicated RAM backup](BACKUP.md#what-the-five-images-cover) separately
preserves the full `userdata` partition.
For [returning boot after paired installation](../install/RESTORE.md),
preserve the complete original `images/` and record the `installed.json`
digest separately **at capture time**. The exporter remains read-only.

### Fixed-role preservation library

`ufs_export::preserve(out, input, expected, recipient)` is a library call
for quiet RAM PID 1. Neither UFS request can select `userdata`. No command,
device entry point or transport setup invokes the library here.

Supply the independently approved, complete canonical geometry as bytes.
The Phoenix controller inventory must match before any output. The source
must be the unique aligned `userdata` partition, exactly 222,432,912
512-byte sectors. This includes 69,017,600 bytes beyond the 106 GiB prefix.
The session checks aliases and overlap, opens read-only with an exclusive
claim and retains that descriptor through the final record and flush.
It compares the entire inventory again and checks the live block identity
and size before emitting `complete`.

The caller must isolate storage consumers throughout the operation. Startup
checks cover virtual mounts (including the gadget's optional `nodev`
configfs at `/sys/kernel/config`), swap, userspace processes, inherited
block descriptors and holders. A successful exclusive claim still permits
ordinary writable opens. Geometry cannot identify a physical unit or
detect in-place changes.

Pass a bounded `Write` and a `Read + AsRawFd` credit reader over the same
raw duplex connection. Keep the original port. The session consumes only
the existing 64 KiB window credits and drops its supplied handles on return.
Success means local emission and flush. The caller owns the battery guard,
overall watchdog, greeting and any separate terminal receipt. A credit
timeout does not bound a blocked write or disk read.

The [six-LUN examples](../install/GUEST.md#paced-preservation-on-synthetic-luns)
compile the same source logic against a fixture-only extent and QEMU
inventory. Only those examples substitute the 2 MiB partition length;
the public library accepts no size, source path, offset or platform hook.

### Preservation receiver and generated-file checks

The host component in `preserve.py` takes an independently
expected geometry and an existing record reader. It accepts one complete
extent from byte zero. Discard an incomplete attempt and start a new stream;
matching geometry cannot establish that a reopened source is unchanged.

`receive_preservation` checks the private directory, exact expected extent
and available space before acquiring a dedicated raw stream. It budgets
113,885,650,944 uncompressed bytes plus 1 GiB of working margin. This
snapshot reserves no space. Quotas, metadata or competing writes can still
prevent completion.

The caller supplies finite positive total and idle intervals in seconds.
Only received bytes renew the idle interval, including partial records.
The fixed monotonic deadline also bounds credit waits. Neither clock can
interrupt a blocked filesystem call. The stream context must release its
descriptor on exit; it exits on failure or immediately after authenticated
completion, before local sync and verification. The helper sends no request.

After the final record, the host syncs and rereads the entire staged file,
including its partial last chunk. It syncs the metadata and publishes a
private directory with Linux `RENAME_NOREPLACE`. A parent directory sync
failure after rename leaves durability uncertain; preserve the destination
and do not count the attempt as successful. Owner-only permissions do not
encrypt the saved bytes.

The manifest identifies the role, byte count, image digest and geometry
digest. Its independently retained digest would still need a trusted link
to the same unit, capture provenance, original boot references and later
installation receipt. It does not establish source identity, a stable live
snapshot, or a working restore.

The small `indexed_partial_record` test exercises the same generator and
independent comparison as `full_paced_preservation`. The latter is ignored
and also requires `FRICO_FULL_PRESERVATION=113885650944`. Select only that
ignored test in release mode after the small checks pass. Use a fresh
private `TMPDIR` on admitted storage with room for the entire uncompressed
image, filesystem metadata and working space. Verify cleanup on exit.

Each generated 4 KiB page starts with its one-based index. The receiver
reconstructs every page independently after publication and compares the
manifest against the expected content. Wire bytes count the forward stream;
ACKs are reported separately. Credit-write timing includes waiting for an
ACK and writing the next bytes. Local socket timing cannot predict USB
throughput or establish that a headset can remain powered throughout.

Run `cargo +nightly nextest run --locked --offline` here with the host Python
dependency available. The fixtures exercise internal versus external storage,
missing and conflicting roles, short reads and the encrypted host round trip.

For the diskless [Linux ACM guest](../full/ACM.md), use its full-root
builds and environment plus an isolated ARM64 Python 3.12 runtime with
`cryptography` 42.0.5, `cffi`, `pycparser`, OpenSSL 3, libffi and libgcc.
From the checkout root:

```bash
cargo +nightly build --manifest-path bringup/ufs/Cargo.toml "${build[@]}" --example ufs_acm
python3 -B bringup/full/acm_guest.py --ufs --work "$WORK" \
  --kernel "$KERNEL" --runtime "$RUNTIME" \
  --release "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release"
```

The guest generates a disposable recipient and synthetic binary inputs
in RAM. A separate example supplies inventory and regular files to the
production exporter. The real status service and Python receiver share
one ACM connection through inventory, a withheld acknowledgment, a
failed inventory recheck and repeated paced captures. The guest checks
every restored byte, including after a mid-record pause. It exercises
neither physical storage eligibility nor physical USB throughput.
