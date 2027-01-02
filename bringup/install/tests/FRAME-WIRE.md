# Offline Frame file planning and generated transport

## Host operation

`frame_plan.prepare` returns the existing `FRICOF01` bytes in memory. It
uses the [paired measurement](../../ufs/MEASURE.md#prepare-and-observe-a-paired-installation)
host environment and stable private files. It has no device, transfer or
output argument. Given independently verified inputs:

```python
from frame_plan import Candidate, Predecessor, prepare
from frame_wire import Expected

candidate = Candidate(source_digest, Expected(length, whole_digest, verity_digest))
pins = Predecessor(
    geometry=geometry_pin, installed=capture_manifest_pin, spec=state_spec_pin,
    final=acknowledged_plan_pin, root=installed_root_pin,
    links=disk_lun_pairs, stock_suffix=recorded_mode,
)
raw = prepare(selection, candidate, images=images, media=media, frame=installed_root, pins=pins)
```

`selection` is a separate regular file. The caller supplies the trusted
source provenance SHA-256 and its associated file expectations as binary
digests and a byte count. There is no package verifier or signature
assertion here. Never derive the trust inputs from the selection itself.
The planner checks exact length, EOF, whole SHA-256 and Linux fs-verity
measurement over the same read that builds the chunk table. The 10 GiB
limit applies to the selection; existing predecessor limits still apply.

Predecessor pins are lowercase SHA-256 hex. Supply the independently known
`continuity.Links` tuple in canonical geometry disk order and an explicit
boolean delivery mode. `measure.paired_references` checks the original
capture, geometry, guarded pair and final plan through `restore_plan`.
`root` pins the existing file SHA-256 in `root.spec`; `state.spec` carries
its separate fs-verity measurement. Both stay distinct from the candidate.
`final` must come from the acknowledged final installation. Prefix delivery
covers the canonical bytes; [stock-suffix delivery](PAIRED-SUFFIX.md)
covers the full extent. Both bind the complete installed boot including
padding. There is no mode fallback, even if both plans coincide.

The caller retains responsibility for acknowledgment provenance, placement
and device custody. Planning cannot observe current disk state, establish
recovery readiness or authorize a later transfer. Revalidate before use.

## Read-only admission on the target

`frame_admission::admit` takes the complete operation bytes, local `Trusted`
inputs, a controller selector, a read-only preflight and a consumer. The caller authenticates the
plan digest, candidate expectations, geometry digest, exact binding and
installed root length before use. Obtain that length separately from the
retained installation evidence: the wire header describes the **new** file.
The source, installed file SHA-256, acknowledgment pin and delivery mode
remain custody facts. The current disks cannot reconstruct those records.

The isolated receiver checks the whole plan digest and parses the existing
binding. It observes canonical geometry and concrete SCSI links under the
single selected controller, in disk group order. It checks the userdata
capacity and hashes the complete boot, recovery, dtbo and vbmeta partitions.
The [offline volume](offline/README.md) checks guarded ext4, mounts it
read-only without replay and measures the existing root at the trusted
length. It never enables verity or streams the old root. Only after normal
unmount, exclusive reopen and a fresh matching inventory does the consumer
receive the verified reader factory, volume and a callback to recheck the
original inventory and companion hashes. Maintain the same quiescent
PID 1 environment through use. Admission issues no receipt and makes no
claim that file delivery, staging or boot succeeded.

Use the [measured-state build and guest command](MEASURED-STATE.md) with
`--admission` in place of `--generation`. Only seed setup writes the
generated filesystem. Subsequent boots use the same small synthetic disks,
fixed generated plans and a callback that only records entry. The host checks
every disk byte after each case. The two delivery modes both require the
entire boot. Cases include a swapped placement expectation with unchanged
geometry, mismatched local context, changed chunk table, altered final boot
byte, companion corruption and incorrect guard, identity or installed root.
Synchronous discovery fixes the fixture's disk order. The target compares
the actual sysfs links, never derives LUNs from disk names. This supplies
no missing historical placement evidence for physical media.

## Receiving into guarded state

`frame_receive::receive` joins the [single-use sender](FRAME-SENDER.md)
to the offline volume. The [maintenance PID 1](#file-only-maintenance-pid-1)
and the generated offline example call it. The
caller supplies the trusted context, key, controller and connection factory.
Before connecting, the receiver rejects a match on either installed digest,
occupied file, state or partial names (including dangling links), and
unsupported source state using the migration walker. It authenticates the
complete local plan and rechecks placement and references before mounting
writable. No file operation selects boot or replaces a volume.

Publication has two independent commits. The receiver links and syncs
`frame-<measurement>.btrfs`, then copies [writable state](STATE-GENERATION.md)
and renames the partial directory to `state-<measurement>` without replacement.
It syncs and unmounts, flushes the exclusive block device cache and remounts
read-only without replay. It measures the original, verifies the published
file's fs-verity and SHA-256, compares selected state contents, ownership,
modes and links and checks for empty work and no partial. After unmount and
another inventory and reference check it sends the receipt and waits for `.`.

Errors report the last phase reached. A failed sync can leave a name visible
before the phase advances. Conversely, a dirty ext4 directory can omit a
committed link until journal replay. If delivery fails after authorization,
preserve the original and the [delivery claim](FRAME-SENDER.md#deferred-maintenance-feed).
Inspect both names, partials and filesystem cleanliness. If journal recovery
is needed, run it only on an independent copy. Never select a partial,
remove conflicts, retry automatically or resend based on apparent absence.
The separate [offline inspection](FRAME-INSPECT.md) compares a clean
observation with the expected file and freshly migrated state.

`ReceiptOrAck` means both publications passed readback; the peer may already
have the receipt. Only target success confirms it consumed the ACK. Neither
outcome selects a root for boot.

Use the [measured-state command](MEASURED-STATE.md) with `--receive` in
place of `--generation` and the paired host `PYTHONPATH` above. The guest
uses generated predecessor evidence and a public test key. The host supplies
the small disk binding at the paired verifier boundary, calls the real
sender and inspects detached disks. This exercises a 4 KiB file, synthetic
dirty flags, conflicts, unsupported state, bad data, a controlled error
after the link, lost ACK and success. It does not simulate a power cut,
prove available space for a full image or establish physical placement.

## File-only maintenance PID 1

Select `--features frame-maintenance --bin phoenix-frame-receive` for
the static ARM64 installer target. Its marker is `FRICO_FRAME_RECEIVE_V1`.
The QEMU build also enables `guest-fixture` and has only the fixture marker
`FRICO_FRAME_FIXTURE_V1`. The shared transport greeting does not identify
an installer role. Verify the binary and complete initramfs through the
trusted packaging process; a marker alone cannot authenticate an image.
The default `phoenix-install` remains the separate raw installer.

Provide `/dev`, `/sys` and `/proc` mountpoints in the isolated RAM root.
Leave `/state` absent. The receiver creates it. Provide three single-link
regular files owned by UID/GID 0, mode `0400`, without symlinks:

- `/frame.plan`: exact reviewed `FRICOF01` bytes (at most 83,000 bytes).
- `/frame.key`: fresh private 32-byte binary session key shared with the
  sender. Never use an all-zero or fixture key.
- `/frame.trust`: concatenate the following, without separators or padding.
  The fixed 152-byte header uses Python `struct` format
  `<8sQQ32s32s32s32s`. The complete record is bounded at 1,024 bytes.

  1. ASCII `FRICOT01`, installed root length from retained `root.spec`,
     then candidate length, both in bytes as little-endian `u64` multiples
     of 4096.
  2. Four binary digests: reviewed plan SHA-256, candidate file SHA-256,
     candidate Linux fs-verity measurement, canonical geometry SHA-256.
  3. Exact binding through EOF: seven binary SHA-256 pins (source
     provenance, installed file, acknowledged final plan, complete boot,
     recovery, dtbo, vbmeta), userdata capacity in bytes as little-endian
     `u64`, six single-byte LUNs in geometry disk order, one recorded
     stock-suffix byte (`0` or `1`), then the existing guarded `state.spec`
     bytes including installed measurement and identity.

Build the trust record from reviewed operation and independent selection
and paired evidence. Copying expectations out of an untrusted plan would
defeat that check. The receiver rejects `/install.plan` or `/install.key`;
the raw installer rejects any of the three Frame files. Neither consumes
an operation from the connection. After the single attempt the installer
stops cooling and battery monitoring and powers off. Emergency shutdown
does not wait for I/O or send a success report.

For the generated check, build both binaries and `--example offline_guest`
with `--features frame-maintenance,guest-fixture --bins` using the
[measured-state flags](MEASURED-STATE.md). Use the paired Python environment
and replace `--generation` with `--maintenance /absolute/path/to/phoenix-frame-receive`
beside the guest `phoenix-install`. The example only seeds generated disks.
The fixture loads QEMU modules and execs each selected binary as PID 1.
It checks cross-role refusals, malformed records, readback and lost ACK
over virtconsole. It does not exercise Phoenix hardware or packaging.

## Generated fixtures

`frame_wire` connects a Python host and a Rust example over an unnamed Unix
socket pair or a QEMU bulk console. The socket peers construct the plan
independently. The guest checks an embedded plan against fixed generated
file and ordered table digests. The example accepts only
generated profiles; it has no installer entry point, path argument, device
selector or persistent destination. The test key is public. The operation
does not authorize storage access or authenticate a release.

## Operation

`FRICOF01` and role byte `0x46` distinguish the file from all raw install
and return roles. Reuse the 65-byte installer header layout so the existing
chunk sender can index the table. In order:

1. Eight-byte magic, role, little-endian `u64` file length, geometry
   SHA-256 and the 16-byte guarded filesystem identity.
2. One 32-byte SHA-256 per 4 MiB chunk, including a possible short final
   chunk. An all-zero entry means reconstruct zeros without a wire read.
3. File SHA-256 and Linux fs-verity v1 measurement (SHA-256, 4096-byte
   blocks, no salt). The aligned length and these two distinct digests are
   the staging expectations. There is no filename field.
4. Seven SHA-256 pins: source provenance, existing root, acknowledged
   installation plan, complete installed boot, recovery, dtbo and vbmeta.
5. Little-endian `u64` userdata capacity, six one-byte LUNs in geometry
   disk order, one receipt-mode byte (0 prefix, 1 stock suffix), and the
   exact canonical guarded `FRICO_STATE_V2` specification, at most 256 bytes.

The maximum is 2,560 chunks for 10 GiB. The receiver checks its local
binding and the session authenticates the digest of the entire plan,
including the table. The socket and QEMU fixtures use generated labels
for custody pins. Neither endpoint queries a live installation.

`installer.authenticate` and `protocol::session` use the normal challenge
and write authorization. The reader validates a complete nonzero chunk
before returning any of it. A failed read poisons the reader. At the
logical extent it returns EOF without touching the next control byte.
The sink explicitly sets the extent after copying, including any final
hole. Both profiles check the complete file length and SHA-256 before the
session can issue a verified receipt.
`installer.finish` validates that receipt before sending `.`. The example
reports success only after receiving the ACK.

## Local socket pair

Use a private, empty, sparse-capable work directory outside the checkout
with the cached nightly toolchain, mold and locked dependencies. From the
checkout root with an absolute `WORK`:

```bash
umask 077
export TMPDIR="$WORK"
export RUSTFLAGS='-Zthreads=4 -C link-arg=-fuse-ld=mold'
args=(--locked --offline --manifest-path bringup/install/Cargo.toml
      --target-dir "$WORK/target" --features guest-fixture --example frame_wire)
cargo +nightly nextest run "${args[@]}"
cargo +nightly build --release "${args[@]}"
FRAME_WIRE_EXAMPLE="$WORK/target/release/examples/frame_wire" \
  PYTHONPATH=bringup/install:bringup/full python3 -B -m unittest -v test_frame_wire
```

For host/parser interoperability, use the same example and the paired
measurement Python environment:

```bash
FRAME_WIRE_EXAMPLE="$WORK/target/release/examples/frame_wire" \
  python3 -B -m unittest -v test_frame_plan
```

The generated success vectors start at the paired verifier's return
boundary. They use opaque spans to compare the two predecessor plan
digests, without issuing receipts or constructing boot images. The native
example checks independent expectations and the complete chunk table.
The large case scans a sparse 10 GiB file locally. No payload is sent.

The short profile ends in a 4096-byte chunk. The large profile sends four
nonzero chunks (16 MiB) and exercises the entire 10 GiB logical file,
including data beyond 4 GiB. The temporary files use holes for zeros.
Without `FRAME_WIRE_EXAMPLE` the Python session tests skip.

## Dense ARM64 guest

Use the [Debian ARM64 kernel and BusyBox](../../full/virtual-seat.md#inputs)
tree as `KERNEL`, QEMU `virt`, e2fsprogs and a private absolute `WORK`.
Allow space for the 10 GiB source, a 12 GiB disposable ext4 disk and the
build. The harness creates both files; it accepts no disk or payload path.

```bash
umask 077
export TMPDIR="$WORK"
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --locked --offline --release \
    --manifest-path bringup/install/Cargo.toml --target-dir "$WORK/target" \
    --target aarch64-unknown-linux-musl --features wire-fixture --example frame_wire
PYTHONPATH=bringup/install:bringup/full:vm python3 -B bringup/install/frame_bulk_guest.py \
  --work "$WORK" --kernel "$KERNEL" \
  --helper "$WORK/target/aarch64-unknown-linux-musl/release/examples/frame_wire"
```

Chunk `i` repeats its four-digit lowercase hexadecimal index as ASCII.
All 2,560 chunks have distinct digests, no zero sentinel and no zero bytes.
The sender counts completed payload writes; the verified reader consumes
10,737,418,240 payload bytes from `/dev/hvc0`. Protocol bytes are excluded.
The guest uses the bulk console and host wait instrumentation from
`full_wire_guest.py`, with a single virtio scratch disk and no network.

Only the guest mounts the disk. It creates a new file, syncs, closes and
reopens it, then hashes the entire readback before issuing the receipt.
After the ACK it unmounts and powers down. The host requires both markers,
checks the detached filesystem with `e2fsck -fn` and streams `debugfs`
output through an independent size and digest check. The guest elapsed
time excludes source preparation and detached checks. Receipt wait includes
any remaining delivery, sync and readback. These timings measure an emulated
console and synthetic data, not physical throughput or power-loss durability.

Neither fixture exercises storage admission, kernel fs-verity, publication,
loader selection or physical delivery.
