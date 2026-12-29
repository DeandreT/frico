# Optional late failure diagnostic

Use only with a separately authorized pair of temporary
[installed trials](../../full/INSTALLED-TRIAL.md). It adds no step to
ordinary return. It cannot verify a bootloader transition or explain a
child process exit.

## Pair selection

Build the static status responder with the additional `return-diagnostic`
feature. Keep the existing status service and exact trial drop-in. For
each temporary repack, add one separate overlay made with
`python3 -IB stage.py NEW_DIRECTORY MODE PAIR STATE_SPEC_SHA256`.
Use `capture` first and `read` second. Select the same independently
pinned guarded state and a fresh random 128-bit lowercase hex pair value.
Use each layer for its intended boot only. Keep these inputs private.
Never install the layers in the writable upper.

The exclusive port owner can call `late_trial.query_late.query(fd)`
on its existing connection before the final bootloader challenge.
On the capture boot, the first query requests preparation asynchronously
and normally returns `unknown unknown`. A later query can report `armed`
once the observer has sampled at least one active service. Allow time for
the samples; another request during preparation can invalidate the sample.
Preparation is available for 55 minutes after observer startup. An arm
lasts at most 60 seconds. Never delay return for a diagnostic result.
Use the usual fresh challenge without intervening queries. Neither a
query nor an arm requests reboot.

On the read boot the same query reports Steam then SteamVR, for example
`main-37 stop-255`. `main`, `stop` and `post` mean `ExecStart`, `ExecStop`
and `ExecStopPost` with a nonzero ordinary exit. A command category can
cover several programs. The terminal unit result must also be `exit-code`.
Missing, unsupported, ambiguous, stale or partial evidence stays `unknown`,
as does ordinary success. A transport failure provides no evidence.
Keep login, health accounting and independent return verification separate.

## Evidence boundary

The observer checks the live manager and main PIDs using pidfds. After
accepting a matching bootloader response the responder sends a nonblocking
monotonic timestamp without waiting for the observer. The observer requires
the same root sender, a live manager and a still-live sampled main for
each result. After manager exit it makes one current-boot journal query
for the two units, manager sender and two message types. It applies the
[bounded pair selector](../tests/crash-association/README.md#late-service-failures)
within 130 seconds of acceptance. Journal times measure receipt. The
evidence associates failure with the interval; it cannot establish
causation or prove that a control failure followed a clean main exit.

There is no shutdown job for the observer. Shutdown can interrupt it at
any point. It never changes journal configuration or requests a flush.
The only durable write is an exclusive root-owned mode 0600 file,
`/var/.frico-late-return-v1`, on the checked root overlay. It contains a
version, pair and guarded-state binding, private boot identifier, creation
time, four aggregate bytes and checksum. The reader requires a different
boot and consumes a matching complete receipt once, publishing only the
aggregate in `/run`. A matching receipt older than 24 hours expires on
read. A backward clock invalidates readback. This relies on the trial
clock, unique pair selection, trusted loader and root-controlled state.
An unexpected entry blocks capture and remains untouched. A missed or
interrupted read can leave a file for separate owner inspection.

## Generated verification

Use the [coordinated reboot inputs](../tests/crash-association/README.md#coordinated-reboot)
in a fresh private directory, plus `frico-root-status` built as above.
In `extra/` supply the matching Frame Python 3.12 `_hashlib` and `_blake2`
extensions and decompressed guest modules `virtio_blk`, `crc16`,
`crc32c_generic`, `mbcache`, `jbd2`, `ext4` and `overlay` with `.ko`
suffixes. The fixture checks their combined manifest.

Run `python3 -IB /absolute/path/to/tests/crash-association/two_start.py`
under offline guest admission. It creates its own 64 MiB ext4 volume
and generated V2 specification. Both starts use synthetic user services
or readback only, a guest PL011 override and real challenged returns.
QMP checks each guest reset independently. This exercises the overlay
handoff shape, not physical loader admission, fs-verity construction,
USB, real clients, or the timing of installed shutdown.
