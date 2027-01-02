# Inspect a Frame generation offline

Use `frame_inspect` to answer one question: does the guarded volume currently
contain the expected measured file and a fresh migration of the original
writable state? Preserve the [delivery claim](FRAME-SENDER.md#deferred-maintenance-feed),
original media and independent records even when the answer is yes.

## Inputs and isolation

This standalone ARM64 RAM PID 1 uses the installer's isolated startup,
battery monitoring, cooling and poweroff. Use only an independently trusted
image and console, with exclusive custody, stable power, the original paired
boot still installed, and no other block users or submounts. No launch or
device access is provided here. Build `--example frame_inspect` with the
release flags below **without** `guest-fixture` for Phoenix. The fixture
build accepts only QEMU. Neither build opens a delivery connection.

Provide `/dev`, `/sys` and `/proc` mountpoints and leave `/state` absent.
Supply only the [reviewed `/frame.plan` and independent `/frame.trust`
records](FRAME-WIRE.md#file-only-maintenance-pid-1) in the documented
format and permissions. Omit `/frame.key`, `/install.key` and `/install.plan`.
Use the retained source, length, SHA-256 and fs-verity expectations,
original canonical pair, acknowledged installation plan, recorded mode,
placement and companion pins. Check the plan with
[`frame_plan.prepare`](FRAME-WIRE.md#host-operation) before use. Never
derive trust from the disk, a claim or an unverified plan.

## Reading the result

`Frame inspection: current match` follows clean, guarded `ro,noload`
inspection, normal unmount and fresh inventory and companion checks.
The inspector checks both roots by length, kernel fs-verity and full SHA-256.
It derives both publication names from the candidate measurement, rejects
the corresponding partial and compares the [migration](STATE-GENERATION.md)
in both directions. It checks copied data, link text, independent inodes,
ownership, modes, access and modification times and supported `user.*`
attributes. Only the selected profiles and witness enter the fresh upper;
work must be empty. The original upper and work can contain unrelated data.
The check covers neither the entire partition tail nor general filesystem
health. Preserve separate [paired measurements and captures](../../ufs/BACKUP.md#preserve-installed-paired-linux-separately).

Any refusal, incomplete console or interruption leaves equality unconfirmed.
Either generation may have changed since migration. A dirty directory can
hide a committed link, and a visible name can precede successful sync.
Never replay the original journal. Preserve a verified full capture before
recovery on a separate byte-checked copy. A successful comparison there
describes only that recovered view. A userdata capture alone lacks the
six-LUN context required by this entry point; do not invent missing bindings.

Even identical bytes cannot establish who wrote them, when they became
durable, or whether authenticated delivery, cold readback or an ACK happened.
This local observation supplies no publication receipt, retry authority,
boot selection or replacement for [selector inputs](../README.md#select-a-published-frame-generation-or-return-to-the-original).

## Generated six-LUN check

Use the [offline fixture prerequisites](offline/README.md), `unshare -Ur`,
host `user.*` xattrs, an empty private scratch directory and absolute
`KERNEL` and `WORK` paths. From the checkout root:

```bash
export TMPDIR="$WORK"
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --locked --offline --release \
  --manifest-path bringup/install/Cargo.toml --target-dir "$WORK/target" \
  --target aarch64-unknown-linux-musl --features guest-fixture \
  --example offline_guest --example frame_inspect
examples="$WORK/target/aarch64-unknown-linux-musl/release/examples"
PYTHONPATH=bringup/full:vm python3 -B bringup/install/offline_guest.py \
  --kernel "$KERNEL" --work "$WORK" --helper "$examples/offline_guest" \
  --inspect "$examples/frame_inspect"
```

Setup enables verity and migrates generated files in separate boots.
Each observation starts the standalone inspector on fresh fixture inputs.
The host checks its console result and compares every backing byte across
all six disks. The harness accepts no captured disk or delivery package.
