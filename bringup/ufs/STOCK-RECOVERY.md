# Return Android userdata while original boot remains installed

`stock_recovery.py` and `stock-recovery-init` implement one separate
operation for standard Phoenix. **Feeding a selected used checkpoint
replaces the Linux prefix, including any saves there.** The original
backup supplies every replacement byte. The receiver has no boot writer,
mount of userdata, installer dispatcher or automatic retry.

This is software for a separately authorized RAM operation. Generated
tests do not establish safe physical entry, device identity, USB reliability,
power-loss durability, Android startup or key availability. The original
[five images](BACKUP.md#what-the-five-images-cover) omit `/metadata` and
`persist`. Preserve the hardware and those partitions. Stock Android can
start against incomplete data and may reformat it.

## Choose the evidence before preparing a receiver

Use the [stock measurement environment](MEASURE.md#initial-staging-while-stock-boot-remains-selected)
and its complete `check-stage` arguments. Keep the original Android
`--images`, `--preserved`, independent pins, guarded media, Frame root
and prepared staging kit unchanged. The stage kit is an offline input.
Never use it as the recovery receiver.

Supply the following to both `prepare` and `feed`:

- `--capture` and `--capture-manifest-sha256`: the **separate** full
  `preserved/` directory and independently retained manifest pin of the
  selected closed Linux trial. Establish its provenance in owner custody
  before comparing the candidate. A fresh digest of unknown contents,
  a guard, or a label cannot establish that history.
- `--report` and `--report-sha256`: the independently pinned, completed
  stock MSR1 observation of the candidate. Use the stock measurement
  profile even if ordinary `compare` says `unknown` after Linux use.
- `--links`: six independently expected LUN bytes in canonical geometry
  order, encoded as twelve hex digits. The [CAP1 record](BACKUP-TARGET.md)
  carries these after the magic, tag and geometry digest. Verify provenance
  independently. Placement and geometry cannot uniquely identify a unit.
- `--kit` for a new, private, absolute directory outside the checkout and
  inputs; `--init` and `--init-sha256` for the trusted static receiver.

Use the [backup target](BACKUP-TARGET.md) kernel, cooling and battery
requirements, trusted host tools and `umask 077`. Build the receiver with
the [measurement build flags](MEASURE.md#prepare-and-observe-a-paired-installation),
substituting `--features stock-recovery --bin stock-recovery-init`.
`prepare` also takes `--board` for the pinned kernel and DTB. Retain
the printed temporary boot SHA-256 independently. Keep the entire kit
private: its image contains the session key. The authenticated installer
transport sends userdata in cleartext; use only a trusted direct link.

## One attempt

`feed` also requires `--boot-sha256` for that temporary image, `--port`
for the direct connector and explicit `--restore-original-userdata`.
It reconstructs the operation and RAM archive before consuming the kit.
Allow time for multiple full local reads. Wait for the stock recovery
transition message before any separately authorized temporary launch of
the kit's `boot.img`. The host never launches or flashes an image.

Only exact original equality or the selected used capture can proceed.
The latter must have the expected ext4 identity, extent, guard and original
tail. A fresh stage, stale selection or surviving mixture cannot substitute
for the checkpoint. The receiver checks all eight fields on the initial
and writable claims, including placement, and rechecks the guard before
the first write. It uses quiet RAM PID 1, exclusive opens, holder checks
and repeated inventory checks. Exclusive opens alone cannot exclude every
writer. Shutdown, a disconnected link or the 16-hour watchdog can interrupt
the operation. The receiver syncs and flushes the block cache, closes,
reopens and hashes all 113,885,650,944 userdata bytes. It checks the
complete original boot including padding, recovery, dtbo and vbmeta again
before the authenticated result.

- **Verified userdata return and host ACK** identifies the operation
  after authenticated readback and a host ACK write. It cannot prove
  receipt of the ACK or poweroff. Preserve that result even if later
  terminal cleanup fails.
- **Verified original equality** means no writable claim. It cannot
  reconstruct a lost delivery receipt.
- **No verified result** leaves delivery unconfirmed. Preserve all
  evidence. Never replay a transfer or remove `attempted`. A separately
  authorized fresh stock observation can distinguish equality from a
  changed or incomplete volume. The [interruption fixture](../install/tests/INTERRUPTED-STOCK.md)
  has no physical resume action. This path cannot repair a torn boot,
  restore a changed tail or handle installed Linux boot.

## Generated qualification

Use the [stock-prefix test environment](../install/tests/STOCK-PREFIX.md)
and select `test(=stock_prefix::adapter::stock_ram_return)`. It uses
the real host commands, archived plan, protected report, receiver and
authenticated exchange. It substitutes generated kernel and init inputs,
ELF validation, small files, inventory, quiet and cache hooks, and a
private socket. No production image is launched.
