# Loss during initial staging with stock boot intact

Run from the checkout root with a private, empty `WORK` on local storage,
the host Python dependencies for [backup](../../ufs/BACKUP.md) and `sfdisk`
with 4 KiB sector support. The test creates and removes its own regular
files. It takes no image, disk or endpoint argument.

```sh
TMPDIR="$WORK" PYTHONPATH=bringup/install:bringup/full:vm \
  python3 -B -m unittest -v test_stock_staging
```

## What the observer compares

The fixture starts with six generated GPT disks. It saves the complete
stock boot including padding, recovery, dtbo, vbmeta and userdata before
staging. It retains both manifest pins, the geometry pin, a distinct
operation identifier, the stage plan digest and the original disk bytes
outside the simulated target. The offline backup verifier runs with only
its capacity scaled. The observer rechecks the saved files on admission;
the test also compares their hashes and change times at teardown. No new
capture replaces an interrupted operation's original. A consumed backup
preparation stays consumed.

The real guarded chunk planner describes a synthetic, unmountable 12 MiB
prefix: one data chunk, a local zero chunk and a final chunk ending in
the ordinary guard. A nonzero MiB follows. Simulated cuts select surviving
bytes, including a torn first sector, a completed chunk while the next
payload is incomplete, a partial zero write and loss before the guard.
No particular write order or durable prefix follows from a real outage.

The observer closes and reopens files after writes. It compares both GPT
regions, all other disks and the entire userdata partition. Only exact
combinations of original and staged ranges at modeled cuts can advance.
The next cut is an injected interruption, never a saved progress claim.
The comparison includes restoration after partial staging, loss during
restoration, loss within the guard location and fresh verification after
completion. A changed last byte invalidates an earlier match. The write
counter rejects even a same-byte boot write attempt. Separate fault copies
model torn boot, padding damage and other external changes.

## What a match means

Receipt outcomes are inputs from a simulated surviving observer. A valid
stage receipt records completed stage readback even if the final ACK was
lost. Without a receipt the stage outcome is unknown. The same fully
staged bytes can occur in either history. Neither observation supplies a
final boot receipt. Evidence of a completed paired boot conflicts with
this initial-staging branch; mixed boot also stops it. No receipt or
authorization is generated here. [Boot-only return](../RESTORE.md) still
requires its own completed paired installation.

Stock boot is already selected. The installed Linux guard cannot keep
Android from running first. This model assumes independent entry before
ordinary startup, exclusive custody and a surviving observer. Missing entry,
Android-first startup or uncertain later activity stops the comparison
even with identical bytes. A separate changed file stands for possible
external metadata drift; it does not identify actual device dependencies.
The model neither starts Android nor establishes loader access, power-loss
durability, permission, usability or safe boot selection.

Production sizing is arithmetic only: 222,432,912 sectors of 512 bytes
give 113,885,650,944 bytes. A 106 GiB prefix includes its final 4 KiB
page and leaves 69,017,600 bytes to compare. The full extent contains
27,152 whole 4 MiB chunks and a final 1,908,736 bytes. No production-sized
image is allocated or transferred.
